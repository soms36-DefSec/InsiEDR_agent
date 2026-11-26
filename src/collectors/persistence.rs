use super::Collector;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;
use windows::core::PCWSTR;
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_READ,
};

static PREV_PERSISTENCE: OnceLock<Mutex<Option<HashMap<String, String>>>> = OnceLock::new();

fn prev_persistence() -> &'static Mutex<Option<HashMap<String, String>>> {
    PREV_PERSISTENCE.get_or_init(|| Mutex::new(None))
}

pub struct PersistenceCollector;

impl PersistenceCollector {
    pub fn new() -> Self {
        Self
    }

    fn read_key_values(hroot: HKEY, subkey: &str) -> Vec<(String, String)> {
        let mut entries = Vec::new();
        let wide_path: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
        unsafe {
            let mut h_key = HKEY(std::ptr::null_mut());
            if RegOpenKeyExW(
                hroot,
                PCWSTR::from_raw(wide_path.as_ptr()),
                0,
                KEY_READ,
                &mut h_key,
            )
            .is_ok()
                && !h_key.0.is_null()
            {
                let mut index = 0u32;
                loop {
                    let mut name_buf = [0u16; 256];
                    let mut name_len = name_buf.len() as u32;
                    let mut data_buf = [0u8; 1024];
                    let mut data_len = data_buf.len() as u32;
                    let mut val_type = 0u32;

                    let res = RegEnumValueW(
                        h_key,
                        index,
                        windows::core::PWSTR::from_raw(name_buf.as_mut_ptr()),
                        &mut name_len,
                        None,
                        Some(&mut val_type),
                        Some(data_buf.as_mut_ptr()),
                        Some(&mut data_len),
                    );
                    if res.is_err() {
                        break;
                    }
                    let val_name = String::from_utf16_lossy(&name_buf[..name_len as usize])
                        .trim_matches('\0')
                        .to_string();
                    let val_data = if val_type == 1 || val_type == 2 {
                        let u16s: Vec<u16> = data_buf[..data_len as usize]
                            .chunks_exact(2)
                            .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                            .collect();
                        String::from_utf16_lossy(&u16s)
                            .trim_matches('\0')
                            .to_string()
                    } else if val_type == 4 && data_len >= 4 {
                        format!(
                            "0x{:08X}",
                            u32::from_ne_bytes([
                                data_buf[0],
                                data_buf[1],
                                data_buf[2],
                                data_buf[3]
                            ])
                        )
                    } else {
                        format!("{:02X?}", &data_buf[..data_len as usize])
                    };
                    entries.push((val_name, val_data));
                    index += 1;
                }
                let _ = RegCloseKey(h_key);
            }
        }
        entries
    }

    fn read_subkeys(hroot: HKEY, subkey: &str, cap: usize) -> Vec<String> {
        let mut names = Vec::new();
        let wide_path: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
        unsafe {
            let mut h_key = HKEY(std::ptr::null_mut());
            if RegOpenKeyExW(
                hroot,
                PCWSTR::from_raw(wide_path.as_ptr()),
                0,
                KEY_READ,
                &mut h_key,
            )
            .is_ok()
                && !h_key.0.is_null()
            {
                let mut index = 0u32;
                while names.len() < cap {
                    let mut name_buf = [0u16; 256];
                    let mut name_len = name_buf.len() as u32;
                    let res = RegEnumKeyExW(
                        h_key,
                        index,
                        windows::core::PWSTR::from_raw(name_buf.as_mut_ptr()),
                        &mut name_len,
                        None,
                        windows::core::PWSTR::null(),
                        None,
                        None,
                    );
                    if res.is_err() {
                        break;
                    }
                    names.push(
                        String::from_utf16_lossy(&name_buf[..name_len as usize])
                            .trim_matches('\0')
                            .to_string(),
                    );
                    index += 1;
                }
                let _ = RegCloseKey(h_key);
            }
        }
        names
    }

    fn scan_scheduled_tasks(dir: &Path, prefix: &str, out: &mut BTreeMap<String, String>, cap: usize) {
        if out.len() >= cap {
            return;
        }
        let Ok(ents) = fs::read_dir(dir) else {
            return;
        };
        for ent in ents.flatten() {
            if out.len() >= cap {
                break;
            }
            let p = ent.path();
            let name = ent.file_name().to_string_lossy().to_string();
            let full_key = format!(r"Task\{prefix}{name}");
            if p.is_dir() {
                Self::scan_scheduled_tasks(&p, &format!(r"{prefix}{name}\"), out, cap);
            } else if let Ok(meta) = ent.metadata() {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                out.insert(full_key, format!("len={};mtime={mtime}", meta.len()));
            }
        }
    }
}

impl Default for PersistenceCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for PersistenceCollector {
    fn id(&self) -> crate::collectors::CollectorId {
        crate::collectors::CollectorId::PersistenceMonitor
    }

    fn collect(&self) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let mut all_entries = Vec::new();
        let mut current_map: HashMap<String, String> = HashMap::new();

        // 1. Run / RunOnce + Winlogon persistence keys
        let points = [
            (HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
            (HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
            (HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"),
        ];
        for (hroot, subkey) in points {
            let found = Self::read_key_values(hroot, subkey);
            for (name, cmd) in found {
                if subkey.ends_with("Winlogon") && name != "Shell" && name != "Userinit" {
                    continue;
                }
                let id_key = format!(r"reg:{subkey}\{name}");
                current_map.insert(id_key, cmd.clone());
                all_entries.push(json!({
                    "kind": "registry",
                    "path": subkey,
                    "name": name,
                    "command": cmd,
                }));
            }
        }

        // 2. Service key inventory (Auto-Start ImagePath monitoring)
        let svc_root = r"SYSTEM\CurrentControlSet\Services";
        let services = Self::read_subkeys(HKEY_LOCAL_MACHINE, svc_root, 600);
        for svc in services {
            let full = format!(r"{svc_root}\{svc}");
            let vals = Self::read_key_values(HKEY_LOCAL_MACHINE, &full);
            let mut img = None;
            let mut start_val = None;
            for (k, v) in vals {
                if k.eq_ignore_ascii_case("ImagePath") {
                    img = Some(v);
                } else if k.eq_ignore_ascii_case("Start") {
                    start_val = Some(v);
                }
            }
            if let Some(path) = img {
                if start_val.as_deref() == Some("0x00000002") || start_val.as_deref() == Some("0x00000001") {
                    current_map.insert(format!("svc:{svc}"), path.clone());
                    if all_entries.len() < 400 {
                        all_entries.push(json!({
                            "kind": "service",
                            "path": full,
                            "name": svc,
                            "command": path,
                        }));
                    }
                }
            }
        }

        // 3. Scheduled Tasks folder diffing (bounded)
        let mut tasks = BTreeMap::new();
        Self::scan_scheduled_tasks(Path::new(r"C:\Windows\System32\Tasks"), "", &mut tasks, 300);
        for (k, sig) in tasks {
            current_map.insert(k.clone(), sig);
        }

        // Diff against previous baseline cleanly
        let mut changes = Vec::new();
        let (mut added_cnt, mut removed_cnt, mut modified_cnt) = (0usize, 0usize, 0usize);
        if let Ok(mut lock) = prev_persistence().lock() {
            if let Some(ref prev) = *lock {
                for (k, v) in &current_map {
                    match prev.get(k) {
                        None => {
                            added_cnt += 1;
                            if changes.len() < 100 {
                                changes.push(json!({
                                    "event_id": Uuid::new_v4().to_string(),
                                    "action": "added",
                                    "target": k,
                                    "value": v,
                                    "observed_at": now,
                                }));
                            }
                        }
                        Some(old_v) if old_v != v => {
                            modified_cnt += 1;
                            if changes.len() < 100 {
                                changes.push(json!({
                                    "event_id": Uuid::new_v4().to_string(),
                                    "action": "modified",
                                    "target": k,
                                    "old_value": old_v,
                                    "value": v,
                                    "observed_at": now,
                                }));
                            }
                        }
                        _ => {}
                    }
                }
                for k in prev.keys() {
                    if !current_map.contains_key(k) {
                        removed_cnt += 1;
                        if changes.len() < 100 {
                            changes.push(json!({
                                "event_id": Uuid::new_v4().to_string(),
                                "action": "removed",
                                "target": k,
                                "observed_at": now,
                            }));
                        }
                    }
                }
            }
            *lock = Some(current_map.clone());
        }

        let modifications_detected = (added_cnt + removed_cnt + modified_cnt) > 0;
        let count = current_map.len();
        CollectorResult::success(
            self.name(),
            now,
            json!({
                "total_monitored_keys": count,
                "entry_count": count,
                "entries_count": count,
                "entries_added": added_cnt,
                "entries_removed": removed_cnt,
                "entries_modified": modified_cnt,
                "modifications_detected": modifications_detected,
                "changes": changes,
                "persistence_entries": all_entries,
            }),
            QualityFlags {
                exact: true,
                partial: false,
                elevated: false,
                heuristic: false,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_persistence_collector_runs() {
        let collector = PersistenceCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "persistence-monitor");
        assert!(res.success);
        assert!(res.metrics.get("persistence_entries").is_some());
        assert!(res.metrics.get("entries_added").is_some());
    }
}
