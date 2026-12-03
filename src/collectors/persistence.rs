use super::Collector;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;
use chrono::{DateTime, Utc};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_MORE_DATA, FILETIME};
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryInfoKeyW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ,
};

/// Entries of the previous scan and when it ran (Unix ms).
type PersistenceBaseline = Option<(HashMap<String, String>, i64)>;

const SERVICES_KEY: &str = r"SYSTEM\CurrentControlSet\Services";
const TASKS_DIR: &str = r"C:\Windows\System32\Tasks";
/// Above what a normal PC has. A cut-off list would make entries appear and disappear.
const MAX_SERVICES: usize = 5_000;
const MAX_TASKS: usize = 5_000;

static PREV_PERSISTENCE: OnceLock<Mutex<PersistenceBaseline>> = OnceLock::new();

/// Registry keys remember their last change, which is more exact than the scan time.
fn key_last_write(hroot: HKEY, subkey: &str) -> Option<DateTime<Utc>> {
    let wide: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let mut written = FILETIME::default();
    unsafe {
        let mut h_key = HKEY(std::ptr::null_mut());
        if RegOpenKeyExW(hroot, PCWSTR::from_raw(wide.as_ptr()), 0, KEY_READ, &mut h_key).is_err() {
            return None;
        }
        let res = RegQueryInfoKeyW(
            h_key, PWSTR::null(), None, None, None, None, None, None, None, None, None, Some(&mut written),
        );
        let _ = RegCloseKey(h_key);
        if res.is_err() {
            return None;
        }
    }
    let ticks = ((written.dwHighDateTime as i64) << 32) | written.dwLowDateTime as i64;
    DateTime::<Utc>::from_timestamp_millis((ticks - 116_444_736_000_000_000) / 10_000)
}

/// The signed-in user a registry entry belongs to, if it comes from a user's hive.
fn user_hive(entry: &str) -> Option<&str> {
    entry
        .strip_prefix("reg:")
        .filter(|rest| rest.starts_with("S-1-5-21-"))
        .and_then(|rest| rest.split('\\').next())
}

/// Hives load at sign-in and unload at sign-out. Their entries did not change then.
fn hive_present(map: &HashMap<String, String>, entry: &str) -> bool {
    user_hive(entry).is_none_or(|sid| map.contains_key(&format!("hive:{sid}")))
}

fn prev_persistence() -> &'static Mutex<PersistenceBaseline> {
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
                let mut data_buf = vec![0u8; 64 * 1024];
                loop {
                    let mut name_buf = [0u16; 1024];
                    let mut name_len = name_buf.len() as u32;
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
                    if res == ERROR_MORE_DATA {
                        index += 1; // skip this value only, not every value after it
                        continue;
                    }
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
        let mut points: Vec<(HKEY, String)> = [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        ]
        .map(|key| (HKEY_LOCAL_MACHINE, key.to_string()))
        .to_vec();
        // The service runs as SYSTEM, whose HKEY_CURRENT_USER is not the user's. Read each
        // signed-in user's hive instead.
        let hives: Vec<String> = Self::read_subkeys(HKEY_USERS, "", 1_000)
            .into_iter()
            .filter(|sid| sid.starts_with("S-1-5-21-") && !sid.ends_with("_Classes"))
            .collect();
        for name in ["Run", "RunOnce"] {
            let key = format!(r"Software\Microsoft\Windows\CurrentVersion\{name}");
            if hives.is_empty() {
                points.push((HKEY_CURRENT_USER, key.clone()));
            }
            points.extend(hives.iter().map(|sid| (HKEY_USERS, format!(r"{sid}\{key}"))));
        }
        current_map.extend(hives.iter().map(|sid| (format!("hive:{sid}"), String::new())));
        for (hroot, subkey) in &points {
            let (hroot, subkey) = (*hroot, subkey.as_str());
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
        let svc_root = SERVICES_KEY;
        let services = Self::read_subkeys(HKEY_LOCAL_MACHINE, svc_root, MAX_SERVICES);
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
        Self::scan_scheduled_tasks(Path::new(TASKS_DIR), "", &mut tasks, MAX_TASKS);
        for (k, sig) in tasks {
            current_map.insert(k.clone(), sig);
        }

        // Diff against previous baseline cleanly
        let mut changes = Vec::new();
        let (mut added_cnt, mut removed_cnt, mut modified_cnt) = (0usize, 0usize, 0usize);
        if let Ok(mut lock) = prev_persistence().lock() {
            if let Some((ref prev, previous_ms)) = *lock {
                // The time Windows recorded for the change, if it lies between the two scans.
                let event_time = |entry: &str| -> String {
                    let recorded = if let Some(service) = entry.strip_prefix("svc:") {
                        key_last_write(HKEY_LOCAL_MACHINE, &format!(r"{SERVICES_KEY}\{service}"))
                    } else if let Some(task) = entry.strip_prefix(r"Task\") {
                        fs::metadata(Path::new(TASKS_DIR).join(task))
                            .and_then(|m| m.modified())
                            .ok()
                            .map(DateTime::<Utc>::from)
                    } else {
                        points
                            .iter()
                            .find(|(_, subkey)| {
                                entry
                                    .strip_prefix("reg:")
                                    .and_then(|e| e.strip_prefix(subkey.as_str()))
                                    .is_some_and(|rest| rest.starts_with('\\'))
                            })
                            .and_then(|(hroot, subkey)| key_last_write(*hroot, subkey))
                    };
                    recorded
                        .filter(|t| t.timestamp_millis() >= previous_ms - 1_000 && *t <= Utc::now())
                        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
                        .unwrap_or_else(|| now.clone())
                };
                for (k, v) in &current_map {
                    if k.starts_with("hive:") || !hive_present(prev, k) {
                        continue;
                    }
                    match prev.get(k) {
                        None => {
                            added_cnt += 1;
                            if changes.len() < 100 {
                                changes.push(json!({
                                    "event_id": Uuid::new_v4().to_string(),
                                    "action": "added",
                                    "target": k,
                                    "value": v,
                                    "event_time": event_time(k),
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
                                    "event_time": event_time(k),
                                    "observed_at": now,
                                }));
                            }
                        }
                        _ => {}
                    }
                }
                for k in prev.keys().filter(|k| !k.starts_with("hive:") && hive_present(&current_map, k)) {
                    if !current_map.contains_key(k) {
                        removed_cnt += 1;
                        if changes.len() < 100 {
                            changes.push(json!({
                                "event_id": Uuid::new_v4().to_string(),
                                "action": "removed",
                                "target": k,
                                "event_time": event_time(k),
                                "observed_at": now,
                            }));
                        }
                    }
                }
            }
            *lock = Some((current_map.clone(), Utc::now().timestamp_millis()));
        }

        let modifications_detected = (added_cnt + removed_cnt + modified_cnt) > 0;
        let count = current_map.len() - hives.len();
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
    fn user_sign_in_and_out_is_not_a_persistence_change() {
        let entry = r"reg:S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run\OneDrive";
        assert_eq!(user_hive(entry), Some("S-1-5-21-1-2-3-1001"));
        let mut map = HashMap::new();
        assert!(!hive_present(&map, entry));
        map.insert("hive:S-1-5-21-1-2-3-1001".to_string(), String::new());
        assert!(hive_present(&map, entry));
        assert!(hive_present(&HashMap::new(), "svc:Spooler"));
    }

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
