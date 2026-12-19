use super::Collector;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use chrono::{DateTime, Utc};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, FILETIME,
};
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

/// Tracks whether a persistence scan completed without errors or truncation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ScanStatus {
    errors: usize,
    truncated: bool,
}

impl ScanStatus {
    fn is_complete(&self) -> bool {
        self.errors == 0 && !self.truncated
    }
}

/// Result of diffing two persistence snapshots.
#[derive(Debug, Default)]
struct DiffOutcome {
    changes: Vec<serde_json::Value>,
    added: usize,
    removed: usize,
    modified: usize,
}

/// Pure, deterministic diff between previous and current persistence maps.
/// Suppresses entries belonging to user hives that are not present in both snapshots.
fn diff_persistence_maps(
    prev: &HashMap<String, String>,
    current: &HashMap<String, String>,
    now: &str,
    max_changes: usize,
    event_time: impl Fn(&str) -> String,
) -> DiffOutcome {
    let mut out = DiffOutcome::default();

    let mut cur_keys: Vec<&String> = current.keys().collect();
    cur_keys.sort();
    for k in cur_keys {
        if k.starts_with("hive:") || !hive_present(prev, k) {
            continue;
        }
        let v = &current[k];
        match prev.get(k) {
            None => {
                out.added += 1;
                if out.changes.len() < max_changes {
                    out.changes.push(json!({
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
                out.modified += 1;
                if out.changes.len() < max_changes {
                    out.changes.push(json!({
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

    let mut prev_keys: Vec<&String> = prev
        .keys()
        .filter(|k| !k.starts_with("hive:") && hive_present(current, k))
        .collect();
    prev_keys.sort();
    for k in prev_keys {
        if !current.contains_key(k) {
            out.removed += 1;
            if out.changes.len() < max_changes {
                out.changes.push(json!({
                    "event_id": Uuid::new_v4().to_string(),
                    "action": "removed",
                    "target": k,
                    "event_time": event_time(k),
                    "observed_at": now,
                }));
            }
        }
    }

    out
}

/// Outcome of processing one persistence snapshot against the stored baseline.
#[derive(Debug, Default)]
struct SnapshotOutcome {
    diff: DiffOutcome,
    /// False when the scan was incomplete/truncated so diffing was skipped.
    changes_available: bool,
    /// True when the stored baseline was created or advanced.
    baseline_updated: bool,
}

/// Processes a snapshot against the baseline.
/// - Incomplete/truncated scans never diff and never overwrite the baseline.
/// - Initial complete scans create the baseline without emitting false additions.
/// - Subsequent complete scans diff against the previous baseline and advance it.
fn process_snapshot(
    baseline: &mut PersistenceBaseline,
    current: HashMap<String, String>,
    now_ms: i64,
    now: &str,
    status: ScanStatus,
    max_changes: usize,
    event_time: impl Fn(&str) -> String,
) -> SnapshotOutcome {
    if !status.is_complete() {
        return SnapshotOutcome {
            diff: DiffOutcome::default(),
            changes_available: false,
            baseline_updated: false,
        };
    }

    let diff = match baseline.as_ref() {
        Some((prev, _)) => diff_persistence_maps(prev, &current, now, max_changes, event_time),
        None => DiffOutcome::default(),
    };

    let updated = update_baseline(baseline, current, now_ms, status);
    SnapshotOutcome {
        diff,
        changes_available: true,
        baseline_updated: updated,
    }
}

/// Decides whether the stored baseline should be updated with the new snapshot.
/// Incomplete scans never overwrite a healthy baseline.
fn update_baseline(
    baseline: &mut PersistenceBaseline,
    current: HashMap<String, String>,
    now_ms: i64,
    status: ScanStatus,
) -> bool {
    if status.is_complete() {
        *baseline = Some((current, now_ms));
        true
    } else {
        false
    }
}

/// Registry keys remember their last change, which is more exact than the scan time.
fn key_last_write(hroot: HKEY, subkey: &str) -> Option<DateTime<Utc>> {
    let wide: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let mut written = FILETIME::default();
    unsafe {
        let mut h_key = HKEY(std::ptr::null_mut());
        if RegOpenKeyExW(
            hroot,
            PCWSTR::from_raw(wide.as_ptr()),
            0,
            KEY_READ,
            &mut h_key,
        )
        .is_err()
        {
            return None;
        }
        let res = RegQueryInfoKeyW(
            h_key,
            PWSTR::null(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&mut written),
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

    fn read_key_values(
        hroot: HKEY,
        subkey: &str,
        status: &mut ScanStatus,
    ) -> Vec<(String, String)> {
        let mut entries = Vec::new();
        let wide_path: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
        unsafe {
            let mut h_key = HKEY(std::ptr::null_mut());
            let open_res = RegOpenKeyExW(
                hroot,
                PCWSTR::from_raw(wide_path.as_ptr()),
                0,
                KEY_READ,
                &mut h_key,
            );
            if open_res.is_err() {
                if open_res != ERROR_FILE_NOT_FOUND {
                    status.errors += 1;
                }
                return entries;
            }
            if !h_key.0.is_null() {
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
                    if res == ERROR_NO_MORE_ITEMS {
                        break;
                    }
                    if res == ERROR_MORE_DATA {
                        status.errors += 1;
                        index += 1; // skip this value only, not every value after it
                        continue;
                    }
                    if res.is_err() {
                        status.errors += 1;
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

    fn read_subkeys(
        hroot: HKEY,
        subkey: &str,
        cap: usize,
        status: &mut ScanStatus,
    ) -> Vec<String> {
        let mut names = Vec::new();
        let wide_path: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
        unsafe {
            let mut h_key = HKEY(std::ptr::null_mut());
            let open_res = RegOpenKeyExW(
                hroot,
                PCWSTR::from_raw(wide_path.as_ptr()),
                0,
                KEY_READ,
                &mut h_key,
            );
            if open_res.is_err() {
                if open_res != ERROR_FILE_NOT_FOUND {
                    status.errors += 1;
                }
                return names;
            }
            if !h_key.0.is_null() {
                let mut index = 0u32;
                loop {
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
                    if res == ERROR_NO_MORE_ITEMS {
                        break;
                    }
                    if res.is_err() {
                        status.errors += 1;
                        break;
                    }
                    if names.len() >= cap {
                        status.truncated = true;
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

    fn scan_scheduled_tasks(
        dir: &Path,
        prefix: &str,
        out: &mut BTreeMap<String, String>,
        cap: usize,
        status: &mut ScanStatus,
    ) {
        if out.len() >= cap {
            status.truncated = true;
            return;
        }
        let ents = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => {
                status.errors += 1;
                return;
            }
        };
        for ent_res in ents {
            if out.len() >= cap {
                status.truncated = true;
                break;
            }
            let ent = match ent_res {
                Ok(e) => e,
                Err(_) => {
                    status.errors += 1;
                    continue;
                }
            };
            let p = ent.path();
            let name = ent.file_name().to_string_lossy().to_string();
            let full_key = format!(r"Task\{prefix}{name}");
            if p.is_dir() {
                Self::scan_scheduled_tasks(&p, &format!(r"{prefix}{name}\"), out, cap, status);
            } else {
                match ent.metadata() {
                    Ok(meta) => {
                        let mtime = meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        out.insert(full_key, format!("len={};mtime={mtime}", meta.len()));
                    }
                    Err(_) => {
                        status.errors += 1;
                    }
                }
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
        let mut scan_status = ScanStatus::default();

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
        let hives: Vec<String> = Self::read_subkeys(HKEY_USERS, "", 1_000, &mut scan_status)
            .into_iter()
            .filter(|sid| sid.starts_with("S-1-5-21-") && !sid.ends_with("_Classes"))
            .collect();
        for name in ["Run", "RunOnce"] {
            let key = format!(r"Software\Microsoft\Windows\CurrentVersion\{name}");
            if hives.is_empty() {
                points.push((HKEY_CURRENT_USER, key.clone()));
            }
            points.extend(
                hives
                    .iter()
                    .map(|sid| (HKEY_USERS, format!(r"{sid}\{key}"))),
            );
        }
        current_map.extend(
            hives
                .iter()
                .map(|sid| (format!("hive:{sid}"), String::new())),
        );
        for (hroot, subkey) in &points {
            let (hroot, subkey) = (*hroot, subkey.as_str());
            let found = Self::read_key_values(hroot, subkey, &mut scan_status);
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
        let services = Self::read_subkeys(HKEY_LOCAL_MACHINE, svc_root, MAX_SERVICES, &mut scan_status);
        for svc in services {
            let full = format!(r"{svc_root}\{svc}");
            let vals = Self::read_key_values(HKEY_LOCAL_MACHINE, &full, &mut scan_status);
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
                if start_val.as_deref() == Some("0x00000002")
                    || start_val.as_deref() == Some("0x00000001")
                {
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
        Self::scan_scheduled_tasks(
            Path::new(TASKS_DIR),
            "",
            &mut tasks,
            MAX_TASKS,
            &mut scan_status,
        );
        for (k, sig) in tasks {
            current_map.insert(k.clone(), sig);
        }

        // Diff against previous baseline cleanly, skipping diffing on incomplete scans.
        let mut outcome = SnapshotOutcome::default();
        if let Ok(mut lock) = prev_persistence().lock() {
            let previous_ms = lock.as_ref().map(|(_, ms)| *ms).unwrap_or(0);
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
            outcome = process_snapshot(
                &mut lock,
                current_map.clone(),
                Utc::now().timestamp_millis(),
                &now,
                scan_status,
                100,
                event_time,
            );
        }

        let is_complete = scan_status.is_complete();
        let changes_available = outcome.changes_available;
        let diff = outcome.diff;
        let modifications_detected = (diff.added + diff.removed + diff.modified) > 0;
        let count = current_map.len() - hives.len();
        CollectorResult::success(
            self.name(),
            now,
            json!({
                "total_monitored_keys": count,
                "entry_count": count,
                "entries_count": count,
                "entries_added": if changes_available { json!(diff.added) } else { json!(null) },
                "entries_removed": if changes_available { json!(diff.removed) } else { json!(null) },
                "entries_modified": if changes_available { json!(diff.modified) } else { json!(null) },
                "modifications_detected": if changes_available { json!(modifications_detected) } else { json!(null) },
                "changes_available": changes_available,
                "changes": diff.changes,
                "persistence_entries": all_entries,
                "scan_errors": scan_status.errors,
                "scan_truncated": scan_status.truncated,
            }),
            QualityFlags {
                exact: is_complete,
                partial: !is_complete,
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
        let entry =
            r"reg:S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run\OneDrive";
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
        assert!(res.metrics.get("scan_errors").is_some());
        assert!(res.metrics.get("scan_truncated").is_some());
    }

    #[test]
    fn diff_detects_addition_modification_and_removal() {
        let mut prev = HashMap::new();
        prev.insert("svc:Keep".to_string(), r"C:\keep.exe".to_string());
        prev.insert("svc:Mod".to_string(), r"C:\old.exe".to_string());
        prev.insert("svc:Rem".to_string(), r"C:\rem.exe".to_string());

        let mut curr = HashMap::new();
        curr.insert("svc:Keep".to_string(), r"C:\keep.exe".to_string());
        curr.insert("svc:Mod".to_string(), r"C:\new.exe".to_string());
        curr.insert("svc:Add".to_string(), r"C:\add.exe".to_string());

        let diff = diff_persistence_maps(&prev, &curr, "2026-01-01T00:00:00.000Z", 100, |_| {
            "2026-01-01T00:00:00.000Z".to_string()
        });
        assert_eq!(diff.added, 1);
        assert_eq!(diff.modified, 1);
        assert_eq!(diff.removed, 1);
        assert_eq!(diff.changes.len(), 3);

        let mod_evt = diff
            .changes
            .iter()
            .find(|c| c["action"] == "modified")
            .expect("modified event");
        assert_eq!(mod_evt["target"], "svc:Mod");
        assert_eq!(mod_evt["old_value"], r"C:\old.exe");
        assert_eq!(mod_evt["value"], r"C:\new.exe");
        assert!(mod_evt.get("event_id").is_some());
        assert_eq!(mod_evt["observed_at"], "2026-01-01T00:00:00.000Z");
    }

    #[test]
    fn diff_unchanged_baseline_produces_no_changes() {
        let mut snap = HashMap::new();
        snap.insert("svc:Spooler".to_string(), r"C:\spoolsv.exe".to_string());
        let diff = diff_persistence_maps(&snap, &snap, "2026-01-01T00:00:00.000Z", 100, |_| {
            "2026-01-01T00:00:00.000Z".to_string()
        });
        assert_eq!(diff.added, 0);
        assert_eq!(diff.modified, 0);
        assert_eq!(diff.removed, 0);
        assert!(diff.changes.is_empty());
    }

    #[test]
    fn diff_suppresses_user_hive_sign_in_and_out() {
        let sid = "S-1-5-21-1-2-3-1001";
        let key = format!(r"reg:{sid}\Software\Microsoft\Windows\CurrentVersion\Run\OneDrive");

        let prev = HashMap::new();
        let mut curr = HashMap::new();
        curr.insert(format!("hive:{sid}"), String::new());
        curr.insert(key.clone(), r"C:\onedrive.exe".to_string());

        let sign_in = diff_persistence_maps(&prev, &curr, "t", 100, |_| "t".to_string());
        assert_eq!(sign_in.added, 0);
        assert_eq!(sign_in.removed, 0);

        let sign_out = diff_persistence_maps(&curr, &prev, "t", 100, |_| "t".to_string());
        assert_eq!(sign_out.added, 0);
        assert_eq!(sign_out.removed, 0);
    }

    #[test]
    fn diff_respects_change_detail_limit_while_counting_all() {
        let prev = HashMap::new();
        let mut curr = HashMap::new();
        for i in 0..5 {
            curr.insert(format!("svc:S{i}"), format!(r"C:\s{i}.exe"));
        }
        let diff = diff_persistence_maps(&prev, &curr, "t", 2, |_| "t".to_string());
        assert_eq!(diff.added, 5);
        assert_eq!(diff.changes.len(), 2);
    }

    #[test]
    fn baseline_preserved_on_incomplete_or_truncated_scan() {
        let mut initial = HashMap::new();
        initial.insert("svc:A".to_string(), r"C:\a.exe".to_string());
        let mut baseline: PersistenceBaseline = Some((initial.clone(), 1000));

        let mut partial = HashMap::new();
        partial.insert("svc:B".to_string(), r"C:\b.exe".to_string());

        assert!(!update_baseline(
            &mut baseline,
            partial.clone(),
            2000,
            ScanStatus {
                errors: 1,
                truncated: false
            }
        ));
        assert_eq!(baseline.as_ref().unwrap().1, 1000);
        assert!(baseline.as_ref().unwrap().0.contains_key("svc:A"));

        assert!(!update_baseline(
            &mut baseline,
            partial.clone(),
            3000,
            ScanStatus {
                errors: 0,
                truncated: true
            }
        ));
        assert_eq!(baseline.as_ref().unwrap().1, 1000);

        assert!(update_baseline(
            &mut baseline,
            partial,
            4000,
            ScanStatus::default()
        ));
        assert_eq!(baseline.as_ref().unwrap().1, 4000);
        assert!(baseline.as_ref().unwrap().0.contains_key("svc:B"));
    }

    #[test]
    fn initial_baseline_creation_produces_no_false_additions() {
        let mut baseline: PersistenceBaseline = None;
        let mut snap = HashMap::new();
        snap.insert("svc:A".to_string(), r"C:\a.exe".to_string());
        snap.insert("svc:B".to_string(), r"C:\b.exe".to_string());

        let outcome = process_snapshot(
            &mut baseline,
            snap.clone(),
            1000,
            "t1",
            ScanStatus::default(),
            100,
            |_| "t1".to_string(),
        );
        assert!(outcome.changes_available);
        assert!(outcome.baseline_updated);
        assert_eq!(outcome.diff.added, 0);
        assert_eq!(outcome.diff.removed, 0);
        assert_eq!(outcome.diff.modified, 0);
        assert!(outcome.diff.changes.is_empty());
        assert_eq!(baseline.as_ref().unwrap().0.len(), 2);
    }

    #[test]
    fn incomplete_scan_does_not_generate_false_removals() {
        let mut initial = HashMap::new();
        initial.insert("svc:A".to_string(), r"C:\a.exe".to_string());
        initial.insert("svc:B".to_string(), r"C:\b.exe".to_string());
        initial.insert("svc:C".to_string(), r"C:\c.exe".to_string());
        let mut baseline: PersistenceBaseline = Some((initial, 1000));

        let mut partial = HashMap::new();
        partial.insert("svc:A".to_string(), r"C:\a.exe".to_string());
        partial.insert("svc:B".to_string(), r"C:\b.exe".to_string());

        let outcome = process_snapshot(
            &mut baseline,
            partial,
            2000,
            "t2",
            ScanStatus {
                errors: 1,
                truncated: false,
            },
            100,
            |_| "t2".to_string(),
        );
        assert!(!outcome.changes_available);
        assert!(!outcome.baseline_updated);
        assert_eq!(outcome.diff.removed, 0);
        assert!(outcome.diff.changes.is_empty());
        assert_eq!(baseline.as_ref().unwrap().0.len(), 3);
        assert_eq!(baseline.as_ref().unwrap().1, 1000);
    }

    #[test]
    fn repeated_incomplete_scans_do_not_generate_duplicate_events() {
        let mut initial = HashMap::new();
        initial.insert("svc:A".to_string(), r"C:\a.exe".to_string());
        initial.insert("svc:B".to_string(), r"C:\b.exe".to_string());
        let mut baseline: PersistenceBaseline = Some((initial, 1000));

        let mut partial = HashMap::new();
        partial.insert("svc:A".to_string(), r"C:\a.exe".to_string());

        for ts in [2000, 3000, 4000] {
            let outcome = process_snapshot(
                &mut baseline,
                partial.clone(),
                ts,
                "t",
                ScanStatus {
                    errors: 0,
                    truncated: true,
                },
                100,
                |_| "t".to_string(),
            );
            assert!(!outcome.changes_available);
            assert!(!outcome.baseline_updated);
            assert!(outcome.diff.changes.is_empty());
            assert_eq!(baseline.as_ref().unwrap().1, 1000);
        }
    }

    #[test]
    fn recovery_scan_detects_genuine_changes_after_partial_failure() {
        let mut initial = HashMap::new();
        initial.insert("svc:A".to_string(), r"C:\a.exe".to_string());
        initial.insert("svc:B".to_string(), r"C:\b.exe".to_string());
        let mut baseline: PersistenceBaseline = Some((initial, 1000));

        // Partial scan should be skipped cleanly.
        let mut partial = HashMap::new();
        partial.insert("svc:A".to_string(), r"C:\a.exe".to_string());
        let partial_outcome = process_snapshot(
            &mut baseline,
            partial,
            2000,
            "t2",
            ScanStatus {
                errors: 1,
                truncated: false,
            },
            100,
            |_| "t2".to_string(),
        );
        assert!(!partial_outcome.changes_available);

        // Recovery scan has A unchanged, B genuinely removed, C genuinely added.
        let mut recovered = HashMap::new();
        recovered.insert("svc:A".to_string(), r"C:\a.exe".to_string());
        recovered.insert("svc:C".to_string(), r"C:\c.exe".to_string());
        let recovery_outcome = process_snapshot(
            &mut baseline,
            recovered,
            3000,
            "t3",
            ScanStatus::default(),
            100,
            |_| "t3".to_string(),
        );
        assert!(recovery_outcome.changes_available);
        assert!(recovery_outcome.baseline_updated);
        assert_eq!(recovery_outcome.diff.added, 1);
        assert_eq!(recovery_outcome.diff.removed, 1);
        assert_eq!(recovery_outcome.diff.modified, 0);
        assert_eq!(baseline.as_ref().unwrap().1, 3000);
    }
}
