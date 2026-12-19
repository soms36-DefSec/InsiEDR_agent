use super::Collector;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;

/// Hashes of the previous scan and when it ran (Unix ms).
type FimBaseline = Option<(HashMap<String, String>, i64)>;

const MAX_TRACKED_FILES: usize = 500;

static PREV_FIM_HASHES: OnceLock<Mutex<FimBaseline>> = OnceLock::new();

/// A file's own time if it falls between two scans, otherwise the scan time.
fn change_time(
    time: std::io::Result<std::time::SystemTime>,
    previous_ms: i64,
    now: &str,
) -> String {
    time.ok()
        .map(chrono::DateTime::<chrono::Utc>::from)
        .filter(|t| t.timestamp_millis() >= previous_ms - 1_000 && *t <= chrono::Utc::now())
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        .unwrap_or_else(|| now.to_string())
}

fn prev_fim() -> &'static Mutex<FimBaseline> {
    PREV_FIM_HASHES.get_or_init(|| Mutex::new(None))
}

pub struct FileIntegrityCollector;

impl FileIntegrityCollector {
    pub fn new() -> Self {
        Self
    }

    fn hash_file(path: &PathBuf) -> Option<String> {
        if let Ok(mut file) = fs::File::open(path) {
            let mut hasher = Sha256::new();
            let mut buffer = [0u8; 65536];
            let mut bytes_read_total = 0;
            while let Ok(n) = file.read(&mut buffer) {
                if n == 0 {
                    break;
                }
                hasher.update(&buffer[..n]);
                bytes_read_total += n;
                if bytes_read_total >= 1024 * 1024 {
                    break;
                }
            }
            Some(format!("{:x}", hasher.finalize()))
        } else {
            None
        }
    }
}

impl Default for FileIntegrityCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for FileIntegrityCollector {
    fn id(&self) -> crate::collectors::CollectorId {
        crate::collectors::CollectorId::FileIntegrityMonitor
    }

    fn collect(&self) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let mut integrity_events = Vec::new();
        let mut curr_hashes: HashMap<String, String> = HashMap::new();

        // 1. Audit critical system network configuration file (hosts)
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let hosts_path = PathBuf::from(&sys_root).join("System32\\drivers\\etc\\hosts");
        if hosts_path.exists() {
            if let Some(hash) = Self::hash_file(&hosts_path) {
                let path_str = hosts_path.to_string_lossy().to_string();
                curr_hashes.insert(path_str.clone(), hash.clone());
                integrity_events.push(json!({
                    "event_id": Uuid::new_v4().to_string(),
                    "path": path_str,
                    "sha256": hash,
                    "target_type": "critical_system_file",
                    "op": "AUDIT"
                }));
            }
        }

        // 2. Audit user document paths across all user profiles
        let mut target_dirs = Vec::new();
        if let Ok(user_profile) = std::env::var("USERPROFILE") {
            let docs = PathBuf::from(&user_profile).join("Documents");
            if docs.exists() {
                target_dirs.push(docs);
            }
        }
        if let Ok(entries) = fs::read_dir("C:\\Users") {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    let name = entry.file_name().to_string_lossy().to_lowercase();
                    if !name.starts_with("default") && name != "public" && name != "all users" {
                        let docs = p.join("Documents");
                        if docs.exists() && !target_dirs.contains(&docs) {
                            target_dirs.push(docs);
                        }
                    }
                }
            }
        }

        for dir in target_dirs.into_iter().take(4) {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten().take(20) {
                    let path = entry.path();
                    if path.is_file() {
                        if let Some(hash) = Self::hash_file(&path) {
                            let path_str = path.to_string_lossy().to_string();
                            curr_hashes.insert(path_str.clone(), hash.clone());
                            integrity_events.push(json!({
                                "event_id": Uuid::new_v4().to_string(),
                                "path": path_str,
                                "sha256": hash,
                                "target_type": "user_document",
                                "op": "AUDIT"
                            }));
                        }
                    }
                }
            }
        }

        // Diff against previous FIM baseline to emit real MODIFIED/CREATED/DELETED events cleanly
        let (mut modified_cnt, mut added_cnt, mut deleted_cnt) = (0usize, 0usize, 0usize);
        if let Ok(mut lock) = prev_fim().lock() {
            if let Some((ref prev, previous_ms)) = *lock {
                // The listing covers only some files. One that left it, or is locked by
                // another program, still exists and was not deleted.
                for (path, old_hash) in prev {
                    if !curr_hashes.contains_key(path)
                        && curr_hashes.len() < MAX_TRACKED_FILES
                        && Path::new(path).exists()
                    {
                        let hash = Self::hash_file(&PathBuf::from(path))
                            .unwrap_or_else(|| old_hash.clone());
                        curr_hashes.insert(path.clone(), hash);
                    }
                }
                for (path, hash) in &curr_hashes {
                    match prev.get(path) {
                        None => {
                            let created = fs::metadata(path).and_then(|m| m.created());
                            // An older file that only now entered the listing is not new.
                            if created.as_ref().is_ok_and(|t| {
                                chrono::DateTime::<chrono::Utc>::from(*t).timestamp_millis()
                                    < previous_ms - 1_000
                            }) {
                                continue;
                            }
                            added_cnt += 1;
                            integrity_events.push(json!({
                                "event_id": Uuid::new_v4().to_string(),
                                "path": path,
                                "sha256": hash,
                                "op": "CREATED",
                                "event_time": change_time(created, previous_ms, &now),
                                "observed_at": now,
                            }));
                        }
                        Some(old_hash) if old_hash != hash => {
                            modified_cnt += 1;
                            integrity_events.push(json!({
                                "event_id": Uuid::new_v4().to_string(),
                                "path": path,
                                "old_sha256": old_hash,
                                "sha256": hash,
                                "op": "MODIFIED",
                                "event_time": change_time(
                                    fs::metadata(path).and_then(|m| m.modified()),
                                    previous_ms,
                                    &now,
                                ),
                                "observed_at": now,
                            }));
                        }
                        _ => {}
                    }
                }
                for path in prev.keys() {
                    if !curr_hashes.contains_key(path) && !Path::new(path).exists() {
                        deleted_cnt += 1;
                        integrity_events.push(json!({
                            "event_id": Uuid::new_v4().to_string(),
                            "path": path,
                            "op": "DELETED",
                            "observed_at": now,
                        }));
                    }
                }
            }
            *lock = Some((curr_hashes.clone(), chrono::Utc::now().timestamp_millis()));
        }

        let audited_count = curr_hashes.len();
        let file_entropy: Option<f64> = if audited_count > 0 {
            let mut ext_counts: HashMap<String, usize> = HashMap::new();
            for p in curr_hashes.keys() {
                let ext = Path::new(p)
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_else(|| "none".to_string());
                *ext_counts.entry(ext).or_insert(0) += 1;
            }
            let total = audited_count as f64;
            let raw_ent: f64 = ext_counts
                .values()
                .map(|&cnt| {
                    let p = cnt as f64 / total;
                    -p * p.log2()
                })
                .sum();
            Some((raw_ent * 1000.0).round() / 1000.0)
        } else {
            None
        };
        CollectorResult::success(
            self.name(),
            now,
            json!({
                "file_access_count": audited_count as f64,
                "daily_unique_filename_count": audited_count as f64,
                "daily_new_filename_count": added_cnt as f64,
                "daily_file_access_entropy": file_entropy,
                "files_modified": modified_cnt,
                "files_added": added_cnt,
                "files_deleted": deleted_cnt,
                "integrity_events": integrity_events,
                "event_count": audited_count,
                "hash_scope": "first_1_mib",
                "monitor_active": true,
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
    fn test_file_integrity_collector_runs() {
        let collector = FileIntegrityCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "file-integrity-monitor");
        assert!(res.success);
        assert!(res.metrics.get("files_modified").is_some());
    }
}
