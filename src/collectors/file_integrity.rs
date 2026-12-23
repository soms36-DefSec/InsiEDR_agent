use super::Collector;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Read;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;
use uuid::Uuid;

/// Files watched on one PC, all profiles together.
const MAX_WATCHED_FILES: usize = 20_000;
/// Only the start of a file is hashed.
const HASH_SCOPE: u64 = 1024 * 1024;
/// OFFLINE | RECALL_ON_DATA_ACCESS: reading such a file would download it from the cloud.
const CLOUD_ONLY: u32 = 0x1000 | 0x0040_0000;

/// What the previous scan saw of a file.
struct Seen {
    len: u64,
    written: u64,
    hash: Option<String>,
}

struct Baseline {
    files: HashMap<PathBuf, Seen>,
    scanned_ms: i64,
    complete: bool,
}

static BASELINE: Mutex<Option<Baseline>> = Mutex::new(None);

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

/// The Documents folder of every user profile.
fn document_folders() -> Vec<PathBuf> {
    let mut folders = Vec::new();
    if let Ok(user_profile) = std::env::var("USERPROFILE") {
        let docs = PathBuf::from(&user_profile).join("Documents");
        if docs.exists() {
            folders.push(docs);
        }
    }
    if let Ok(entries) = fs::read_dir("C:\\Users") {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let name = entry.file_name().to_string_lossy().to_lowercase();
                if !name.starts_with("default") && name != "public" && name != "all users" {
                    let docs = p.join("Documents");
                    if docs.exists() && !folders.contains(&docs) {
                        folders.push(docs);
                    }
                }
            }
        }
    }
    folders
}

/// Adds the files below `folders`, upper levels first. Links are not followed. Returns false if there
/// are more than `MAX_WATCHED_FILES`.
fn list_files(folders: Vec<PathBuf>, files: &mut Vec<(PathBuf, fs::Metadata)>) -> bool {
    let mut open = VecDeque::from(folders);
    while let Some(folder) = open.pop_front() {
        for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                open.push_back(entry.path());
            } else if meta.is_file() {
                if files.len() >= MAX_WATCHED_FILES {
                    return false;
                }
                files.push((entry.path(), meta));
            }
        }
    }
    true
}

pub struct FileIntegrityCollector;

impl FileIntegrityCollector {
    pub fn new() -> Self {
        Self
    }

    fn hash_file(path: &Path) -> Option<String> {
        let mut hasher = Sha256::new();
        let mut start = fs::File::open(path).ok()?.take(HASH_SCOPE);
        let mut buffer = [0u8; 65536];
        loop {
            match start.read(&mut buffer).ok()? {
                0 => return Some(format!("{:x}", hasher.finalize())),
                n => hasher.update(&buffer[..n]),
            }
        }
    }

    /// Compares the hosts file and all files below `folders` with the previous scan. The first scan only
    /// records what exists.
    fn scan(
        &self,
        baseline: &Mutex<Option<Baseline>>,
        hosts: &Path,
        folders: Vec<PathBuf>,
    ) -> CollectorResult {
        let scan_start = chrono::Utc::now();
        let now = scan_start.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

        // These feed counters whose meaning the server's model knows: the hosts file and the first 20
        // entries of up to 4 Documents folders.
        let mut audited: Vec<PathBuf> = folders
            .iter()
            .take(4)
            .flat_map(|f| fs::read_dir(f).into_iter().flatten().flatten().take(20))
            .map(|entry| entry.path())
            .filter(|path| path.is_file())
            .collect();
        let mut files = Vec::new();
        if let Ok(meta) = fs::metadata(hosts) {
            audited.push(hosts.to_path_buf());
            files.push((hosts.to_path_buf(), meta));
        }
        let complete = list_files(folders, &mut files);

        let mut guard = baseline.lock().unwrap_or_else(|e| e.into_inner());
        let first = guard.is_none();
        let (mut old, previous_ms, was_complete) = match guard.take() {
            Some(b) => (b.files, b.scanned_ms, b.complete),
            None => (HashMap::new(), 0, false),
        };

        let hashing = Instant::now();
        let mut integrity_events = Vec::new();
        let (mut modified_cnt, mut added_cnt, mut deleted_cnt) = (0usize, 0usize, 0usize);
        let mut current = HashMap::with_capacity(files.len());
        for (path, meta) in files {
            let (len, written) = (meta.len(), meta.last_write_time());
            let before = old.remove(&path);
            let same = before
                .as_ref()
                .is_some_and(|b| (b.len, b.written) == (len, written));
            let mut hash = before
                .as_ref()
                .filter(|_| same)
                .and_then(|b| b.hash.clone());
            // Known files are hashed little by little, so that a later change can name the old content.
            let seconds = if first || same { 2 } else { 20 };
            if hash.is_none()
                && meta.file_attributes() & CLOUD_ONLY == 0
                && hashing.elapsed().as_secs() < seconds
            {
                hash = Self::hash_file(&path);
            }
            match &before {
                _ if first => {}
                None => {
                    let created = meta.created();
                    // After an incomplete listing, an older file may only now have come into view.
                    let older = created.as_ref().is_ok_and(|t| {
                        chrono::DateTime::<chrono::Utc>::from(*t).timestamp_millis()
                            < previous_ms - 1_000
                    });
                    if was_complete || !older {
                        added_cnt += 1;
                        integrity_events.push(json!({
                            "event_id": Uuid::new_v4().to_string(),
                            "path": path.to_string_lossy(),
                            "sha256": hash,
                            "size": len,
                            "op": "CREATED",
                            "event_time": change_time(created, previous_ms, &now),
                            "observed_at": now,
                        }));
                    }
                }
                // Saved again without a change is no modification. Beyond the hashed part only the time tells.
                Some(b)
                    if !same
                        && (b.len != len
                            || b.hash != hash
                            || hash.is_none()
                            || len > HASH_SCOPE) =>
                {
                    modified_cnt += 1;
                    integrity_events.push(json!({
                        "event_id": Uuid::new_v4().to_string(),
                        "path": path.to_string_lossy(),
                        "old_sha256": b.hash,
                        "sha256": hash,
                        "size": len,
                        "op": "MODIFIED",
                        "event_time": change_time(meta.modified(), previous_ms, &now),
                        "observed_at": now,
                    }));
                }
                _ => {}
            }
            current.insert(path, Seen { len, written, hash });
        }
        for (path, seen) in old {
            // A file the listing did not reach still exists and was not deleted.
            if path.exists() {
                current.insert(path, seen);
                continue;
            }
            deleted_cnt += 1;
            integrity_events.push(json!({
                "event_id": Uuid::new_v4().to_string(),
                "path": path.to_string_lossy(),
                "op": "DELETED",
                "observed_at": now,
            }));
        }
        let watched = current.len();
        *guard = Some(Baseline {
            files: current,
            scanned_ms: scan_start.timestamp_millis(),
            complete,
        });
        drop(guard);

        let audited_count = audited.len();
        let file_entropy: Option<f64> = if audited_count > 0 {
            let mut ext_counts: HashMap<String, usize> = HashMap::new();
            for p in &audited {
                let ext = p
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
                "files_watched": watched,
                "watch_complete": complete,
                "integrity_events": integrity_events,
                "event_count": audited_count,
                "hash_scope": "first_1_mib",
                "monitor_active": true,
            }),
            QualityFlags {
                exact: complete,
                partial: !complete,
                elevated: false,
                heuristic: false,
            },
        )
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
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let hosts = PathBuf::from(sys_root).join("System32\\drivers\\etc\\hosts");
        self.scan(&BASELINE, &hosts, document_folders())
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

    #[test]
    fn every_change_below_a_folder_is_reported_once() {
        let base = std::env::temp_dir().join(format!("insiedr-fim-{}", Uuid::new_v4()));
        let (root, outside) = (base.join("Documents"), base.join("outside"));
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        for i in 0..30 {
            fs::write(root.join(format!("old {i:02}.txt")), "old").unwrap();
        }
        fs::write(outside.join("moved.txt"), "moved").unwrap();
        let baseline = Mutex::new(None);
        let scan = || {
            let metrics = FileIntegrityCollector::new()
                .scan(&baseline, Path::new("no hosts file"), vec![root.clone()])
                .metrics;
            assert_eq!(metrics["file_access_count"], 20.0);
            let mut seen: Vec<String> = metrics["integrity_events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| {
                    let path = Path::new(e["path"].as_str().unwrap());
                    let name = path.strip_prefix(&root).unwrap().display();
                    format!("{} {name}", e["op"].as_str().unwrap())
                })
                .collect();
            seen.sort();
            seen
        };
        assert!(scan().is_empty());

        fs::write(root.join("sub").join("new.txt"), "new").unwrap();
        fs::write(root.join("old 29.txt"), "longer").unwrap();
        fs::write(root.join("old 28.txt"), "old").unwrap(); // saved without a change
        fs::remove_file(root.join("old 27.txt")).unwrap();
        fs::rename(outside.join("moved.txt"), root.join("moved.txt")).unwrap();
        assert_eq!(
            scan(),
            [
                "CREATED moved.txt",
                r"CREATED sub\new.txt",
                "DELETED old 27.txt",
                "MODIFIED old 29.txt",
            ]
        );
        assert!(scan().is_empty());
        let _ = fs::remove_dir_all(&base);
    }
}
