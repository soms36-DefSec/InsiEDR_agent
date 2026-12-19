use super::Collector;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;
use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::{
    FindClose, FindFirstFileW, FindNextFileW, WIN32_FIND_DATAW,
};

static PREV_PIPES: OnceLock<Mutex<Option<HashSet<String>>>> = OnceLock::new();

fn prev_pipes() -> &'static Mutex<Option<HashSet<String>>> {
    PREV_PIPES.get_or_init(|| Mutex::new(None))
}

fn is_suspicious_pipe_name(pipe: &str) -> bool {
    let low = pipe.to_lowercase();
    low.starts_with("msagent_")
        || low.starts_with("postex_")
        || low.starts_with("status_")
        || low.contains("cobalt")
        || low.contains("meterpreter")
}

fn enumerate_windows_pipes() -> Result<Vec<String>, String> {
    let search_path = windows::core::w!(r"\\.\pipe\*");
    let mut find_data = WIN32_FIND_DATAW::default();
    let mut pipes = Vec::new();

    unsafe {
        match FindFirstFileW(search_path, &mut find_data) {
            Ok(h) if h != INVALID_HANDLE_VALUE => {
                let mut enum_err: Option<String> = None;
                loop {
                    let len = find_data
                        .cFileName
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(find_data.cFileName.len());
                    let pipe_name = String::from_utf16_lossy(&find_data.cFileName[..len]);
                    if !pipe_name.is_empty() {
                        pipes.push(pipe_name);
                    }
                    if let Err(e) = FindNextFileW(h, &mut find_data) {
                        if e.code() != ERROR_NO_MORE_FILES.to_hresult() {
                            enum_err = Some(format!("FindNextFileW failed: {e}"));
                        }
                        break;
                    }
                }
                let _ = FindClose(h);
                if let Some(err) = enum_err {
                    return Err(err);
                }
                Ok(pipes)
            }
            Ok(_) => Err("FindFirstFileW returned INVALID_HANDLE_VALUE".to_string()),
            Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => Ok(pipes),
            Err(e) => Err(format!("FindFirstFileW(\\\\.\\pipe\\*) failed: {e}")),
        }
    }
}

const MAX_EVENTS_PER_POLL: usize = 100;

pub struct NamedPipeCollector;

impl NamedPipeCollector {
    pub fn new() -> Self {
        Self
    }

    pub fn collect_with_enumerator<F>(
        &self,
        baseline: &Mutex<Option<HashSet<String>>>,
        enum_fn: F,
    ) -> CollectorResult
    where
        F: FnOnce() -> Result<Vec<String>, String>,
    {
        let mut guard = match baseline.lock() {
            Ok(g) => g,
            Err(_) => {
                let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
                let mut res = CollectorResult::failed(
                    self.name(),
                    now,
                    "NamedPipeBaselineLockError",
                    "Named pipe baseline mutex is poisoned".to_string(),
                    QualityFlags {
                        exact: false,
                        partial: true,
                        elevated: false,
                        heuristic: false,
                    },
                );
                res.metrics = json!({
                    "availability_status": "unavailable",
                    "coverage_status": "unavailable",
                    "pipe_count": serde_json::Value::Null,
                    "raw_pipe_count": serde_json::Value::Null,
                    "empty_entries_count": serde_json::Value::Null,
                    "duplicate_entries_count": serde_json::Value::Null,
                    "pipes_opened": serde_json::Value::Null,
                    "pipes_closed": serde_json::Value::Null,
                    "suspicious_pipes_count": serde_json::Value::Null,
                    "events_truncated": false,
                    "truncated_events_count": 0,
                    "events": [],
                });
                res.feature_quality
                    .insert("named_pipes".to_string(), "unavailable".to_string());
                return res;
            }
        };

        let pipes = match enum_fn() {
            Ok(list) => list,
            Err(err) => {
                let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
                let mut res = CollectorResult::failed(
                    self.name(),
                    now,
                    "Win32NamedPipeEnumError",
                    err,
                    QualityFlags {
                        exact: false,
                        partial: true,
                        elevated: false,
                        heuristic: false,
                    },
                );
                res.metrics = json!({
                    "availability_status": "unavailable",
                    "coverage_status": "unavailable",
                    "pipe_count": serde_json::Value::Null,
                    "raw_pipe_count": serde_json::Value::Null,
                    "empty_entries_count": serde_json::Value::Null,
                    "duplicate_entries_count": serde_json::Value::Null,
                    "pipes_opened": serde_json::Value::Null,
                    "pipes_closed": serde_json::Value::Null,
                    "suspicious_pipes_count": serde_json::Value::Null,
                    "events_truncated": false,
                    "truncated_events_count": 0,
                    "events": [],
                });
                res.feature_quality
                    .insert("named_pipes".to_string(), "unavailable".to_string());
                return res;
            }
        };

        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let raw_count = pipes.len();
        let non_empty: Vec<String> = pipes
            .iter()
            .filter(|p| !p.is_empty())
            .map(|p| p.to_lowercase())
            .collect();
        let empty_entries_count = raw_count.saturating_sub(non_empty.len());
        let curr_set: HashSet<String> = non_empty.iter().cloned().collect();
        let unique_count = curr_set.len();
        let duplicate_count = non_empty.len().saturating_sub(unique_count);

        let mut suspicious_cnt = 0usize;
        for p in &curr_set {
            if is_suspicious_pipe_name(p) {
                suspicious_cnt += 1;
            }
        }

        let mut events = Vec::new();
        let mut opened_cnt = 0usize;
        let mut closed_cnt = 0usize;
        let mut truncated_events_count = 0usize;
        let baseline_initialized = guard.is_none();

        if let Some(ref prev) = *guard {
            let mut candidates: Vec<(&str, &String, bool)> = Vec::new();
            for p in curr_set.difference(prev) {
                opened_cnt += 1;
                candidates.push(("pipe_opened", p, is_suspicious_pipe_name(p)));
            }
            for p in prev.difference(&curr_set) {
                closed_cnt += 1;
                candidates.push(("pipe_closed", p, is_suspicious_pipe_name(p)));
            }
            candidates.sort_by_key(|(action, p, suspicious)| {
                let action_rank = if *action == "pipe_opened" { 0u8 } else { 1u8 };
                (!*suspicious, action_rank, p.as_str())
            });
            for (action, p, suspicious) in candidates {
                if events.len() < MAX_EVENTS_PER_POLL {
                    events.push(json!({
                        "event_id": Uuid::new_v4().to_string(),
                        "action": action,
                        "pipe_name": p,
                        "suspicious": suspicious,
                        "pid": serde_json::Value::Null,
                        "process_name": serde_json::Value::Null,
                        "observed_at": now,
                    }));
                } else {
                    truncated_events_count += 1;
                }
            }
        }
        *guard = Some(curr_set.clone());

        let mut sample: Vec<String> = curr_set.into_iter().collect();
        sample.sort();
        sample.truncate(50);

        let pipes_opened_val = if baseline_initialized {
            serde_json::Value::Null
        } else {
            json!(opened_cnt)
        };
        let pipes_closed_val = if baseline_initialized {
            serde_json::Value::Null
        } else {
            json!(closed_cnt)
        };

        let events_truncated = truncated_events_count > 0;
        let mut res = CollectorResult::success(
            self.name(),
            now,
            json!({
                "availability_status": "available",
                "coverage_status": "partial",
                "baseline_initialized": baseline_initialized,
                "pipe_count": unique_count,
                "raw_pipe_count": raw_count,
                "empty_entries_count": empty_entries_count,
                "duplicate_entries_count": duplicate_count,
                "pipes_opened": pipes_opened_val,
                "pipes_closed": pipes_closed_val,
                "suspicious_pipes_count": suspicious_cnt,
                "events_truncated": events_truncated,
                "truncated_events_count": truncated_events_count,
                "events": events,
                "named_pipes_sample": sample,
            }),
            QualityFlags {
                exact: false,
                partial: true,
                elevated: false,
                heuristic: false,
            },
        );
        res.feature_quality
            .insert("named_pipes".to_string(), "partial".to_string());
        res
    }
}

impl Default for NamedPipeCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for NamedPipeCollector {
    fn id(&self) -> crate::collectors::CollectorId {
        crate::collectors::CollectorId::NamedPipeMonitor
    }

    fn collect(&self) -> CollectorResult {
        self.collect_with_enumerator(prev_pipes(), enumerate_windows_pipes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_named_pipe_collector_success_and_denied_preserve_baseline() {
        let collector = NamedPipeCollector::new();
        let baseline = Mutex::new(None);

        // 1. Baseline observation sets initial state without fake opens/closures
        let r1 = collector.collect_with_enumerator(&baseline, || {
            Ok(vec!["InitPipe".to_string(), "msagent_1".to_string()])
        });
        assert!(r1.success);
        assert_eq!(r1.name, "named-pipe-monitor");
        assert_eq!(r1.metrics["pipe_count"], 2);
        assert!(r1.metrics["pipes_opened"].is_null());
        assert!(r1.metrics["pipes_closed"].is_null());
        assert_eq!(r1.metrics["baseline_initialized"], true);
        assert_eq!(r1.metrics["suspicious_pipes_count"], 1);

        // 2. Denied/failed enumeration MUST NOT overwrite baseline or emit false closures
        let r_denied = collector.collect_with_enumerator(&baseline, || {
            Err("FindFirstFileW(\\\\.\\pipe\\*) failed: Access denied (0x80070005)".to_string())
        });
        assert!(!r_denied.success);
        assert_eq!(r_denied.status, "failed");
        assert_eq!(r_denied.metrics["availability_status"], "unavailable");
        assert!(r_denied.metrics["pipes_closed"].is_null());
        assert_eq!(
            baseline.lock().unwrap().as_ref().unwrap().len(),
            2,
            "Denied poll must preserve prior baseline"
        );

        // 3. Subsequent healthy poll diffs accurately against pre-outage baseline
        let r3 = collector.collect_with_enumerator(&baseline, || {
            Ok(vec!["InitPipe".to_string(), "NewPipe".to_string()])
        });
        assert!(r3.success);
        assert_eq!(r3.metrics["pipes_opened"], 1);
        assert_eq!(r3.metrics["pipes_closed"], 1);
        assert_eq!(r3.metrics["baseline_initialized"], false);
        assert!(r_denied.metrics["suspicious_pipes_count"].is_null());
    }

    #[test]
    fn test_suspicious_name_classification() {
        assert!(is_suspicious_pipe_name("msagent_1234"));
        assert!(is_suspicious_pipe_name("MSAGENT_ABCD"));
        assert!(is_suspicious_pipe_name("postex_99"));
        assert!(is_suspicious_pipe_name("status_42"));
        assert!(is_suspicious_pipe_name("my_cobalt_pipe"));
        assert!(is_suspicious_pipe_name("foo_METERPRETER_bar"));
        assert!(!is_suspicious_pipe_name("winsock2"));
        assert!(!is_suspicious_pipe_name("browser_ipc"));
    }

    #[test]
    fn test_case_insensitive_dedup_and_duplicate_entries() {
        let collector = NamedPipeCollector::new();
        let baseline = Mutex::new(None);
        let r = collector.collect_with_enumerator(&baseline, || {
            Ok(vec![
                "Alpha".to_string(),
                "alpha".to_string(),
                "ALPHA".to_string(),
                "Beta".to_string(),
                "".to_string(),
            ])
        });
        assert!(r.success);
        assert_eq!(r.metrics["pipe_count"], 2);
        assert_eq!(r.metrics["raw_pipe_count"], 5);
        assert_eq!(r.metrics["empty_entries_count"], 1);
        assert_eq!(r.metrics["duplicate_entries_count"], 2);
        assert_eq!(r.metrics["named_pipes_sample"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn test_empty_namespace_and_repeated_unchanged_snapshots() {
        let collector = NamedPipeCollector::new();
        let baseline = Mutex::new(None);

        let r1 = collector.collect_with_enumerator(&baseline, || Ok(vec![]));
        assert!(r1.success);
        assert_eq!(r1.metrics["pipe_count"], 0);
        assert!(r1.metrics["pipes_opened"].is_null());
        assert!(r1.metrics["pipes_closed"].is_null());
        assert_eq!(r1.metrics["baseline_initialized"], true);

        let r2 = collector.collect_with_enumerator(&baseline, || Ok(vec![]));
        assert!(r2.success);
        assert_eq!(r2.metrics["pipe_count"], 0);
        assert_eq!(r2.metrics["pipes_opened"], 0);
        assert_eq!(r2.metrics["pipes_closed"], 0);
        assert_eq!(r2.metrics["baseline_initialized"], false);
        assert_eq!(r2.metrics["events"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn test_event_truncation_reported_accurately() {
        let collector = NamedPipeCollector::new();
        let baseline = Mutex::new(None);

        let _ = collector.collect_with_enumerator(&baseline, || Ok(vec![]));
        let many: Vec<String> = (0..125).map(|i| format!("pipe_{i:03}")).collect();
        let r = collector.collect_with_enumerator(&baseline, || Ok(many));
        assert!(r.success);
        assert_eq!(r.metrics["pipe_count"], 125);
        assert_eq!(r.metrics["pipes_opened"], 125);
        assert_eq!(r.metrics["events"].as_array().unwrap().len(), MAX_EVENTS_PER_POLL);
        assert_eq!(r.metrics["events_truncated"], true);
        assert_eq!(r.metrics["truncated_events_count"], 25);
        assert_eq!(r.metrics["coverage_status"], "partial");
        assert!(!r.quality.exact);
        assert!(r.quality.partial);
    }

    #[test]
    fn test_poisoned_mutex_returns_failure() {
        let collector = NamedPipeCollector::new();
        let baseline = std::sync::Arc::new(Mutex::new(None));
        let b_clone = std::sync::Arc::clone(&baseline);
        let _ = std::thread::spawn(move || {
            let _guard = b_clone.lock().unwrap();
            panic!("intentional poison");
        })
        .join();

        let r = collector.collect_with_enumerator(&baseline, || Ok(vec!["p1".to_string()]));
        assert!(!r.success);
        assert_eq!(r.status, "failed");
        assert_eq!(r.error.as_ref().unwrap().error_type, "NamedPipeBaselineLockError");
        assert_eq!(r.metrics["availability_status"], "unavailable");
        assert!(r.metrics["pipe_count"].is_null());
        assert!(r.metrics["pipes_opened"].is_null());
        assert!(r.metrics["pipes_closed"].is_null());
        assert!(r.metrics["suspicious_pipes_count"].is_null());
        assert_eq!(
            r.feature_quality.get("named_pipes").map(String::as_str),
            Some("unavailable")
        );
    }

    #[test]
    fn test_timestamp_recorded_after_enumeration() {
        let collector = NamedPipeCollector::new();
        let baseline = Mutex::new(None);
        let mut during_enum = String::new();
        let r = collector.collect_with_enumerator(&baseline, || {
            during_enum = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            std::thread::sleep(std::time::Duration::from_millis(5));
            Ok(vec!["p1".to_string()])
        });
        assert!(r.success);
        assert!(
            r.collected_at >= during_enum,
            "collected_at ({}) must be >= enum time ({during_enum})",
            r.collected_at
        );
    }

    #[test]
    fn test_event_schema_attribution_null_and_serialization() {
        let collector = NamedPipeCollector::new();
        let baseline = Mutex::new(None);
        let _ = collector.collect_with_enumerator(&baseline, || Ok(vec!["base".to_string()]));
        let r = collector.collect_with_enumerator(&baseline, || Ok(vec!["msagent_new".to_string()]));
        assert!(r.success);
        assert!(!r.quality.exact);
        assert!(r.quality.partial);
        assert_eq!(
            r.feature_quality.get("named_pipes").map(String::as_str),
            Some("partial")
        );

        let events = r.metrics["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        for ev in events {
            assert!(ev["event_id"].is_string());
            assert!(ev["action"].is_string());
            assert!(ev["pipe_name"].is_string());
            assert!(ev["observed_at"].is_string());
            assert!(ev["pid"].is_null());
            assert!(ev["process_name"].is_null());
        }

        // Verify CollectorResult JSON serialization round-trip
        let json_str = serde_json::to_string(&r).expect("serialize CollectorResult");
        let parsed: CollectorResult =
            serde_json::from_str(&json_str).expect("deserialize CollectorResult");
        assert_eq!(parsed.name, "named-pipe-monitor");
        assert_eq!(parsed.metrics["pipe_count"], 1);
    }

    #[test]
    fn test_concurrent_collection_consistency() {
        let collector = std::sync::Arc::new(NamedPipeCollector::new());
        let baseline = std::sync::Arc::new(Mutex::new(Some(HashSet::new())));
        let mut handles = Vec::new();
        for i in 0..8 {
            let c = std::sync::Arc::clone(&collector);
            let b = std::sync::Arc::clone(&baseline);
            handles.push(std::thread::spawn(move || {
                c.collect_with_enumerator(&b, || Ok(vec![format!("pipe_{i}")]))
            }));
        }
        let mut all_ok = true;
        for h in handles {
            let res = h.join().expect("thread join");
            if !res.success {
                all_ok = false;
            }
        }
        assert!(all_ok);
        let final_len = baseline.lock().unwrap().as_ref().unwrap().len();
        assert_eq!(final_len, 1);
    }

    #[test]
    fn test_suspicious_events_prioritized_under_truncation() {
        let collector = NamedPipeCollector::new();
        let baseline = Mutex::new(None);

        let _ = collector.collect_with_enumerator(&baseline, || Ok(vec![]));
        let mut pipes: Vec<String> = (0..120).map(|i| format!("aaa_benign_{i:03}")).collect();
        pipes.push("zzz_cobalt_beacon".to_string());
        pipes.push("msagent_hidden".to_string());

        let r = collector.collect_with_enumerator(&baseline, || Ok(pipes));
        assert!(r.success);
        assert_eq!(r.metrics["events_truncated"], true);
        assert_eq!(r.metrics["truncated_events_count"], 22);
        let events = r.metrics["events"].as_array().unwrap();
        assert_eq!(events.len(), MAX_EVENTS_PER_POLL);
        assert_eq!(events[0]["pipe_name"], "msagent_hidden");
        assert_eq!(events[0]["suspicious"], true);
        assert_eq!(events[1]["pipe_name"], "zzz_cobalt_beacon");
        assert_eq!(events[1]["suspicious"], true);
    }
}
