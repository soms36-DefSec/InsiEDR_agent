use super::Collector;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;
use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::{FindClose, FindFirstFileW, FindNextFileW, WIN32_FIND_DATAW};

static PREV_PIPES: OnceLock<Mutex<Option<HashSet<String>>>> = OnceLock::new();

fn prev_pipes() -> &'static Mutex<Option<HashSet<String>>> {
    PREV_PIPES.get_or_init(|| Mutex::new(None))
}

fn is_suspicious_pipe_name(pipe: &str) -> bool {
    let low = pipe.to_ascii_lowercase();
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
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let pipes = match enum_fn() {
            Ok(list) => list,
            Err(err) => {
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
                    "pipes_opened": serde_json::Value::Null,
                    "pipes_closed": serde_json::Value::Null,
                    "events": [],
                });
                res.feature_quality
                    .insert("named_pipes".to_string(), "unavailable".to_string());
                return res;
            }
        };

        let curr_set: HashSet<String> = pipes.iter().map(|p| p.to_ascii_lowercase()).collect();
        let mut events = Vec::new();
        let (mut opened_cnt, mut closed_cnt, mut suspicious_cnt) = (0usize, 0usize, 0usize);
        for p in &curr_set {
            if is_suspicious_pipe_name(p) {
                suspicious_cnt += 1;
            }
        }

        if let Ok(mut guard) = baseline.lock() {
            if let Some(ref prev) = *guard {
                for p in curr_set.difference(prev) {
                    opened_cnt += 1;
                    if events.len() < 100 {
                        events.push(json!({
                            "event_id": Uuid::new_v4().to_string(),
                            "action": "pipe_opened",
                            "pipe_name": p,
                            "suspicious": is_suspicious_pipe_name(p),
                            "observed_at": now,
                        }));
                    }
                }
                for p in prev.difference(&curr_set) {
                    closed_cnt += 1;
                    if events.len() < 100 {
                        events.push(json!({
                            "event_id": Uuid::new_v4().to_string(),
                            "action": "pipe_closed",
                            "pipe_name": p,
                            "observed_at": now,
                        }));
                    }
                }
            }
            *guard = Some(curr_set);
        }

        let total = pipes.len();
        CollectorResult::success(
            self.name(),
            now,
            json!({
                "availability_status": "available",
                "pipe_count": total,
                "pipes_opened": opened_cnt,
                "pipes_closed": closed_cnt,
                "suspicious_pipes_count": suspicious_cnt,
                "events": events,
                "named_pipes_sample": pipes.iter().take(50).collect::<Vec<_>>(),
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
        assert_eq!(r1.metrics["pipes_opened"], 0);
        assert_eq!(r1.metrics["pipes_closed"], 0);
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
    }
}
