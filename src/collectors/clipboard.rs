use super::{Collector, CollectorId};
use crate::core::session::BrokerSessionStore;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use chrono::Utc;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use windows::Win32::System::DataExchange::GetClipboardSequenceNumber;

/// Broker freshness threshold aligned below the 180-second WindowSummary interval
/// so a disconnected broker cannot appear fresh across an entire telemetry window.
pub const BROKER_STALE_AFTER_MS: i64 = 120_000;

/// Changes between two readings of the Windows clipboard counter.
///
/// Microsoft documents that `GetClipboardSequenceNumber()` returns `0` when the
/// caller lacks clipboard access (or before the first clipboard change of a session).
/// Treating `current == 0` as a wraparound from a non-zero value would produce a
/// massive bogus delta (up to ~4.29 billion). Returning `0` prevents false spikes.
pub fn sequence_delta(previous: u32, current: u32) -> u32 {
    if current == 0 {
        0
    } else if previous == 0 {
        1
    } else {
        current.wrapping_sub(previous)
    }
}

/// Internal state for tracking clipboard sequence numbers across collection intervals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrackerState {
    Uninitialized,
    AccessLost,
    Active { last_seq: u32 },
}

/// Result of applying a single `GetClipboardSequenceNumber()` reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SequenceObservation {
    /// First reading ever; establishes baseline without claiming zero changes occurred.
    BaselineInitialized { current_seq: u32 },
    /// Changes since the previous reading. The first copy of a session counts as one.
    Observed {
        previous_seq: u32,
        current_seq: u32,
        delta: u32,
    },
    /// `GetClipboardSequenceNumber()` returned `0`, indicating unavailable/lost access.
    AccessLost,
    /// Access returned after being lost; re-establishes baseline without emitting a bogus delta.
    BaselineReestablished { current_seq: u32 },
}

/// Thread-safe state machine for clipboard sequence tracking.
#[derive(Debug)]
pub struct SequenceTracker {
    state: TrackerState,
}

impl SequenceTracker {
    pub const fn new() -> Self {
        Self {
            state: TrackerState::Uninitialized,
        }
    }

    /// Record a new reading and return the classified observation.
    pub fn observe(&mut self, current_seq: u32) -> SequenceObservation {
        if current_seq == 0 {
            // The counter is 0 until the first copy of a session. Only one that was above 0 lost access.
            self.state = match self.state {
                TrackerState::Uninitialized | TrackerState::Active { last_seq: 0 } => {
                    TrackerState::Active { last_seq: 0 }
                }
                _ => TrackerState::AccessLost,
            };
            return SequenceObservation::AccessLost;
        }

        match self.state {
            TrackerState::Uninitialized => {
                self.state = TrackerState::Active {
                    last_seq: current_seq,
                };
                SequenceObservation::BaselineInitialized { current_seq }
            }
            TrackerState::AccessLost => {
                self.state = TrackerState::Active {
                    last_seq: current_seq,
                };
                SequenceObservation::BaselineReestablished { current_seq }
            }
            TrackerState::Active { last_seq } => {
                let delta = sequence_delta(last_seq, current_seq);
                self.state = TrackerState::Active {
                    last_seq: current_seq,
                };
                SequenceObservation::Observed {
                    previous_seq: last_seq,
                    current_seq,
                    delta,
                }
            }
        }
    }
}

impl Default for SequenceTracker {
    fn default() -> Self {
        Self::new()
    }
}

fn global_tracker() -> &'static Mutex<SequenceTracker> {
    static TRACKER: OnceLock<Mutex<SequenceTracker>> = OnceLock::new();
    TRACKER.get_or_init(|| Mutex::new(SequenceTracker::new()))
}

pub struct ClipboardCollector;

impl ClipboardCollector {
    pub fn new() -> Self {
        Self
    }

    /// Collects clipboard telemetry for Session 0 using the provided broker store.
    /// Extracted for deterministic unit testing without touching global state.
    pub fn collect_session_zero_from_store(
        &self,
        store_mutex: &Mutex<BrokerSessionStore>,
        now: String,
        now_ms: i64,
        stale_after_ms: i64,
    ) -> CollectorResult {
        let mut feature_quality = BTreeMap::new();

        let sessions = match store_mutex.lock() {
            Ok(mut s) => s.drain_clipboard_sessions(now_ms, stale_after_ms),
            Err(_) => {
                feature_quality.insert(
                    "clipboard_changes".to_string(),
                    "internal_error_broker_store_lock_poisoned".to_string(),
                );
                return CollectorResult::failed(
                    self.name(),
                    now,
                    "broker_store_lock_poisoned",
                    "BrokerSessionStore mutex is poisoned; cannot read interactive clipboard sessions",
                    QualityFlags {
                        exact: false,
                        partial: false,
                        elevated: false,
                        heuristic: false,
                    },
                )
                .with_feature_quality(feature_quality);
            }
        };

        if sessions.is_empty() {
            feature_quality.insert("clipboard_changes".to_string(), "unavailable".to_string());
            return CollectorResult::unsupported(
                self.name(),
                now,
                json!({
                    "coverage_status": "unavailable",
                    "session_context": "session_0_no_active_broker",
                    "reason": "No interactive per-session broker connected in Session 1+",
                    "stale_after_ms": stale_after_ms
                }),
                "Interactive clipboard observation unavailable without an active session broker",
                QualityFlags {
                    exact: false,
                    partial: true,
                    elevated: false,
                    heuristic: false,
                },
            )
            .with_feature_quality(feature_quality);
        }

        let total_changes: u64 = sessions.iter().map(|s| s.clipboard_changes_delta).sum();
        let per_session: Vec<serde_json::Value> = sessions
            .iter()
            .map(|s| {
                json!({
                    "session_id": s.session_id,
                    "username": s.username,
                    "session_type": s.session_type.as_str(),
                    "clipboard_changes": s.clipboard_changes_delta,
                    "foreground_app": s.clipboard_last_app,
                    "foreground_app_attribution": "last_observed_only",
                })
            })
            .collect();
        feature_quality.insert(
            "clipboard_changes".to_string(),
            "observed_broker_sequence_delta".to_string(),
        );
        CollectorResult::success(
            self.name(),
            now,
            json!({
                "clipboard_changes": total_changes,
                "includes_clear_events": true,
                "metric_semantics": "clipboard_sequence_changes_not_copy_paste_exfiltration",
                "session_context": "multi_session_broker",
                "active_broker_sessions": per_session.len(),
                "stale_after_ms": stale_after_ms,
                "sessions": per_session,
                "monitor_active": true
            }),
            QualityFlags {
                exact: true,
                partial: false,
                elevated: true,
                heuristic: false,
            },
        )
        .with_feature_quality(feature_quality)
    }

    /// Collects interactive clipboard telemetry using a serialized lock around
    /// both the sequence read and tracker state update to prevent race conditions.
    pub fn collect_interactive_with<F>(
        &self,
        tracker_mutex: &Mutex<SequenceTracker>,
        now: String,
        read_seq: F,
    ) -> CollectorResult
    where
        F: FnOnce() -> u32,
    {
        let mut feature_quality = BTreeMap::new();

        let observation = match tracker_mutex.lock() {
            Ok(mut tracker) => {
                // Read and state update are strictly serialized under the same lock.
                let current_seq = read_seq();
                tracker.observe(current_seq)
            }
            Err(_) => {
                feature_quality.insert(
                    "clipboard_changes".to_string(),
                    "internal_error_tracker_lock_poisoned".to_string(),
                );
                return CollectorResult::failed(
                    self.name(),
                    now,
                    "tracker_lock_poisoned",
                    "Clipboard SequenceTracker mutex is poisoned",
                    QualityFlags {
                        exact: false,
                        partial: false,
                        elevated: false,
                        heuristic: false,
                    },
                )
                .with_feature_quality(feature_quality);
            }
        };

        match observation {
            SequenceObservation::BaselineInitialized { current_seq } => {
                feature_quality.insert(
                    "clipboard_changes".to_string(),
                    "baseline_initialized".to_string(),
                );
                CollectorResult::success(
                    self.name(),
                    now,
                    json!({
                        "clipboard_sequence": current_seq,
                        "clipboard_changes": 0,
                        "baseline_initialized": true,
                        "includes_clear_events": true,
                        "metric_semantics": "clipboard_sequence_changes_not_copy_paste_exfiltration",
                        "session_context": "interactive",
                        "monitor_active": true
                    }),
                    QualityFlags {
                        exact: false,
                        partial: true,
                        elevated: false,
                        heuristic: false,
                    },
                )
                .with_feature_quality(feature_quality)
            }
            SequenceObservation::BaselineReestablished { current_seq } => {
                feature_quality.insert(
                    "clipboard_changes".to_string(),
                    "access_recovered_baseline_reestablished".to_string(),
                );
                CollectorResult::success(
                    self.name(),
                    now,
                    json!({
                        "clipboard_sequence": current_seq,
                        "clipboard_changes": 0,
                        "baseline_reestablished": true,
                        "includes_clear_events": true,
                        "metric_semantics": "clipboard_sequence_changes_not_copy_paste_exfiltration",
                        "session_context": "interactive",
                        "monitor_active": true
                    }),
                    QualityFlags {
                        exact: false,
                        partial: true,
                        elevated: false,
                        heuristic: false,
                    },
                )
                .with_feature_quality(feature_quality)
            }
            SequenceObservation::AccessLost => {
                feature_quality.insert(
                    "clipboard_changes".to_string(),
                    "clipboard_access_unavailable".to_string(),
                );
                CollectorResult::unsupported(
                    self.name(),
                    now,
                    json!({
                        "coverage_status": "access_unavailable",
                        "clipboard_sequence": 0,
                        "session_context": "interactive",
                        "reason": "GetClipboardSequenceNumber returned 0 (no clipboard access or uninitialized session clipboard)",
                        "monitor_active": false
                    }),
                    "Clipboard access unavailable; sequence delta omitted to prevent false spikes",
                    QualityFlags {
                        exact: false,
                        partial: true,
                        elevated: false,
                        heuristic: false,
                    },
                )
                .with_feature_quality(feature_quality)
            }
            SequenceObservation::Observed {
                current_seq, delta, ..
            } => {
                feature_quality.insert(
                    "clipboard_changes".to_string(),
                    "observed_sequence_delta".to_string(),
                );
                CollectorResult::success(
                    self.name(),
                    now,
                    json!({
                        "clipboard_sequence": current_seq,
                        "clipboard_changes": delta,
                        "includes_clear_events": true,
                        "metric_semantics": "clipboard_sequence_changes_not_copy_paste_exfiltration",
                        "session_context": "interactive",
                        "monitor_active": true
                    }),
                    QualityFlags {
                        exact: true,
                        partial: false,
                        elevated: false,
                        heuristic: false,
                    },
                )
                .with_feature_quality(feature_quality)
            }
        }
    }
}

impl Default for ClipboardCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for ClipboardCollector {
    fn id(&self) -> CollectorId {
        CollectorId::ClipboardMonitor
    }

    fn collect(&self) -> CollectorResult {
        let now_dt = Utc::now();
        let now = now_dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let now_ms = now_dt.timestamp_millis();

        if crate::core::session::is_session_zero() {
            return self.collect_session_zero_from_store(
                BrokerSessionStore::global(),
                now,
                now_ms,
                BROKER_STALE_AFTER_MS,
            );
        }

        self.collect_interactive_with(global_tracker(), now, || unsafe {
            GetClipboardSequenceNumber()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    fn ts() -> String {
        "2026-12-19T00:00:00.000Z".to_string()
    }

    #[test]
    fn sequence_delta_protects_against_access_loss() {
        assert_eq!(sequence_delta(0, 0), 0);
        assert_eq!(sequence_delta(0, 12), 1);
        assert_eq!(sequence_delta(12, 14), 2);
        assert_eq!(sequence_delta(u32::MAX, 1), 2);
        // Critical fix: 110 -> 0 must NOT produce 4,294,967,186
        assert_eq!(sequence_delta(110, 0), 0);
    }

    #[test]
    fn ut01_first_observation_initializes_baseline() {
        let collector = ClipboardCollector::new();
        let tracker = Mutex::new(SequenceTracker::new());
        let res = collector.collect_interactive_with(&tracker, ts(), || 100);
        assert!(res.success);
        assert_eq!(res.metrics["clipboard_changes"], 0);
        assert_eq!(res.metrics["baseline_initialized"], true);
        assert_eq!(res.feature_quality["clipboard_changes"], "baseline_initialized");
        assert!(!res.quality.exact);
        assert!(res.quality.partial);
    }

    #[test]
    fn ut02_ut03_ut04_normal_increments_and_idle() {
        let collector = ClipboardCollector::new();
        let tracker = Mutex::new(SequenceTracker::new());
        let _ = collector.collect_interactive_with(&tracker, ts(), || 100);

        let r1 = collector.collect_interactive_with(&tracker, ts(), || 105);
        assert_eq!(r1.metrics["clipboard_changes"], 5);
        assert!(r1.quality.exact);
        assert!(!r1.quality.partial);

        let r2 = collector.collect_interactive_with(&tracker, ts(), || 110);
        assert_eq!(r2.metrics["clipboard_changes"], 5);

        let r3 = collector.collect_interactive_with(&tracker, ts(), || 110);
        assert_eq!(r3.metrics["clipboard_changes"], 0);
        assert!(r3.quality.exact);
    }

    #[test]
    fn ut05_legitimate_counter_wraparound() {
        let mut tracker = SequenceTracker::new();
        assert_eq!(
            tracker.observe(u32::MAX - 2),
            SequenceObservation::BaselineInitialized {
                current_seq: u32::MAX - 2
            }
        );
        assert_eq!(
            tracker.observe(3),
            SequenceObservation::Observed {
                previous_seq: u32::MAX - 2,
                current_seq: 3,
                delta: 6,
            }
        );
    }

    #[test]
    fn ut06_ut07_access_loss_and_recovery() {
        let collector = ClipboardCollector::new();
        let tracker = Mutex::new(SequenceTracker::new());
        let _ = collector.collect_interactive_with(&tracker, ts(), || 100);

        // Loss of access must not emit huge wrapping_sub delta
        let lost = collector.collect_interactive_with(&tracker, ts(), || 0);
        assert_eq!(lost.status, "unsupported");
        assert_eq!(lost.metrics["coverage_status"], "access_unavailable");
        assert_eq!(
            lost.feature_quality["clipboard_changes"],
            "clipboard_access_unavailable"
        );

        // Recovery re-establishes baseline cleanly
        let recovered = collector.collect_interactive_with(&tracker, ts(), || 120);
        assert!(recovered.success);
        assert_eq!(recovered.metrics["clipboard_changes"], 0);
        assert_eq!(recovered.metrics["baseline_reestablished"], true);
        assert!(!recovered.quality.exact);
        assert!(recovered.quality.partial);

        // Next valid reading computes exact delta
        let next = collector.collect_interactive_with(&tracker, ts(), || 124);
        assert_eq!(next.metrics["clipboard_changes"], 4);
        assert!(next.quality.exact);
    }

    #[test]
    fn the_first_copy_of_a_session_counts() {
        let collector = ClipboardCollector::new();
        let tracker = Mutex::new(SequenceTracker::new());
        for _ in 0..2 {
            let before = collector.collect_interactive_with(&tracker, ts(), || 0);
            assert_eq!(before.status, "unsupported");
        }
        let first = collector.collect_interactive_with(&tracker, ts(), || 12);
        assert_eq!(first.metrics["clipboard_changes"], 1);
    }

    #[test]
    fn ut08_concurrent_collection_requests_are_serialized() {
        let tracker = Arc::new(Mutex::new(SequenceTracker::new()));
        let seq = Arc::new(std::sync::atomic::AtomicU32::new(10));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let t = Arc::clone(&tracker);
            let s = Arc::clone(&seq);
            handles.push(thread::spawn(move || {
                let collector = ClipboardCollector::new();
                let mut total = 0u64;
                for _ in 0..50 {
                    let res = collector.collect_interactive_with(&t, ts(), || {
                        s.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
                    });
                    if let Some(d) = res.metrics["clipboard_changes"].as_u64() {
                        total += d;
                    }
                }
                total
            }));
        }
        let sum: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
        // 400 increments from 10 to 410; first observation is baseline (0 delta), remaining 399 = 399
        assert_eq!(sum, 399);
    }

    #[test]
    fn ut09_session0_without_broker() {
        let collector = ClipboardCollector::new();
        let store = Mutex::new(BrokerSessionStore::new());
        let res = collector.collect_session_zero_from_store(&store, ts(), 10_000, BROKER_STALE_AFTER_MS);
        assert_eq!(res.status, "unsupported");
        assert_eq!(res.metrics["coverage_status"], "unavailable");
    }

    #[test]
    fn ut10_ut11_ut16_session0_with_broker_and_no_double_counting() {
        let collector = ClipboardCollector::new();
        let store = Mutex::new(BrokerSessionStore::new());
        {
            let mut s = store.lock().unwrap();
            s.record_clipboard(1, "CORP\\alice", 2, Some("winword.exe".into()), 10_000);
            s.record_clipboard(2, "CORP\\bob", 5, Some("msedge.exe".into()), 10_500);
        }
        let r1 = collector.collect_session_zero_from_store(&store, ts(), 11_000, BROKER_STALE_AFTER_MS);
        assert!(r1.success);
        assert_eq!(r1.metrics["clipboard_changes"], 7);
        assert_eq!(r1.metrics["active_broker_sessions"], 2);
        assert_eq!(r1.metrics["sessions"][1]["foreground_app"], "msedge.exe");
        assert_eq!(
            r1.metrics["sessions"][1]["foreground_app_attribution"],
            "last_observed_only"
        );

        // Next drain resets deltas without mixing sessions
        let r2 = collector.collect_session_zero_from_store(&store, ts(), 12_000, BROKER_STALE_AFTER_MS);
        assert!(r2.success);
        assert_eq!(r2.metrics["clipboard_changes"], 0);
    }

    #[test]
    fn ut12_stale_broker_session_is_pruned() {
        let collector = ClipboardCollector::new();
        let store = Mutex::new(BrokerSessionStore::new());
        {
            let mut s = store.lock().unwrap();
            s.record_clipboard(1, "CORP\\alice", 3, Some("notepad.exe".into()), 10_000);
        }
        // Advance past BROKER_STALE_AFTER_MS (120s)
        let res = collector.collect_session_zero_from_store(
            &store,
            ts(),
            10_000 + BROKER_STALE_AFTER_MS + 1,
            BROKER_STALE_AFTER_MS,
        );
        assert_eq!(res.status, "unsupported");
        assert_eq!(res.metrics["coverage_status"], "unavailable");
    }

    #[test]
    fn ut15_broker_store_lock_poisoning_reports_internal_error() {
        let collector = ClipboardCollector::new();
        let store = Arc::new(Mutex::new(BrokerSessionStore::new()));
        let store_clone = Arc::clone(&store);
        let _ = thread::spawn(move || {
            let _guard = store_clone.lock().unwrap();
            panic!("simulate panic while holding BrokerSessionStore lock");
        })
        .join();

        let res = collector.collect_session_zero_from_store(&store, ts(), 10_000, BROKER_STALE_AFTER_MS);
        assert_eq!(res.status, "failed");
        assert!(!res.success);
        assert_eq!(
            res.error.as_ref().unwrap().error_type,
            "broker_store_lock_poisoned"
        );
        assert_eq!(
            res.feature_quality["clipboard_changes"],
            "internal_error_broker_store_lock_poisoned"
        );
    }
}
