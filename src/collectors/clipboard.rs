use super::{Collector, CollectorId};
use crate::core::session::BrokerSessionStore;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use chrono::Utc;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use windows::Win32::System::DataExchange::GetClipboardSequenceNumber;

const NOT_READ_YET: u64 = u64::MAX;
static LAST_SEQ: AtomicU64 = AtomicU64::new(NOT_READ_YET);

/// Changes between two readings of the Windows clipboard counter. It is 0 before the first copy
/// of a session, and also without clipboard access. Leaving 0 is therefore one change, not
/// as many as the counter shows.
pub fn sequence_delta(previous: u32, current: u32) -> u32 {
    if previous == 0 {
        u32::from(current != 0)
    } else {
        current.wrapping_sub(previous)
    }
}

pub struct ClipboardCollector;

impl ClipboardCollector {
    pub fn new() -> Self {
        Self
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
        let mut feature_quality = BTreeMap::new();

        if crate::core::session::is_session_zero() {
            let sessions = BrokerSessionStore::global()
                .lock()
                .map(|mut s| s.drain_clipboard_sessions(now_ms, 240_000))
                .unwrap_or_default();
            if sessions.is_empty() {
                feature_quality.insert("clipboard_changes".to_string(), "unavailable".to_string());
                return CollectorResult::unsupported(
                    self.name(),
                    now,
                    json!({
                        "coverage_status": "unavailable",
                        "session_context": "session_0_no_active_broker",
                        "reason": "No interactive per-session broker connected in Session 1+"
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
                    })
                })
                .collect();
            feature_quality.insert("clipboard_changes".to_string(), "observed_broker_sequence_delta".to_string());
            return CollectorResult::success(
                self.name(),
                now,
                json!({
                    "clipboard_changes": total_changes,
                    "includes_clear_events": true,
                    "session_context": "multi_session_broker",
                    "active_broker_sessions": per_session.len(),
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
            .with_feature_quality(feature_quality);
        }

        let current_seq = unsafe { GetClipboardSequenceNumber() };
        let prev_seq = LAST_SEQ.swap(u64::from(current_seq), Ordering::SeqCst);

        let delta = if prev_seq == NOT_READ_YET {
            0
        } else {
            sequence_delta(prev_seq as u32, current_seq)
        };

        feature_quality.insert("clipboard_changes".to_string(), "observed_sequence_delta".to_string());

        CollectorResult::success(
            self.name(),
            now,
            json!({
                "clipboard_sequence": current_seq,
                "clipboard_changes": delta,
                "includes_clear_events": true,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clipboard_collector_reports_changes_or_session0_unavailable() {
        let collector = ClipboardCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "clipboard-monitor");
        if crate::core::session::is_session_zero() {
            assert_eq!(res.status, "unsupported");
            assert_eq!(res.metrics["coverage_status"], "unavailable");
        } else {
            assert!(res.success);
            assert!(res.metrics.get("clipboard_changes").is_some());
            assert_eq!(res.metrics["includes_clear_events"], true);
            assert!(res.metrics.get("clipboard_copy_count").is_none());
        }
    }

    #[test]
    fn the_first_copy_of_a_session_counts() {
        assert_eq!(sequence_delta(0, 0), 0);
        assert_eq!(sequence_delta(0, 12), 1);
        assert_eq!(sequence_delta(12, 14), 2);
        assert_eq!(sequence_delta(u32::MAX, 1), 2);
    }

    #[test]
    fn broker_session_store_tracks_concurrent_console_and_rdp_clipboard_deltas() {
        let mut store = BrokerSessionStore::new();
        store.record_clipboard(1, "CORP\\alice", 2, Some("winword.exe".into()), 10_000);
        store.record_clipboard(2, "CORP\\bob", 5, Some("msedge.exe".into()), 10_500);
        let drained = store.drain_clipboard_sessions(11_000, 240_000);
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0].clipboard_changes_delta, 2);
        assert_eq!(drained[1].clipboard_changes_delta, 5);
        assert_eq!(drained[1].clipboard_last_app.as_deref(), Some("msedge.exe"));
        // Next drain resets deltas without mixing sessions
        let drained2 = store.drain_clipboard_sessions(12_000, 240_000);
        assert_eq!(drained2[0].clipboard_changes_delta, 0);
        assert_eq!(drained2[1].clipboard_changes_delta, 0);
    }
}
