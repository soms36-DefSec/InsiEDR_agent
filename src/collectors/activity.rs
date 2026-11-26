use super::Collector;
use crate::core::session::BrokerSessionStore;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use chrono::Utc;
use serde_json::json;
use std::collections::BTreeMap;
use std::mem;
use windows::Win32::System::SystemInformation::GetTickCount64;
use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

pub struct ActivityCollector;

impl ActivityCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for ActivityCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for ActivityCollector {
    fn id(&self) -> crate::collectors::CollectorId {
        crate::collectors::CollectorId::ActivityMonitor
    }

    fn collect(&self) -> CollectorResult {
        let now_dt = Utc::now();
        let now = now_dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let now_ms = now_dt.timestamp_millis();

        if crate::core::session::is_session_zero() {
            let sessions = BrokerSessionStore::global()
                .lock()
                .map(|mut s| s.drain_activity_sessions(now_ms, 240_000))
                .unwrap_or_default();
            if sessions.is_empty() {
                let mut fq = BTreeMap::new();
                fq.insert("is_user_active".to_string(), "unavailable".to_string());
                fq.insert("user_idle_seconds".to_string(), "unavailable".to_string());
                return CollectorResult::unsupported(
                    self.name(),
                    now,
                    json!({
                        "coverage_status": "unavailable",
                        "session_context": "session_0_no_active_broker",
                        "reason": "Session 0 cannot read interactive desktop idle ticks without insiedr-broker"
                    }),
                    "Activity idle telemetry unavailable without an active session broker",
                    QualityFlags {
                        exact: false,
                        partial: true,
                        elevated: false,
                        heuristic: false,
                    },
                )
                .with_feature_quality(fq);
            }

            let total_active_ms: u64 = sessions.iter().map(|s| s.active_ms_delta).sum();
            let total_idle_ms: u64 = sessions.iter().map(|s| s.idle_ms_delta).sum();
            let any_active = sessions.iter().any(|s| s.is_user_active);
            let min_idle_secs = sessions
                .iter()
                .map(|s| s.last_idle_seconds)
                .fold(f64::MAX, f64::min);
            let per_session: Vec<serde_json::Value> = sessions
                .iter()
                .map(|s| {
                    json!({
                        "session_id": s.session_id,
                        "username": s.username,
                        "session_type": s.session_type.as_str(),
                        "is_user_active": s.is_user_active,
                        "user_idle_seconds": s.last_idle_seconds,
                        "active_seconds_delta": (s.active_ms_delta as f64) / 1000.0,
                        "idle_seconds_delta": (s.idle_ms_delta as f64) / 1000.0,
                    })
                })
                .collect();

            return CollectorResult::success(
                self.name(),
                now,
                json!({
                    "user_idle_seconds": if min_idle_secs < f64::MAX { min_idle_secs } else { 0.0 },
                    "is_user_active": any_active,
                    "active_seconds_delta": (total_active_ms as f64) / 1000.0,
                    "idle_seconds_delta": (total_idle_ms as f64) / 1000.0,
                    "active_broker_sessions": per_session.len(),
                    "sessions": per_session,
                    "activity_intervals": sessions.iter().flat_map(|s| s.activity_intervals.clone()).collect::<Vec<_>>(),
                    "session_context": "multi_session_broker"
                }),
                QualityFlags {
                    exact: true,
                    partial: false,
                    elevated: true,
                    heuristic: false,
                },
            );
        }

        let mut lii: LASTINPUTINFO = unsafe { mem::zeroed() };
        lii.cbSize = mem::size_of::<LASTINPUTINFO>() as u32;

        let success = unsafe { GetLastInputInfo(&mut lii).as_bool() };
        if success {
            let tick_count = unsafe { GetTickCount64() };
            let idle_ms = tick_count.saturating_sub(lii.dwTime as u64);
            let idle_seconds = (idle_ms as f64) / 1000.0;

            CollectorResult::success(
                self.name(),
                now,
                json!({
                    "user_idle_seconds": (idle_seconds * 100.0).round() / 100.0,
                    "is_user_active": idle_seconds < 300.0,
                    "last_input_tick": lii.dwTime,
                    "session_context": "interactive"
                }),
                QualityFlags {
                    exact: true,
                    partial: false,
                    elevated: false,
                    heuristic: false,
                },
            )
        } else {
            CollectorResult::failed(
                self.name(),
                now,
                "Win32Error",
                "GetLastInputInfo failed",
                QualityFlags::default(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_activity_collector_runs() {
        let collector = ActivityCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "activity-monitor");
        assert!(res.success || res.status == "failed" || res.status == "unsupported");
    }
}
