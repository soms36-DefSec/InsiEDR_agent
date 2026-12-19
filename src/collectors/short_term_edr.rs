use super::logon::{EVENT_LOGON_FAILURE, EVENT_LOGON_SUCCESS};
use super::Collector;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use chrono::Timelike;
use serde_json::json;
use std::collections::{HashSet, VecDeque};
use std::sync::{Mutex, OnceLock};

const WINDOW_300S: i64 = 300;
const WINDOW_3600S: i64 = 3600;
const MAX_SCAN: usize = 3_000;

#[derive(Debug, Clone)]
struct AuthSample {
    time_unix: i64,
    event_id: u32,
    workstation: Option<String>,
    logon_type: Option<String>,
}

static AUTH_RING: OnceLock<Mutex<VecDeque<AuthSample>>> = OnceLock::new();

fn auth_ring() -> &'static Mutex<VecDeque<AuthSample>> {
    AUTH_RING.get_or_init(|| Mutex::new(VecDeque::new()))
}

pub struct ShortTermEdrCollector;

impl ShortTermEdrCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for ShortTermEdrCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for ShortTermEdrCollector {
    fn id(&self) -> crate::collectors::CollectorId {
        crate::collectors::CollectorId::ShortTermEdrFeature
    }

    fn collect(&self) -> CollectorResult {
        self.collect_with_spool(None, "")
    }

    fn collect_with_spool(
        &self,
        spooler: Option<&crate::spool::sqlite_spool::SqliteSpooler>,
        _window_id: &str,
    ) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let now_unix = chrono::Utc::now().timestamp();
        let cutoff_3600 = now_unix - WINDOW_3600S;

        let sec = super::logon::read_security_events_incremental_with_spool(
            "short-term-edr",
            &[EVENT_LOGON_SUCCESS, EVENT_LOGON_FAILURE],
            MAX_SCAN as u32,
            Some(cutoff_3600),
            spooler,
        );

        if !sec.available {
            return CollectorResult::success(
                self.name(),
                now,
                json!({
                    "edr_auth_event_count_window": null,
                    "edr_failed_auth_ratio_window": null,
                    "edr_auth_events_per_minute_window": null,
                    "edr_failed_auth_events_per_minute_window": null,
                    "edr_unique_logon_type_count_window": null,
                    "auth_rate_300s": null,
                    "auth_fail_rate_300s": null,
                    "auth_rate_3600s": null,
                    "unique_workstations_300s": null,
                    "off_hours_auth_count": null,
                    "logon_velocity_zscore": null,
                    "security_log_status": "unavailable",
                    "security_log_error": sec.error,
                }),
                QualityFlags {
                    exact: false,
                    partial: true,
                    elevated: false,
                    heuristic: false,
                },
            );
        }

        let mut auth_300 = 0u32;
        let mut auth_3600 = 0u32;
        let mut fail_300 = 0u32;
        let mut fail_3600 = 0u32;
        let mut off_hours = 0u32;
        let mut unique_ws_300 = HashSet::new();
        let mut logon_types_300 = HashSet::new();

        if let Ok(mut ring) = auth_ring().lock() {
            for ev in sec.events {
                let ws = ev
                    .strings
                    .get(11)
                    .filter(|s| !s.is_empty() && *s != "-")
                    .cloned();
                // Field positions differ between 4624 (success) and 4625 (failure).
                let type_index = if ev.event_id == EVENT_LOGON_SUCCESS {
                    8
                } else {
                    10
                };
                let logon_type = ev.strings.get(type_index).cloned();
                ring.push_back(AuthSample {
                    time_unix: ev.time_generated,
                    event_id: ev.event_id,
                    workstation: ws,
                    logon_type,
                });
            }
            while ring.front().is_some_and(|s| s.time_unix < cutoff_3600) {
                ring.pop_front();
            }
            for s in ring.iter() {
                let age = now_unix - s.time_unix;
                if age <= WINDOW_300S {
                    logon_types_300.extend(s.logon_type.clone());
                }
                if s.event_id == EVENT_LOGON_SUCCESS {
                    if age <= WINDOW_3600S {
                        auth_3600 += 1;
                    }
                    if age <= WINDOW_300S {
                        auth_300 += 1;
                        unique_ws_300
                            .insert(s.workstation.clone().unwrap_or_else(|| "local".to_string()));
                    }
                    let hour = chrono::DateTime::from_timestamp(s.time_unix, 0)
                        .map(|d| d.with_timezone(&chrono::Local).hour() as i64)
                        .unwrap_or(9);
                    if !(7..19).contains(&hour) {
                        off_hours += 1;
                    }
                } else if s.event_id == EVENT_LOGON_FAILURE {
                    if age <= WINDOW_3600S {
                        fail_3600 += 1;
                    }
                    if age <= WINDOW_300S {
                        fail_300 += 1;
                    }
                }
            }
        }

        let auth_per_min_300 = auth_300 as f64 / (WINDOW_300S as f64 / 60.0);
        let auth_per_min_3600 = auth_3600 as f64 / (WINDOW_3600S as f64 / 60.0);
        let fail_ratio_300 = if auth_300 + fail_300 > 0 {
            fail_300 as f64 / (auth_300 + fail_300) as f64
        } else {
            0.0
        };
        let velocity_zscore = (auth_per_min_300 - 0.05) / 0.10;
        let ws_count = unique_ws_300.len() as u32;

        CollectorResult::success(
            self.name(),
            now,
            json!({
                "edr_auth_event_count_window": auth_300,
                "edr_failed_auth_ratio_window": (fail_ratio_300 * 1000.0).round() / 1000.0,
                "edr_auth_events_per_minute_window": (auth_per_min_300 * 1000.0).round() / 1000.0,
                "edr_failed_auth_events_per_minute_window": ((fail_300 as f64 / (WINDOW_300S as f64 / 60.0)) * 1000.0).round() / 1000.0,
                "edr_unique_logon_type_count_window": logon_types_300.len(),
                "auth_rate_300s": (auth_per_min_300 * 10000.0).round() / 10000.0,
                "auth_fail_rate_300s": (fail_ratio_300 * 10000.0).round() / 10000.0,
                "auth_rate_3600s": (auth_per_min_3600 * 10000.0).round() / 10000.0,
                "fail_count_3600s": fail_3600,
                "unique_workstations_300s": ws_count,
                "off_hours_auth_count": off_hours,
                "logon_velocity_zscore": (velocity_zscore * 100.0).round() / 100.0,
                "security_log_status": "available",
                "security_log_gap_detected": sec.gap_detected,
                "security_log_gap_reason": sec.gap_reason,
            }),
            QualityFlags {
                exact: !sec.gap_detected,
                partial: sec.gap_detected,
                elevated: true,
                heuristic: false,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_short_term_edr_collector_runs() {
        let collector = ShortTermEdrCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "short-Term_EDR_Feature");
        assert!(res.success);
        assert!(res
            .metrics
            .get("edr_auth_events_per_minute_window")
            .is_some());
        if res.metrics["security_log_status"] == "unavailable" {
            assert!(res.metrics["edr_auth_event_count_window"].is_null());
        }
    }
}
