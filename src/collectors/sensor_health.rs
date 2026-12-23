use super::{Collector, CollectorId};
use crate::etw::EtwCollectorHub;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;

pub struct SensorHealthCollector;

impl SensorHealthCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for SensorHealthCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for SensorHealthCollector {
    fn id(&self) -> CollectorId {
        CollectorId::SensorHealth
    }

    fn collect(&self) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let etw = EtwCollectorHub::global().drain_health_snapshot();

        let capabilities: Vec<serde_json::Value> = CollectorId::ALL
            .iter()
            .filter(|id| {
                !matches!(
                    id,
                    CollectorId::IoaAlerts | CollectorId::SensorHealth | CollectorId::WindowSummary
                )
            })
            .map(|id| {
                let decl = id.declaration();
                json!({
                    "collector": decl.canonical_name,
                    "capability": decl.capability,
                    "cadence_secs": decl.cadence_secs,
                    "input_mode": decl.input_mode,
                })
            })
            .collect();

        let has_gap = etw.coverage_gap;

        CollectorResult::success(
            self.name(),
            now,
            json!({
                "etw_active": etw.etw_active,
                "kernel_process_etw_active": etw.kernel_process_etw_active,
                "dns_client_etw_active": etw.dns_client_etw_active,
                "kernel_file_etw_active": etw.kernel_file_etw_active,
                "hub_lagged_events": etw.hub_lagged_events,
                "ioa_lagged_events": etw.ioa_lagged_events,
                "dropped_process_starts": etw.dropped_process_starts,
                "dropped_process_stops": etw.dropped_process_stops,
                "dropped_image_loads": 0, // counted at the source, so none can be dropped
                "dropped_dns_queries": etw.dropped_dns_queries,
                "dropped_file_ios": etw.dropped_file_ios,
                "total_dropped_events": etw.total_dropped_events,
                "last_etw_event_at": etw.last_event_at,
                "coverage_gap": has_gap,
                "last_gap_reason": etw.last_gap_reason,
                "collector_capabilities": capabilities,
            }),
            QualityFlags {
                exact: !has_gap,
                partial: has_gap,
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
    fn sensor_health_reports_capability_manifest_and_etw_counters() {
        let collector = SensorHealthCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "sensor-health");
        assert!(res.success);
        assert!(res.metrics.get("total_dropped_events").is_some());
        assert!(res.metrics["collector_capabilities"].is_array());
    }
}
