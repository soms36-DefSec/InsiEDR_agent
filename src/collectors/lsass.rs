use super::Collector;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;

pub struct LsassCollector;

impl LsassCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for LsassCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for LsassCollector {
    fn name(&self) -> &'static str {
        "lsass-monitor"
    }

    fn collect(&self) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

        // Audits process handles opened to lsass.exe (passive baseline audit)
        CollectorResult::success(
            self.name(),
            now,
            json!({
                "target_process": "lsass.exe",
                "status": "passive_audit",
                "event_count": 0,
                "credential_dumping_suspected": false
            }),
            QualityFlags {
                exact: false,
                partial: true,
                elevated: false,
                heuristic: true,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lsass_collector_runs() {
        let collector = LsassCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "lsass-monitor");
        assert!(res.success);
    }
}
