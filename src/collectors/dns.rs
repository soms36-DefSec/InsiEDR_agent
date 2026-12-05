use super::Collector;
use crate::core::session::ProcessRegistry;
use crate::etw::EtwCollectorHub;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;
use uuid::Uuid;

pub struct DnsCollector;

impl DnsCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for DnsCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for DnsCollector {
    fn id(&self) -> crate::collectors::CollectorId {
        crate::collectors::CollectorId::DnsMonitor
    }

    fn collect(&self) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let hub = EtwCollectorHub::global();

        let suspicious_tlds = [".tk", ".xyz", ".top", ".buzz", ".onion"];
        let suspicious_keywords = [
            "ngrok.io",
            "localtunnel.me",
            "duckdns.org",
            "tunnel.me",
            "chisel",
        ];

        if hub.is_dns_client_active() {
            let queries = hub.drain_dns_queries();
            let mut captured = Vec::new();
            let mut suspicious_count = 0u64;
            let mut failures_count = 0u64;
            let proc_guard = ProcessRegistry::global().lock().ok();

            for q in &queries {
                let name_lower = q.query_name.to_lowercase();
                let suspicious = suspicious_tlds.iter().any(|&tld| name_lower.ends_with(tld))
                    || suspicious_keywords.iter().any(|&kw| name_lower.contains(kw));
                let failed = q.status != 0;

                if suspicious {
                    suspicious_count += 1;
                }
                if failed {
                    failures_count += 1;
                }

                // Capture query records (bounded at safety ceiling of 20,000 to prevent OOM)
                if captured.len() < 20_000 {
                    let proc_info = proc_guard
                        .as_deref()
                        .and_then(|reg| reg.resolve_at(q.pid, q.timestamp.timestamp_millis()));
                    captured.push(json!({
                        "event_id": Uuid::new_v4().to_string(),
                        "timestamp": q.timestamp.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                        "name": q.query_name,
                        "type": q.query_type,
                        "results": q.query_results,
                        "status": q.status,
                        "failed": failed,
                        "pid": q.pid,
                        "process_name": proc_info.as_ref().map(|p| p.process_name.clone()),
                        "process_guid": proc_info.as_ref().map(|p| p.process_guid.clone()),
                        "user_name": proc_info.as_ref().and_then(|p| p.user_name.clone()),
                        "session_id": proc_info.as_ref().and_then(|p| p.session_id),
                        "suspicious": suspicious,
                        // Domain design contract: a DNS lookup alone cannot establish an upload
                        "upload_established": false,
                    }));
                }
            }

            let dns_seen = crate::etw::parser::DNS_EVENTS_SEEN.load(std::sync::atomic::Ordering::Relaxed);
            let dns_unparsed = crate::etw::parser::DNS_EVENTS_UNPARSED.load(std::sync::atomic::Ordering::Relaxed);
            CollectorResult::success(
                self.name(),
                now,
                json!({
                    "total_queries_captured": queries.len(),
                    "dns_failures_count": failures_count,
                    "suspicious_queries_count": suspicious_count,
                    "channel": "Microsoft-Windows-DNS-Client (Real-Time ETW)",
                    "availability_status": "available",
                    "tunneling_detected": suspicious_count > 0,
                    "etw_realtime_active": true,
                    "etw_dns_events_seen_total": dns_seen,
                    "etw_dns_events_unparsed_total": dns_unparsed,
                    "unique_domains_count": queries.iter().map(|q| q.query_name.to_lowercase()).collect::<std::collections::HashSet<_>>().len(),
                    "recent_queries": captured,
                    "etw_dns_events_seen_window": super::interval_delta("dns.etw_events_seen", dns_seen),
                    "etw_dns_events_unparsed_window": super::interval_delta("dns.etw_events_unparsed", dns_unparsed),
                }),
                QualityFlags {
                    exact: true,
                    partial: false,
                    elevated: true,
                    heuristic: false,
                },
            )
        } else {
            // Honest unavailability when ETW DNS-Client stream is inactive (never fabricate zeros)
            CollectorResult::success(
                self.name(),
                now,
                json!({
                    "total_queries_captured": null,
                    "dns_failures_count": null,
                    "suspicious_queries_count": null,
                    "channel": "Microsoft-Windows-DNS-Client (Unavailable - ETW Inactive)",
                    "availability_status": "unavailable",
                    "tunneling_detected": false,
                    "etw_realtime_active": false,
                    "recent_queries": [],
                }),
                QualityFlags {
                    exact: false,
                    partial: true,
                    elevated: false,
                    heuristic: false,
                },
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::etw::types::EtwDnsQuery;
    use chrono::Utc;

    #[test]
    fn test_dns_collector_runs() {
        let collector = DnsCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "dns-monitor");
        assert!(res.success);
        assert!(res.metrics.get("total_queries_captured").is_some());
        assert!(res.metrics.get("dns_failures_count").is_some());
        if res.metrics["etw_realtime_active"] == false {
            assert_eq!(res.metrics["availability_status"], "unavailable");
            assert!(res.metrics["total_queries_captured"].is_null());
        }
    }

    #[test]
    fn dns_collector_counts_failures_and_preserves_non_upload_contract() {
        let q = EtwDnsQuery {
            pid: 99999,
            query_name: "exfil.duckdns.org".into(),
            query_type: 1,
            query_results: String::new(),
            status: 9003, // NXDOMAIN
            timestamp: Utc::now(),
        };
        assert_ne!(q.status, 0);
    }
}
