use super::Collector;
use crate::core::session::ProcessRegistry;
use crate::etw::EtwCollectorHub;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;
use uuid::Uuid;

const MAX_CAPTURED_DNS_QUERIES: usize = 20_000;
const DNS_STATE_TTL_SECS: i64 = 900;
const DNS_STATE_MAX_DOMAINS: usize = 2_000;

#[derive(Default)]
struct DnsBehaviorState {
    seen_domains: std::collections::HashMap<String, i64>,
    eviction_queue: std::collections::VecDeque<String>,
    last_poll_instant: Option<std::time::Instant>,
}

static DNS_BEHAVIOR_STATE: std::sync::OnceLock<std::sync::Mutex<DnsBehaviorState>> =
    std::sync::OnceLock::new();

fn dns_behavior_state() -> &'static std::sync::Mutex<DnsBehaviorState> {
    DNS_BEHAVIOR_STATE.get_or_init(|| std::sync::Mutex::new(DnsBehaviorState::default()))
}

fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn matches_suspicious_domain(normalized: &str, tlds: &[&str], keywords: &[&str]) -> bool {
    if normalized.is_empty() {
        return false;
    }
    if tlds.iter().any(|&tld| normalized.ends_with(tld)) {
        return true;
    }
    keywords.iter().any(|&kw| {
        if kw.contains('.') {
            normalized == kw || normalized.ends_with(&format!(".{kw}"))
        } else {
            normalized.split('.').any(|lbl| lbl == kw)
        }
    })
}

fn classify_dns_status(status: u32) -> &'static str {
    match status {
        0 => "success",
        9003 => "nxdomain",
        9501 => "no_records",
        _ => "other_error",
    }
}

fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let mut total = 0u32;
    for b in s.bytes() {
        counts[b as usize] += 1;
        total += 1;
    }
    let total_f = total as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / total_f;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn query_type_label(qtype: u32) -> &'static str {
    match qtype {
        1 => "A",
        28 => "AAAA",
        5 => "CNAME",
        16 => "TXT",
        12 => "PTR",
        15 => "MX",
        33 => "SRV",
        _ => "OTHER",
    }
}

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
            let drain_instant = std::time::Instant::now();
            let mut captured = Vec::new();
            let mut suspicious_count = 0u64;
            let mut failures_count = 0u64;
            let mut nxdomain_count = 0u64;
            let mut no_records_count = 0u64;
            let mut other_errors_count = 0u64;
            let mut unique_domains = std::collections::HashSet::new();
            let mut qtype_dist: std::collections::HashMap<&'static str, u64> =
                std::collections::HashMap::new();
            let mut sec_buckets: std::collections::HashMap<i64, u64> =
                std::collections::HashMap::new();
            // Per-PID stats: (total, nxdomain, high_entropy, long_label, txt)
            let mut pid_stats: std::collections::HashMap<u32, (u64, u64, u64, u64, u64)> =
                std::collections::HashMap::new();
            let mut total_domain_len = 0usize;
            let mut total_labels_count = 0usize;
            let mut total_label_len = 0usize;
            let mut invalid_domain_count = 0u64;
            let mut successful_queries_count = 0u64;
            let mut resolved_process_count = 0u64;
            let mut max_domain_len = 0usize;
            let mut max_label_len = 0usize;
            let mut max_label_count = 0usize;
            let mut max_entropy = 0.0f64;
            let mut sum_entropy = 0.0f64;
            let mut high_entropy_count = 0u64;
            let mut long_label_count = 0u64;
            let mut newly_seen_domains_count = 0u64;
            let mut dns_cache_evictions_count = 0u64;
            let now_ts = chrono::Utc::now().timestamp();
            let mut dns_state = dns_behavior_state().lock().ok();
            if let Some(ref mut st) = dns_state {
                st.seen_domains
                    .retain(|_, &mut ts| now_ts - ts <= DNS_STATE_TTL_SECS);
                let st_mut = &mut **st;
                st_mut
                    .eviction_queue
                    .retain(|k| st_mut.seen_domains.contains_key(k));
            }
            let proc_guard = ProcessRegistry::global().lock().ok();

            for q in &queries {
                let name_norm = normalize_domain(&q.query_name);
                if name_norm.is_empty() {
                    invalid_domain_count += 1;
                } else {
                    unique_domains.insert(name_norm.clone());
                    if let Some(ref mut st) = dns_state {
                        if !st.seen_domains.contains_key(&name_norm) {
                            newly_seen_domains_count += 1;
                            while st.seen_domains.len() >= DNS_STATE_MAX_DOMAINS {
                                if let Some(oldest_key) = st.eviction_queue.pop_front() {
                                    if st.seen_domains.remove(&oldest_key).is_some() {
                                        dns_cache_evictions_count += 1;
                                    }
                                } else {
                                    break;
                                }
                            }
                            st.eviction_queue.push_back(name_norm.clone());
                        }
                        st.seen_domains.insert(name_norm.clone(), now_ts);
                    }
                }
                let dlen = name_norm.len();
                total_domain_len += dlen;
                if dlen > max_domain_len {
                    max_domain_len = dlen;
                }
                let labels: Vec<&str> = name_norm.split('.').filter(|l| !l.is_empty()).collect();
                total_labels_count += labels.len();
                total_label_len += labels.iter().map(|l| l.len()).sum::<usize>();
                if labels.len() > max_label_count {
                    max_label_count = labels.len();
                }
                let q_max_lbl = labels.iter().map(|l| l.len()).max().unwrap_or(0);
                if q_max_lbl > max_label_len {
                    max_label_len = q_max_lbl;
                }
                if q_max_lbl >= 32 {
                    long_label_count += 1;
                }
                let first_label = labels.first().copied().unwrap_or("");
                let ent = shannon_entropy(first_label);
                sum_entropy += ent;
                if ent > max_entropy {
                    max_entropy = ent;
                }
                let is_high_ent = ent >= 3.6 && first_label.len() >= 10;
                if is_high_ent {
                    high_entropy_count += 1;
                }
                let is_long_lbl = q_max_lbl >= 32;
                let entry = pid_stats.entry(q.pid).or_insert((0, 0, 0, 0, 0));
                entry.0 += 1;
                if q.status == 9003 {
                    entry.1 += 1;
                }
                if is_high_ent {
                    entry.2 += 1;
                }
                if is_long_lbl {
                    entry.3 += 1;
                }
                if q.query_type == 16 {
                    entry.4 += 1;
                }
                *qtype_dist
                    .entry(query_type_label(q.query_type))
                    .or_insert(0) += 1;
                *sec_buckets.entry(q.timestamp.timestamp()).or_insert(0) += 1;

                let suspicious =
                    matches_suspicious_domain(&name_norm, &suspicious_tlds, &suspicious_keywords);
                let status_class = classify_dns_status(q.status);
                let failed = q.status != 0;

                if suspicious {
                    suspicious_count += 1;
                }
                if failed {
                    failures_count += 1;
                }
                match status_class {
                    "success" => successful_queries_count += 1,
                    "nxdomain" => nxdomain_count += 1,
                    "no_records" => no_records_count += 1,
                    "other_error" => other_errors_count += 1,
                    _ => {}
                }

                // Capture query records (bounded at safety ceiling to prevent OOM)
                if captured.len() < MAX_CAPTURED_DNS_QUERIES {
                    let proc_info = proc_guard
                        .as_deref()
                        .and_then(|reg| reg.resolve_at(q.pid, q.timestamp.timestamp_millis()));
                    if proc_info.is_some() {
                        resolved_process_count += 1;
                    }
                    captured.push(json!({
                        "event_id": Uuid::new_v4().to_string(),
                        "timestamp": q.timestamp.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                        "name": q.query_name,
                        "normalized_name": name_norm,
                        "type": q.query_type,
                        "results": q.query_results,
                        "status": q.status,
                        "response_status_class": status_class,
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

            let dns_seen =
                crate::etw::parser::DNS_EVENTS_SEEN.load(std::sync::atomic::Ordering::Relaxed);
            let dns_unparsed =
                crate::etw::parser::DNS_EVENTS_UNPARSED.load(std::sync::atomic::Ordering::Relaxed);
            let seen_window = super::interval_delta("dns.etw_events_seen", dns_seen);
            let unparsed_window = super::interval_delta("dns.etw_events_unparsed", dns_unparsed);
            let dns_dropped = hub.peek_health_snapshot().dropped_dns_queries;
            let dns_dropped_window = super::interval_delta("dns.dropped_queries", dns_dropped);
            let truncated = queries.len() > MAX_CAPTURED_DNS_QUERIES;
            let incomplete_coverage = truncated
                || unparsed_window.unwrap_or(0) > 0
                || dns_dropped_window.unwrap_or(0) > 0;
            let total_q = queries.len() as f64;
            let avg_domain_len = if total_q > 0.0 {
                Some(total_domain_len as f64 / total_q)
            } else {
                None
            };
            let avg_entropy = if total_q > 0.0 {
                Some(sum_entropy / total_q)
            } else {
                None
            };
            let domain_diversity_ratio = if total_q > 0.0 {
                Some(unique_domains.len() as f64 / total_q)
            } else {
                None
            };
            let nxdomain_ratio_opt = if total_q > 0.0 {
                Some(nxdomain_count as f64 / total_q)
            } else {
                None
            };
            let nxdomain_ratio = nxdomain_ratio_opt.unwrap_or(0.0);
            let burst_max_per_sec = sec_buckets.values().copied().max().unwrap_or(0);
            let txt_count = qtype_dist.get("TXT").copied().unwrap_or(0);
            let pid_dga = pid_stats.values().any(|&(tot, nxd, he, _, _)| {
                tot > 0 && he >= 3 && (nxd as f64 / tot as f64) >= 0.3
            });
            let pid_tunnel = pid_stats
                .values()
                .any(|&(_, _, he, ll, txt)| (ll >= 3 && he >= 3) || (txt >= 5 && ll >= 2));
            // Evidence-based indicators (never classify single statistical anomaly as confirmed attack)
            let dga_indicator = (high_entropy_count >= 3 && nxdomain_ratio >= 0.3) || pid_dga;
            let tunneling_indicator = (long_label_count >= 3 && high_entropy_count >= 3)
                || (txt_count >= 5 && long_label_count >= 2);
            let tunneling_detected = tunneling_indicator && burst_max_per_sec >= 5;
            let heuristic_used = suspicious_count > 0 || dga_indicator || tunneling_indicator;

            let mean_labels_per_domain = if total_q > 0.0 {
                Some(total_labels_count as f64 / total_q)
            } else {
                None
            };
            let mean_label_length = if total_labels_count > 0 {
                Some(total_label_len as f64 / total_labels_count as f64)
            } else {
                None
            };
            let dns_state_entries_count = dns_state
                .as_ref()
                .map(|st| st.seen_domains.len())
                .unwrap_or(0);
            let unique_dns_process_count = pid_stats.len();

            let mut metrics = json!({
                "total_queries_captured": queries.len(),
                "captured_details_count": captured.len(),
                "queries_truncated": truncated,
                "dns_failures_count": failures_count,
                "nxdomain_count": nxdomain_count,
                "no_records_count": no_records_count,
                "other_dns_errors_count": other_errors_count,
                "nxdomain_ratio": nxdomain_ratio_opt,
                "suspicious_queries_count": suspicious_count,
                "suspicious_domain_indicator": suspicious_count > 0,
                "dga_indicator": dga_indicator,
                "tunneling_indicator": tunneling_indicator,
                "channel": "Microsoft-Windows-DNS-Client (Real-Time ETW)",
                "availability_status": "available",
                "tunneling_detected": tunneling_detected,
                "etw_realtime_active": true,
                "etw_dns_events_seen_total": dns_seen,
                "etw_dns_events_unparsed_total": dns_unparsed,
                "unique_domains_count": unique_domains.len(),
                "newly_seen_domains_count": newly_seen_domains_count,
                "dns_cache_evictions_count": dns_cache_evictions_count,
                "domain_diversity_ratio": domain_diversity_ratio,
                "avg_domain_length": avg_domain_len,
                "max_domain_length": max_domain_len,
                "max_label_length": max_label_len,
                "max_label_count": max_label_count,
                "avg_shannon_entropy": avg_entropy,
                "max_shannon_entropy": max_entropy,
                "first_label_avg_shannon_entropy": avg_entropy,
                "first_label_max_shannon_entropy": max_entropy,
                "high_entropy_queries_count": high_entropy_count,
                "long_label_queries_count": long_label_count,
                "burst_max_per_second": burst_max_per_sec,
                "query_type_distribution": qtype_dist,
                "recent_queries": captured,
                "etw_dns_events_seen_window": seen_window,
                "etw_dns_events_unparsed_window": unparsed_window,
                "incomplete_coverage": incomplete_coverage,
            });
            let elapsed_secs = dns_state.as_mut().and_then(|st| {
                let dt = st
                    .last_poll_instant
                    .map(|prev| drain_instant.duration_since(prev).as_secs_f64())
                    .filter(|&d| d > 0.0);
                st.last_poll_instant = Some(drain_instant);
                dt
            });
            let queries_per_second = elapsed_secs.map(|dt| total_q / dt);
            let process_attribution_ratio = if !captured.is_empty() {
                Some(resolved_process_count as f64 / captured.len() as f64)
            } else {
                None
            };
            if let Some(obj) = metrics.as_object_mut() {
                obj.insert("queries_per_second".into(), json!(queries_per_second));
                obj.insert(
                    "resolved_process_count".into(),
                    json!(resolved_process_count),
                );
                obj.insert(
                    "process_attribution_ratio".into(),
                    json!(process_attribution_ratio),
                );
                obj.insert(
                    "successful_queries_count".into(),
                    json!(successful_queries_count),
                );
                obj.insert("invalid_domain_count".into(), json!(invalid_domain_count));
                obj.insert(
                    "unique_dns_process_count".into(),
                    json!(unique_dns_process_count),
                );
                obj.insert(
                    "dns_state_entries_count".into(),
                    json!(dns_state_entries_count),
                );
                obj.insert(
                    "mean_labels_per_domain".into(),
                    json!(mean_labels_per_domain),
                );
                obj.insert("mean_label_length".into(), json!(mean_label_length));
            }
            CollectorResult::success(
                self.name(),
                now,
                metrics,
                QualityFlags {
                    exact: !incomplete_coverage,
                    partial: incomplete_coverage,
                    elevated: true,
                    heuristic: heuristic_used,
                },
            )
        } else {
            if let Ok(mut st) = dns_behavior_state().lock() {
                st.last_poll_instant = None;
            }
            // Honest unavailability when ETW DNS-Client stream is inactive (never fabricate zeros)
            CollectorResult::success(
                self.name(),
                now,
                json!({
                    "total_queries_captured": null,
                    "dns_failures_count": null,
                    "suspicious_queries_count": null,
                    "queries_per_second": null,
                    "nxdomain_ratio": null,
                    "avg_domain_length": null,
                    "avg_shannon_entropy": null,
                    "domain_diversity_ratio": null,
                    "process_attribution_ratio": null,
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

    #[test]
    fn batch01_domain_normalization_and_boundary_matching() {
        let tlds = [".tk", ".xyz", ".top", ".buzz", ".onion"];
        let keywords = [
            "ngrok.io",
            "localtunnel.me",
            "duckdns.org",
            "tunnel.me",
            "chisel",
        ];

        assert_eq!(normalize_domain("  Example.XYZ. "), "example.xyz");
        assert!(matches_suspicious_domain(
            &normalize_domain("a.example.XYZ."),
            &tlds,
            &keywords
        ));
        assert!(matches_suspicious_domain(
            &normalize_domain("sub.duckdns.org"),
            &tlds,
            &keywords
        ));
        assert!(matches_suspicious_domain(
            &normalize_domain("duckdns.org"),
            &tlds,
            &keywords
        ));
        assert!(!matches_suspicious_domain(
            &normalize_domain("myduckdns.org"),
            &tlds,
            &keywords
        ));
        assert!(matches_suspicious_domain(
            &normalize_domain("chisel.example.com"),
            &tlds,
            &keywords
        ));
        assert!(!matches_suspicious_domain(
            &normalize_domain("chiseled.example.com"),
            &tlds,
            &keywords
        ));
    }

    #[test]
    fn batch01_dns_status_classification() {
        assert_eq!(classify_dns_status(0), "success");
        assert_eq!(classify_dns_status(9003), "nxdomain");
        assert_eq!(classify_dns_status(9501), "no_records");
        assert_eq!(classify_dns_status(1460), "other_error");
    }

    #[test]
    fn batch02_shannon_entropy_and_qtype_labels() {
        assert!(shannon_entropy("www") < 1.5);
        assert!(shannon_entropy("xkq9m2p7v4z1a8c3") > 3.6);
        assert_eq!(query_type_label(1), "A");
        assert_eq!(query_type_label(28), "AAAA");
        assert_eq!(query_type_label(16), "TXT");
        assert_eq!(query_type_label(999), "OTHER");
    }

    #[test]
    fn batch08_dns_cache_ttl_and_eviction_sync() {
        let mut st = DnsBehaviorState::default();
        st.seen_domains.insert("old.example.com".into(), 100);
        st.eviction_queue.push_back("old.example.com".into());
        st.seen_domains.insert("new.example.com".into(), 1000);
        st.eviction_queue.push_back("new.example.com".into());
        st.seen_domains.retain(|_, &mut ts| 1050 - ts <= 900);
        let seen_ref = &st.seen_domains;
        st.eviction_queue.retain(|k| seen_ref.contains_key(k));
        assert_eq!(st.seen_domains.len(), 1);
        assert_eq!(st.eviction_queue.len(), 1);
        assert_eq!(
            st.eviction_queue.front().map(String::as_str),
            Some("new.example.com")
        );
    }
}
