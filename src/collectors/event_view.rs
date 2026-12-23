//! Turns a collector result into the individual events the server stores.
//!
//! The 180 s window summary keeps counts and peaks but no event times. This view carries each
//! event under `events`, the array the server expands into one row per event, with
//! `event_time` set to when the activity happened. Inventories are left out.

use crate::collectors::CollectorId;
use crate::protocol::payload::CollectorResult;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Map, Value};
use std::net::SocketAddr;

/// Keeps one wire event small enough for the server's per-event limits.
const MAX_EVENTS_PER_RESULT: usize = 200;

/// Bulky arrays: either the source of `events`, or inventory that is not an event.
const BULK_KEYS: &[&str] = &[
    "events",
    "recent_events",
    "flow_events",
    "connections_sample",
    "recent_queries",
    "extension_events",
    "visit_events",
    "printer_inventory",
    "changes",
    "persistence_entries",
    "integrity_events",
    "alerts",
    "sample_threats",
    "processes",
    "lifecycle_details",
    "named_pipes_sample",
    "drivers_sample",
    "present_devices",
];

const TIME_KEYS: &[&str] = &["event_time", "timestamp", "first_seen_at", "observed_at"];

fn objects(metrics: &Value, key: &str) -> Vec<Map<String, Value>> {
    metrics
        .get(key)
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_object).cloned().collect())
        .unwrap_or_default()
}

fn rename(item: &mut Map<String, Value>, from: &str, to: &str) {
    if let Some(value) = item.remove(from) {
        item.entry(to).or_insert(value);
    }
}

fn is_first_occurrence(item: &Map<String, Value>) -> bool {
    item.get("occurrence_count")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        <= 1
}

/// Splits "ip:port" into the fields the server indexes. Returns false for loopback traffic.
fn add_socket_fields(item: &mut Map<String, Value>) -> bool {
    let parse = |item: &Map<String, Value>, key: &str| -> Option<SocketAddr> {
        item.get(key)
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
    };
    if let Some(local) = parse(item, "local_addr") {
        item.insert("local_ip".into(), json!(local.ip().to_string()));
    }
    if let Some(remote) = parse(item, "remote_addr") {
        item.insert("remote_ip".into(), json!(remote.ip().to_string()));
        item.insert("dest_port".into(), json!(remote.port()));
        return !remote.ip().is_loopback();
    }
    true
}

fn raw_events(id: CollectorId, metrics: &Value) -> Vec<Map<String, Value>> {
    let mut events = match id {
        CollectorId::ProcessWatcher => {
            // Snapshot rows are inventory; only ETW rows are process starts.
            let mut items = objects(metrics, "processes");
            items
                .retain(|p| p.get("source").and_then(Value::as_str) == Some("etw-kernel-realtime"));
            if let Some(details) = metrics.get("lifecycle_details") {
                for mut stop in objects(details, "stops") {
                    stop.insert("action".into(), json!("process_stop"));
                    items.push(stop);
                }
            }
            items
        }
        CollectorId::Logon => objects(metrics, "recent_events"),
        CollectorId::Network => objects(metrics, "flow_events"),
        CollectorId::DnsMonitor => objects(metrics, "recent_queries"),
        CollectorId::Http => {
            let mut items = objects(metrics, "extension_events");
            items.extend(objects(metrics, "visit_events"));
            items
        }
        CollectorId::PersistenceMonitor => objects(metrics, "changes"),
        CollectorId::IoaAlerts => objects(metrics, "alerts"),
        CollectorId::MemoryScanner => objects(metrics, "sample_threats"),
        CollectorId::FileIntegrityMonitor => {
            let mut items = objects(metrics, "integrity_events");
            items.retain(|e| e.get("op").and_then(Value::as_str) != Some("AUDIT"));
            items
        }
        CollectorId::DecoyMonitor => {
            let triggered = metrics.get("threat_triggered").and_then(Value::as_bool) == Some(true);
            metrics
                .as_object()
                .filter(|_| triggered)
                .cloned()
                .into_iter()
                .collect()
        }
        // The summary counts ordinary pipes; as events they would be noise.
        CollectorId::NamedPipeMonitor => {
            let mut items = objects(metrics, "events");
            items.retain(|e| e.get("suspicious").and_then(Value::as_bool) == Some(true));
            items
        }
        CollectorId::SensorHealth | CollectorId::WindowSummary => Vec::new(),
        _ => objects(metrics, "events"),
    };
    match id {
        // An unresolved incident is reported again on every scan; send it once.
        CollectorId::MemoryScanner | CollectorId::DecoyMonitor => {
            events.retain(is_first_occurrence)
        }
        CollectorId::Network => events.retain_mut(add_socket_fields),
        // The server reads a bare "name" as the process name.
        CollectorId::DnsMonitor => {
            for event in &mut events {
                rename(event, "name", "query_name");
                rename(event, "type", "query_type");
                rename(event, "results", "query_results");
                event.insert("event_action".into(), json!("dns_query"));
            }
        }
        CollectorId::IoaAlerts => {
            for event in &mut events {
                rename(event, "offending_pid", "pid");
                event.insert("event_action".into(), json!("ioa_alert"));
            }
        }
        CollectorId::LsassMonitor => {
            for event in &mut events {
                rename(event, "source_process", "process_name");
                rename(event, "actor_user", "user_name");
                event.insert("event_action".into(), json!("lsass_access"));
            }
        }
        CollectorId::ProcessWatcher => {
            for event in &mut events {
                rename(event, "name", "process_name");
                // ETW gives the full device path; the server filters on the file name.
                let file_name = event
                    .get("process_name")
                    .and_then(Value::as_str)
                    .and_then(|path| path.rsplit('\\').next())
                    .map(str::to_string);
                if let Some(file_name) = file_name {
                    event.insert("process_name".into(), json!(file_name));
                }
                if let Some(path) = event.get("image_path").cloned() {
                    event.insert("file_path".into(), path);
                }
            }
        }
        _ => {}
    }
    events
}

/// Gives an event its identity, time and action in the fields the server reads.
fn normalize(mut event: Map<String, Value>, collected_at: &str) -> Value {
    let time = TIME_KEYS
        .iter()
        .filter_map(|key| event.get(*key).and_then(Value::as_str))
        .find_map(|raw| DateTime::parse_from_rfc3339(raw).ok())
        .map(|t| {
            t.with_timezone(&Utc)
                .to_rfc3339_opts(SecondsFormat::Millis, true)
        })
        .unwrap_or_else(|| collected_at.to_string());
    event.insert("event_time".into(), json!(time));
    event.insert("collected_at".into(), json!(collected_at));

    let has_id = event
        .get("event_id")
        .and_then(Value::as_str)
        .is_some_and(|raw| uuid::Uuid::parse_str(raw).is_ok());
    if !has_id {
        let id = event
            .get("alert_id")
            .and_then(Value::as_str)
            .and_then(|raw| uuid::Uuid::parse_str(raw).ok())
            .unwrap_or_else(uuid::Uuid::new_v4);
        event.insert("event_id".into(), json!(id.to_string()));
    }
    if !event.contains_key("event_action") {
        let action = ["action", "op", "outcome", "trigger_reason"]
            .iter()
            .find_map(|key| event.get(*key).and_then(Value::as_str))
            .map(str::to_ascii_lowercase);
        if let Some(action) = action {
            event.insert("event_action".into(), json!(action));
        }
    }
    Value::Object(event)
}

/// Results to send now, or nothing when the collector saw no new event.
pub fn event_results(id: CollectorId, result: &CollectorResult) -> Vec<CollectorResult> {
    if result.status == "unsupported" {
        return Vec::new();
    }
    // The window summary keeps only averages; the timing pairs travel in the result itself.
    if id == CollectorId::KeystrokeCollector {
        let typed = result.metrics["total_keys_sampled"].as_u64() > Some(0);
        return typed.then(|| result.clone()).into_iter().collect();
    }
    let events: Vec<Value> = raw_events(id, &result.metrics)
        .into_iter()
        .map(|event| normalize(event, &result.collected_at))
        .collect();
    events
        .chunks(MAX_EVENTS_PER_RESULT)
        .enumerate()
        .map(|(index, chunk)| {
            let mut metrics = Map::new();
            // Counters go out once, so a split result is not counted twice.
            if index == 0 {
                if let Some(all) = result.metrics.as_object() {
                    metrics = all.clone();
                    metrics
                        .retain(|key, _| !BULK_KEYS.contains(&key.as_str()) && key != "event_id");
                }
            }
            metrics.insert("events".into(), Value::Array(chunk.to_vec()));
            let mut out = result.clone();
            out.metrics = Value::Object(metrics);
            out
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::payload::QualityFlags;

    const COLLECTED: &str = "2026-12-03T10:00:30.000Z";

    fn view(id: CollectorId, metrics: Value) -> Vec<CollectorResult> {
        event_results(
            id,
            &CollectorResult::success(id.as_str(), COLLECTED, metrics, QualityFlags::default()),
        )
    }

    #[test]
    fn events_keep_the_time_of_the_activity_not_of_the_collection() {
        let out = view(
            CollectorId::Logon,
            json!({"failed_logons": 1, "recent_events": [
                {"event_time": "2026-12-03T15:30:05+05:30", "action": "logon_failure", "user_name": "alice"},
                {"action": "logoff"}
            ]}),
        );
        let events = out[0].metrics["events"].as_array().unwrap();
        assert_eq!(events[0]["event_time"], "2026-12-03T10:00:05.000Z");
        assert_eq!(events[0]["event_action"], "logon_failure");
        assert!(uuid::Uuid::parse_str(events[0]["event_id"].as_str().unwrap()).is_ok());
        assert_eq!(events[1]["event_time"], COLLECTED);
        assert_eq!(out[0].metrics["failed_logons"], 1);
        assert!(out[0].metrics.get("recent_events").is_none());
    }

    #[test]
    fn inventories_and_repeated_incidents_are_not_events() {
        assert!(view(
            CollectorId::Network,
            json!({"connections_sample": [{"pid": 4}]})
        )
        .is_empty());
        assert!(view(
            CollectorId::PersistenceMonitor,
            json!({"persistence_entries": [{"name": "x"}]})
        )
        .is_empty());
        assert!(view(
            CollectorId::FileIntegrityMonitor,
            json!({"integrity_events": [{"op": "AUDIT"}]})
        )
        .is_empty());
        assert!(view(
            CollectorId::ProcessWatcher,
            json!({"processes": [{"source": "snapshot-baseline"}]})
        )
        .is_empty());
        for (count, sent) in [(1, 1), (2, 0)] {
            let memory = json!({"sample_threats": [{"occurrence_count": count}]});
            assert_eq!(view(CollectorId::MemoryScanner, memory).len(), sent);
            let decoy = json!({"threat_triggered": true, "occurrence_count": count});
            assert_eq!(view(CollectorId::DecoyMonitor, decoy).len(), sent);
        }
    }

    #[test]
    fn network_and_dns_events_use_the_fields_the_server_indexes() {
        let out = view(
            CollectorId::Network,
            json!({"flow_events": [
                {"action": "connection_opened", "local_addr": "10.0.0.5:50000", "remote_addr": "203.0.113.9:443"},
                {"action": "connection_opened", "local_addr": "127.0.0.1:1", "remote_addr": "127.0.0.1:2"}
            ]}),
        );
        let events = out[0].metrics["events"].as_array().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["remote_ip"], "203.0.113.9");
        assert_eq!(events[0]["dest_port"], 443);

        let dns = view(
            CollectorId::DnsMonitor,
            json!({"recent_queries": [{"name": "example.com"}]}),
        );
        assert_eq!(dns[0].metrics["events"][0]["query_name"], "example.com");
        assert!(dns[0].metrics["events"][0].get("name").is_none());

        let ioa = view(
            CollectorId::IoaAlerts,
            json!({"alerts": [{"offending_pid": 77}]}),
        );
        assert_eq!(ioa[0].metrics["events"][0]["pid"], 77);
        assert_eq!(ioa[0].metrics["events"][0]["event_action"], "ioa_alert");
    }

    #[test]
    fn typing_is_sent_with_its_timing_pairs_and_silence_is_not() {
        let typed = json!({"total_keys_sampled": 2, "keystroke_timings": [[90.0, 120.0]]});
        let out = view(CollectorId::KeystrokeCollector, typed.clone());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].metrics, typed);
        let silent = json!({"total_keys_sampled": 0, "keystroke_timings": []});
        assert!(view(CollectorId::KeystrokeCollector, silent).is_empty());
        assert!(view(CollectorId::KeystrokeCollector, json!({})).is_empty());
    }

    #[test]
    fn large_results_are_split_without_repeating_counters() {
        let queries: Vec<Value> = (0..450).map(|i| json!({"name": format!("h{i}")})).collect();
        let out = view(
            CollectorId::DnsMonitor,
            json!({"total_queries_captured": 450, "recent_queries": queries}),
        );
        let sizes: Vec<usize> = out
            .iter()
            .map(|r| r.metrics["events"].as_array().unwrap().len())
            .collect();
        assert_eq!(sizes, [200, 200, 50]);
        assert!(out[1].metrics.get("total_queries_captured").is_none());
    }
}
