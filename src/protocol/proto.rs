use crate::engine::policy_matrix::{
    OfflineFallback, PolicyDecisionKind, PolicyMatrix, PolicyMatrixRule,
};
use crate::engine::rules::RuleSeverity;
use crate::protocol::heartbeat::{HostMetrics, PiggybackedHeartbeat, TaskResultPayload};
use crate::protocol::payload::{
    BatchPriority, CollectorError, QualityFlags, TelemetryBatch, TelemetryEvent,
};
use chrono::{DateTime, Utc};
use prost::Message;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

pub mod insiedr_v1 {
    include!(concat!(env!("OUT_DIR"), "/insiedr.v1.rs"));
}

pub use insiedr_v1::*;

pub fn rfc3339_to_unix_ns(ts: &str) -> i64 {
    DateTime::parse_from_rfc3339(ts)
        .ok()
        .and_then(|dt| dt.with_timezone(&Utc).timestamp_nanos_opt())
        .unwrap_or_else(|| Utc::now().timestamp_nanos_opt().unwrap_or(0))
}

pub fn unix_ns_to_rfc3339(ns: i64) -> String {
    if ns == 0 {
        return Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    }
    DateTime::from_timestamp_nanos(ns).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn priority_to_str(p: BatchPriority) -> &'static str {
    p.as_str()
}

fn str_to_priority(raw: &str) -> BatchPriority {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => BatchPriority::Critical,
        "background" => BatchPriority::Background,
        _ => BatchPriority::Normal,
    }
}

fn get_str(map: &Map<String, Value>, keys: &[&str]) -> String {
    for k in keys {
        if let Some(s) = map.get(*k).and_then(|v| v.as_str()) {
            return s.to_string();
        }
    }
    String::new()
}

fn get_u64(map: &Map<String, Value>, keys: &[&str]) -> u64 {
    for k in keys {
        if let Some(v) = map.get(*k) {
            if let Some(u) = v.as_u64() {
                return u;
            }
            if let Some(i) = v.as_i64() {
                if i >= 0 {
                    return i as u64;
                }
            }
            if let Some(f) = v.as_f64() {
                if f >= 0.0 {
                    return f as u64;
                }
            }
        }
    }
    0
}

fn get_u32(map: &Map<String, Value>, keys: &[&str]) -> u32 {
    get_u64(map, keys).min(u32::MAX as u64) as u32
}

fn get_i64(map: &Map<String, Value>, keys: &[&str]) -> i64 {
    for k in keys {
        if let Some(v) = map.get(*k) {
            if let Some(i) = v.as_i64() {
                return i;
            }
            if let Some(u) = v.as_u64() {
                return u.min(i64::MAX as u64) as i64;
            }
        }
    }
    0
}

fn get_f64(map: &Map<String, Value>, keys: &[&str]) -> f64 {
    for k in keys {
        if let Some(v) = map.get(*k).and_then(|v| v.as_f64()) {
            return v;
        }
    }
    0.0
}

fn get_bool(map: &Map<String, Value>, keys: &[&str]) -> bool {
    for k in keys {
        if let Some(b) = map.get(*k).and_then(|v| v.as_bool()) {
            return b;
        }
    }
    false
}

const NETWORK_COUNTERS: &[&str] = &[
    "connections_opened",
    "connections_closed",
    "rx_bytes_delta",
    "tx_bytes_delta",
    "ending_active_connections",
    "listening_sockets_count",
];
const DNS_COUNTERS: &[&str] = &["tunneling_detected", "total_queries_captured"];
const REGISTRY_COUNTERS: &[&str] = &[
    "entries_added",
    "entries_removed",
    "entries_modified",
    "modifications_detected",
];

/// `counters` are decoded as 0 when they are missing. A record that lists only events has none
/// of them, so each missing one is sent as null.
fn residual_json_bytes(
    map: &Map<String, Value>,
    consumed_keys: &[&str],
    counters: &[&str],
) -> Vec<u8> {
    let mut residual = Map::new();
    for key in counters.iter().filter(|key| !map.contains_key(**key)) {
        residual.insert(key.to_string(), Value::Null);
    }
    for (k, v) in map {
        // Always retain explicit JSON nulls so proto3 default values (0 / 0.0 / false)
        // never overwrite unavailable or baseline-null telemetry metrics on decode.
        if !consumed_keys.contains(&k.as_str()) || v.is_null() {
            residual.insert(k.clone(), v.clone());
        }
    }
    if residual.is_empty() {
        Vec::new()
    } else {
        serde_json::to_vec(&Value::Object(residual)).unwrap_or_default()
    }
}

fn merge_extra_json(obj: &mut Map<String, Value>, extra_json: &[u8]) {
    if extra_json.is_empty() {
        return;
    }
    if let Ok(Value::Object(extra)) = serde_json::from_slice::<Value>(extra_json) {
        for (k, v) in extra {
            obj.insert(k, v);
        }
    }
}

pub fn severity_to_proto(sev: RuleSeverity) -> AlertSeverity {
    match sev {
        RuleSeverity::Info => AlertSeverity::Info,
        RuleSeverity::Low => AlertSeverity::Low,
        RuleSeverity::Medium => AlertSeverity::Medium,
        RuleSeverity::High => AlertSeverity::High,
        RuleSeverity::Critical => AlertSeverity::Critical,
    }
}

pub fn severity_from_proto(sev: i32) -> RuleSeverity {
    match AlertSeverity::try_from(sev) {
        Ok(AlertSeverity::Info) => RuleSeverity::Info,
        Ok(AlertSeverity::Low) => RuleSeverity::Low,
        Ok(AlertSeverity::Medium) => RuleSeverity::Medium,
        Ok(AlertSeverity::High) => RuleSeverity::High,
        Ok(AlertSeverity::Critical) => RuleSeverity::Critical,
        _ => RuleSeverity::Medium,
    }
}

pub fn alert_to_proto(
    alert: &crate::engine::evaluator::SecurityAlert,
    host_id: &str,
    context_json: String,
) -> AlertPayload {
    AlertPayload {
        alert_id: alert.alert_id.clone(),
        host_id: host_id.to_string(),
        timestamp_ns: alert.timestamp.timestamp_nanos_opt().unwrap_or(0),
        severity: severity_to_proto(alert.severity) as i32,
        mitre_technique: alert.mitre_technique.clone(),
        rule_id: alert.rule_id.clone(),
        rule_name: alert.rule_name.clone(),
        offending_pid: alert.offending_pid,
        process_name: alert.process_name.clone(),
        evidence: alert.evidence.clone(),
        action_taken: alert.action_taken.clone(),
        containment_success: alert.containment_success,
        context_json,
    }
}

pub fn alert_from_proto(proto: &AlertPayload) -> crate::engine::evaluator::SecurityAlert {
    crate::engine::evaluator::SecurityAlert {
        alert_id: proto.alert_id.clone(),
        timestamp: DateTime::from_timestamp_nanos(proto.timestamp_ns),
        rule_id: proto.rule_id.clone(),
        rule_name: proto.rule_name.clone(),
        mitre_technique: proto.mitre_technique.clone(),
        severity: severity_from_proto(proto.severity),
        offending_pid: proto.offending_pid,
        process_name: proto.process_name.clone(),
        evidence: proto.evidence.clone(),
        action_taken: proto.action_taken.clone(),
        containment_success: proto.containment_success,
    }
}

fn json_to_event_payload(
    event_type: &str,
    payload: &Value,
    host_id: &str,
    ts_ns: i64,
    event_id: &str,
) -> telemetry_event_proto::Payload {
    let norm = event_type.trim().to_ascii_lowercase();
    if let Some(map) = payload.as_object() {
        match norm.as_str() {
            "process-watcher" | "process" => {
                // If process-watcher sent a processes array and no top-level pid, promote first element
                // while preserving full array in extra_json so both typed fields & collector array round-trip.
                let first_proc = map
                    .get("processes")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_object());
                let src = first_proc.unwrap_or(map);
                let consumed: &[&str] = if first_proc.is_some() {
                    &["process_count"]
                } else {
                    &[
                        "pid",
                        "parent_pid",
                        "ppid",
                        "process_guid",
                        "name",
                        "process_name",
                        "image_path",
                        "command_line",
                        "cmd",
                        "cmd_redacted",
                        "user_sid",
                        "user_name",
                        "session_id",
                        "session_type",
                        "signature_status",
                        "source",
                        "action",
                        "exit_code",
                        "process_count",
                    ]
                };
                return telemetry_event_proto::Payload::Process(ProcessEvent {
                    pid: get_u32(src, &["pid"]),
                    parent_pid: get_u32(src, &["parent_pid", "ppid"]),
                    process_guid: get_str(src, &["process_guid"]),
                    name: get_str(src, &["name", "process_name"]),
                    image_path: get_str(src, &["image_path"]),
                    command_line: get_str(src, &["command_line", "cmd"]),
                    cmd_redacted: get_bool(src, &["cmd_redacted"]),
                    user_sid: get_str(src, &["user_sid"]),
                    user_name: get_str(src, &["user_name"]),
                    session_id: get_u32(src, &["session_id"]),
                    session_type: get_str(src, &["session_type"]),
                    signature_status: get_str(src, &["signature_status"]),
                    source: get_str(src, &["source"]),
                    action: get_str(src, &["action"]),
                    exit_code: get_u32(src, &["exit_code"]),
                    process_count: get_i64(map, &["process_count"]),
                    extra_json: residual_json_bytes(map, consumed, &[]),
                });
            }
            "network" | "network-monitor" => {
                let first_flow = map
                    .get("flow_events")
                    .or_else(|| map.get("connections_sample"))
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_object());
                let src = first_flow.unwrap_or(map);
                let consumed: &[&str] = if first_flow.is_some() {
                    NETWORK_COUNTERS
                } else {
                    &[
                        "action",
                        "family",
                        "local_addr",
                        "remote_addr",
                        "pid",
                        "process_name",
                        "process_guid",
                        "user_name",
                        "session_id",
                        "connections_opened",
                        "connections_closed",
                        "rx_bytes_delta",
                        "tx_bytes_delta",
                        "ending_active_connections",
                        "listening_sockets_count",
                    ]
                };
                return telemetry_event_proto::Payload::Network(NetworkEvent {
                    action: get_str(src, &["action"]),
                    family: get_str(src, &["family"]),
                    local_addr: get_str(src, &["local_addr"]),
                    remote_addr: get_str(src, &["remote_addr"]),
                    pid: get_u32(src, &["pid"]),
                    process_name: get_str(src, &["process_name"]),
                    process_guid: get_str(src, &["process_guid"]),
                    user_name: get_str(src, &["user_name"]),
                    session_id: get_u32(src, &["session_id"]),
                    connections_opened: get_u64(map, &["connections_opened"]),
                    connections_closed: get_u64(map, &["connections_closed"]),
                    rx_bytes_delta: get_u64(map, &["rx_bytes_delta"]),
                    tx_bytes_delta: get_u64(map, &["tx_bytes_delta"]),
                    ending_active_connections: get_u32(map, &["ending_active_connections"]),
                    listening_sockets_count: get_u32(map, &["listening_sockets_count"]),
                    extra_json: residual_json_bytes(map, consumed, NETWORK_COUNTERS),
                });
            }
            "dns-monitor" | "dns" => {
                let first_q = map
                    .get("recent_queries")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_object());
                let src = first_q.unwrap_or(map);
                let consumed: &[&str] = if first_q.is_some() {
                    DNS_COUNTERS
                } else {
                    &[
                        "query_name",
                        "name",
                        "query_type",
                        "type",
                        "query_results",
                        "results",
                        "status",
                        "failed",
                        "pid",
                        "process_name",
                        "process_guid",
                        "user_name",
                        "session_id",
                        "suspicious",
                        "tunneling_detected",
                        "total_queries_captured",
                    ]
                };
                return telemetry_event_proto::Payload::Dns(DnsEvent {
                    query_name: get_str(src, &["query_name", "name"]),
                    query_type: get_u32(src, &["query_type", "type"]),
                    query_results: get_str(src, &["query_results", "results"]),
                    status: get_u32(src, &["status"]),
                    failed: get_bool(src, &["failed"]),
                    pid: get_u32(src, &["pid"]),
                    process_name: get_str(src, &["process_name"]),
                    process_guid: get_str(src, &["process_guid"]),
                    user_name: get_str(src, &["user_name"]),
                    session_id: get_u32(src, &["session_id"]),
                    suspicious: get_bool(src, &["suspicious"]),
                    tunneling_detected: get_bool(map, &["tunneling_detected"]),
                    total_queries_captured: get_u64(map, &["total_queries_captured"]),
                    extra_json: residual_json_bytes(map, consumed, DNS_COUNTERS),
                });
            }
            "file-integrity-monitor" | "file" | "usn-monitor" | "data-movement" => {
                let first_ev = map
                    .get("integrity_events")
                    .or_else(|| map.get("events"))
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_object());
                let src = first_ev.unwrap_or(map);
                let consumed: &[&str] = if first_ev.is_some() {
                    &[]
                } else {
                    &[
                        "op",
                        "path",
                        "new_path",
                        "sha256",
                        "old_sha256",
                        "target_type",
                        "pid",
                        "process_name",
                        "bytes_delta",
                        "total_bytes",
                        "channel",
                        "sensitivity_tag",
                    ]
                };
                return telemetry_event_proto::Payload::File(FileEvent {
                    op: get_str(src, &["op"]),
                    path: get_str(src, &["path"]),
                    new_path: get_str(src, &["new_path"]),
                    sha256: get_str(src, &["sha256"]),
                    old_sha256: get_str(src, &["old_sha256"]),
                    target_type: get_str(src, &["target_type"]),
                    pid: get_u32(src, &["pid"]),
                    process_name: get_str(src, &["process_name"]),
                    bytes_delta: get_u64(src, &["bytes_delta"]),
                    total_bytes: get_u64(src, &["total_bytes"]),
                    channel: get_str(src, &["channel"]),
                    sensitivity_tag: get_str(src, &["sensitivity_tag"]),
                    extra_json: residual_json_bytes(map, consumed, &[]),
                });
            }
            "persistence-monitor" | "registry" => {
                let first_chg = map
                    .get("changes")
                    .or_else(|| map.get("persistence_entries"))
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_object());
                let src = first_chg.unwrap_or(map);
                let consumed: &[&str] = if first_chg.is_some() {
                    REGISTRY_COUNTERS
                } else {
                    &[
                        "action",
                        "kind",
                        "key_path",
                        "path",
                        "target",
                        "value_name",
                        "name",
                        "value_data",
                        "value",
                        "command",
                        "old_value_data",
                        "old_value",
                        "entries_added",
                        "entries_removed",
                        "entries_modified",
                        "modifications_detected",
                    ]
                };
                return telemetry_event_proto::Payload::Registry(RegistryEvent {
                    action: get_str(src, &["action"]),
                    kind: get_str(src, &["kind"]),
                    key_path: get_str(src, &["key_path", "path", "target"]),
                    value_name: get_str(src, &["value_name", "name"]),
                    value_data: get_str(src, &["value_data", "value", "command"]),
                    old_value_data: get_str(src, &["old_value_data", "old_value"]),
                    entries_added: get_u32(map, &["entries_added"]),
                    entries_removed: get_u32(map, &["entries_removed"]),
                    entries_modified: get_u32(map, &["entries_modified"]),
                    modifications_detected: get_bool(map, &["modifications_detected"]),
                    extra_json: residual_json_bytes(map, consumed, REGISTRY_COUNTERS),
                });
            }
            "keystroke-biometrics" | "keystroke-collector" | "keystroke" => {
                let mut timings = Vec::new();
                if let Some(arr) = map.get("keystroke_timings").and_then(|v| v.as_array()) {
                    for pair in arr {
                        if let Some(p) = pair.as_array() {
                            if p.len() == 2 {
                                if let (Some(d), Some(f)) = (p[0].as_f64(), p[1].as_f64()) {
                                    timings.push(KeystrokePair {
                                        dwell_ms: d,
                                        flight_ms: f,
                                    });
                                }
                            }
                        }
                    }
                }
                let consumed: &[&str] = &[
                    "session_id",
                    "username",
                    "keystroke_timings",
                    "backspace_count",
                    "total_keys_sampled",
                    "mean_dwell_time_ms",
                    "std_dwell_time_ms",
                    "mean_flight_time_ms",
                    "std_flight_time_ms",
                    "typing_speed_cpm",
                    "backspace_ratio",
                ];
                return telemetry_event_proto::Payload::Keystroke(KeystrokeDynamics {
                    session_id: get_u32(map, &["session_id"]),
                    username: get_str(map, &["username"]),
                    timings,
                    backspace_count: get_u32(map, &["backspace_count"]),
                    total_keys_sampled: get_u32(map, &["total_keys_sampled"]),
                    mean_dwell_time_ms: get_f64(map, &["mean_dwell_time_ms"]),
                    std_dwell_time_ms: get_f64(map, &["std_dwell_time_ms"]),
                    mean_flight_time_ms: get_f64(map, &["mean_flight_time_ms"]),
                    std_flight_time_ms: get_f64(map, &["std_flight_time_ms"]),
                    typing_speed_cpm: get_f64(map, &["typing_speed_cpm"]),
                    backspace_ratio: get_f64(map, &["backspace_ratio"]),
                    extra_json: residual_json_bytes(map, consumed, &[]),
                });
            }
            "ioa-alerts" | "alert" => {
                let first_alert = map
                    .get("alerts")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_object());
                let src = first_alert.unwrap_or(map);
                let sev_str = get_str(src, &["severity"]).to_ascii_lowercase();
                let sev = match sev_str.as_str() {
                    "info" => AlertSeverity::Info,
                    "low" => AlertSeverity::Low,
                    "medium" => AlertSeverity::Medium,
                    "high" => AlertSeverity::High,
                    "critical" => AlertSeverity::Critical,
                    _ => AlertSeverity::High,
                };
                let context_json = serde_json::to_string(payload).unwrap_or_default();
                return telemetry_event_proto::Payload::Alert(AlertPayload {
                    alert_id: {
                        let a = get_str(src, &["alert_id"]);
                        if a.is_empty() {
                            event_id.to_string()
                        } else {
                            a
                        }
                    },
                    host_id: host_id.to_string(),
                    timestamp_ns: ts_ns,
                    severity: sev as i32,
                    mitre_technique: get_str(src, &["mitre_technique"]),
                    rule_id: get_str(src, &["rule_id"]),
                    rule_name: get_str(src, &["rule_name"]),
                    offending_pid: get_u32(src, &["offending_pid", "pid"]),
                    process_name: get_str(src, &["process_name"]),
                    evidence: get_str(src, &["evidence"]),
                    action_taken: get_str(src, &["action_taken"]),
                    containment_success: get_bool(src, &["containment_success"]),
                    context_json,
                });
            }
            _ => {}
        }
    }

    telemetry_event_proto::Payload::Generic(GenericCollectorPayload {
        json_bytes: serde_json::to_vec(payload).unwrap_or_default(),
    })
}

fn event_payload_to_json(payload: Option<&telemetry_event_proto::Payload>) -> Value {
    match payload {
        Some(telemetry_event_proto::Payload::Process(p)) => {
            let mut obj = Map::new();
            merge_extra_json(&mut obj, &p.extra_json);
            if !obj.contains_key("processes") {
                // Beside `events` the per-item fields are not sent, so a zero there is only the proto3 default.
                let single = !obj.contains_key("events");
                if p.pid != 0 || single {
                    obj.entry("pid".to_string())
                        .or_insert_with(|| Value::from(p.pid));
                }
                if p.parent_pid != 0 || single {
                    obj.entry("parent_pid".to_string())
                        .or_insert_with(|| Value::from(p.parent_pid));
                }
                if !p.process_guid.is_empty() {
                    obj.entry("process_guid".to_string())
                        .or_insert_with(|| Value::String(p.process_guid.clone()));
                }
                if !p.name.is_empty() {
                    obj.entry("name".to_string())
                        .or_insert_with(|| Value::String(p.name.clone()));
                }
                if !p.image_path.is_empty() {
                    obj.entry("image_path".to_string())
                        .or_insert_with(|| Value::String(p.image_path.clone()));
                }
                if !p.command_line.is_empty() {
                    obj.entry("command_line".to_string())
                        .or_insert_with(|| Value::String(p.command_line.clone()));
                }
                if p.cmd_redacted {
                    obj.entry("cmd_redacted".to_string())
                        .or_insert(Value::Bool(true));
                }
                if !p.user_sid.is_empty() {
                    obj.entry("user_sid".to_string())
                        .or_insert_with(|| Value::String(p.user_sid.clone()));
                }
                if !p.user_name.is_empty() {
                    obj.entry("user_name".to_string())
                        .or_insert_with(|| Value::String(p.user_name.clone()));
                }
                if p.session_id != 0 {
                    obj.entry("session_id".to_string())
                        .or_insert_with(|| Value::from(p.session_id));
                }
                if !p.session_type.is_empty() {
                    obj.entry("session_type".to_string())
                        .or_insert_with(|| Value::String(p.session_type.clone()));
                }
                if !p.signature_status.is_empty() {
                    obj.entry("signature_status".to_string())
                        .or_insert_with(|| Value::String(p.signature_status.clone()));
                }
                if !p.source.is_empty() {
                    obj.entry("source".to_string())
                        .or_insert_with(|| Value::String(p.source.clone()));
                }
                if !p.action.is_empty() {
                    obj.entry("action".to_string())
                        .or_insert_with(|| Value::String(p.action.clone()));
                }
                if p.exit_code != 0 {
                    obj.entry("exit_code".to_string())
                        .or_insert_with(|| Value::from(p.exit_code));
                }
            }
            if p.process_count != 0 {
                obj.entry("process_count".to_string())
                    .or_insert_with(|| Value::from(p.process_count));
            }
            Value::Object(obj)
        }
        Some(telemetry_event_proto::Payload::Network(n)) => {
            let mut obj = Map::new();
            merge_extra_json(&mut obj, &n.extra_json);
            if !obj.contains_key("flow_events") && !obj.contains_key("connections_sample") {
                if !n.action.is_empty() {
                    obj.entry("action".to_string())
                        .or_insert_with(|| Value::String(n.action.clone()));
                }
                if !n.family.is_empty() {
                    obj.entry("family".to_string())
                        .or_insert_with(|| Value::String(n.family.clone()));
                }
                if !n.local_addr.is_empty() {
                    obj.entry("local_addr".to_string())
                        .or_insert_with(|| Value::String(n.local_addr.clone()));
                }
                if !n.remote_addr.is_empty() {
                    obj.entry("remote_addr".to_string())
                        .or_insert_with(|| Value::String(n.remote_addr.clone()));
                }
                if n.pid != 0 {
                    obj.entry("pid".to_string())
                        .or_insert_with(|| Value::from(n.pid));
                }
                if !n.process_name.is_empty() {
                    obj.entry("process_name".to_string())
                        .or_insert_with(|| Value::String(n.process_name.clone()));
                }
                if !n.process_guid.is_empty() {
                    obj.entry("process_guid".to_string())
                        .or_insert_with(|| Value::String(n.process_guid.clone()));
                }
                if !n.user_name.is_empty() {
                    obj.entry("user_name".to_string())
                        .or_insert_with(|| Value::String(n.user_name.clone()));
                }
                if n.session_id != 0 {
                    obj.entry("session_id".to_string())
                        .or_insert_with(|| Value::from(n.session_id));
                }
            }
            obj.entry("connections_opened".to_string())
                .or_insert_with(|| Value::from(n.connections_opened));
            obj.entry("connections_closed".to_string())
                .or_insert_with(|| Value::from(n.connections_closed));
            obj.entry("rx_bytes_delta".to_string())
                .or_insert_with(|| Value::from(n.rx_bytes_delta));
            obj.entry("tx_bytes_delta".to_string())
                .or_insert_with(|| Value::from(n.tx_bytes_delta));
            obj.entry("ending_active_connections".to_string())
                .or_insert_with(|| Value::from(n.ending_active_connections));
            obj.entry("listening_sockets_count".to_string())
                .or_insert_with(|| Value::from(n.listening_sockets_count));
            Value::Object(obj)
        }
        Some(telemetry_event_proto::Payload::Dns(d)) => {
            let mut obj = Map::new();
            merge_extra_json(&mut obj, &d.extra_json);
            if !obj.contains_key("recent_queries") {
                let single = !obj.contains_key("events");
                if !d.query_name.is_empty() {
                    obj.entry("query_name".to_string())
                        .or_insert_with(|| Value::String(d.query_name.clone()));
                }
                if d.query_type != 0 || single {
                    obj.entry("query_type".to_string())
                        .or_insert_with(|| Value::from(d.query_type));
                }
                if !d.query_results.is_empty() {
                    obj.entry("query_results".to_string())
                        .or_insert_with(|| Value::String(d.query_results.clone()));
                }
                if d.status != 0 || single {
                    obj.entry("status".to_string())
                        .or_insert_with(|| Value::from(d.status));
                }
                if d.failed || single {
                    obj.entry("failed".to_string())
                        .or_insert_with(|| Value::Bool(d.failed));
                }
                if d.pid != 0 {
                    obj.entry("pid".to_string())
                        .or_insert_with(|| Value::from(d.pid));
                }
                if !d.process_name.is_empty() {
                    obj.entry("process_name".to_string())
                        .or_insert_with(|| Value::String(d.process_name.clone()));
                }
                if !d.process_guid.is_empty() {
                    obj.entry("process_guid".to_string())
                        .or_insert_with(|| Value::String(d.process_guid.clone()));
                }
                if !d.user_name.is_empty() {
                    obj.entry("user_name".to_string())
                        .or_insert_with(|| Value::String(d.user_name.clone()));
                }
                if d.session_id != 0 {
                    obj.entry("session_id".to_string())
                        .or_insert_with(|| Value::from(d.session_id));
                }
                if d.suspicious || single {
                    obj.entry("suspicious".to_string())
                        .or_insert_with(|| Value::Bool(d.suspicious));
                }
            }
            obj.entry("tunneling_detected".to_string())
                .or_insert_with(|| Value::Bool(d.tunneling_detected));
            obj.entry("total_queries_captured".to_string())
                .or_insert_with(|| Value::from(d.total_queries_captured));
            Value::Object(obj)
        }
        Some(telemetry_event_proto::Payload::File(f)) => {
            let mut obj = Map::new();
            merge_extra_json(&mut obj, &f.extra_json);
            if !obj.contains_key("integrity_events") && !obj.contains_key("events") {
                if !f.op.is_empty() {
                    obj.entry("op".to_string())
                        .or_insert_with(|| Value::String(f.op.clone()));
                }
                if !f.path.is_empty() {
                    obj.entry("path".to_string())
                        .or_insert_with(|| Value::String(f.path.clone()));
                }
                if !f.new_path.is_empty() {
                    obj.entry("new_path".to_string())
                        .or_insert_with(|| Value::String(f.new_path.clone()));
                }
                if !f.sha256.is_empty() {
                    obj.entry("sha256".to_string())
                        .or_insert_with(|| Value::String(f.sha256.clone()));
                }
                if !f.old_sha256.is_empty() {
                    obj.entry("old_sha256".to_string())
                        .or_insert_with(|| Value::String(f.old_sha256.clone()));
                }
                if !f.target_type.is_empty() {
                    obj.entry("target_type".to_string())
                        .or_insert_with(|| Value::String(f.target_type.clone()));
                }
                if f.pid != 0 {
                    obj.entry("pid".to_string())
                        .or_insert_with(|| Value::from(f.pid));
                }
                if !f.process_name.is_empty() {
                    obj.entry("process_name".to_string())
                        .or_insert_with(|| Value::String(f.process_name.clone()));
                }
                if f.bytes_delta != 0 {
                    obj.entry("bytes_delta".to_string())
                        .or_insert_with(|| Value::from(f.bytes_delta));
                }
                if f.total_bytes != 0 {
                    obj.entry("total_bytes".to_string())
                        .or_insert_with(|| Value::from(f.total_bytes));
                }
                if !f.channel.is_empty() {
                    obj.entry("channel".to_string())
                        .or_insert_with(|| Value::String(f.channel.clone()));
                }
                if !f.sensitivity_tag.is_empty() {
                    obj.entry("sensitivity_tag".to_string())
                        .or_insert_with(|| Value::String(f.sensitivity_tag.clone()));
                }
            }
            Value::Object(obj)
        }
        Some(telemetry_event_proto::Payload::Registry(r)) => {
            let mut obj = Map::new();
            merge_extra_json(&mut obj, &r.extra_json);
            if !obj.contains_key("changes") && !obj.contains_key("persistence_entries") {
                if !r.action.is_empty() {
                    obj.entry("action".to_string())
                        .or_insert_with(|| Value::String(r.action.clone()));
                }
                if !r.kind.is_empty() {
                    obj.entry("kind".to_string())
                        .or_insert_with(|| Value::String(r.kind.clone()));
                }
                if !r.key_path.is_empty() {
                    obj.entry("key_path".to_string())
                        .or_insert_with(|| Value::String(r.key_path.clone()));
                }
                if !r.value_name.is_empty() {
                    obj.entry("value_name".to_string())
                        .or_insert_with(|| Value::String(r.value_name.clone()));
                }
                if !r.value_data.is_empty() {
                    obj.entry("value_data".to_string())
                        .or_insert_with(|| Value::String(r.value_data.clone()));
                }
                if !r.old_value_data.is_empty() {
                    obj.entry("old_value_data".to_string())
                        .or_insert_with(|| Value::String(r.old_value_data.clone()));
                }
            }
            obj.entry("entries_added".to_string())
                .or_insert_with(|| Value::from(r.entries_added));
            obj.entry("entries_removed".to_string())
                .or_insert_with(|| Value::from(r.entries_removed));
            obj.entry("entries_modified".to_string())
                .or_insert_with(|| Value::from(r.entries_modified));
            obj.entry("modifications_detected".to_string())
                .or_insert_with(|| Value::Bool(r.modifications_detected));
            Value::Object(obj)
        }
        Some(telemetry_event_proto::Payload::Keystroke(k)) => {
            let mut obj = Map::new();
            merge_extra_json(&mut obj, &k.extra_json);
            if k.session_id != 0 {
                obj.entry("session_id")
                    .or_insert_with(|| Value::from(k.session_id));
            }
            if !k.username.is_empty() {
                obj.entry("username")
                    .or_insert_with(|| Value::String(k.username.clone()));
            }
            let timings: Vec<Value> = k
                .timings
                .iter()
                .map(|p| Value::Array(vec![Value::from(p.dwell_ms), Value::from(p.flight_ms)]))
                .collect();
            obj.entry("keystroke_timings")
                .or_insert_with(|| Value::Array(timings));
            obj.entry("backspace_count")
                .or_insert_with(|| Value::from(k.backspace_count));
            obj.entry("total_keys_sampled")
                .or_insert_with(|| Value::from(k.total_keys_sampled));
            obj.entry("mean_dwell_time_ms")
                .or_insert_with(|| Value::from(k.mean_dwell_time_ms));
            obj.entry("std_dwell_time_ms")
                .or_insert_with(|| Value::from(k.std_dwell_time_ms));
            obj.entry("mean_flight_time_ms")
                .or_insert_with(|| Value::from(k.mean_flight_time_ms));
            obj.entry("std_flight_time_ms")
                .or_insert_with(|| Value::from(k.std_flight_time_ms));
            obj.entry("typing_speed_cpm")
                .or_insert_with(|| Value::from(k.typing_speed_cpm));
            obj.entry("backspace_ratio")
                .or_insert_with(|| Value::from(k.backspace_ratio));
            Value::Object(obj)
        }
        Some(telemetry_event_proto::Payload::Alert(a)) => {
            if !a.context_json.is_empty() {
                if let Ok(v) = serde_json::from_str::<Value>(&a.context_json) {
                    return v;
                }
            }
            let sev_label = match AlertSeverity::try_from(a.severity) {
                Ok(AlertSeverity::Info) => "Info",
                Ok(AlertSeverity::Low) => "Low",
                Ok(AlertSeverity::Medium) => "Medium",
                Ok(AlertSeverity::High) => "High",
                Ok(AlertSeverity::Critical) => "Critical",
                _ => "High",
            };
            serde_json::json!({
                "alert_id": a.alert_id,
                "host_id": a.host_id,
                "severity": sev_label,
                "mitre_technique": a.mitre_technique,
                "rule_id": a.rule_id,
                "rule_name": a.rule_name,
                "offending_pid": a.offending_pid,
                "process_name": a.process_name,
                "evidence": a.evidence,
                "action_taken": a.action_taken,
                "containment_success": a.containment_success,
            })
        }
        Some(telemetry_event_proto::Payload::Generic(g)) => {
            serde_json::from_slice(&g.json_bytes).unwrap_or(Value::Object(Map::new()))
        }
        None => Value::Object(Map::new()),
    }
}

pub fn event_to_proto(ev: &TelemetryEvent, host_id: &str) -> TelemetryEventProto {
    let ts_ns = rfc3339_to_unix_ns(&ev.event_time);
    let payload = json_to_event_payload(&ev.event_type, &ev.payload, host_id, ts_ns, &ev.event_id);
    TelemetryEventProto {
        header: Some(EventHeader {
            host_id: host_id.to_string(),
            timestamp_ns: ts_ns,
            schema_version: 1,
            event_uuid: ev.event_id.clone(),
            sequence: ev.sequence,
            event_type: ev.event_type.clone(),
            event_action: ev.event_action.clone(),
            priority: priority_to_str(ev.priority).to_string(),
            status: ev.status.clone().unwrap_or_default(),
            user_name: ev.user_name.clone().unwrap_or_default(),
            process_name: ev.process_name.clone().unwrap_or_default(),
        }),
        payload: Some(payload),
        quality: ev.quality.as_ref().map(|q| QualityFlagsProto {
            exact: q.exact,
            partial: q.partial,
            elevated: q.elevated,
            heuristic: q.heuristic,
        }),
        feature_quality: ev
            .feature_quality
            .as_ref()
            .map(|fq| fq.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default(),
        error: ev.error.as_ref().map(|e| CollectorErrorProto {
            error_type: e.error_type.clone(),
            message: e.message.clone(),
        }),
    }
}

pub fn event_from_proto(proto: &TelemetryEventProto) -> Result<TelemetryEvent, String> {
    let hdr = proto
        .header
        .as_ref()
        .ok_or_else(|| "TelemetryEventProto missing header".to_string())?;
    let payload = event_payload_to_json(proto.payload.as_ref());
    let feature_quality = if proto.feature_quality.is_empty() {
        None
    } else {
        Some(
            proto
                .feature_quality
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<BTreeMap<String, String>>(),
        )
    };
    Ok(TelemetryEvent {
        event_id: hdr.event_uuid.clone(),
        sequence: hdr.sequence,
        event_time: unix_ns_to_rfc3339(hdr.timestamp_ns),
        event_type: hdr.event_type.clone(),
        event_action: hdr.event_action.clone(),
        priority: str_to_priority(&hdr.priority),
        status: (!hdr.status.is_empty()).then(|| hdr.status.clone()),
        user_name: (!hdr.user_name.is_empty()).then(|| hdr.user_name.clone()),
        process_name: (!hdr.process_name.is_empty()).then(|| hdr.process_name.clone()),
        quality: proto.quality.as_ref().map(|q| QualityFlags {
            exact: q.exact,
            partial: q.partial,
            elevated: q.elevated,
            heuristic: q.heuristic,
        }),
        feature_quality,
        error: proto.error.as_ref().map(|e| CollectorError {
            error_type: e.error_type.clone(),
            message: e.message.clone(),
        }),
        payload,
    })
}

pub fn batch_to_proto(batch: &TelemetryBatch) -> TelemetryBatchProto {
    let host_id = batch
        .hostname
        .as_deref()
        .unwrap_or(&batch.endpoint_id)
        .to_string();
    let created_at_ns = batch
        .events
        .first()
        .map(|e| rfc3339_to_unix_ns(&e.event_time))
        .unwrap_or_else(|| Utc::now().timestamp_nanos_opt().unwrap_or(0));

    TelemetryBatchProto {
        schema_version: batch.schema_version as u32,
        batch_id: batch.batch_id.clone(),
        endpoint_id: batch.endpoint_id.clone(),
        agent_epoch: batch.agent_epoch.clone(),
        hostname: batch.hostname.clone().unwrap_or_default(),
        username: batch.username.clone().unwrap_or_default(),
        sequence_start: batch.sequence_start,
        sequence_end: batch.sequence_end,
        event_count: batch.event_count as u32,
        priority: priority_to_str(batch.priority).to_string(),
        events: batch
            .events
            .iter()
            .map(|e| event_to_proto(e, &host_id))
            .collect(),
        heartbeat: batch
            .heartbeat
            .as_ref()
            .map(|hb| PiggybackedHeartbeatProto {
                hostname: hb.hostname.clone(),
                ip_address: hb.ip_address.clone(),
                agent_version: hb.agent_version.clone(),
                status: hb.status.clone(),
                metrics: Some(HostMetricsProto {
                    has_cpu_percent: hb.metrics.cpu_percent.is_some(),
                    cpu_percent: hb.metrics.cpu_percent.unwrap_or(0.0),
                    cpu_status: hb.metrics.cpu_status.clone(),
                    has_memory_mb: hb.metrics.memory_mb.is_some(),
                    memory_mb: hb.metrics.memory_mb.unwrap_or(0.0),
                    memory_status: hb.metrics.memory_status.clone(),
                    spool_queue_depth: hb.metrics.spool_queue_depth as u64,
                }),
                config_version: hb.config_version.clone(),
            }),
        task_results: batch
            .task_results
            .as_ref()
            .map(|list| {
                list.iter()
                    .map(|t| TaskResultProto {
                        agent_id: t.agent_id.clone(),
                        task_id: t.task_id.clone(),
                        status: t.status.clone(),
                        exit_code: t.exit_code,
                        message: t.message.clone(),
                        timestamp: t.timestamp.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        created_at_ns,
    }
}

pub fn batch_from_proto(proto: &TelemetryBatchProto) -> Result<TelemetryBatch, String> {
    let mut events = Vec::with_capacity(proto.events.len());
    for ev in &proto.events {
        events.push(event_from_proto(ev)?);
    }
    let heartbeat = proto.heartbeat.as_ref().map(|hb| {
        let m = hb.metrics.as_ref();
        PiggybackedHeartbeat {
            hostname: hb.hostname.clone(),
            ip_address: hb.ip_address.clone(),
            agent_version: hb.agent_version.clone(),
            status: hb.status.clone(),
            metrics: HostMetrics {
                cpu_percent: m.and_then(|x| x.has_cpu_percent.then_some(x.cpu_percent)),
                cpu_status: m
                    .map(|x| x.cpu_status.clone())
                    .unwrap_or_else(|| "unavailable".into()),
                memory_mb: m.and_then(|x| x.has_memory_mb.then_some(x.memory_mb)),
                memory_status: m
                    .map(|x| x.memory_status.clone())
                    .unwrap_or_else(|| "unavailable".into()),
                spool_queue_depth: m.map(|x| x.spool_queue_depth as usize).unwrap_or(0),
            },
            config_version: hb.config_version.clone(),
        }
    });
    let task_results = if proto.task_results.is_empty() {
        None
    } else {
        Some(
            proto
                .task_results
                .iter()
                .map(|t| TaskResultPayload {
                    agent_id: t.agent_id.clone(),
                    task_id: t.task_id.clone(),
                    status: t.status.clone(),
                    exit_code: t.exit_code,
                    message: t.message.clone(),
                    timestamp: t.timestamp.clone(),
                })
                .collect(),
        )
    };

    Ok(TelemetryBatch {
        schema_version: proto.schema_version.max(1) as u8,
        batch_id: proto.batch_id.clone(),
        endpoint_id: proto.endpoint_id.clone(),
        agent_epoch: proto.agent_epoch.clone(),
        hostname: (!proto.hostname.is_empty()).then(|| proto.hostname.clone()),
        username: (!proto.username.is_empty()).then(|| proto.username.clone()),
        sequence_start: proto.sequence_start,
        sequence_end: proto.sequence_end,
        event_count: proto.event_count as usize,
        priority: str_to_priority(&proto.priority),
        events,
        heartbeat,
        task_results,
    })
}

impl TelemetryBatch {
    pub fn to_proto(&self) -> TelemetryBatchProto {
        batch_to_proto(self)
    }

    pub fn from_proto(proto: &TelemetryBatchProto) -> Result<Self, String> {
        batch_from_proto(proto)
    }

    pub fn to_protobuf_bytes(&self) -> Vec<u8> {
        self.to_proto().encode_to_vec()
    }

    pub fn from_protobuf_bytes(bytes: &[u8]) -> Result<Self, String> {
        let proto = TelemetryBatchProto::decode(bytes)
            .map_err(|e| format!("Failed decoding TelemetryBatchProto: {e}"))?;
        Self::from_proto(&proto)
    }
}

pub fn policy_matrix_to_proto(matrix: &PolicyMatrix) -> PolicyMatrixProto {
    PolicyMatrixProto {
        policy_version: matrix.policy_version.clone(),
        audit_only_mode: matrix.audit_only_mode,
        warn_timeout_secs: matrix.warn_timeout_secs,
        offline_warn_fallback: match matrix.offline_warn_fallback {
            OfflineFallback::Audit => "audit".to_string(),
            OfflineFallback::Block => "block".to_string(),
        },
        rules: matrix
            .rules
            .iter()
            .map(|r| PolicyRuleProto {
                id: r.id.clone(),
                sensitivity: r.sensitivity.clone(),
                channel: r.channel.clone(),
                destination_trust: r.destination_trust.clone(),
                user_scope: r.user_scope.clone(),
                action: match r.action {
                    PolicyDecisionKind::Audit => "audit".to_string(),
                    PolicyDecisionKind::WarnJustify => "warn_justify".to_string(),
                    PolicyDecisionKind::Block => "block".to_string(),
                },
                reason: r.reason.clone(),
            })
            .collect(),
    }
}

pub fn policy_matrix_from_proto(proto: &PolicyMatrixProto) -> PolicyMatrix {
    PolicyMatrix {
        policy_version: proto.policy_version.clone(),
        audit_only_mode: proto.audit_only_mode,
        warn_timeout_secs: proto.warn_timeout_secs,
        offline_warn_fallback: if proto.offline_warn_fallback.eq_ignore_ascii_case("block") {
            OfflineFallback::Block
        } else {
            OfflineFallback::Audit
        },
        rules: proto
            .rules
            .iter()
            .map(|r| PolicyMatrixRule {
                id: r.id.clone(),
                sensitivity: r.sensitivity.clone(),
                channel: r.channel.clone(),
                destination_trust: r.destination_trust.clone(),
                user_scope: r.user_scope.clone(),
                action: match r.action.trim().to_ascii_lowercase().as_str() {
                    "block" => PolicyDecisionKind::Block,
                    "warn_justify" => PolicyDecisionKind::WarnJustify,
                    _ => PolicyDecisionKind::Audit,
                },
                reason: r.reason.clone(),
            })
            .collect(),
    }
}

pub const CONFIG_SIGNATURE_DOMAIN: &[u8] = b"insiedr.config.envelope.v1\0";

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

/// Builds the domain-separated canonical signing transcript over all `ConfigEnvelope` header fields and payload.
pub fn config_signing_transcript(envelope: &ConfigEnvelope) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        CONFIG_SIGNATURE_DOMAIN.len()
            + 16
            + 16
            + envelope.envelope_id.len()
            + envelope.host_id.len()
            + envelope.signer_key_id.len()
            + envelope.payload_bytes.len(),
    );
    out.extend_from_slice(CONFIG_SIGNATURE_DOMAIN);
    out.extend_from_slice(&envelope.schema_version.to_be_bytes());
    out.extend_from_slice(&envelope.direction.to_be_bytes());
    out.extend_from_slice(&envelope.timestamp_ns.to_be_bytes());
    push_len_prefixed(&mut out, envelope.envelope_id.as_bytes());
    push_len_prefixed(&mut out, envelope.host_id.as_bytes());
    push_len_prefixed(&mut out, envelope.signer_key_id.as_bytes());
    push_len_prefixed(&mut out, &envelope.payload_bytes);
    out
}

/// Signs a `ConfigPayload` or `ConfigPullRequest` using an Ed25519 keypair and returns a `ConfigEnvelope`.
pub fn sign_config_envelope_ed25519(
    envelope_id: impl Into<String>,
    host_id: impl Into<String>,
    direction: ConfigEnvelopeDirection,
    signer_key_id: impl Into<String>,
    body: config_envelope::Body,
    keypair: &Ed25519KeyPair,
) -> ConfigEnvelope {
    let payload_bytes = match &body {
        config_envelope::Body::ConfigPayload(p) => p.encode_to_vec(),
        config_envelope::Body::PullRequest(r) => r.encode_to_vec(),
    };
    let mut envelope = ConfigEnvelope {
        schema_version: 1,
        envelope_id: envelope_id.into(),
        host_id: host_id.into(),
        direction: direction as i32,
        timestamp_ns: Utc::now().timestamp_nanos_opt().unwrap_or(0).max(1),
        signer_key_id: signer_key_id.into(),
        payload_bytes,
        ed25519_signature: Vec::new(),
        body: Some(body),
    };
    let transcript = config_signing_transcript(&envelope);
    let sig = keypair.sign(&transcript);
    envelope.ed25519_signature = sig.as_ref().to_vec();
    envelope
}

/// Verifies the Ed25519 signature over the full `ConfigEnvelope` metadata transcript and requires
/// a typed `body` matching `direction` and `payload_bytes`.
pub fn verify_config_envelope_ed25519(
    envelope: &ConfigEnvelope,
    ed25519_pubkey_bytes: &[u8],
) -> Result<(), String> {
    if ed25519_pubkey_bytes.len() != 32 {
        return Err(format!(
            "Invalid Ed25519 public key length: expected 32, got {}",
            ed25519_pubkey_bytes.len()
        ));
    }
    if envelope.ed25519_signature.len() != 64 {
        return Err(format!(
            "Invalid Ed25519 signature length: expected 64, got {}",
            envelope.ed25519_signature.len()
        ));
    }
    if envelope.schema_version != 1 {
        return Err(format!(
            "Unsupported ConfigEnvelope schema_version: {}",
            envelope.schema_version
        ));
    }
    if envelope.envelope_id.is_empty()
        || envelope.host_id.is_empty()
        || envelope.signer_key_id.is_empty()
    {
        return Err(
            "ConfigEnvelope requires non-empty envelope_id, host_id, and signer_key_id".to_string(),
        );
    }
    if envelope.timestamp_ns <= 0 {
        return Err("ConfigEnvelope requires positive timestamp_ns".to_string());
    }
    if envelope.payload_bytes.is_empty() {
        return Err("ConfigEnvelope payload_bytes cannot be empty".to_string());
    }

    let dir = ConfigEnvelopeDirection::try_from(envelope.direction)
        .map_err(|_| format!("Invalid ConfigEnvelope direction: {}", envelope.direction))?;
    let body = envelope
        .body
        .as_ref()
        .ok_or_else(|| "ConfigEnvelope typed body is required".to_string())?;

    let expected_bytes = match (dir, body) {
        (ConfigEnvelopeDirection::ConfigDirectionPush, config_envelope::Body::ConfigPayload(p)) => {
            p.encode_to_vec()
        }
        (ConfigEnvelopeDirection::ConfigDirectionPull, config_envelope::Body::PullRequest(r)) => {
            if !r.host_id.is_empty() && r.host_id != envelope.host_id {
                return Err("ConfigPullRequest host_id does not match envelope host_id".to_string());
            }
            r.encode_to_vec()
        }
        (ConfigEnvelopeDirection::ConfigDirectionUnspecified, _) => {
            return Err("ConfigEnvelope direction cannot be unspecified".to_string());
        }
        _ => {
            return Err("ConfigEnvelope body does not match direction".to_string());
        }
    };
    if expected_bytes != envelope.payload_bytes {
        return Err("ConfigEnvelope body does not match signed payload_bytes".to_string());
    }

    let transcript = config_signing_transcript(envelope);
    UnparsedPublicKey::new(&ED25519, ed25519_pubkey_bytes)
        .verify(&transcript, &envelope.ed25519_signature)
        .map_err(|_| "ConfigEnvelope Ed25519 signature verification failed".to_string())?;

    Ok(())
}

/// Helper to create an Ed25519KeyPair from a raw 32-byte seed for tests/provisioning.
pub fn ed25519_keypair_from_seed(seed: &[u8; 32]) -> Result<(Ed25519KeyPair, [u8; 32]), String> {
    let kp = Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|_| "Failed constructing Ed25519KeyPair from seed".to_string())?;
    let mut pub_bytes = [0u8; 32];
    pub_bytes.copy_from_slice(kp.public_key().as_ref());
    Ok((kp, pub_bytes))
}
