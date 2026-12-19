use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const TELEMETRY_SCHEMA: &str = "insiedr.agent.telemetry.v1";

/// Version of the per-record fields inside collector payloads. Bump it whenever fields are added,
/// so the server and the ML feature contract can tell old rows from new ones.
/// 2 (Phase B): record context on every record and per-interval window counts next to daily or
/// rolling counters. Existing fields are never renamed, removed or reordered.
pub const RECORD_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorError {
    #[serde(rename = "type")]
    pub error_type: String,
    pub message: String,
}

impl From<&str> for CollectorError {
    fn from(s: &str) -> Self {
        Self {
            error_type: "CollectorError".to_string(),
            message: s.to_string(),
        }
    }
}

impl From<String> for CollectorError {
    fn from(s: String) -> Self {
        Self {
            error_type: "CollectorError".to_string(),
            message: s,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorResult {
    #[serde(rename = "collector", alias = "name")]
    pub name: String,
    pub collected_at: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default = "default_success_status")]
    pub status: String,
    #[serde(default = "default_true")]
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<CollectorError>,
    #[serde(rename = "payload", alias = "metrics")]
    pub metrics: Value,
    #[serde(default)]
    pub quality: QualityFlags,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub feature_quality: BTreeMap<String, String>,
}

fn default_success_status() -> String {
    "success".to_string()
}

fn default_true() -> bool {
    true
}

impl CollectorResult {
    /// Omit unavailable object fields while retaining zeros, false, empty collections,
    /// and array positions. This also applies inside nested metric objects.
    pub fn prune_null_fields(&mut self) {
        fn prune(value: &mut Value) {
            match value {
                Value::Object(fields) => {
                    fields.retain(|_, value| !value.is_null());
                    for value in fields.values_mut() {
                        prune(value);
                    }
                }
                Value::Array(values) => {
                    for value in values {
                        prune(value);
                    }
                }
                _ => {}
            }
        }
        prune(&mut self.metrics);
    }

    /// Adds who and what produced this record to its payload: the interactive user and session at
    /// storage time, the agent version and the record schema version. Keys a collector already set
    /// are kept. The per-record sequence number is added when the record gets its spool sequence.
    pub fn stamp_record_context(&mut self, username: &str, session_id: Option<u32>) {
        if let Value::Object(fields) = &mut self.metrics {
            let mut put = |key: &str, value: Value| {
                fields.entry(key.to_string()).or_insert(value);
            };
            put("record_username", Value::from(username));
            put(
                "record_session_id",
                session_id.map(Value::from).unwrap_or(Value::Null),
            );
            put("agent_version", Value::from(env!("CARGO_PKG_VERSION")));
            put("record_schema_version", Value::from(RECORD_SCHEMA_VERSION));
        }
    }

    /// Adds the durable spool sequence number and agent epoch, so gaps and duplicates per agent
    /// can be found downstream.
    pub fn stamp_record_sequence(metrics: &mut Value, seq: u64, agent_epoch: &str) {
        if let Value::Object(fields) = metrics {
            fields.insert("record_seq".to_string(), Value::from(seq));
            fields.insert("record_agent_epoch".to_string(), Value::from(agent_epoch));
        }
    }

    pub fn with_feature_quality(mut self, feature_quality: BTreeMap<String, String>) -> Self {
        self.feature_quality = feature_quality;
        self
    }

    pub fn success(
        name: impl Into<String>,
        collected_at: impl Into<String>,
        metrics: Value,
        quality: QualityFlags,
    ) -> Self {
        Self {
            name: name.into(),
            collected_at: collected_at.into(),
            hostname: String::new(),
            status: "success".to_string(),
            success: true,
            error: None,
            metrics,
            quality,
            feature_quality: BTreeMap::new(),
        }
    }

    pub fn unsupported(
        name: impl Into<String>,
        collected_at: impl Into<String>,
        metrics: Value,
        reason: impl Into<String>,
        quality: QualityFlags,
    ) -> Self {
        Self {
            name: name.into(),
            collected_at: collected_at.into(),
            hostname: String::new(),
            status: "unsupported".to_string(),
            success: false,
            error: Some(CollectorError {
                error_type: "UnsupportedSource".to_string(),
                message: reason.into(),
            }),
            metrics,
            quality,
            feature_quality: BTreeMap::new(),
        }
    }

    pub fn failed(
        name: impl Into<String>,
        collected_at: impl Into<String>,
        err_type: impl Into<String>,
        message: impl Into<String>,
        quality: QualityFlags,
    ) -> Self {
        Self {
            name: name.into(),
            collected_at: collected_at.into(),
            hostname: String::new(),
            status: "failed".to_string(),
            success: false,
            error: Some(CollectorError {
                error_type: err_type.into(),
                message: message.into(),
            }),
            metrics: serde_json::json!({}),
            quality,
            feature_quality: BTreeMap::new(),
        }
    }

    pub fn critical(
        name: impl Into<String>,
        collected_at: impl Into<String>,
        err_type: impl Into<String>,
        message: impl Into<String>,
        quality: QualityFlags,
    ) -> Self {
        Self {
            name: name.into(),
            collected_at: collected_at.into(),
            hostname: String::new(),
            status: "critical".to_string(),
            success: false,
            error: Some(CollectorError {
                error_type: err_type.into(),
                message: message.into(),
            }),
            metrics: serde_json::json!({}),
            quality,
            feature_quality: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct QualityFlags {
    pub exact: bool,
    pub partial: bool,
    pub elevated: bool,
    pub heuristic: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySummary {
    pub collector_count: usize,
    pub success_count: usize,
    pub failed_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsInfo {
    pub system: String,
    pub release: String,
    pub version: String,
    pub machine: String,
}

impl OsInfo {
    pub fn current() -> Self {
        Self {
            system: "Windows".to_string(),
            release: "10/11/Server".to_string(),
            version: std::env::var("OS").unwrap_or_else(|_| "Windows_NT".to_string()),
            machine: std::env::var("PROCESSOR_ARCHITECTURE")
                .unwrap_or_else(|_| "AMD64".to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryPayload {
    pub protocol_version: String,
    pub schema: String,
    pub payload_id: String,
    pub agent_id: String,
    pub hostname: String,
    pub username: String,
    pub collected_at: String,
    pub summary: TelemetrySummary,
    pub collectors: Vec<CollectorResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<OsInfo>,
}

impl TelemetryPayload {
    pub fn new(
        agent_id: String,
        hostname: String,
        payload_id: String,
        collected_at: String,
    ) -> Self {
        let username = crate::core::session::get_active_console_username()
            .or_else(|| std::env::var("USERNAME").ok())
            .unwrap_or_else(|| "SYSTEM".to_string());
        Self::with_username(agent_id, hostname, username, payload_id, collected_at)
    }

    pub fn with_username(
        agent_id: String,
        hostname: String,
        username: String,
        payload_id: String,
        collected_at: String,
    ) -> Self {
        Self {
            protocol_version: "2.0".to_string(),
            schema: TELEMETRY_SCHEMA.to_string(),
            payload_id,
            agent_id,
            hostname,
            username,
            collected_at,
            summary: TelemetrySummary {
                collector_count: 0,
                success_count: 0,
                failed_count: 0,
            },
            collectors: Vec::new(),
            os: Some(OsInfo::current()),
        }
    }

    pub fn add_collector(&mut self, mut result: CollectorResult) {
        if result.hostname.is_empty() {
            result.hostname = self.hostname.clone();
        }
        self.summary.collector_count += 1;
        if result.status == "success" {
            self.summary.success_count += 1;
        } else if result.status == "failed" || result.status == "critical" {
            self.summary.failed_count += 1;
        }
        self.collectors.push(result);
    }

    pub fn update_summary(&mut self) {
        let mut success = 0;
        let mut failed = 0;
        for c in &self.collectors {
            if c.status == "success" {
                success += 1;
            } else if c.status == "failed" || c.status == "critical" {
                failed += 1;
            }
        }
        self.summary = TelemetrySummary {
            collector_count: self.collectors.len(),
            success_count: success,
            failed_count: failed,
        };
    }

    /// Serializes payload to canonical JSON bytes matching server
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BatchPriority {
    Critical,
    Normal,
    Background,
}

impl BatchPriority {
    pub fn as_str(&self) -> &'static str {
        match self {
            BatchPriority::Critical => "critical",
            BatchPriority::Normal => "normal",
            BatchPriority::Background => "background",
        }
    }

    pub fn spool_level(&self) -> i32 {
        match self {
            BatchPriority::Critical => 2,
            BatchPriority::Normal => 1,
            BatchPriority::Background => 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub event_id: String,
    pub sequence: u64,
    pub event_time: String,
    pub event_type: String,
    pub event_action: String,
    pub priority: BatchPriority,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality: Option<QualityFlags>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feature_quality: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<CollectorError>,
    pub payload: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryBatch {
    pub schema_version: u8,
    pub batch_id: String,
    pub endpoint_id: String,
    pub agent_epoch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub sequence_start: u64,
    pub sequence_end: u64,
    pub event_count: usize,
    pub priority: BatchPriority,
    pub events: Vec<TelemetryEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat: Option<crate::protocol::heartbeat::PiggybackedHeartbeat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_results: Option<Vec<crate::protocol::heartbeat::TaskResultPayload>>,
}

impl TelemetryBatch {
    #[allow(clippy::too_many_arguments)]
    pub fn from_collectors(
        batch_id: String,
        endpoint_id: String,
        agent_epoch: String,
        hostname: String,
        username: String,
        priority: BatchPriority,
        start_seq: u64,
        collectors: &[CollectorResult],
    ) -> Self {
        let mut events = Vec::with_capacity(collectors.len());
        for (seq, col) in (start_seq..).zip(collectors.iter()) {
            let ev_priority = if col.status.eq_ignore_ascii_case("critical") {
                BatchPriority::Critical
            } else {
                priority
            };
            let action = if col.status == "unsupported" {
                "unsupported".to_string()
            } else if col.success {
                "collected".to_string()
            } else {
                "failed".to_string()
            };
            let proc_name = col
                .metrics
                .get("process_name")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            events.push(TelemetryEvent {
                event_id: uuid::Uuid::new_v4().to_string(),
                sequence: seq,
                event_time: col.collected_at.clone(),
                event_type: col.name.clone(),
                event_action: action,
                priority: ev_priority,
                status: Some(col.status.clone()),
                user_name: Some(username.clone()),
                process_name: proc_name,
                quality: Some(col.quality.clone()),
                feature_quality: (!col.feature_quality.is_empty())
                    .then(|| col.feature_quality.clone()),
                error: col.error.clone(),
                payload: {
                    let mut payload = col.metrics.clone();
                    CollectorResult::stamp_record_sequence(&mut payload, seq, &agent_epoch);
                    payload
                },
            });
        }
        let seq_end = if events.is_empty() {
            start_seq
        } else {
            start_seq + events.len() as u64 - 1
        };
        Self {
            schema_version: 1,
            batch_id,
            endpoint_id,
            agent_epoch,
            hostname: Some(hostname),
            username: Some(username),
            sequence_start: start_seq,
            sequence_end: seq_end,
            event_count: events.len(),
            priority,
            events,
            heartbeat: None,
            task_results: None,
        }
    }
}

/// Classify a collector bundle into Critical (immediate response / alert collectors)
/// vs Normal routine telemetry, returning any priority items separated cleanly.
pub fn split_priority_collectors(
    collectors: Vec<CollectorResult>,
) -> (Vec<CollectorResult>, Vec<CollectorResult>) {
    let mut critical = Vec::new();
    let mut normal = Vec::new();
    for item in collectors {
        let is_critical = item.status.eq_ignore_ascii_case("critical")
            || item
                .metrics
                .get("ioa_triggered")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            || item
                .metrics
                .get("honeytoken_hit")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            || item
                .metrics
                .get("high_risk")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        if is_critical {
            critical.push(item);
        } else {
            normal.push(item);
        }
    }
    (critical, normal)
}

pub fn compress_zstd(raw: &[u8], level: i32) -> Result<Vec<u8>, std::io::Error> {
    zstd::stream::encode_all(std::io::Cursor::new(raw), level)
}

#[cfg(test)]
mod batch_tests {
    use super::*;

    #[test]
    fn telemetry_batch_construction_and_zstd_roundtrip() {
        let mut critical = CollectorResult::success(
            "process",
            "2026-11-24T04:30:00.000Z",
            serde_json::json!({"ioa_triggered": true, "process_name": "powershell.exe"}),
            QualityFlags::default(),
        );
        critical.status = "critical".to_string();
        let normal = CollectorResult::success(
            "file",
            "2026-11-24T04:30:01.000Z",
            serde_json::json!({"path": "C:\\Temp\\a.txt"}),
            QualityFlags::default(),
        );

        let (crit, norm) = split_priority_collectors(vec![critical, normal]);
        assert_eq!(crit.len(), 1);
        assert_eq!(norm.len(), 1);

        let batch = TelemetryBatch::from_collectors(
            uuid::Uuid::new_v4().to_string(),
            "ep-01".to_string(),
            "epoch-01".to_string(),
            "WIN-01".to_string(),
            "alice".to_string(),
            BatchPriority::Critical,
            100,
            &crit,
        );
        assert_eq!(batch.schema_version, 1);
        assert_eq!(batch.sequence_start, 100);
        assert_eq!(batch.sequence_end, 100);
        assert_eq!(batch.event_count, 1);
        assert_eq!(batch.events[0].priority, BatchPriority::Critical);
        assert_eq!(
            batch.events[0].process_name.as_deref(),
            Some("powershell.exe")
        );

        let json_bytes = serde_json::to_vec(&batch).unwrap();
        let compressed = compress_zstd(&json_bytes, 3).unwrap();
        let decoded = zstd::stream::decode_all(std::io::Cursor::new(&compressed)).unwrap();
        assert_eq!(decoded, json_bytes);
    }

    #[test]
    fn record_context_and_sequence_are_added_without_overwriting() {
        let mut r = CollectorResult::success(
            "network",
            "2026-12-06T00:00:00.000Z",
            serde_json::json!({"bytes_sent": 5, "record_username": "kept"}),
            QualityFlags::default(),
        );
        r.stamp_record_context("alice", Some(3));
        assert_eq!(r.metrics["bytes_sent"], 5);
        assert_eq!(r.metrics["record_username"], "kept");
        assert_eq!(r.metrics["record_session_id"], 3);
        assert_eq!(r.metrics["record_schema_version"], RECORD_SCHEMA_VERSION);
        assert_eq!(r.metrics["agent_version"], env!("CARGO_PKG_VERSION"));

        let batch = TelemetryBatch::from_collectors(
            "b".into(),
            "e".into(),
            "epoch-1".into(),
            "h".into(),
            "alice".into(),
            BatchPriority::Normal,
            41,
            &[r.clone(), r],
        );
        assert_eq!(batch.events[0].payload["record_seq"], 41);
        assert_eq!(batch.events[1].payload["record_seq"], 42);
        assert_eq!(batch.events[1].payload["record_agent_epoch"], "epoch-1");
    }
}
