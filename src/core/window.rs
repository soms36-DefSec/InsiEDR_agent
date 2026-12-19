use crate::collectors::CollectorId;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const WINDOW_DURATION_SECS: i64 = 180;
pub const WINDOW_DURATION_MS: i64 = WINDOW_DURATION_SECS * 1000;
pub const DEFAULT_CHECKPOINT_INTERVAL_SECS: u64 = 5;
const MAX_EVIDENCE_REFS: usize = 500;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowBounds {
    pub start_unix_ms: i64,
    pub end_unix_ms: i64,
}

impl WindowBounds {
    /// Half-open 180-second window `[start_unix_ms, end_unix_ms)`.
    /// A timestamp landing exactly on `end_unix_ms` belongs to the successor window.
    pub fn for_timestamp_ms(ts_ms: i64, phase_offset_secs: u64) -> Self {
        let phase_ms = ((phase_offset_secs as i64).rem_euclid(WINDOW_DURATION_SECS)) * 1000;
        let shifted = ts_ms - phase_ms;
        let bucket_start = shifted.div_euclid(WINDOW_DURATION_MS) * WINDOW_DURATION_MS + phase_ms;
        Self {
            start_unix_ms: bucket_start,
            end_unix_ms: bucket_start + WINDOW_DURATION_MS,
        }
    }

    pub fn contains(&self, ts_ms: i64) -> bool {
        ts_ms >= self.start_unix_ms && ts_ms < self.end_unix_ms
    }

    pub fn start_rfc3339(&self) -> String {
        DateTime::<Utc>::from_timestamp_millis(self.start_unix_ms)
            .unwrap_or_else(Utc::now)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    }

    pub fn end_rfc3339(&self) -> String {
        DateTime::<Utc>::from_timestamp_millis(self.end_unix_ms)
            .unwrap_or_else(Utc::now)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    }
}

/// Deterministic enrollment-derived phase offset in `[0, 179]` seconds
/// to distribute a 500-endpoint fleet evenly across the 180s cycle.
pub fn enrollment_phase_offset_secs(endpoint_id: &str) -> u64 {
    let digest = Sha256::digest(endpoint_id.as_bytes());
    let num = u64::from_le_bytes(digest[..8].try_into().unwrap_or([0; 8]));
    num % (WINDOW_DURATION_SECS as u64)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootIdentity {
    pub boot_generation: u64,
    pub boot_time_unix_secs: i64,
}

pub fn current_boot_time_unix_secs() -> i64 {
    #[cfg(windows)]
    unsafe {
        let uptime_ms = windows::Win32::System::SystemInformation::GetTickCount64() as i64;
        let now_ms = Utc::now().timestamp_millis();
        // Quantize to 10-second buckets to avoid +/- 1s clock/tick rounding drift
        ((now_ms.saturating_sub(uptime_ms)) / 10_000) * 10
    }
    #[cfg(not(windows))]
    {
        0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PresentDeviceGauge {
    pub device_id: String,
    pub physical_serial: Option<String>,
    pub volumes: Vec<String>,
    pub approved: Option<bool>,
    pub mount_generation: u64,
    pub last_observed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LastObservation {
    pub source_id: String,
    pub observed_at: String,
    pub value: serde_json::Value,
    pub valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WindowReducerState {
    pub window_id: String,
    pub endpoint_id: String,
    pub bounds: WindowBounds,
    pub boot_generation: u64,
    pub config_version: String,
    pub journal_cutoff_obs_id: i64,
    pub covered_ms: u64,
    pub partial: bool,
    pub gap_reasons: Vec<String>,
    pub present_usb_devices: BTreeMap<String, PresentDeviceGauge>,
    pub usb_distinct_devices: Vec<String>,
    pub usb_peak_connected: u64,
    pub usb_ending_known: bool,
    pub counters: BTreeMap<String, u64>,
    pub deltas: BTreeMap<String, f64>,
    pub latched_peaks: BTreeMap<String, f64>,
    pub latched_flags: BTreeMap<String, bool>,
    pub counter_baselines: BTreeMap<String, (String, u64)>,
    pub last_valid_observations: BTreeMap<String, LastObservation>,
    #[serde(default)]
    pub ending_gauges: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub source_health: BTreeMap<String, String>,
    #[serde(default)]
    pub open_incident_ids: Vec<String>,
    #[serde(default)]
    pub window_collectors_seen: Vec<String>,
    #[serde(default)]
    pub carried_activity_intervals: Vec<crate::core::session::ActivityInterval>,
    pub evidence_refs: BTreeSet<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SealedWindowRecord {
    pub window_id: String,
    pub endpoint_id: String,
    pub bounds: WindowBounds,
    pub boot_generation: u64,
    pub covered_duration_secs: f64,
    pub partial: bool,
    pub gap_reasons: Vec<String>,
    pub summary_payload: serde_json::Value,
    pub evidence_refs: Vec<String>,
    pub sealed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum UsbTransition {
    StartupPresent {
        device_id: String,
        physical_serial: Option<String>,
        volumes: Vec<String>,
        approved: Option<bool>,
    },
    Arrival {
        device_id: String,
        physical_serial: Option<String>,
        volumes: Vec<String>,
        approved: Option<bool>,
        mount_generation: u64,
    },
    Removal {
        device_id: String,
    },
    SourceUnavailable {
        reason: String,
    },
}

impl WindowReducerState {
    pub fn new(
        endpoint_id: impl Into<String>,
        bounds: WindowBounds,
        boot_generation: u64,
        config_version: impl Into<String>,
        journal_cutoff_obs_id: i64,
    ) -> Self {
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        Self {
            window_id: uuid::Uuid::new_v4().to_string(),
            endpoint_id: endpoint_id.into(),
            bounds,
            boot_generation,
            config_version: config_version.into(),
            journal_cutoff_obs_id,
            covered_ms: 0,
            partial: false,
            gap_reasons: Vec::new(),
            present_usb_devices: BTreeMap::new(),
            usb_distinct_devices: Vec::new(),
            usb_peak_connected: 0,
            usb_ending_known: true,
            counters: BTreeMap::new(),
            deltas: BTreeMap::new(),
            latched_peaks: BTreeMap::new(),
            latched_flags: BTreeMap::new(),
            counter_baselines: BTreeMap::new(),
            last_valid_observations: BTreeMap::new(),
            ending_gauges: BTreeMap::new(),
            source_health: BTreeMap::new(),
            open_incident_ids: Vec::new(),
            window_collectors_seen: Vec::new(),
            carried_activity_intervals: Vec::new(),
            evidence_refs: BTreeSet::new(),
            updated_at: now,
        }
    }

    pub fn add_gap_reason(&mut self, reason: impl Into<String>) {
        let r = reason.into();
        self.partial = true;
        if !self.gap_reasons.contains(&r) {
            self.gap_reasons.push(r);
        }
    }

    pub fn increment_counter(&mut self, key: &str, amount: u64) {
        let count = self.counters.entry(key.to_string()).or_default();
        *count = count.saturating_add(amount);
    }

    pub fn latch_peak(&mut self, key: &str, value: f64) {
        if !value.is_finite() {
            return;
        }
        let entry = self.latched_peaks.entry(key.to_string()).or_insert(value);
        if value > *entry {
            *entry = value;
        }
    }

    pub fn latch_flag(&mut self, key: &str, active: bool) {
        let entry = self.latched_flags.entry(key.to_string()).or_insert(false);
        *entry |= active;
    }

    /// Fold metric leaves under stable collector-qualified paths. Array entries are
    /// observations of one field. Identifiers and timestamps are evidence metadata.
    fn latch_metrics(&mut self, path: &str, field: &str, value: &serde_json::Value) {
        use serde_json::Value;
        match value {
            Value::Object(fields) => {
                for (name, child) in fields {
                    if matches!(name.as_str(), "filesystems" | "collector_capabilities")
                        || child.is_null()
                    {
                        continue;
                    }
                    self.latch_metrics(&format!("{path}.{name}"), name, child);
                }
            }
            Value::Array(values) if field == "keystroke_timings" => {
                for pair in values.iter().filter_map(Value::as_array) {
                    for (sample, name) in pair.iter().zip(["dwell_ms", "flight_ms"]) {
                        if let Some(ms) = sample.as_f64() {
                            self.latch_peak(&format!("{path}.{name}"), ms);
                        }
                    }
                }
            }
            Value::Array(values) => {
                for item in values {
                    self.latch_metrics(path, field, item);
                }
            }
            Value::Number(n) => {
                if !matches!(
                    field,
                    "pid"
                        | "ppid"
                        | "parent_pid"
                        | "offending_pid"
                        | "record_number"
                        | "base_address"
                        | "image_base"
                        | "exit_code"
                        | "device_number"
                        | "partition_number"
                        | "attributes"
                        | "clipboard_sequence"
                        | "file_key"
                        | "file_object"
                        | "file_ref"
                        | "parent_ref"
                        | "usn"
                        | "reason"
                        | "state"
                        | "type"
                        | "status"
                        | "next_usn"
                        | "security_log_cursor"
                        | "start_ms"
                        | "end_ms"
                        | "timestamp_ms"
                        | "last_input_tick"
                        | "mount_generation"
                ) && !field.ends_with("_id")
                {
                    if let Some(v) = n.as_f64() {
                        self.latch_peak(path, v);
                    }
                }
            }
            Value::Bool(active) => self.latch_flag(path, *active),
            Value::String(state) => {
                // Only collector state fields can create categorical flags. Free-text
                // evidence (paths, command lines, usernames) never becomes a map key.
                if matches!(
                    field,
                    "incident_state"
                        | "trigger_reason"
                        | "threat_type"
                        | "severity"
                        | "signature_status"
                        | "trust_state"
                        | "destination_trust"
                        | "destination_channel"
                        | "operation_outcome"
                        | "event_action"
                        | "session_type"
                        | "sensitivity_provenance"
                        | "printer_kind"
                        | "kind"
                        | "state"
                        | "action"
                        | "op"
                        | "outcome"
                        | "tenant_class"
                        | "attribution_confidence"
                        | "relationship_basis"
                        | "trust"
                ) || field.ends_with("_status")
                {
                    match state.to_ascii_lowercase().as_str() {
                        "yes" | "true" => self.latch_flag(path, true),
                        "no" | "false" => self.latch_flag(path, false),
                        _ => self.latch_flag(&format!("{path}={state}"), true),
                    }
                }
            }
            Value::Null => {}
        }
    }

    pub fn add_delta(&mut self, key: &str, delta: f64) {
        if delta.is_finite() && delta >= 0.0 {
            let sum = self.deltas.entry(key.to_string()).or_default();
            *sum = (*sum + delta).min(f64::MAX);
        }
    }

    pub fn add_cumulative_sample(&mut self, source_key: &str, generation: &str, value: u64) -> u64 {
        let delta = match self.counter_baselines.get(source_key) {
            Some((prev_gen, prev_val)) if prev_gen == generation && value >= *prev_val => {
                value - *prev_val
            }
            _ => 0, // Baseline initialization or counter reset starts a fresh baseline
        };
        self.counter_baselines
            .insert(source_key.to_string(), (generation.to_string(), value));
        self.increment_counter(source_key, delta);
        delta
    }

    pub fn record_evidence_ref(&mut self, event_id: impl Into<String>) {
        // Busy PCs produce thousands of events per window. Each one is also sent by itself.
        if self.evidence_refs.len() >= MAX_EVIDENCE_REFS {
            return;
        }
        self.evidence_refs.insert(event_id.into());
    }

    pub fn open_incident(&mut self, incident_id: impl Into<String>) {
        let id = incident_id.into();
        if !id.is_empty() && !self.open_incident_ids.contains(&id) {
            self.open_incident_ids.push(id);
        }
    }

    pub fn set_ending_gauge(&mut self, key: &str, value: serde_json::Value) {
        self.ending_gauges.insert(key.to_string(), value);
    }

    /// Splits an interactive/idle duration interval across `[bounds.start_unix_ms, bounds.end_unix_ms)`
    /// and carries any remainder cleanly into the successor window without truncation or duplication.
    pub fn apply_activity_interval(&mut self, iv: crate::core::session::ActivityInterval) {
        if iv.end_ms <= iv.start_ms {
            return;
        }
        let overlap_start = iv.start_ms.max(self.bounds.start_unix_ms);
        let overlap_end = iv.end_ms.min(self.bounds.end_unix_ms);
        if overlap_end > overlap_start {
            let delta_ms = (overlap_end - overlap_start) as u64;
            if iv.active {
                self.increment_counter("activity_active_ms", delta_ms);
            } else {
                self.increment_counter("activity_idle_ms", delta_ms);
            }
        }
        if iv.end_ms > self.bounds.end_unix_ms {
            let carry_start = iv.start_ms.max(self.bounds.end_unix_ms);
            if iv.end_ms > carry_start {
                self.carried_activity_intervals
                    .push(crate::core::session::ActivityInterval {
                        start_ms: carry_start,
                        end_ms: iv.end_ms,
                        active: iv.active,
                    });
            }
        }
    }

    /// Applies any collector family's result into the open 180-second window reducer
    /// using the universal rule: count occurrences, carry ending states, latch peaks/flags,
    /// sum deltas/weighted samples, preserve health/unavailable honestly, and retain evidence IDs.
    pub fn ingest_collector_result(&mut self, id: CollectorId, res: &CollectorResult) {
        let col_key = id.as_str().to_string();
        if !self.window_collectors_seen.contains(&col_key) {
            self.window_collectors_seen.push(col_key.clone());
        }

        if res.status == "unsupported" {
            self.source_health
                .insert(col_key.clone(), "unavailable".to_string());
            self.last_valid_observations.insert(
                col_key.clone(),
                LastObservation {
                    source_id: col_key,
                    observed_at: res.collected_at.clone(),
                    value: serde_json::Value::Null,
                    valid: false,
                },
            );
            return;
        }

        if !res.success && res.status != "critical" {
            self.source_health
                .insert(col_key.clone(), "unavailable".to_string());
            self.add_gap_reason(format!("{col_key}_source_unavailable"));
            return;
        }

        let m = &res.metrics;
        let soft_unavailable = (id == CollectorId::DnsMonitor
            && m.get("etw_realtime_active").and_then(|v| v.as_bool()) == Some(false))
            || (id == CollectorId::ShortTermEdrFeature
                && m.get("security_log_status").and_then(|v| v.as_str()) == Some("unavailable"));
        if soft_unavailable {
            self.source_health
                .insert(col_key.clone(), "unavailable".to_string());
            self.last_valid_observations.insert(
                col_key.clone(),
                LastObservation {
                    source_id: col_key,
                    observed_at: res.collected_at.clone(),
                    value: serde_json::Value::Null,
                    valid: false,
                },
            );
            return;
        }

        self.latch_metrics(id.as_str(), "", &res.metrics);
        self.latch_flag(
            &format!("{}.critical", id.as_str()),
            res.status == "critical",
        );
        let health = if res.quality.partial {
            "partial".to_string()
        } else {
            "healthy".to_string()
        };
        self.source_health.insert(col_key.clone(), health);
        self.last_valid_observations.insert(
            col_key.clone(),
            LastObservation {
                source_id: col_key,
                observed_at: res.collected_at.clone(),
                value: serde_json::json!({"status": res.status}),
                valid: true,
            },
        );
        let u64_at = |obj: &serde_json::Value, key: &str| -> Option<u64> {
            obj.get(key)
                .and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f.max(0.0) as u64)))
        };
        let f64_at = |obj: &serde_json::Value, key: &str| -> Option<f64> {
            obj.get(key)
                .and_then(|v| v.as_f64().or_else(|| v.as_u64().map(|u| u as f64)))
        };
        let bool_at = |obj: &serde_json::Value, key: &str| -> Option<bool> {
            obj.get(key).and_then(|v| v.as_bool())
        };

        match id {
            CollectorId::ProcessWatcher => {
                if let Some(lc) = m.get("etw_lifecycle_events") {
                    if let Some(s) = u64_at(lc, "started_count") {
                        self.increment_counter("process_starts", s);
                    }
                    if let Some(s) = u64_at(lc, "stopped_count") {
                        self.increment_counter("process_stops", s);
                    }
                    if let Some(s) = u64_at(lc, "image_loads_count") {
                        self.increment_counter("image_loads", s);
                    }
                }
                if let Some(pc) = f64_at(m, "process_count") {
                    self.latch_peak("peak_process_count", pc);
                    self.add_delta("process_count_sum", pc);
                    self.increment_counter("process_count_samples", 1);
                    self.set_ending_gauge("ending_process_count", serde_json::json!(pc as u64));
                }
                if let Some(t) = f64_at(m, "executables_from_temp_folder") {
                    self.latch_peak("peak_temp_executables", t);
                }
                if let Some(t) = f64_at(m, "tunneling_process_count") {
                    self.latch_peak("peak_tunneling_processes", t);
                }
            }
            CollectorId::Network => {
                if m.get("connections_opened").is_some() {
                    self.increment_counter(
                        "connections_opened",
                        u64_at(m, "connections_opened").unwrap_or(0),
                    );
                }
                if m.get("connections_closed").is_some() {
                    self.increment_counter(
                        "connections_closed",
                        u64_at(m, "connections_closed").unwrap_or(0),
                    );
                }
                if let Some(rx) = f64_at(m, "rx_bytes_delta") {
                    self.add_delta("network_rx_bytes_delta", rx);
                }
                if let Some(tx) = f64_at(m, "tx_bytes_delta") {
                    self.add_delta("network_tx_bytes_delta", tx);
                }
                if let Some(tot) = f64_at(m, "bytes_delta_total") {
                    self.add_delta("network_bytes_delta", tot);
                }
                let active_end = f64_at(m, "ending_active_connections")
                    .or_else(|| f64_at(m, "tcp_connections_count"))
                    .or_else(|| f64_at(m, "active_connections_count"));
                if let Some(cnt) = active_end {
                    self.latch_peak("peak_tcp_connections_sample", cnt);
                    self.add_delta("tcp_connections_sum", cnt);
                    self.increment_counter("tcp_connections_samples", 1);
                    self.set_ending_gauge(
                        "ending_active_connections",
                        serde_json::json!(cnt as u64),
                    );
                    self.set_ending_gauge(
                        "ending_tcp_connections_sample",
                        serde_json::json!(cnt as u64),
                    );
                }
                if let Some(arr) = m.get("flow_events").and_then(|v| v.as_array()) {
                    for ev in arr {
                        if let Some(eid) = ev.get("event_id").and_then(|v| v.as_str()) {
                            self.record_evidence_ref(eid);
                        }
                    }
                }
                if bool_at(m, "truncated") == Some(true) {
                    self.add_gap_reason("network_tcp_table_truncated");
                }
            }
            CollectorId::DnsMonitor => {
                if let Some(q) = u64_at(m, "total_queries_captured") {
                    self.increment_counter("dns_queries", q);
                }
                if let Some(f) = u64_at(m, "dns_failures_count") {
                    self.increment_counter("dns_failures", f);
                }
                if let Some(s) = f64_at(m, "suspicious_queries_count") {
                    self.latch_peak("peak_dns_suspicious", s);
                }
                if let Some(t) = bool_at(m, "tunneling_detected") {
                    self.latch_flag("dns_tunneling_detected", t);
                }
                if let Some(arr) = m.get("recent_queries").and_then(|v| v.as_array()) {
                    for q in arr {
                        if let Some(eid) = q.get("event_id").and_then(|v| v.as_str()) {
                            self.record_evidence_ref(eid);
                        }
                    }
                }
            }
            CollectorId::Logon => {
                if let Some(starts) = u64_at(m, "session_starts") {
                    self.increment_counter("session_starts", starts);
                }
                if let Some(ends) = u64_at(m, "session_ends") {
                    self.increment_counter("session_ends", ends);
                }
                if let Some(lo) = u64_at(m, "logoff_count") {
                    self.increment_counter("logoffs_observed", lo);
                }
                if let Some(rr) = u64_at(m, "rdp_reconnects") {
                    self.increment_counter("rdp_reconnects", rr);
                }
                if let Some(rd) = u64_at(m, "rdp_disconnects") {
                    self.increment_counter("rdp_disconnects", rd);
                }
                if let Some(cs) = f64_at(m, "concurrent_sessions") {
                    self.latch_peak("peak_concurrent_sessions", cs);
                    self.set_ending_gauge(
                        "ending_concurrent_sessions",
                        serde_json::json!(cs as u64),
                    );
                }
                if m.get("security_log_status").and_then(|v| v.as_str()) == Some("unavailable") {
                    self.source_health
                        .insert("logon-security-log".to_string(), "unavailable".to_string());
                } else {
                    if let Some(fl) = u64_at(m, "failed_logons") {
                        self.increment_counter("logon_failures_observed", fl);
                    }
                    if let Some(sl) = u64_at(m, "successful_logons") {
                        self.increment_counter("logon_successes_observed", sl);
                    }
                    if let Some(lt_map) = m.get("logon_by_type").and_then(|v| v.as_object()) {
                        for (lt_key, cnt_v) in lt_map {
                            if let Some(cnt) = cnt_v.as_u64() {
                                self.increment_counter(&format!("logon_type_{lt_key}"), cnt);
                            }
                        }
                    }
                    if bool_at(m, "security_log_gap_detected") == Some(true) {
                        self.add_gap_reason("security_eventlog_gap");
                    }
                }
                if let Some(sl) =
                    f64_at(m, "successful_logons").or_else(|| f64_at(m, "total_events"))
                {
                    self.latch_peak("peak_logon_events_window", sl);
                }
                if let Some(ah) = bool_at(m, "after_hours_logon")
                    .or_else(|| f64_at(m, "after_hours_logon").map(|count| count > 0.0))
                {
                    self.latch_flag("after_hours_logon", ah);
                }
                if let Some(wl) = bool_at(m, "weekend_logon")
                    .or_else(|| f64_at(m, "weekend_logon").map(|count| count > 0.0))
                {
                    self.latch_flag("weekend_logon", wl);
                }
                if let Some(arr) = m.get("recent_events").and_then(|v| v.as_array()) {
                    for ev in arr {
                        if let Some(eid) = ev.get("event_id").and_then(|v| v.as_str()) {
                            self.record_evidence_ref(eid);
                        }
                    }
                }
            }
            CollectorId::ShortTermEdrFeature => {
                if let Some(r) = f64_at(m, "edr_failed_auth_ratio_window") {
                    self.latch_peak("peak_failed_auth_ratio_300s", r);
                }
                if let Some(oh) = bool_at(m, "off_hours_auth_count")
                    .or_else(|| f64_at(m, "off_hours_auth_count").map(|count| count > 0.0))
                {
                    self.latch_flag("off_hours_auth_detected", oh);
                }
            }
            CollectorId::Http => {
                if let Some(v) = u64_at(m, "total_urls")
                    .or_else(|| u64_at(m, "visits_count"))
                    .or_else(|| u64_at(m, "url_access_count"))
                {
                    self.increment_counter("browser_history_visits_sampled", v);
                }
                if let Some(s) = f64_at(m, "suspicious_url_count") {
                    self.latch_peak("peak_suspicious_urls", s);
                    self.latch_flag("suspicious_url_detected", s > 0.0);
                }
                if let Some(w) = f64_at(m, "watchlisted_domain_hits") {
                    self.latch_peak("peak_watchlist_hits", w);
                    self.latch_flag("watchlist_domain_hit", w > 0.0);
                }
                if m.get("browser_extension_status").and_then(|v| v.as_str()) == Some("unavailable")
                {
                    self.source_health.insert(
                        "http-browser-extension".to_string(),
                        "unavailable".to_string(),
                    );
                } else {
                    let attempts = u64_at(m, "browser_upload_attempts").unwrap_or(0);
                    let confirmed = u64_at(m, "cloud_storage_uploads").unwrap_or(0);
                    self.increment_counter("browser_upload_attempts", attempts);
                    self.increment_counter("confirmed_browser_uploads", confirmed);
                    self.increment_counter(
                        "browser_paste_events",
                        u64_at(m, "browser_paste_events").unwrap_or(0),
                    );
                    self.latch_flag("browser_upload_detected", attempts > 0 || confirmed > 0);
                }
                if let Some(arr) = m.get("extension_events").and_then(|v| v.as_array()) {
                    for ev in arr {
                        if let Some(eid) = ev.get("event_id").and_then(|v| v.as_str()) {
                            self.record_evidence_ref(eid);
                        }
                    }
                }
            }
            CollectorId::EmailMonitor => {
                if let Some(c) = m
                    .get("email_clients_installed")
                    .and_then(|v| v.as_array().map(|a| a.len() as f64))
                    .or_else(|| f64_at(m, "email_clients_installed"))
                {
                    self.latch_peak("email_clients_installed", c);
                    self.set_ending_gauge(
                        "ending_email_clients_installed",
                        serde_json::json!(c as u64),
                    );
                }
                if m.get("outbound_monitoring_status").and_then(|v| v.as_str()) == Some("available")
                {
                    self.increment_counter(
                        "email_confirmed_sends",
                        u64_at(m, "confirmed_sends").unwrap_or(0),
                    );
                    self.increment_counter(
                        "email_outbound_attachments",
                        u64_at(m, "outbound_attachment_count").unwrap_or(0),
                    );
                    if let Some(arr) = m.get("events").and_then(|v| v.as_array()) {
                        for ev in arr {
                            if let Some(eid) = ev.get("event_id").and_then(|v| v.as_str()) {
                                self.record_evidence_ref(eid);
                            }
                        }
                    }
                } else {
                    self.source_health
                        .insert("email-outbound".to_string(), "unavailable".to_string());
                }
            }
            CollectorId::ActivityMonitor => {
                if let Some(arr) = m.get("activity_intervals").and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Ok(iv) = serde_json::from_value::<
                            crate::core::session::ActivityInterval,
                        >(item.clone())
                        {
                            self.apply_activity_interval(iv);
                        }
                    }
                }
                if let Some(active) = bool_at(m, "is_user_active") {
                    self.increment_counter("activity_samples", 1);
                    if active {
                        self.increment_counter("activity_active_samples", 1);
                    } else {
                        self.increment_counter("activity_idle_samples", 1);
                    }
                    self.set_ending_gauge("ending_user_active", serde_json::json!(active));
                }
            }
            CollectorId::ClipboardMonitor => {
                if let Some(ch) =
                    u64_at(m, "clipboard_changes").or_else(|| u64_at(m, "clipboard_copy_count"))
                {
                    self.increment_counter("clipboard_changes", ch);
                }
            }
            CollectorId::KeystrokeCollector => {
                if let Some(sc) =
                    u64_at(m, "sample_count").or_else(|| u64_at(m, "dwell_sample_count"))
                {
                    self.increment_counter("keystroke_samples", sc);
                }
                if let Some(bc) = u64_at(m, "backspace_count") {
                    self.increment_counter("keystroke_backspaces", bc);
                }
                if let Some(tk) = u64_at(m, "total_keys_sampled") {
                    self.increment_counter("keystroke_total_keys", tk);
                }
                for key in [
                    "mean_dwell_time_ms",
                    "std_dwell_time_ms",
                    "mean_flight_time_ms",
                    "std_flight_time_ms",
                    "typing_speed_cpm",
                    "backspace_ratio",
                ] {
                    if let Some(val) = f64_at(m, key) {
                        self.set_ending_gauge(key, serde_json::json!(val));
                    }
                }
            }
            CollectorId::PersistenceMonitor => {
                if let Some(mod_det) = bool_at(m, "modifications_detected") {
                    self.latch_flag("persistence_modifications_detected", mod_det);
                }
                for key in ["entries_added", "entries_removed", "entries_modified"] {
                    if let Some(v) = u64_at(m, key) {
                        if v > 0 {
                            self.increment_counter(&format!("persistence_{key}"), v);
                        }
                    }
                }
                if let Some(arr) = m.get("changes").and_then(|v| v.as_array()) {
                    for ch in arr {
                        if let Some(eid) = ch.get("event_id").and_then(|v| v.as_str()) {
                            self.record_evidence_ref(eid);
                        }
                    }
                }
                if let Some(cnt) =
                    f64_at(m, "entries_count").or_else(|| f64_at(m, "startup_entries_count"))
                {
                    self.latch_peak("peak_persistence_entries", cnt);
                    self.set_ending_gauge(
                        "ending_persistence_entries",
                        serde_json::json!(cnt as u64),
                    );
                }
            }
            CollectorId::DriverMonitor => {
                if let Some(l) = u64_at(m, "drivers_loaded") {
                    self.increment_counter("drivers_loaded", l);
                }
                if let Some(u) = u64_at(m, "drivers_unloaded") {
                    self.increment_counter("drivers_unloaded", u);
                }
                if let Some(arr) = m.get("events").and_then(|v| v.as_array()) {
                    for ev in arr {
                        if let Some(eid) = ev.get("event_id").and_then(|v| v.as_str()) {
                            self.record_evidence_ref(eid);
                        }
                    }
                }
                if let Some(cnt) =
                    f64_at(m, "driver_count").or_else(|| f64_at(m, "loaded_drivers_count"))
                {
                    self.latch_peak("peak_loaded_drivers", cnt);
                    self.set_ending_gauge("ending_loaded_drivers", serde_json::json!(cnt as u64));
                }
            }
            CollectorId::NamedPipeMonitor => {
                if let Some(o) = u64_at(m, "pipes_opened") {
                    self.increment_counter("pipes_opened", o);
                }
                if let Some(c) = u64_at(m, "pipes_closed") {
                    self.increment_counter("pipes_closed", c);
                }
                if let Some(susp) = f64_at(m, "suspicious_pipes_count") {
                    self.latch_peak("peak_suspicious_pipes", susp);
                    self.latch_flag("suspicious_pipe_detected", susp > 0.0);
                }
                if let Some(arr) = m.get("events").and_then(|v| v.as_array()) {
                    for ev in arr {
                        if let Some(eid) = ev.get("event_id").and_then(|v| v.as_str()) {
                            self.record_evidence_ref(eid);
                        }
                    }
                }
                if let Some(cnt) =
                    f64_at(m, "pipe_count").or_else(|| f64_at(m, "active_pipes_count"))
                {
                    self.latch_peak("peak_named_pipes", cnt);
                    self.set_ending_gauge("ending_named_pipes", serde_json::json!(cnt as u64));
                }
            }
            CollectorId::FileIntegrityMonitor => {
                if let Some(cnt) = f64_at(m, "event_count") {
                    self.latch_peak("peak_fim_audited_files", cnt);
                }
                let mut fim_changed = false;
                let mut saw_fim_counter = false;
                for key in ["files_modified", "files_added", "files_deleted"] {
                    if let Some(v) = u64_at(m, key) {
                        saw_fim_counter = true;
                        if v > 0 {
                            fim_changed = true;
                            self.increment_counter(&format!("fim_{key}"), v);
                        }
                    }
                }
                if saw_fim_counter {
                    self.latch_flag("fim_modifications_detected", fim_changed);
                }
                if let Some(arr) = m.get("integrity_events").and_then(|v| v.as_array()) {
                    for ev in arr {
                        if ev.get("op").and_then(|v| v.as_str()) != Some("AUDIT") {
                            if let Some(eid) = ev.get("event_id").and_then(|v| v.as_str()) {
                                self.record_evidence_ref(eid);
                            }
                        }
                    }
                }
            }
            CollectorId::UsnMonitor => {
                if let Some(r) = u64_at(m, "usn_records_captured") {
                    self.increment_counter("usn_records_captured", r);
                }
                if let Some(days) = m.get("daily_file_deletes_utc").and_then(|v| v.as_object()) {
                    let deletes: u64 = days.values().filter_map(|v| v.as_u64()).sum();
                    if deletes > 0 {
                        self.increment_counter("usn_file_deletes", deletes);
                    }
                }
                if bool_at(m, "journal_gap_detected") == Some(true) {
                    self.add_gap_reason("usn_journal_gap");
                }
            }
            CollectorId::DataMovement => {
                let attempted = u64_at(m, "attempted_transfers").unwrap_or(0);
                let completed = u64_at(m, "completed_transfers").unwrap_or(0);
                let canceled = u64_at(m, "canceled_transfers").unwrap_or(0);
                let failed = u64_at(m, "failed_transfers").unwrap_or(0);
                let unk = u64_at(m, "unknown_transfers").unwrap_or(0);
                self.increment_counter("file_creates", u64_at(m, "files_created").unwrap_or(0));
                self.increment_counter("file_renames", u64_at(m, "files_renamed").unwrap_or(0));
                self.increment_counter("file_deletes", u64_at(m, "files_deleted").unwrap_or(0));
                self.increment_counter("attempted_transfers", attempted);
                self.increment_counter("completed_transfers", completed);
                self.increment_counter("canceled_transfers", canceled);
                self.increment_counter("failed_transfers", failed);
                if unk > 0 {
                    self.increment_counter("unknown_transfers", unk);
                }
                self.latch_flag(
                    "data_movement_active",
                    attempted > 0 || completed > 0 || canceled > 0 || failed > 0 || unk > 0,
                );
                if let Some(b) = f64_at(m, "observed_bytes") {
                    self.add_delta("observed_bytes", b);
                }
                for key in [
                    "smb_transfers",
                    "cloud_sync_staged",
                    "archive_staged",
                    "rdp_channel_transfers",
                    "bluetooth_transfers",
                ] {
                    if let Some(v) = u64_at(m, key) {
                        if v > 0 {
                            self.increment_counter(key, v);
                        }
                    }
                }
                if let Some(arr) = m.get("events").and_then(|v| v.as_array()) {
                    for ev in arr {
                        if let Some(eid) = ev.get("event_id").and_then(|v| v.as_str()) {
                            self.record_evidence_ref(eid);
                        }
                    }
                }
            }
            CollectorId::PrintMonitor => {
                if let Some(installed) = f64_at(m, "printers_installed") {
                    self.latch_peak("peak_printers_installed", installed);
                    self.set_ending_gauge(
                        "ending_printers_installed",
                        serde_json::json!(installed as u64),
                    );
                }
                if m.get("print_jobs_status").and_then(|v| v.as_str()) == Some("unavailable") {
                    self.source_health
                        .insert("print-monitor".to_string(), "partial".to_string());
                    self.set_ending_gauge("print_jobs_coverage", serde_json::json!("unavailable"));
                } else {
                    self.set_ending_gauge("print_jobs_coverage", serde_json::json!("available"));
                    self.increment_counter(
                        "print_jobs_submitted",
                        u64_at(m, "print_jobs_submitted").unwrap_or(0),
                    );
                    self.increment_counter(
                        "print_jobs_completed",
                        u64_at(m, "print_jobs_completed").unwrap_or(0),
                    );
                    self.increment_counter(
                        "print_jobs_canceled",
                        u64_at(m, "print_jobs_canceled").unwrap_or(0),
                    );
                    if let Some(pages) = u64_at(m, "print_pages_total") {
                        if pages > 0 {
                            self.increment_counter("print_pages_total", pages);
                        }
                    }
                }
                if let Some(arr) = m.get("events").and_then(|v| v.as_array()) {
                    for ev in arr {
                        if let Some(eid) = ev.get("event_id").and_then(|v| v.as_str()) {
                            self.record_evidence_ref(eid);
                        }
                    }
                }
            }
            CollectorId::Devices => {
                if let Some(n) =
                    u64_at(m, "ending_connected").or_else(|| u64_at(m, "usb_devices_count"))
                {
                    self.usb_peak_connected = self.usb_peak_connected.max(n);
                    self.latch_peak("usb_peak_connected", self.usb_peak_connected as f64);
                    self.latch_peak("devices.usb_devices_count", self.usb_peak_connected as f64);
                    self.latch_flag("usb_active", n > 0 || self.usb_peak_connected > 0);
                }
                if let Some(unauth) = bool_at(m, "unauthorized_usb_detected") {
                    self.latch_flag("unauthorized_usb_detected", unauth);
                }
            }
            CollectorId::IoaAlerts => {
                if let Some(ac) = u64_at(m, "alert_count") {
                    self.increment_counter("ioa_alerts", ac);
                    self.latch_flag("ioa_alert_triggered", ac > 0);
                    if ac > 0 {
                        self.latch_peak("max_security_severity", 90.0);
                    }
                }
                if let Some(arr) = m.get("alerts").and_then(|v| v.as_array()) {
                    for al in arr {
                        if let Some(aid) = al.get("alert_id").and_then(|v| v.as_str()) {
                            self.open_incident(aid);
                            self.record_evidence_ref(aid);
                        }
                    }
                }
            }
            CollectorId::DecoyMonitor => {
                if let Some(ev) = u64_at(m, "events_recorded") {
                    self.increment_counter("decoy_events", ev);
                }
                if let Some(eid) = m.get("event_id").and_then(|v| v.as_str()) {
                    self.record_evidence_ref(eid);
                }
                if let Some(trig) = bool_at(m, "threat_triggered") {
                    self.latch_flag("decoy_threat_triggered", trig);
                    if trig {
                        self.latch_peak("max_security_severity", 90.0);
                        let iid = m
                            .get("incident_id")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| format!("decoy-{}", self.window_id));
                        self.open_incident(iid);
                    }
                }
            }
            CollectorId::MemoryScanner => {
                let threat_flag = bool_at(m, "threats_detected") == Some(true)
                    || f64_at(m, "threats_detected").is_some_and(|th| th > 0.0);
                if let Some(th) = f64_at(m, "threats_detected") {
                    self.latch_peak("peak_memory_threats", th);
                } else if m.get("threats_detected").is_some_and(|v| v.is_boolean()) {
                    self.latch_peak("peak_memory_threats", if threat_flag { 1.0 } else { 0.0 });
                }
                if m.get("threats_detected").is_some() {
                    self.latch_flag("memory_threats_detected", threat_flag);
                }
                if threat_flag {
                    self.latch_peak("max_security_severity", 90.0);
                }
                if let Some(rp) = f64_at(m, "reflective_pe_injections") {
                    self.latch_peak("peak_reflective_pe_injections", rp);
                }
                if let Some(hm) = f64_at(m, "phantom_hollowed_mappings") {
                    self.latch_peak("peak_hollowed_mappings", hm);
                }
                if let Some(arr) = m.get("open_incident_ids").and_then(|v| v.as_array()) {
                    for iid in arr {
                        if let Some(s) = iid.as_str() {
                            self.open_incident(s);
                        }
                    }
                }
                if let Some(arr) = m.get("sample_threats").and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Some(eid) = item.get("event_id").and_then(|v| v.as_str()) {
                            self.record_evidence_ref(eid);
                        }
                    }
                }
                if let Some(ub) = f64_at(m, "unbacked_executable_regions") {
                    self.latch_peak("peak_unbacked_rwx", ub);
                }
            }
            CollectorId::LsassMonitor => {
                if let Some(ec) = u64_at(m, "event_count") {
                    self.increment_counter("lsass_access_events", ec);
                }
                if bool_at(m, "credential_dumping_suspected") == Some(true) {
                    self.latch_flag("credential_dumping_suspected", true);
                    self.latch_peak("max_security_severity", 95.0);
                }
                if let Some(arr) = m.get("events").and_then(|v| v.as_array()) {
                    for ev in arr {
                        if let Some(eid) = ev.get("event_id").and_then(|v| v.as_str()) {
                            self.record_evidence_ref(eid);
                        }
                        if ev.get("suspicious").and_then(|v| v.as_bool()) == Some(true) {
                            if let Some(iid) = ev.get("incident_id").and_then(|v| v.as_str()) {
                                self.open_incident(iid);
                            }
                        }
                    }
                }
            }
            CollectorId::WmiActivity => {
                if let Some(qc) = u64_at(m, "total_queries_captured") {
                    self.increment_counter("wmi_activity_events", qc);
                }
                if bool_at(m, "lateral_movement_suspected") == Some(true) {
                    self.latch_flag("wmi_lateral_movement_suspected", true);
                    self.latch_peak("max_security_severity", 85.0);
                }
                if let Some(arr) = m.get("events").and_then(|v| v.as_array()) {
                    for ev in arr {
                        if let Some(eid) = ev.get("event_id").and_then(|v| v.as_str()) {
                            self.record_evidence_ref(eid);
                        }
                        if let Some(iid) = ev.get("incident_id").and_then(|v| v.as_str()) {
                            self.open_incident(iid);
                        }
                    }
                }
            }
            CollectorId::SensorHealth => {
                if let Some(d) = u64_at(m, "total_dropped_events") {
                    self.increment_counter("etw_dropped_events", d);
                }
                if let Some(h) = u64_at(m, "hub_lagged_events") {
                    self.increment_counter("etw_hub_lagged", h);
                }
                if let Some(i) = u64_at(m, "ioa_lagged_events") {
                    self.increment_counter("etw_ioa_lagged", i);
                }
                if bool_at(m, "coverage_gap") == Some(true) {
                    let reason = m
                        .get("last_gap_reason")
                        .and_then(|v| v.as_str())
                        .unwrap_or("etw_coverage_gap");
                    self.add_gap_reason(reason);
                }
            }
            CollectorId::WindowSummary => {}
        }
    }

    pub fn apply_usb_transition(&mut self, transition: UsbTransition, observed_at: &str) {
        match transition {
            UsbTransition::StartupPresent {
                device_id,
                physical_serial,
                volumes,
                approved,
            } => {
                self.latch_flag("usb_active", true);
                if let Some(approved) = approved {
                    self.latch_flag("unauthorized_usb_detected", !approved);
                }
                // Pre-attached drive establishes presence with ZERO insertions
                self.usb_ending_known = true;
                self.present_usb_devices.insert(
                    device_id.clone(),
                    PresentDeviceGauge {
                        device_id: device_id.clone(),
                        physical_serial,
                        volumes,
                        approved,
                        mount_generation: 0,
                        last_observed_at: observed_at.to_string(),
                    },
                );
                if !self.usb_distinct_devices.contains(&device_id) {
                    self.usb_distinct_devices.push(device_id);
                }
                self.usb_peak_connected = self
                    .usb_peak_connected
                    .max(self.present_usb_devices.len() as u64);
                self.latch_peak("usb_peak_connected", self.usb_peak_connected as f64);
                self.latch_peak("devices.usb_devices_count", self.usb_peak_connected as f64);
            }
            UsbTransition::Arrival {
                device_id,
                physical_serial,
                volumes,
                approved,
                mount_generation,
            } => {
                self.usb_ending_known = true;
                self.latch_flag("usb_active", true);
                if let Some(approved) = approved {
                    self.latch_flag("unauthorized_usb_detected", !approved);
                }
                // Second partition/volume notification for the same already-present mount generation adds 0 extra insertions
                let is_new_mount = match self.present_usb_devices.get(&device_id) {
                    Some(existing) if existing.mount_generation == mount_generation => false,
                    _ => true,
                };
                if is_new_mount {
                    self.increment_counter("usb_insertions", 1);
                }
                let mut merged_volumes = self
                    .present_usb_devices
                    .get(&device_id)
                    .map(|g| g.volumes.clone())
                    .unwrap_or_default();
                for v in volumes {
                    if !merged_volumes.contains(&v) {
                        merged_volumes.push(v);
                    }
                }
                self.present_usb_devices.insert(
                    device_id.clone(),
                    PresentDeviceGauge {
                        device_id: device_id.clone(),
                        physical_serial,
                        volumes: merged_volumes,
                        approved,
                        mount_generation,
                        last_observed_at: observed_at.to_string(),
                    },
                );
                if !self.usb_distinct_devices.contains(&device_id) {
                    self.usb_distinct_devices.push(device_id);
                }
                self.usb_peak_connected = self
                    .usb_peak_connected
                    .max(self.present_usb_devices.len() as u64);
                self.latch_peak("usb_peak_connected", self.usb_peak_connected as f64);
                self.latch_peak("devices.usb_devices_count", self.usb_peak_connected as f64);
            }
            UsbTransition::Removal { device_id } => {
                self.usb_ending_known = true;
                if self.present_usb_devices.remove(&device_id).is_some() {
                    self.increment_counter("usb_removals", 1);
                }
            }
            UsbTransition::SourceUnavailable { reason } => {
                self.usb_ending_known = false;
                self.add_gap_reason(reason);
            }
        }
        self.updated_at = observed_at.to_string();
    }

    pub fn into_sealed_record(&self, now_ms: i64) -> SealedWindowRecord {
        let sealed_at = DateTime::<Utc>::from_timestamp_millis(now_ms)
            .unwrap_or_else(Utc::now)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let ending_connected = if self.usb_ending_known {
            serde_json::json!(self.present_usb_devices.len())
        } else {
            serde_json::Value::Null
        };
        let insertions = self.counters.get("usb_insertions").copied().unwrap_or(0);
        let removals = self.counters.get("usb_removals").copied().unwrap_or(0);

        let proc_samples = self
            .counters
            .get("process_count_samples")
            .copied()
            .unwrap_or(0);
        let mean_proc = if proc_samples > 0 {
            serde_json::json!(
                self.deltas.get("process_count_sum").copied().unwrap_or(0.0)
                    / (proc_samples as f64)
            )
        } else {
            serde_json::Value::Null
        };
        let tcp_samples = self
            .counters
            .get("tcp_connections_samples")
            .copied()
            .unwrap_or(0);
        let mean_tcp = if tcp_samples > 0 {
            serde_json::json!(
                self.deltas
                    .get("tcp_connections_sum")
                    .copied()
                    .unwrap_or(0.0)
                    / (tcp_samples as f64)
            )
        } else {
            serde_json::Value::Null
        };
        let active_ms = self
            .counters
            .get("activity_active_ms")
            .copied()
            .unwrap_or(0);
        let idle_ms = self.counters.get("activity_idle_ms").copied().unwrap_or(0);
        let total_interval_ms = active_ms.saturating_add(idle_ms);
        let act_samples = self.counters.get("activity_samples").copied().unwrap_or(0);
        let active_fraction = if total_interval_ms > 0 {
            serde_json::json!((active_ms as f64) / (total_interval_ms as f64))
        } else if act_samples > 0 {
            serde_json::json!(
                (self
                    .counters
                    .get("activity_active_samples")
                    .copied()
                    .unwrap_or(0) as f64)
                    / (act_samples as f64)
            )
        } else {
            serde_json::Value::Null
        };

        let summary_payload = serde_json::json!({
            "window_id": self.window_id,
            "window_start_utc": self.bounds.start_rfc3339(),
            "window_end_utc": self.bounds.end_rfc3339(),
            "boot_generation": self.boot_generation,
            "config_version": self.config_version,
            "covered_duration_secs": (self.covered_ms as f64) / 1000.0,
            "partial": self.partial,
            "gap_reasons": self.gap_reasons,
            "usb": {
                "insertions": insertions,
                "removals": removals,
                "distinct_devices": self.usb_distinct_devices.len(),
                "peak_connected": self.usb_peak_connected,
                "ending_connected": ending_connected,
                "ending_state_known": self.usb_ending_known,
                "present_devices": self.present_usb_devices.values().collect::<Vec<_>>(),
            },
            "means": {
                "mean_process_count": mean_proc,
                "mean_tcp_connections_sample": mean_tcp,
                "active_fraction": active_fraction,
            },
            "ending_gauges": self.ending_gauges,
            "source_health": self.source_health,
            "open_incident_ids": self.open_incident_ids,
            "collectors_observed": self.window_collectors_seen,
            "counters": self.counters,
            "deltas": self.deltas,
            "latched_peaks": self.latched_peaks,
            "latched_flags": self.latched_flags,
            "last_valid_observations": self.last_valid_observations,
            "evidence_refs": self.evidence_refs,
        });

        SealedWindowRecord {
            window_id: self.window_id.clone(),
            endpoint_id: self.endpoint_id.clone(),
            bounds: self.bounds,
            boot_generation: self.boot_generation,
            covered_duration_secs: (self.covered_ms as f64) / 1000.0,
            partial: self.partial,
            gap_reasons: self.gap_reasons.clone(),
            summary_payload,
            evidence_refs: self.evidence_refs.iter().cloned().collect(),
            sealed_at,
        }
    }

    /// Creates the successor window carrying forward valid ending presence and baselines,
    /// while resetting per-window occurrences and latched peaks cleanly.
    pub fn start_successor(&self, next_bounds: WindowBounds, boot_generation: u64) -> Self {
        let mut next = Self::new(
            self.endpoint_id.clone(),
            next_bounds,
            boot_generation,
            self.config_version.clone(),
            self.journal_cutoff_obs_id,
        );
        if self.usb_ending_known {
            next.present_usb_devices = self.present_usb_devices.clone();
            next.usb_distinct_devices = self.present_usb_devices.keys().cloned().collect();
            next.usb_peak_connected = next.present_usb_devices.len() as u64;
            next.latch_peak("usb_peak_connected", next.usb_peak_connected as f64);
            next.latch_peak("devices.usb_devices_count", next.usb_peak_connected as f64);
            next.latch_flag("usb_active", next.usb_peak_connected > 0);
            if next
                .present_usb_devices
                .values()
                .any(|device| device.approved == Some(false))
            {
                next.latch_flag("unauthorized_usb_detected", true);
            }
        } else {
            next.usb_ending_known = false;
        }
        next.counter_baselines = self.counter_baselines.clone();
        next.last_valid_observations = self.last_valid_observations.clone();
        next.ending_gauges = self.ending_gauges.clone();
        next.open_incident_ids = self.open_incident_ids.clone();
        for iv in &self.carried_activity_intervals {
            next.apply_activity_interval(iv.clone());
        }
        next
    }
}

impl SealedWindowRecord {
    pub fn into_collector_result(&self, hostname: &str) -> CollectorResult {
        let mut res = CollectorResult::success(
            CollectorId::WindowSummary.as_str(),
            &self.sealed_at,
            self.summary_payload.clone(),
            QualityFlags {
                exact: !self.partial,
                partial: self.partial,
                elevated: false,
                heuristic: false,
            },
        );
        res.hostname = hostname.to_string();
        res
    }
}

/// Reconciles an open persisted window on service startup/resume.
/// If the window's bounds already expired or the boot generation changed while offline,
/// seals it as `partial` with explicit downtime gap (marking boundary state unknown when down across the close),
/// and opens a clean window for `now_ms`.
pub fn reconcile_on_startup(
    prev_open: Option<WindowReducerState>,
    endpoint_id: &str,
    current_boot_gen: u64,
    now_ms: i64,
    phase_offset_secs: u64,
    config_version: &str,
) -> (Option<SealedWindowRecord>, WindowReducerState) {
    let target_bounds = WindowBounds::for_timestamp_ms(now_ms, phase_offset_secs);
    match prev_open {
        Some(mut prev) => {
            let same_boot = prev.boot_generation == current_boot_gen;
            // An older one-shot run or a wall-clock rollback can leave a future
            // open checkpoint. Its predecessor has already been sealed.
            if now_ms < prev.bounds.start_unix_ms {
                prev.add_gap_reason("clock_before_open_window");
                return (None, prev);
            }
            let same_window = prev.bounds.contains(now_ms);
            if same_window {
                if !same_boot {
                    prev.add_gap_reason("reboot_or_service_restart_during_window");
                    prev.boot_generation = current_boot_gen;
                    prev.counter_baselines.clear();
                    prev.present_usb_devices.clear();
                    prev.usb_ending_known = false;
                    prev.carried_activity_intervals.clear();
                }
                return (None, prev);
            }
            if !same_boot {
                prev.add_gap_reason("reboot_or_service_restart_during_window");
            }
            if now_ms >= prev.bounds.end_unix_ms {
                prev.add_gap_reason("host_or_service_down_across_window_boundary");
                // Machine was down at boundary close -> ending boundary state is unknown
                prev.usb_ending_known = false;
            }
            let sealed = prev.into_sealed_record(prev.bounds.end_unix_ms.min(now_ms));
            let next_open = if same_boot {
                prev.start_successor(target_bounds, current_boot_gen)
            } else {
                // On reboot, USB presence must be freshly reconciled on startup (0 insertions)
                WindowReducerState::new(
                    endpoint_id,
                    target_bounds,
                    current_boot_gen,
                    config_version,
                    prev.journal_cutoff_obs_id,
                )
            };
            (Some(sealed), next_open)
        }
        None => (
            None,
            WindowReducerState::new(
                endpoint_id,
                target_bounds,
                current_boot_gen,
                config_version,
                0,
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_open_window_places_exact_boundary_second_180_into_successor() {
        let b0 = WindowBounds::for_timestamp_ms(1_700_000_000_000, 0);
        let at_end = WindowBounds::for_timestamp_ms(b0.end_unix_ms, 0);
        assert!(b0.contains(b0.start_unix_ms));
        assert!(b0.contains(b0.end_unix_ms - 1));
        assert!(!b0.contains(b0.end_unix_ms));
        assert_eq!(at_end.start_unix_ms, b0.end_unix_ms);
        assert_eq!(at_end.end_unix_ms, b0.end_unix_ms + 180_000);
    }

    #[test]
    fn enrollment_phase_is_deterministic_and_bounded() {
        let p1 = enrollment_phase_offset_secs("AGENT-PC-001");
        let p2 = enrollment_phase_offset_secs("AGENT-PC-001");
        assert_eq!(p1, p2);
        assert!(p1 < 180);
    }

    #[test]
    fn usb_insert_remove_insert_and_partition_dedup_follow_contract() {
        let bounds = WindowBounds::for_timestamp_ms(1_700_000_000_000, 0);
        let mut w = WindowReducerState::new("ep-1", bounds, 1, "v1", 0);

        // Startup present drive adds 0 insertions
        w.apply_usb_transition(
            UsbTransition::StartupPresent {
                device_id: "USB-PRE".into(),
                physical_serial: Some("PRE-1".into()),
                volumes: vec!["D:".into()],
                approved: Some(true),
            },
            "2026-11-26T00:00:00Z",
        );
        assert_eq!(w.counters.get("usb_insertions").copied().unwrap_or(0), 0);
        assert_eq!(w.present_usb_devices.len(), 1);

        // Insert A, second partition of same mount generation adds 0, remove A, reinsert A
        w.apply_usb_transition(
            UsbTransition::Arrival {
                device_id: "USB-A".into(),
                physical_serial: Some("SER-A".into()),
                volumes: vec!["E:".into()],
                approved: Some(false),
                mount_generation: 1,
            },
            "2026-11-26T00:00:10Z",
        );
        w.apply_usb_transition(
            UsbTransition::Arrival {
                device_id: "USB-A".into(),
                physical_serial: Some("SER-A".into()),
                volumes: vec!["F:".into()],
                approved: Some(false),
                mount_generation: 1,
            },
            "2026-11-26T00:00:11Z",
        );
        w.apply_usb_transition(
            UsbTransition::Removal {
                device_id: "USB-A".into(),
            },
            "2026-11-26T00:00:20Z",
        );
        w.apply_usb_transition(
            UsbTransition::Arrival {
                device_id: "USB-A".into(),
                physical_serial: Some("SER-A".into()),
                volumes: vec!["E:".into()],
                approved: Some(false),
                mount_generation: 2,
            },
            "2026-11-26T00:00:30Z",
        );
        w.apply_usb_transition(
            UsbTransition::Removal {
                device_id: "USB-A".into(),
            },
            "2026-11-26T00:02:50Z",
        );

        let sealed = w.into_sealed_record(bounds.end_unix_ms);
        assert_eq!(sealed.summary_payload["usb"]["insertions"], 2);
        assert_eq!(sealed.summary_payload["usb"]["removals"], 2);
        assert_eq!(sealed.summary_payload["usb"]["peak_connected"], 2);
        assert_eq!(sealed.summary_payload["usb"]["ending_connected"], 1);
    }

    #[test]
    fn startup_reconciliation_marks_downtime_as_partial_and_unknown_ending_state() {
        let b0 = WindowBounds::for_timestamp_ms(1_700_000_000_000, 0);
        let mut prev = WindowReducerState::new("ep-1", b0, 1, "v1", 42);
        prev.apply_usb_transition(
            UsbTransition::Arrival {
                device_id: "USB-A".into(),
                physical_serial: Some("SER-A".into()),
                volumes: vec!["E:".into()],
                approved: Some(false),
                mount_generation: 1,
            },
            "2026-11-26T00:01:00Z",
        );
        // Simulate power cut across the window boundary and reboot (boot_generation = 2)
        let (sealed_opt, next_open) =
            reconcile_on_startup(Some(prev), "ep-1", 2, b0.end_unix_ms + 45_000, 0, "v1");
        let sealed = sealed_opt.expect("expired window must seal on recovery");
        assert!(sealed.partial);
        assert_eq!(sealed.summary_payload["usb"]["insertions"], 1);
        assert_eq!(sealed.summary_payload["usb"]["ending_state_known"], false);
        assert!(sealed.summary_payload["usb"]["ending_connected"].is_null());
        assert_eq!(next_open.journal_cutoff_obs_id, 42);
        assert_eq!(next_open.boot_generation, 2);
    }
}
