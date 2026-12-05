use crate::collectors::CollectorId;
use crate::core::config::{AgentConfig, EgressProfile, SerializationFormat};
use crate::core::session::ProcessRegistry;
use crate::core::state_cache::{PendingState, TelemetryStateCache};
use crate::crypto::aesgcm::AesGcmEngine;
use crate::crypto::hpke::HpkeEngine;
use crate::protocol::envelope::WireEnvelope;
use crate::protocol::heartbeat::{
    BatchControlDirective, HeartbeatRequest, HostMetrics, PiggybackedHeartbeat, TaskResultPayload,
};
use crate::protocol::payload::{
    compress_zstd, BatchPriority, CollectorResult, QualityFlags, TelemetryBatch, TelemetryPayload,
};
use crate::protocol::proto::WireEnvelopeProto;
use crate::protocol::{
    CONTENT_FORMAT_JSON, CONTENT_FORMAT_PROTOBUF, CONTENT_TYPE_JSON, CONTENT_TYPE_PROTOBUF,
    HEADER_AGENT_ID, HEADER_CONTENT_FORMAT, HEADER_CRYPTO_SCHEME, HEADER_ENCAPPED_KEY,
    HEADER_KEY_ID, HEADER_PAYLOAD_COMPRESSION, HEADER_PAYLOAD_ID, HEADER_PROTOCOL_VERSION,
    PROTOCOL_VERSION,
};
use crate::spool::sqlite_spool::{SpoolPressure, SqliteSpooler};
use crate::transport::client::{BatchUploadOutcome, InsiTransportClient, TransportError};
use base64::{engine::general_purpose::{STANDARD, URL_SAFE}, Engine as _};
use chrono::Utc;
use prost::Message;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio::time::Instant as TokioInstant;
use uuid::Uuid;

pub const DEFAULT_MAX_RECOVERY_WINDOWS: usize = 9;
pub const MAX_WIRE_BATCH_BYTES: usize = 1_900_000; // Conservative cap strictly under 2 MiB server limit
pub const MAX_DECODED_BATCH_BYTES: usize = 7_500_000; // Conservative cap strictly under 8 MiB server limit

#[derive(Debug, Clone)]
pub enum SenderCommand {
    /// Signals that critical priority events entered the spool (immediate under Default profile, deferred to slot under Strict profile).
    WakeCritical,
    /// Signals normal/window updates (waits for scheduled 180s phase slot).
    WakeRoutine,
    /// Executes an immediate bounded cycle (used by `--once` mode and deterministic integration tests).
    FlushOnce,
    Shutdown,
}

#[derive(Debug, Clone)]
pub struct HostStatusProvider {
    pub local_ip: String,
    pub config_version: String,
}

#[derive(Debug, Clone, Default)]
pub struct SenderRuntimeState {
    pub allow_background_replay: bool,
    pub server_pressure_state: String,
    pub throttled_until: Option<TokioInstant>,
    pub auth_retry_after: Option<TokioInstant>,
    pub needs_token_refresh: bool,
    pub last_critical_sent_at: Option<TokioInstant>,
    pub total_batches_sent: u64,
    pub total_windows_packed: u64,
    pub pending_task_results: Vec<TaskResultPayload>,
    pub active_key_id: Option<String>,
    pub active_aes_key_bytes: Option<[u8; 32]>,
    pub active_config_version: Option<String>,
}

impl SenderRuntimeState {
    pub fn new() -> Self {
        Self {
            allow_background_replay: true,
            server_pressure_state: "normal".to_string(),
            throttled_until: None,
            auth_retry_after: None,
            needs_token_refresh: false,
            last_critical_sent_at: None,
            total_batches_sent: 0,
            total_windows_packed: 0,
            pending_task_results: Vec::new(),
            active_key_id: None,
            active_aes_key_bytes: None,
            active_config_version: None,
        }
    }
}

fn effective_config<'a>(config: &'a AgentConfig, state: &SenderRuntimeState) -> Cow<'a, AgentConfig> {
    if state.active_key_id.is_none() && state.active_aes_key_bytes.is_none() {
        return Cow::Borrowed(config);
    }
    let mut cloned = config.clone();
    if let Some(ref kid) = state.active_key_id {
        cloned.key_id = kid.clone();
    }
    if let Some(aes) = state.active_aes_key_bytes {
        cloned.aes_key_bytes = aes.to_vec();
    }
    Cow::Owned(cloned)
}

/// Freezes live/non-window `CollectorResult` events atomically into the durable SQLite spool
/// (`priority >= 2` for critical real-time alerts, `priority = 1` for state-cached routine batches).
pub fn freeze_live_collector_batch(
    config: &AgentConfig,
    spooler: &SqliteSpooler,
    username: &str,
    priority: BatchPriority,
    spool_priority: i32,
    state_json: Option<&str>,
    events: &[CollectorResult],
) -> Result<String, String> {
    if events.is_empty() {
        return Err("cannot freeze empty live batch".to_string());
    }
    let batch_id = Uuid::new_v4().to_string();
    let cap = config.batch_max_events.clamp(1, 1000);
    let slice = &events[..events.len().min(cap)];
    spooler
        .freeze_wire_for_endpoint(
            &batch_id,
            slice.len(),
            spool_priority,
            &[],
            state_json,
            config.use_batch_ingest,
            |epoch, seq_start| {
                if !config.use_batch_ingest {
                    let record = &slice[0];
                    let created_at = record.collected_at.clone();
                    let (wire, binary, headers) = match config.serialization_format {
                        SerializationFormat::Json => {
                            let mut payload = TelemetryPayload::with_username(
                                config.agent_id.clone(),
                                config.hostname.clone(),
                                username.to_string(),
                                batch_id.clone(),
                                created_at.clone(),
                            );
                            for ev in slice {
                                payload.add_collector(ev.clone());
                            }
                            let raw = payload.to_canonical_json_bytes().map_err(|e| e.to_string())?;
                            let (env, headers) =
                                encrypt_wire_bytes_for_config(config, &batch_id, &raw, created_at)?;
                            (serde_json::to_vec(&env).map_err(|e| e.to_string())?, false, headers)
                        }
                        SerializationFormat::Protobuf => {
                            let batch = TelemetryBatch::from_collectors(
                                batch_id.clone(),
                                config.agent_id.clone(),
                                epoch.into(),
                                config.hostname.clone(),
                                username.into(),
                                priority,
                                seq_start,
                                slice,
                            );
                            let (env, headers) = encrypt_wire_proto_for_config(
                                config,
                                &batch_id,
                                &batch.to_protobuf_bytes(),
                                created_at,
                                "",
                                CONTENT_FORMAT_PROTOBUF,
                            )?;
                            (env.encode_to_vec(), true, headers)
                        }
                    };
                    let headers_json = serde_json::to_string(&headers).map_err(|e| e.to_string())?;
                    return Ok((wire, binary, headers_json));
                }
                let (wire_payload, is_proto, hdr_json, _decoded, _wire_len) =
                    build_frozen_batch_wire_for_config(
                        config,
                        &batch_id,
                        epoch,
                        seq_start,
                        priority,
                        &config.hostname,
                        username,
                        slice,
                        None,
                        None,
                    )?;
                Ok((wire_payload, is_proto, hdr_json))
            },
        )
        .map_err(|e| format!("freeze live batch failed: {e}"))?;
    Ok(batch_id)
}

pub fn encrypt_wire_bytes_for_config(
    config: &AgentConfig,
    payload_id: &str,
    plaintext: &[u8],
    created_at: String,
) -> Result<(WireEnvelope, HashMap<String, String>), String> {
    let mut custom_headers = HashMap::new();
    custom_headers.insert(
        HEADER_PROTOCOL_VERSION.to_string(),
        PROTOCOL_VERSION.to_string(),
    );
    custom_headers.insert(HEADER_AGENT_ID.to_string(), config.agent_id.clone());
    custom_headers.insert(HEADER_PAYLOAD_ID.to_string(), payload_id.to_string());
    custom_headers.insert(HEADER_KEY_ID.to_string(), config.key_id.clone());

    let envelope = if config.crypto_scheme == "hpke" {
        let hpke = HpkeEngine::new(&config.hpke_server_pub_bytes, &config.key_id)
            .map_err(|e| format!("HPKE init error: {e}"))?;
        let (encapped_b64, nonce_b64, cipher_b64) = hpke
            .encrypt(plaintext)
            .map_err(|e| format!("HPKE encrypt error: {e}"))?;
        custom_headers.insert(HEADER_CRYPTO_SCHEME.to_string(), "hpke".to_string());
        custom_headers.insert(HEADER_ENCAPPED_KEY.to_string(), encapped_b64.clone());
        WireEnvelope::new_hpke(
            payload_id.to_string(),
            config.key_id.clone(),
            encapped_b64,
            nonce_b64,
            cipher_b64,
            created_at,
        )
    } else {
        let aes = AesGcmEngine::new(&config.aes_key_bytes)
            .map_err(|e| format!("AES init error: {e}"))?;
        let (nonce_b64, cipher_b64) = aes
            .encrypt(plaintext)
            .map_err(|e| format!("AES encrypt error: {e}"))?;
        custom_headers.insert(HEADER_CRYPTO_SCHEME.to_string(), "aes-256-gcm".to_string());
        WireEnvelope::new_aesgcm(
            payload_id.to_string(),
            config.key_id.clone(),
            nonce_b64,
            cipher_b64,
            created_at,
        )
    };
    Ok((envelope, custom_headers))
}

/// Encrypts raw plaintext bytes into a binary `WireEnvelopeProto` and matching HTTP/WS headers.
pub fn encrypt_wire_proto_for_config(
    config: &AgentConfig,
    payload_id: &str,
    plaintext: &[u8],
    created_at: String,
    compression: &str,
    content_format: &str,
) -> Result<(WireEnvelopeProto, HashMap<String, String>), String> {
    let mut custom_headers = HashMap::new();
    custom_headers.insert(
        HEADER_PROTOCOL_VERSION.to_string(),
        PROTOCOL_VERSION.to_string(),
    );
    custom_headers.insert(HEADER_AGENT_ID.to_string(), config.agent_id.clone());
    custom_headers.insert(HEADER_PAYLOAD_ID.to_string(), payload_id.to_string());
    custom_headers.insert(HEADER_KEY_ID.to_string(), config.key_id.clone());
    custom_headers.insert("Content-Type".to_string(), CONTENT_TYPE_PROTOBUF.to_string());
    custom_headers.insert(
        HEADER_CONTENT_FORMAT.to_string(),
        content_format.to_string(),
    );
    if !compression.is_empty() {
        custom_headers.insert(
            HEADER_PAYLOAD_COMPRESSION.to_string(),
            compression.to_string(),
        );
    }

    let envelope = if config.crypto_scheme == "hpke" {
        let hpke = HpkeEngine::new(&config.hpke_server_pub_bytes, &config.key_id)
            .map_err(|e| format!("HPKE init error: {e}"))?;
        let (encapped_raw, nonce_raw, cipher_raw) = hpke
            .encrypt_raw(plaintext)
            .map_err(|e| format!("HPKE encrypt error: {e}"))?;
        custom_headers.insert(HEADER_CRYPTO_SCHEME.to_string(), "hpke".to_string());
        custom_headers.insert(
            HEADER_ENCAPPED_KEY.to_string(),
            URL_SAFE.encode(&encapped_raw),
        );
        WireEnvelopeProto::new_hpke_raw(
            payload_id.to_string(),
            config.key_id.clone(),
            encapped_raw,
            nonce_raw,
            cipher_raw,
            created_at,
            compression.to_string(),
            content_format.to_string(),
        )
    } else {
        let aes = AesGcmEngine::new(&config.aes_key_bytes)
            .map_err(|e| format!("AES init error: {e}"))?;
        let (nonce_raw, cipher_raw) = aes
            .encrypt_raw(plaintext)
            .map_err(|e| format!("AES encrypt error: {e}"))?;
        custom_headers.insert(HEADER_CRYPTO_SCHEME.to_string(), "aes-256-gcm".to_string());
        WireEnvelopeProto::new_aesgcm_raw(
            payload_id.to_string(),
            config.key_id.clone(),
            nonce_raw,
            cipher_raw,
            created_at,
            compression.to_string(),
            content_format.to_string(),
        )
    };
    Ok((envelope, custom_headers))
}

/// Builds, zstd-compresses, encrypts, and size-verifies a `TelemetryBatch` within conservative
/// `< 2 MiB` wire and `< 8 MiB` decoded server limits using JSON encoding (backward-compatible helper).
/// Returns `(envelope_json, headers_json, decoded_bytes, wire_bytes)`.
#[allow(clippy::too_many_arguments)]
pub fn build_frozen_batch_wire(
    config: &AgentConfig,
    batch_id: &str,
    epoch: &str,
    seq_start: u64,
    priority: BatchPriority,
    hostname: &str,
    username: &str,
    events: &[CollectorResult],
) -> Result<(String, String, usize, usize), String> {
    build_frozen_batch_wire_with_control(
        config,
        batch_id,
        epoch,
        seq_start,
        priority,
        hostname,
        username,
        events,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_frozen_batch_wire_with_control(
    config: &AgentConfig,
    batch_id: &str,
    epoch: &str,
    seq_start: u64,
    priority: BatchPriority,
    hostname: &str,
    username: &str,
    events: &[CollectorResult],
    heartbeat: Option<PiggybackedHeartbeat>,
    task_results: Option<Vec<TaskResultPayload>>,
) -> Result<(String, String, usize, usize), String> {
    let mut batch = TelemetryBatch::from_collectors(
        batch_id.to_string(),
        config.agent_id.clone(),
        epoch.to_string(),
        hostname.to_string(),
        username.to_string(),
        priority,
        seq_start,
        events,
    );
    batch.heartbeat = heartbeat;
    batch.task_results = task_results;
    let raw_json = serde_json::to_vec(&batch).map_err(|e| e.to_string())?;
    let decoded_bytes = raw_json.len();
    if decoded_bytes > MAX_DECODED_BATCH_BYTES {
        return Err(format!(
            "decoded batch size {decoded_bytes} exceeds cap {MAX_DECODED_BATCH_BYTES}"
        ));
    }
    let compressed =
        compress_zstd(&raw_json, config.compression_level).map_err(|e| e.to_string())?;
    let created_at = batch
        .events
        .first()
        .map(|e| e.event_time.clone())
        .unwrap_or_else(|| Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    let (mut envelope, mut headers) =
        encrypt_wire_bytes_for_config(config, batch_id, &compressed, created_at)?;
    envelope = envelope.with_compression("zstd");
    headers.insert(HEADER_PAYLOAD_COMPRESSION.to_string(), "zstd".to_string());
    headers.insert("Content-Type".to_string(), CONTENT_TYPE_JSON.to_string());
    headers.insert(
        HEADER_CONTENT_FORMAT.to_string(),
        CONTENT_FORMAT_JSON.to_string(),
    );
    let envelope_json = serde_json::to_string(&envelope).map_err(|e| e.to_string())?;
    let headers_json = serde_json::to_string(&headers).map_err(|e| e.to_string())?;
    let wire_bytes = envelope_json.len() + headers_json.len();
    if wire_bytes > MAX_WIRE_BATCH_BYTES {
        return Err(format!(
            "encrypted wire batch size {wire_bytes} exceeds cap {MAX_WIRE_BATCH_BYTES}"
        ));
    }
    Ok((envelope_json, headers_json, decoded_bytes, wire_bytes))
}

/// Builds, zstd-compresses, encrypts, and size-verifies a `TelemetryBatch` in either Protobuf
/// (default) or JSON (fallback) format depending on `config.serialization_format`.
/// Returns `(wire_payload_bytes, is_protobuf, headers_json, decoded_bytes, wire_bytes)`.
#[allow(clippy::too_many_arguments)]
pub fn build_frozen_batch_wire_for_config(
    config: &AgentConfig,
    batch_id: &str,
    epoch: &str,
    seq_start: u64,
    priority: BatchPriority,
    hostname: &str,
    username: &str,
    events: &[CollectorResult],
    heartbeat: Option<PiggybackedHeartbeat>,
    task_results: Option<Vec<TaskResultPayload>>,
) -> Result<(Vec<u8>, bool, String, usize, usize), String> {
    if config.serialization_format == SerializationFormat::Json {
        let (env_json, hdr_json, decoded, wire_len) = build_frozen_batch_wire_with_control(
            config,
            batch_id,
            epoch,
            seq_start,
            priority,
            hostname,
            username,
            events,
            heartbeat,
            task_results,
        )?;
        return Ok((env_json.into_bytes(), false, hdr_json, decoded, wire_len));
    }

    let mut batch = TelemetryBatch::from_collectors(
        batch_id.to_string(),
        config.agent_id.clone(),
        epoch.to_string(),
        hostname.to_string(),
        username.to_string(),
        priority,
        seq_start,
        events,
    );
    batch.heartbeat = heartbeat;
    batch.task_results = task_results;
    let raw_proto = batch.to_protobuf_bytes();
    let decoded_bytes = raw_proto.len();
    if decoded_bytes > MAX_DECODED_BATCH_BYTES {
        return Err(format!(
            "decoded protobuf batch size {decoded_bytes} exceeds cap {MAX_DECODED_BATCH_BYTES}"
        ));
    }
    let compressed =
        compress_zstd(&raw_proto, config.compression_level).map_err(|e| e.to_string())?;
    let created_at = batch
        .events
        .first()
        .map(|e| e.event_time.clone())
        .unwrap_or_else(|| Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    let (envelope_proto, headers) = encrypt_wire_proto_for_config(
        config,
        batch_id,
        &compressed,
        created_at,
        "zstd",
        CONTENT_FORMAT_PROTOBUF,
    )?;
    let envelope_bytes = envelope_proto.encode_to_vec();
    let headers_json = serde_json::to_string(&headers).map_err(|e| e.to_string())?;
    let wire_bytes = envelope_bytes.len() + headers_json.len();
    if wire_bytes > MAX_WIRE_BATCH_BYTES {
        return Err(format!(
            "encrypted protobuf wire batch size {wire_bytes} exceeds cap {MAX_WIRE_BATCH_BYTES}"
        ));
    }
    Ok((envelope_bytes, true, headers_json, decoded_bytes, wire_bytes))
}

/// Computes the monotonic duration until the next deterministic 180s phase slot for this endpoint.
pub fn duration_until_next_slot(
    now_unix_ms: i64,
    phase_offset_secs: u64,
    window_interval_secs: u64,
) -> Duration {
    let period_ms = (window_interval_secs.max(60) as i64) * 1000;
    let phase_ms = ((phase_offset_secs as i64) * 1000).rem_euclid(period_ms);
    let rem = (now_unix_ms - phase_ms).rem_euclid(period_ms);
    let wait_ms = if rem == 0 { period_ms } else { period_ms - rem };
    Duration::from_millis(wait_ms.max(100) as u64)
}

pub fn build_host_metrics(
    cpu_opt: Option<f32>,
    mem_opt: Option<f32>,
    spool_queue_depth: usize,
) -> HostMetrics {
    HostMetrics {
        cpu_percent: cpu_opt,
        cpu_status: if cpu_opt.is_some() {
            "available".to_string()
        } else {
            "unavailable".to_string()
        },
        memory_mb: mem_opt,
        memory_status: if mem_opt.is_some() {
            "available".to_string()
        } else {
            "unavailable".to_string()
        },
        spool_queue_depth,
    }
}

/// Packs up to `K <= 9` sealed 180-second windows from SQLite into a single atomic recovery
/// batch strictly within conservative `< 2 MiB` encrypted wire and `< 8 MiB` decoded JSON caps.
pub fn pack_sealed_windows_for_recovery(
    config: &AgentConfig,
    spooler: &SqliteSpooler,
    state: &SenderRuntimeState,
    hostname: &str,
    username: &str,
) -> Result<Option<(String, usize, usize)>, String> {
    pack_sealed_windows_with_control(config, spooler, state, hostname, username, None, None)
}

#[allow(clippy::too_many_arguments)]
pub fn pack_sealed_windows_with_control(
    config: &AgentConfig,
    spooler: &SqliteSpooler,
    state: &SenderRuntimeState,
    hostname: &str,
    username: &str,
    heartbeat: Option<PiggybackedHeartbeat>,
    task_results: Option<Vec<TaskResultPayload>>,
) -> Result<Option<(String, usize, usize)>, String> {
    let pressure = spooler.pressure(
        config.spool_high_watermark_percent,
        config.spool_critical_watermark_percent,
    );
    let replay = config.recovery_packing_enabled && config.use_batch_ingest
        && state.allow_background_replay && state.server_pressure_state == "normal"
        && pressure == SpoolPressure::Normal;
    let max_k = if replay {
        config.recovery_pack_max_windows.clamp(1, DEFAULT_MAX_RECOVERY_WINDOWS)
            .min(config.batch_max_events.max(1))
    } else {
        1
    };
    let candidates = spooler
        .list_pending_sealed_windows(max_k)
        .map_err(|e| format!("failed listing sealed windows: {e}"))?;
    if candidates.is_empty() {
        return Ok(None);
    }

    let mut chosen_results: Vec<CollectorResult> = Vec::with_capacity(candidates.len());
    let mut chosen_ids: Vec<String> = Vec::with_capacity(candidates.len());
    let mut approx_decoded = 512usize;

    for (wid, sealed_at, partial, summary_payload) in candidates {
        let mut res = CollectorResult::success(
            CollectorId::WindowSummary.as_str(),
            &sealed_at,
            summary_payload,
            QualityFlags {
                exact: !partial,
                partial,
                elevated: false,
                heuristic: false,
            },
        );
        res.hostname = hostname.to_string();
        let encoded_len = |res: &CollectorResult| {
            serde_json::to_vec(res).map(|v| v.len() + 256).map_err(|e| e.to_string())
        };
        let mut item_bytes = encoded_len(&res)?;
        // Large reference lists can exceed one envelope on a busy host. Keep the
        // complete lists in the encrypted sealed row identified by window_id.
        for field in ["evidence_refs", "open_incident_ids"] {
            if item_bytes <= MAX_WIRE_BATCH_BYTES / 2 {
                break;
            }
            if let Some(refs) = res.metrics.get_mut(field).and_then(|v| v.as_array_mut()) {
                let count = refs.len();
                if count > 0 {
                    refs.clear();
                    res.metrics[format!("{field}_spooled_count")] = count.into();
                    item_bytes = encoded_len(&res)?;
                }
            }
        }

        if !chosen_results.is_empty()
            && (approx_decoded + item_bytes > MAX_DECODED_BATCH_BYTES
                || (approx_decoded + item_bytes) > (MAX_WIRE_BATCH_BYTES * 3 / 4))
        {
            break;
        }
        approx_decoded += item_bytes;
        chosen_ids.push(wid);
        chosen_results.push(res);
    }

    if chosen_results.is_empty() {
        return Ok(None);
    }

    let batch_id = Uuid::new_v4().to_string();
    let count = chosen_results.len();
    let mut captured_wire_bytes = 0usize;

    let eff = effective_config(config, state);
    spooler
        .freeze_wire_for_endpoint(
            &batch_id,
            count,
            BatchPriority::Normal.spool_level(),
            &chosen_ids,
            None,
            eff.use_batch_ingest,
            |epoch, seq_start| {
                if !eff.use_batch_ingest {
                    let record = &chosen_results[0];
                    let created_at = record.collected_at.clone();
                    let (wire, binary, headers) = match eff.serialization_format {
                        SerializationFormat::Json => {
                            let mut payload = TelemetryPayload::with_username(
                                eff.agent_id.clone(), hostname.into(), username.into(),
                                batch_id.clone(), created_at.clone(),
                            );
                            payload.add_collector(record.clone());
                            let raw = payload.to_canonical_json_bytes().map_err(|e| e.to_string())?;
                            let (env, headers) = encrypt_wire_bytes_for_config(
                                &eff, &batch_id, &raw, created_at,
                            )?;
                            (serde_json::to_vec(&env).map_err(|e| e.to_string())?, false, headers)
                        }
                        SerializationFormat::Protobuf => {
                            let batch = TelemetryBatch::from_collectors(
                                batch_id.clone(), eff.agent_id.clone(), epoch.into(),
                                hostname.into(), username.into(), BatchPriority::Normal,
                                seq_start, &chosen_results,
                            );
                            let (env, headers) = encrypt_wire_proto_for_config(
                                &eff, &batch_id, &batch.to_protobuf_bytes(), created_at,
                                "", CONTENT_FORMAT_PROTOBUF,
                            )?;
                            (env.encode_to_vec(), true, headers)
                        }
                    };
                    let headers = serde_json::to_string(&headers).map_err(|e| e.to_string())?;
                    captured_wire_bytes = wire.len() + headers.len();
                    return Ok((wire, binary, headers));
                }
                let (wire_payload, is_proto, hdr_json, _decoded, wire_len) =
                    build_frozen_batch_wire_for_config(
                        &eff,
                        &batch_id,
                        epoch,
                        seq_start,
                        BatchPriority::Normal,
                        hostname,
                        username,
                        &chosen_results,
                        heartbeat.clone(),
                        task_results.clone(),
                    )?;
                captured_wire_bytes = wire_len;
                Ok((wire_payload, is_proto, hdr_json))
            },
        )
        .map_err(|e| format!("freeze recovery batch failed: {e}"))?;

    Ok(Some((batch_id, count, captured_wire_bytes)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DrainStepOutcome {
    Idle,
    SentBatch { batch_id: String, events: usize },
    Throttled { retry_after_ms: u64 },
    AuthExpired,
    TransientError { retry_after_ms: u64 },
}

async fn apply_control_directive(
    config: &AgentConfig,
    spooler: &SqliteSpooler,
    transport: &InsiTransportClient,
    runtime: &mut SenderRuntimeState,
    directive: BatchControlDirective,
) {
    if let Some(p) = directive.pressure_state {
        runtime.server_pressure_state = p;
    }
    if let Some(allow) = directive.allow_background_replay {
        runtime.allow_background_replay = allow;
    }
    if let Some(ref upd) = directive.config_update {
        let new_tok = upd.get("agent_token").and_then(|v| v.as_str());
        let new_kid = upd.get("key_id").and_then(|v| v.as_str());
        let new_aes = upd.get("aes_key_base64").and_then(|v| v.as_str());
        if let Some(tok) = new_tok {
            transport.set_agent_token(Some(tok.to_string()));
        }
        if let Some(kid) = new_kid {
            runtime.active_key_id = Some(kid.to_string());
        }
        if let Some(aes_b64) = new_aes {
            if let Ok(decoded) = URL_SAFE.decode(aes_b64).or_else(|_| STANDARD.decode(aes_b64)) {
                if let Ok(arr) = <[u8; 32]>::try_from(decoded.as_slice()) {
                    runtime.active_aes_key_bytes = Some(arr);
                }
            }
        }
        if new_tok.is_some() || new_kid.is_some() || new_aes.is_some() {
            if let Some(cfg_path) = config.active_config_path() {
                if let Err(e) =
                    AgentConfig::rotate_credentials_on_disk(&cfg_path, new_tok, new_kid, new_aes)
                {
                    eprintln!("[Sender] Failed persisting control credential rotation: {e}");
                }
            }
        }
    }
    let eff = effective_config(config, runtime);
    if let (Some(matrix_val), Some(sig_hex)) = (directive.policy_matrix, directive.signature_hmac) {
        match crate::engine::policy_matrix::verify_signed_policy_matrix_hmac(
            &matrix_val,
            &sig_hex,
            &eff.aes_key_bytes,
        ) {
            Ok(matrix) => {
                runtime.active_config_version = Some(matrix.policy_version.clone());
                let _ = matrix.save_to_path(std::path::Path::new(&eff.policy_matrix_path));
                crate::engine::policy_matrix::set_active_policy_matrix(matrix);
            }
            Err(e) => {
                eprintln!("[Sender] Ignoring invalid server PolicyMatrix signature: {e}");
            }
        }
    }
    for task in directive.pending_tasks {
        println!(
            "[ControlPlane] Executing server task: {} (id={})",
            task.command, task.task_id
        );
        if eff.egress_profile != EgressProfile::Strict {
            let _ = transport.send_task_ack(&eff.agent_id, &task.task_id).await;
        }
        let (exit_code, msg) = crate::control::execute_remote_task_with_context(
            &task,
            &eff.server_url,
            Some(&eff.aes_key_bytes),
            Some(eff.as_ref()),
            Some(spooler),
        );
        if exit_code == 0 && task.command == "apply_signed_policy" {
            let ver = crate::engine::policy_matrix::get_active_policy_matrix().policy_version;
            if !ver.is_empty() {
                runtime.active_config_version = Some(ver);
            }
        }
        runtime.pending_task_results.push(TaskResultPayload {
            agent_id: eff.agent_id.clone(),
            task_id: task.task_id,
            status: if exit_code == 0 {
                "success".into()
            } else {
                "failed".into()
            },
            exit_code,
            message: msg,
            timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        });
    }
}

/// Drains one pending spool record respecting priority, `429`/`503` backoff, and `401` preservation.
async fn drain_spool_slice_inner(
    config: &AgentConfig,
    spooler: &SqliteSpooler,
    transport: &InsiTransportClient,
    state_cache: &AsyncMutex<TelemetryStateCache>,
    runtime: &mut SenderRuntimeState,
    min_priority: Option<i32>,
    allow_inline_401_refresh: bool,
) -> (DrainStepOutcome, Option<BatchControlDirective>) {
    let backlog = match min_priority {
        Some(min_p) => spooler.peek_batch_with_min_priority(16, min_p),
        None => spooler.peek_batch(16),
    };
    let backlog = match backlog {
        Ok(records) => records,
        Err(e) => {
            eprintln!("[Sender] Unable to read spool: {e}");
            return (
                DrainStepOutcome::TransientError {
                    retry_after_ms: 5_000,
                },
                None,
            );
        }
    };

    for rec in backlog {
        if let Some(min_p) = min_priority {
            if rec.endpoint_kind == "batch"
                && min_p >= 2
                && rec.sequence_end > 0
                && !spooler.has_pending_priority_at_or_above(min_p)
            {
                break;
            }
        }

        let headers = match serde_json::from_str::<HashMap<String, String>>(&rec.headers_json) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("[Sender] Quarantining malformed record {}: {e}", rec.payload_id);
                let _ = spooler.quarantine(rec.id, "malformed_headers_json");
                continue;
            }
        };

        if rec.endpoint_kind == "batch" {
            let expected_events = (rec.expected_event_count > 0).then_some(rec.expected_event_count);
            let is_proto = rec.wire_bytes.is_some()
                || headers
                    .get("Content-Type")
                    .or_else(|| headers.get("content-type"))
                    .is_some_and(|v| v.contains(CONTENT_TYPE_PROTOBUF));
            let wire_slice: &[u8] = match rec.wire_bytes {
                Some(ref bytes) => bytes.as_slice(),
                None => rec.envelope_json.as_bytes(),
            };
            match transport
                .send_batch_wire(
                    wire_slice,
                    is_proto,
                    &headers,
                    &rec.payload_id,
                    expected_events,
                    false,
                    config.compression_level,
                )
                .await
            {
                Ok(BatchUploadOutcome::Accepted(ack)) => {
                    if let Err(e) = spooler.retire_acknowledged_batch(
                        rec.id,
                        &ack.batch_id,
                        &config.agent_id,
                        ack.accepted_events,
                        config.receipt_retention_hours,
                    ) {
                        eprintln!("[Sender] ACK received but durable retirement failed: {e}");
                        return (
                            DrainStepOutcome::TransientError {
                                retry_after_ms: 5_000,
                            },
                            ack.control,
                        );
                    }
                    if let Some(state_json) = rec.state_json {
                        if let Ok(pending) = serde_json::from_str::<PendingState>(&state_json) {
                            state_cache.lock().await.commit_transmission(pending);
                        }
                    }
                    runtime.total_batches_sent += 1;
                    runtime.throttled_until = None;
                    runtime.auth_retry_after = None;
                    runtime.needs_token_refresh = false;
                    return (
                        DrainStepOutcome::SentBatch {
                            batch_id: ack.batch_id,
                            events: ack.accepted_events,
                        },
                        ack.control,
                    );
                }
                Ok(BatchUploadOutcome::Throttled {
                    retry_after_ms,
                    reason,
                }) => {
                    eprintln!(
                        "[Sender] Server throttled batch {}: {} ({}ms)",
                        rec.payload_id, reason, retry_after_ms
                    );
                    runtime.throttled_until =
                        Some(TokioInstant::now() + Duration::from_millis(retry_after_ms));
                    return (DrainStepOutcome::Throttled { retry_after_ms }, None);
                }
                Ok(BatchUploadOutcome::AuthExpired { status, reason }) => {
                    eprintln!(
                        "[Sender] Auth expired (HTTP {status}: {reason}); preserving frozen batch {}",
                        rec.payload_id
                    );
                    runtime.needs_token_refresh = true;
                    if allow_inline_401_refresh {
                        if let Some(ref enroll_tok) = config.enrollment_token {
                            let epoch = spooler.ensure_epoch().unwrap_or_default();
                            if let Ok(Some(new_token)) = transport
                                .register_agent(&config.agent_id, &config.hostname, &epoch, enroll_tok)
                                .await
                            {
                                runtime.needs_token_refresh = false;
                                if let Some(cfg_path) = config.active_config_path() {
                                    if let Err(e) = AgentConfig::rotate_credentials_on_disk(
                                        &cfg_path,
                                        Some(&new_token),
                                        None,
                                        None,
                                    ) {
                                        eprintln!(
                                            "[Sender] Failed persisting refreshed agent_token to disk: {e}"
                                        );
                                    }
                                }
                            }
                        }
                    }
                    runtime.auth_retry_after =
                        Some(TokioInstant::now() + Duration::from_secs(15));
                    return (DrainStepOutcome::AuthExpired, None);
                }
                Ok(BatchUploadOutcome::PermanentRejected { status, reason }) => {
                    eprintln!(
                        "[Sender] Quarantining permanently rejected batch {} (HTTP {}): {}",
                        rec.payload_id, status, reason
                    );
                    let _ = spooler.quarantine(rec.id, &format!("http_{status}: {reason}"));
                }
                Err(e) => {
                    eprintln!("[Sender] Batch {} not acknowledged: {e}", rec.payload_id);
                    let _ = spooler.increment_retry(rec.id);
                    let shift = rec.retry_count.clamp(0, 6) as u32;
                    let ms = (1000u64 << shift).min(60_000);
                    return (
                        DrainStepOutcome::TransientError { retry_after_ms: ms },
                        None,
                    );
                }
            }
        } else {
            let is_proto = rec.wire_bytes.is_some()
                || headers
                    .get("Content-Type")
                    .or_else(|| headers.get("content-type"))
                    .is_some_and(|v| v.contains(CONTENT_TYPE_PROTOBUF));
            let wire_slice: &[u8] = match rec.wire_bytes {
                Some(ref bytes) => bytes.as_slice(),
                None => rec.envelope_json.as_bytes(),
            };
            if let Err(e) = transport
                .send_telemetry_wire(wire_slice, is_proto, &headers)
                .await
            {
                let _ = spooler.increment_retry(rec.id);
                let shift = rec.retry_count.clamp(0, 6) as u32;
                let ms = (1000u64 << shift).min(60_000);
                eprintln!("[Sender] Legacy envelope {} not acknowledged: {e}", rec.payload_id);
                return (
                    DrainStepOutcome::TransientError { retry_after_ms: ms },
                    None,
                );
            }
            if let Err(_e) = spooler.retire_acknowledged_batch(
                rec.id,
                &rec.payload_id,
                &config.agent_id,
                rec.expected_event_count,
                config.receipt_retention_hours,
            ) {
                return (
                    DrainStepOutcome::TransientError {
                        retry_after_ms: 5_000,
                    },
                    None,
                );
            }
            if let Some(state_json) = rec.state_json {
                if let Ok(pending) = serde_json::from_str::<PendingState>(&state_json) {
                    state_cache.lock().await.commit_transmission(pending);
                }
            }
            runtime.total_batches_sent += 1;
            return (
                DrainStepOutcome::SentBatch {
                    batch_id: rec.payload_id,
                    events: rec.expected_event_count,
                },
                None,
            );
        }
    }

    (DrainStepOutcome::Idle, None)
}

pub async fn drain_spool_slice(
    config: &AgentConfig,
    spooler: &SqliteSpooler,
    transport: &InsiTransportClient,
    state_cache: &AsyncMutex<TelemetryStateCache>,
    runtime: &mut SenderRuntimeState,
    min_priority: Option<i32>,
) -> DrainStepOutcome {
    let allow_401_refresh = config.egress_profile != EgressProfile::Strict;
    let (outcome, _) = drain_spool_slice_inner(
        config,
        spooler,
        transport,
        state_cache,
        runtime,
        min_priority,
        allow_401_refresh,
    )
    .await;
    outcome
}

/// Executes ONE scheduled 180s communication slot.
///
/// Under `EgressProfile::Strict`, enforces an absolute ceiling of **1 HTTP request per slot**
/// counting policy refresh, telemetry upload, heartbeat, task result delivery, token refresh, and retries together.
pub async fn execute_scheduled_slot<F>(
    config: &AgentConfig,
    spooler: &SqliteSpooler,
    transport: &InsiTransportClient,
    state_cache: &AsyncMutex<TelemetryStateCache>,
    runtime: &mut SenderRuntimeState,
    status_provider: &HostStatusProvider,
    mut sample_host_metrics: F,
) where
    F: FnMut() -> (Option<f32>, Option<f32>),
{
    if let Some(until) = runtime.throttled_until {
        if TokioInstant::now() < until {
            return;
        }
    }

    let active_user = crate::core::session::get_active_console_username()
        .unwrap_or_else(|| config.username.clone());
    let (cpu_opt, mem_opt) = sample_host_metrics();
    let host_metrics = build_host_metrics(cpu_opt, mem_opt, spooler.queue_depth());
    let hb_status = if spooler.pressure(
        config.spool_high_watermark_percent,
        config.spool_critical_watermark_percent,
    ) == SpoolPressure::Critical
    {
        "degraded".to_string()
    } else {
        "healthy".to_string()
    };

    if config.egress_profile == EgressProfile::Strict {
        // Strict budget = 1 HTTP request total per slot across ALL egress traffic classes.
        if runtime.needs_token_refresh {
            if let Some(ref enroll_tok) = config.enrollment_token {
                let epoch = spooler.ensure_epoch().unwrap_or_default();
                if let Ok(Some(new_token)) = transport
                    .register_agent(&config.agent_id, &config.hostname, &epoch, enroll_tok)
                    .await
                {
                    runtime.needs_token_refresh = false;
                    if let Some(cfg_path) = config.active_config_path() {
                        let _ = AgentConfig::rotate_credentials_on_disk(
                            &cfg_path,
                            Some(&new_token),
                            None,
                            None,
                        );
                    }
                }
                // Entire 1-request HTTP budget spent for this slot; telemetry waits cleanly in spool.
                if let Ok(mut reg) = ProcessRegistry::global().lock() {
                    reg.prune_expired(Utc::now().timestamp_millis());
                }
                let _ = spooler.purge_expired_receipts();
                return;
            }
        }

        let cfg_ver = runtime
            .active_config_version
            .as_deref()
            .unwrap_or(&status_provider.config_version)
            .to_string();
        let piggy_hb = PiggybackedHeartbeat {
            hostname: config.hostname.clone(),
            ip_address: status_provider.local_ip.clone(),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            status: hb_status.clone(),
            metrics: host_metrics.clone(),
            config_version: cfg_ver,
        };
        let has_existing_pending = spooler
            .peek_batch(1)
            .map(|v| !v.is_empty())
            .unwrap_or(false);

        let staged_tasks_for_pack = if !has_existing_pending && !runtime.pending_task_results.is_empty()
        {
            Some(runtime.pending_task_results.clone())
        } else {
            None
        };

        let packed_now = if !has_existing_pending && (config.use_batch_ingest || staged_tasks_for_pack.is_none()) {
            match pack_sealed_windows_with_control(
                config,
                spooler,
                runtime,
                &config.hostname,
                &active_user,
                Some(piggy_hb.clone()),
                staged_tasks_for_pack.clone(),
            ) {
                Ok(Some((bid, count, bytes))) => {
                    runtime.total_windows_packed += count as u64;
                    println!(
                        "[Sender/Strict] Packed {count} sealed window(s) into single-exchange batch {bid} ({bytes} wire bytes)"
                    );
                    true
                }
                Ok(None) => false,
                Err(e) => {
                    eprintln!("[Sender/Strict] Recovery packing deferred: {e}");
                    false
                }
            }
        } else {
            false
        };

        // A control-only slot uses the existing task-result route without inventing a telemetry event.
        if !has_existing_pending && !packed_now {
            if let Some(task) = runtime.pending_task_results.first() {
                match transport.send_task_result(task).await {
                    Ok(()) => { runtime.pending_task_results.remove(0); }
                    Err(TransportError::ServerRejected(401 | 403, _)) => runtime.needs_token_refresh = true,
                    Err(TransportError::ServerRejected(429 | 503, _)) => {
                        runtime.throttled_until = Some(TokioInstant::now() + Duration::from_secs(5));
                    }
                    Err(e) => eprintln!("[Sender/Strict] Task result remains pending: {e}"),
                }
                return;
            }
        }
        if packed_now && staged_tasks_for_pack.is_some() {
            runtime.pending_task_results.clear();
        }

        let has_any_batch_now = spooler
            .peek_batch(1)
            .map(|v| !v.is_empty())
            .unwrap_or(false);

        if has_any_batch_now {
            let (_outcome, control_opt) = drain_spool_slice_inner(
                config,
                spooler,
                transport,
                state_cache,
                runtime,
                None,
                false, // Never spend a 2nd HTTP call on 401 within this same slot!
            )
            .await;
            if let Some(directive) = control_opt {
                apply_control_directive(config, spooler, transport, runtime, directive).await;
            }
        } else {
            // Spool empty & no pending task results: send ONE heartbeat HTTP exchange which also receives policy & control info.
            let cfg_ver = runtime
                .active_config_version
                .as_deref()
                .unwrap_or(&status_provider.config_version)
                .to_string();
            let hb_req = HeartbeatRequest {
                agent_id: config.agent_id.clone(),
                hostname: config.hostname.clone(),
                ip_address: status_provider.local_ip.clone(),
                agent_version: env!("CARGO_PKG_VERSION").to_string(),
                status: hb_status,
                metrics: host_metrics,
                config_version: cfg_ver,
            };
            match transport.send_heartbeat(&hb_req).await {
                Ok(hb_resp) => {
                    let mut directive = hb_resp.control.unwrap_or_default();
                    if directive.pending_tasks.is_empty() && !hb_resp.pending_tasks.is_empty() {
                        directive.pending_tasks = hb_resp.pending_tasks;
                    }
                    if directive.config_update.is_none() {
                        directive.config_update = hb_resp.config_update;
                    }
                    apply_control_directive(config, spooler, transport, runtime, directive).await;
                }
                Err(TransportError::ServerRejected(401 | 403, _)) => {
                    runtime.needs_token_refresh = true;
                    runtime.auth_retry_after =
                        Some(TokioInstant::now() + Duration::from_secs(15));
                }
                Err(_) => {}
            }
        }

        if let Ok(mut reg) = ProcessRegistry::global().lock() {
            reg.prune_expired(Utc::now().timestamp_millis());
        }
        let _ = spooler.purge_expired_receipts();
        return;
    }

    // Default profile: responsive policy + multi-batch recovery + heartbeat + immediate task result delivery
    if runtime.needs_token_refresh {
        if let Some(ref enroll_tok) = config.enrollment_token {
            let epoch = spooler.ensure_epoch().unwrap_or_default();
            if let Ok(Some(new_token)) = transport
                .register_agent(&config.agent_id, &config.hostname, &epoch, enroll_tok)
                .await
            {
                runtime.needs_token_refresh = false;
                if let Some(cfg_path) = config.active_config_path() {
                    let _ = AgentConfig::rotate_credentials_on_disk(
                        &cfg_path,
                        Some(&new_token),
                        None,
                        None,
                    );
                }
            }
        }
    }

    if let Ok(policy) = transport.fetch_policy(&config.agent_id).await {
        if let Some(th) = policy.throttle_hint {
            runtime.server_pressure_state = th.pressure_state;
            runtime.allow_background_replay = th.allow_background_replay;
        }
        if let (Some(matrix_val), Some(sig_hex)) = (policy.policy_matrix, policy.signature_hmac) {
            let eff_key = runtime
                .active_aes_key_bytes
                .as_ref()
                .map(|a| a.as_slice())
                .unwrap_or(&config.aes_key_bytes);
            match crate::engine::policy_matrix::verify_signed_policy_matrix_hmac(
                &matrix_val,
                &sig_hex,
                eff_key,
            ) {
                Ok(matrix) => {
                    runtime.active_config_version = Some(matrix.policy_version.clone());
                    let _ = matrix.save_to_path(std::path::Path::new(&config.policy_matrix_path));
                    crate::engine::policy_matrix::set_active_policy_matrix(matrix);
                }
                Err(e) => {
                    eprintln!("[Sender] Ignoring invalid server PolicyMatrix signature: {e}");
                }
            }
        }
    }

    match pack_sealed_windows_with_control(
        config,
        spooler,
        runtime,
        &config.hostname,
        &active_user,
        None,
        None,
    ) {
        Ok(Some((bid, count, bytes))) => {
            runtime.total_windows_packed += count as u64;
            println!(
                "[Sender] Packed {count} sealed window(s) into recovery batch {bid} ({bytes} wire bytes)"
            );
        }
        Ok(None) => {}
        Err(e) => eprintln!("[Sender] Recovery packing deferred: {e}"),
    }

    // Cap reconnect burst rate in Default profile to protect HDD ingest servers from thundering herds.
    let max_drain: usize = if runtime.server_pressure_state == "normal" && runtime.allow_background_replay {
        4
    } else {
        1
    };
    for drain_idx in 0..max_drain {
        let (out, ctrl) = drain_spool_slice_inner(
            config,
            spooler,
            transport,
            state_cache,
            runtime,
            None,
            true,
        )
        .await;
        if let Some(d) = ctrl {
            apply_control_directive(config, spooler, transport, runtime, d).await;
        }
        match out {
            DrainStepOutcome::SentBatch { .. } => {
                if drain_idx + 1 < max_drain
                    && runtime.server_pressure_state == "normal"
                    && runtime.allow_background_replay
                {
                    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                    continue;
                }
                break;
            }
            _ => break,
        }
    }

    // Flush any pending task results from prior slot before/after heartbeat in Default profile
    let pending_to_flush: Vec<TaskResultPayload> = std::mem::take(&mut runtime.pending_task_results);
    for res in pending_to_flush {
        if transport.send_task_result(&res).await.is_err() {
            runtime.pending_task_results.push(res);
            break;
        }
    }

    let cfg_ver = runtime
        .active_config_version
        .as_deref()
        .unwrap_or(&status_provider.config_version)
        .to_string();
    let hb_req = HeartbeatRequest {
        agent_id: config.agent_id.clone(),
        hostname: config.hostname.clone(),
        ip_address: status_provider.local_ip.clone(),
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        status: hb_status,
        metrics: host_metrics,
        config_version: cfg_ver,
    };
    match transport.send_heartbeat(&hb_req).await {
        Ok(hb_resp) => {
            let mut directive = hb_resp.control.unwrap_or_default();
            if directive.pending_tasks.is_empty() && !hb_resp.pending_tasks.is_empty() {
                directive.pending_tasks = hb_resp.pending_tasks;
            }
            if directive.config_update.is_none() {
                directive.config_update = hb_resp.config_update;
            }
            apply_control_directive(config, spooler, transport, runtime, directive).await;
            let ready: Vec<TaskResultPayload> = std::mem::take(&mut runtime.pending_task_results);
            for res in ready {
                if transport.send_task_result(&res).await.is_err() {
                    runtime.pending_task_results.push(res);
                    break;
                }
            }
        }
        Err(TransportError::ServerRejected(401 | 403, _)) => {
            runtime.needs_token_refresh = true;
            runtime.auth_retry_after = Some(TokioInstant::now() + Duration::from_secs(15));
        }
        Err(_) => {}
    }

    if let Ok(mut reg) = ProcessRegistry::global().lock() {
        reg.prune_expired(Utc::now().timestamp_millis());
    }
    let _ = spooler.purge_expired_receipts();
}

/// Runs the single outbound sender task owning ALL routine, critical, health, retry, and control traffic.
#[allow(clippy::too_many_arguments)]
pub async fn run_unified_sender_loop<F>(
    config: Arc<AgentConfig>,
    spooler: Arc<SqliteSpooler>,
    transport: Arc<InsiTransportClient>,
    state_cache: Arc<AsyncMutex<TelemetryStateCache>>,
    status_provider: HostStatusProvider,
    phase_offset_secs: impl Into<Option<u64>>,
    mut cmd_rx: mpsc::Receiver<SenderCommand>,
    mut sample_host_metrics: F,
) where
    F: FnMut() -> (Option<f32>, Option<f32>) + Send + 'static,
{
    let mut runtime = SenderRuntimeState::new();
    let phase_offset_secs = phase_offset_secs.into();
    let initial_wait = duration_until_next_slot(
        Utc::now().timestamp_millis(),
        phase_offset_secs.unwrap_or_default(),
        config.window_interval_secs,
    );
    let mut next_slot = TokioInstant::now() + initial_wait;
    let hb_enabled = config.egress_profile != EgressProfile::Strict;
    let hb_interval = Duration::from_secs(config.heartbeat_interval_secs.max(5));
    let mut next_hb = TokioInstant::now() + Duration::from_secs(2);

    loop {
        let now_inst = TokioInstant::now();
        let sleep_dur = next_slot.saturating_duration_since(now_inst);
        let hb_sleep_dur = next_hb.saturating_duration_since(now_inst);
        tokio::select! {
            _ = tokio::time::sleep(sleep_dur), if phase_offset_secs.is_some() => {
                execute_scheduled_slot(
                    &config,
                    &spooler,
                    &transport,
                    &state_cache,
                    &mut runtime,
                    &status_provider,
                    &mut sample_host_metrics,
                ).await;
                let wait = duration_until_next_slot(
                    Utc::now().timestamp_millis(),
                    phase_offset_secs.unwrap_or_default(),
                    config.window_interval_secs,
                );
                next_slot = TokioInstant::now() + wait;
                if hb_enabled {
                    next_hb = TokioInstant::now() + hb_interval;
                }
            }
            _ = tokio::time::sleep(hb_sleep_dur), if hb_enabled => {
                execute_scheduled_slot(
                    &config,
                    &spooler,
                    &transport,
                    &state_cache,
                    &mut runtime,
                    &status_provider,
                    &mut sample_host_metrics,
                ).await;
                next_hb = TokioInstant::now() + hb_interval;
            }
            maybe_cmd = cmd_rx.recv() => {
                match maybe_cmd {
                    Some(SenderCommand::WakeCritical) => {
                        if config.egress_profile == EgressProfile::Strict {
                            continue;
                        }
                        if let Some(until) = runtime.throttled_until {
                            if TokioInstant::now() < until {
                                continue;
                            }
                        }
                        for _ in 0..4 {
                            if !spooler.has_pending_priority_at_or_above(2) {
                                break;
                            }
                            if let Some(last) = runtime.last_critical_sent_at {
                                let min_gap = Duration::from_millis(config.critical_lane_min_interval_ms);
                                let elapsed = TokioInstant::now().saturating_duration_since(last);
                                if elapsed < min_gap {
                                    tokio::time::sleep(min_gap - elapsed).await;
                                }
                            }
                            let (outcome, ctrl) = drain_spool_slice_inner(&config, &spooler, &transport, &state_cache, &mut runtime, Some(2), true).await;
                            if let Some(d) = ctrl {
                                apply_control_directive(&config, &spooler, &transport, &mut runtime, d).await;
                            }
                            match outcome {
                                DrainStepOutcome::SentBatch { .. } => {
                                    runtime.last_critical_sent_at = Some(TokioInstant::now());
                                }
                                _ => break,
                            }
                        }
                    }
                    Some(SenderCommand::FlushOnce) => {
                        execute_scheduled_slot(
                            &config,
                            &spooler,
                            &transport,
                            &state_cache,
                            &mut runtime,
                            &status_provider,
                            &mut sample_host_metrics,
                        ).await;
                        if hb_enabled {
                            next_hb = TokioInstant::now() + hb_interval;
                        }
                    }
                    Some(SenderCommand::WakeRoutine) => {
                        if config.egress_profile == EgressProfile::Strict {
                            continue;
                        }
                        if let Some(until) = runtime.throttled_until {
                            if TokioInstant::now() < until {
                                continue;
                            }
                        }
                        for _ in 0..4 {
                            let (outcome, ctrl) = drain_spool_slice_inner(&config, &spooler, &transport, &state_cache, &mut runtime, None, true).await;
                            if let Some(d) = ctrl {
                                apply_control_directive(&config, &spooler, &transport, &mut runtime, d).await;
                            }
                            match outcome {
                                DrainStepOutcome::SentBatch { .. } => continue,
                                _ => break,
                            }
                        }
                        let ready: Vec<TaskResultPayload> = std::mem::take(&mut runtime.pending_task_results);
                        for res in ready {
                            if transport.send_task_result(&res).await.is_err() {
                                runtime.pending_task_results.push(res);
                                break;
                            }
                        }
                    }
                    Some(SenderCommand::Shutdown) | None => break,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::window::{WindowBounds, WindowReducerState};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_stub_batch_server(
        status: u16,
        body_fn: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> (std::net::SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        let body_fn = Arc::new(body_fn);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let bf = body_fn.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let resp_body = bf(&req);
                    let resp = format!(
                        "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (addr, hits, handle)
    }

    #[test]
    fn pack_sealed_windows_for_recovery_packs_up_to_9_windows_within_caps() {
        let mut cfg = AgentConfig::test_default();
        cfg.recovery_packing_enabled = true;
        cfg.recovery_pack_max_windows = 9;
        let path = std::env::temp_dir().join(format!("insiedr-pack-{}.sqlite", Uuid::new_v4()));
        let spooler = SqliteSpooler::new(&path, 500).unwrap();
        spooler.init_boot_generation(1_700_000_000).unwrap();

        let mut b = WindowBounds::for_timestamp_ms(1_700_000_000_000, 0);
        for i in 0..15 {
            let mut w = WindowReducerState::new("ep-pack", b, 1, "v1", i);
            w.increment_counter("process_starts", 5 + i as u64);
            let sealed = w.into_sealed_record(b.end_unix_ms);
            spooler.seal_window_atomic(&sealed, &w, None).unwrap();
            b = WindowBounds::for_timestamp_ms(b.end_unix_ms, 0);
        }
        assert_eq!(spooler.count_windows_by_status("sealed"), 15);

        let runtime = SenderRuntimeState::new();
        let (bid1, count1, wire1) =
            pack_sealed_windows_for_recovery(&cfg, &spooler, &runtime, "WIN-PACK", "alice")
                .unwrap()
                .unwrap();
        assert_eq!(count1, 9);
        assert!(wire1 < MAX_WIRE_BATCH_BYTES);
        assert_eq!(spooler.count_windows_by_status("frozen"), 9);
        assert_eq!(spooler.count_windows_by_status("sealed"), 6);

        let (bid2, count2, _) =
            pack_sealed_windows_for_recovery(&cfg, &spooler, &runtime, "WIN-PACK", "alice")
                .unwrap()
                .unwrap();
        assert_eq!(count2, 6);
        assert_ne!(bid1, bid2);
        assert_eq!(spooler.count_windows_by_status("sealed"), 0);
        assert_eq!(spooler.count_windows_by_status("frozen"), 15);

        drop(spooler);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("lock"));
        let _ = std::fs::remove_file(path.with_extension("key"));
    }

    #[tokio::test]
    async fn strict_profile_holds_critical_and_401_preserves_frozen_batch() {
        let (addr_401, hits_401, h1) = spawn_stub_batch_server(401, |_| {
            r#"{"ok":false,"error":"token expired"}"#.to_string()
        })
        .await;

        let mut cfg = AgentConfig::test_default();
        cfg.server_url = format!("http://{addr_401}");
        cfg.egress_profile = EgressProfile::Strict;
        cfg.window_interval_secs = 180;
        let spooler = Arc::new(SqliteSpooler::new(":memory:", 50).unwrap());
        spooler.init_boot_generation(1_700_000_000).unwrap();

        let crit = CollectorResult {
            status: "critical".to_string(),
            ..CollectorResult::success(
                "ioa-alerts",
                "2026-11-26T10:00:00.000Z",
                serde_json::json!({"alert_count": 1}),
                QualityFlags::default(),
            )
        };
        spooler
            .freeze_batch_atomic("batch-crit-1", 1, 2, &[], None, |ep, seq| {
                let (e, h, _, _) = build_frozen_batch_wire(
                    &cfg,
                    "batch-crit-1",
                    ep,
                    seq,
                    BatchPriority::Critical,
                    "WIN-1",
                    "alice",
                    &[crit],
                )?;
                Ok((e, h))
            })
            .unwrap();

        let (tx, rx) = mpsc::channel(8);
        let transport = Arc::new(InsiTransportClient::new(&cfg.server_url));
        let cache = Arc::new(AsyncMutex::new(TelemetryStateCache::new(300)));
        let cfg_arc = Arc::new(cfg.clone());
        let sender_handle = tokio::spawn(run_unified_sender_loop(
            cfg_arc.clone(),
            spooler.clone(),
            transport.clone(),
            cache.clone(),
            HostStatusProvider {
                local_ip: "127.0.0.1".into(),
                config_version: "v1".into(),
            },
            42,
            rx,
            || (Some(1.0), Some(20.0)),
        ));
        tx.send(SenderCommand::WakeCritical).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(hits_401.load(Ordering::SeqCst), 0, "Strict profile must not transmit out-of-slot");
        let _ = tx.send(SenderCommand::Shutdown).await;
        let _ = sender_handle.await;

        let mut rt = SenderRuntimeState::new();
        let out = drain_spool_slice(&cfg, &spooler, &transport, &cache, &mut rt, None).await;
        assert_eq!(out, DrainStepOutcome::AuthExpired);
        assert_eq!(spooler.queue_depth(), 1);
        assert_eq!(spooler.health_metrics().quarantined_count, 0);
        h1.abort();
    }

    #[tokio::test]
    async fn strict_slot_enforces_single_http_request_boundary_and_receives_control_info() {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;

        let cfg = {
            let mut c = AgentConfig::test_default();
            c.egress_profile = EgressProfile::Strict;
            c.serialization_format = SerializationFormat::Json;
            c.policy_matrix_path = std::env::temp_dir()
                .join(format!("insiedr-strict-pol-{}.json", Uuid::new_v4()))
                .to_string_lossy()
                .to_string();
            c
        };

        let policy_json = serde_json::json!({
            "policy_version": "v99-strict-control",
            "audit_only_mode": true,
            "warn_timeout_secs": 30,
            "offline_warn_fallback": "audit",
            "rules": []
        });
        let canonical = serde_json::to_string(&policy_json).unwrap();
        let mut mac = <Hmac<Sha256>>::new_from_slice(&cfg.aes_key_bytes).unwrap();
        mac.update(canonical.as_bytes());
        let sig_hex: String = mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect();

        let task_obj = crate::protocol::heartbeat::RemoteTask {
            task_id: Uuid::new_v4().to_string(),
            command: "unknown_test_control_cmd".to_string(),
            params: serde_json::json!({}),
            signature: None,
        };
        let mut signed_task = task_obj.clone();
        signed_task.signature = Some(crate::control::sign_task(&task_obj, &cfg.aes_key_bytes).unwrap());

        let requests_seen: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
        let requests_bg = requests_seen.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let policy_clone = policy_json.clone();
        let sig_clone = sig_hex.clone();
        let task_clone = signed_task.clone();

        let srv = tokio::spawn(async move {
            let mut call_num = 0usize;
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                call_num += 1;
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let hdr_end = loop {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break 0;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                };
                let hdr_str = String::from_utf8_lossy(&req_buf[..hdr_end]).to_string();
                let cl = hdr_str
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|s| s.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                while req_buf.len() < hdr_end + 4 + cl {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                }
                let first_line = hdr_str.lines().next().unwrap_or("").to_string();
                requests_bg.lock().unwrap().push(first_line);

                // Slot 1 returns 202 with control info (PolicyMatrix + pending_task) in the same exchange.
                // Slot 2 returns 503 Retry-After (must NOT trigger an immediate HTTP retry in the same slot).
                let (status_line, body) = if call_num == 1 {
                    let body_raw = String::from_utf8_lossy(&req_buf[hdr_end + 4..]).to_string();
                    let env: serde_json::Value = serde_json::from_str(&body_raw).unwrap();
                    let bid = env["payload_id"].as_str().unwrap().to_string();
                    (
                        "HTTP/1.1 202 Accepted",
                        serde_json::json!({
                            "ok": true,
                            "batch_id": bid,
                            "status": "durably_accepted",
                            "accepted_events": 1,
                            "duplicate": false,
                            "control": {
                                "policy_version": "v99-strict-control",
                                "pressure_state": "elevated",
                                "allow_background_replay": false,
                                "policy_matrix": policy_clone,
                                "signature_hmac": sig_clone,
                                "pending_tasks": [task_clone],
                            }
                        })
                        .to_string(),
                    )
                } else {
                    (
                        "HTTP/1.1 503 Service Unavailable",
                        serde_json::json!({"ok": false, "retry_after_ms": 60000}).to_string(),
                    )
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let mut cfg_live = cfg.clone();
        cfg_live.server_url = format!("http://{addr}");
        let spooler = Arc::new(SqliteSpooler::new(":memory:", 100).unwrap());
        spooler.init_boot_generation(1_700_000_000).unwrap();

        let b = WindowBounds::for_timestamp_ms(1_700_000_000_000, 0);
        let mut w = WindowReducerState::new("ep-strict", b, 1, "v1", 0);
        w.increment_counter("process_starts", 3);
        let sealed = w.into_sealed_record(b.end_unix_ms);
        spooler.seal_window_atomic(&sealed, &w, None).unwrap();

        let transport = InsiTransportClient::new(&cfg_live.server_url);
        let cache = AsyncMutex::new(TelemetryStateCache::new(300));
        let mut runtime = SenderRuntimeState::new();
        runtime.pending_task_results.push(TaskResultPayload {
            agent_id: cfg_live.agent_id.clone(),
            task_id: "prior-task-1".into(),
            status: "success".into(),
            exit_code: 0,
            message: "piggybacked".into(),
            timestamp: "2026-11-26T10:00:00Z".into(),
        });
        let sp = HostStatusProvider {
            local_ip: "127.0.0.1".into(),
            config_version: "v1".into(),
        };

        // Slot 1: sends sealed window + piggybacked heartbeat + piggybacked prior task result in ONE HTTP request,
        // AND receives policy_matrix + new pending_task in that exact exchange.
        execute_scheduled_slot(&cfg_live, &spooler, &transport, &cache, &mut runtime, &sp, || {
            (Some(2.0), Some(40.0))
        })
        .await;
        assert_eq!(transport.http_request_count(), 1, "Strict Slot 1 must issue exactly 1 HTTP request total");
        assert_eq!(requests_seen.lock().unwrap().len(), 1);
        assert_eq!(runtime.server_pressure_state, "elevated");
        assert!(!runtime.allow_background_replay);
        assert_eq!(
            crate::engine::policy_matrix::get_active_policy_matrix().policy_version,
            "v99-strict-control"
        );
        // Executing the returned pending_task queued its TaskResultPayload locally for the next slot WITHOUT a 2nd HTTP call!
        assert_eq!(runtime.pending_task_results.len(), 1);

        // Slot 2: hits 503 Retry-After on the single request (carrying queued task_result) and MUST NOT retry in-slot!
        execute_scheduled_slot(&cfg_live, &spooler, &transport, &cache, &mut runtime, &sp, || {
            (Some(2.0), Some(40.0))
        })
        .await;
        assert_eq!(
            transport.http_request_count(),
            2,
            "Strict Slot 2 must issue at most 1 HTTP request total including failed retries"
        );
        assert_eq!(requests_seen.lock().unwrap().len(), 2);

        // Slot 3 (while throttled_until active): 0 HTTP requests
        execute_scheduled_slot(&cfg_live, &spooler, &transport, &cache, &mut runtime, &sp, || {
            (None, None)
        })
        .await;
        assert_eq!(transport.http_request_count(), 2);

        let _ = std::fs::remove_file(&cfg.policy_matrix_path);
        srv.abort();
    }

    #[tokio::test]
    async fn default_profile_recovery_drain_caps_burst_and_respects_pressure() {
        let mut cfg = AgentConfig::test_default();
        cfg.egress_profile = EgressProfile::Default;
        cfg.use_batch_ingest = true;
        cfg.recovery_packing_enabled = false;
        cfg.serialization_format = SerializationFormat::Json;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut req_buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let hdr_end = loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break 0;
                        }
                        req_buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                    };
                    if hdr_end == 0 {
                        return;
                    }
                    let hdr_str = String::from_utf8_lossy(&req_buf[..hdr_end]).to_string();
                    let cl = hdr_str
                        .to_ascii_lowercase()
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|s| s.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    while req_buf.len() < hdr_end + 4 + cl {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        req_buf.extend_from_slice(&tmp[..n]);
                    }
                    let body_str = String::from_utf8_lossy(&req_buf[hdr_end + 4..]).to_string();
                    let bid = serde_json::from_str::<serde_json::Value>(&body_str)
                        .ok()
                        .and_then(|v| v["payload_id"].as_str().map(str::to_string))
                        .unwrap_or_else(|| "rec-batch".to_string());
                    let resp_body = serde_json::json!({
                        "ok": true,
                        "batch_id": bid,
                        "status": "durably_accepted",
                        "accepted_events": 1,
                        "rejected_events": 0,
                        "duplicate": false
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        cfg.server_url = format!("http://{addr}");

        let spooler = Arc::new(SqliteSpooler::new(":memory:", 100).unwrap());
        spooler.init_boot_generation(1_700_000_000).unwrap();

        for idx in 1..=6u64 {
            let batch_id = format!("batch-rec-{idx}");
            let ev = CollectorResult::success(
                "process-monitor",
                "2026-11-29T12:00:00Z",
                serde_json::json!({"seq": idx}),
                QualityFlags::default(),
            );
            spooler
                .freeze_batch_atomic(&batch_id, 1, 1, &[], None, |ep, seq| {
                    let (e, h, _, _) = build_frozen_batch_wire(
                        &cfg,
                        &batch_id,
                        ep,
                        seq,
                        BatchPriority::Normal,
                        "WIN-REC",
                        "alice",
                        &[ev.clone()],
                    )?;
                    Ok((e, h))
                })
                .unwrap();
        }
        assert_eq!(spooler.queue_depth(), 6);

        let transport = InsiTransportClient::new(&cfg.server_url);
        let cache = AsyncMutex::new(TelemetryStateCache::new(300));
        let sp = HostStatusProvider {
            local_ip: "127.0.0.1".into(),
            config_version: "v1".into(),
        };

        // Under elevated pressure, Default profile must drain at most 1 batch per slot.
        let mut rt_elevated = SenderRuntimeState::new();
        rt_elevated.server_pressure_state = "elevated".to_string();
        let t_elev = std::time::Instant::now();
        execute_scheduled_slot(&cfg, &spooler, &transport, &cache, &mut rt_elevated, &sp, || {
            (Some(1.0), Some(20.0))
        })
        .await;
        assert_eq!(spooler.queue_depth(), 5, "Elevated pressure must cap recovery drain at 1 batch");
        assert!(t_elev.elapsed() < Duration::from_millis(1200));

        // Under normal pressure, Default profile must cap recovery drain at 4 batches and space them by 1500ms.
        let mut rt_normal = SenderRuntimeState::new();
        let t_norm = std::time::Instant::now();
        execute_scheduled_slot(&cfg, &spooler, &transport, &cache, &mut rt_normal, &sp, || {
            (Some(1.0), Some(20.0))
        })
        .await;
        assert_eq!(spooler.queue_depth(), 1, "Normal pressure must cap recovery drain at 4 batches of the 5 remaining");
        assert!(
            t_norm.elapsed() >= Duration::from_millis(4000),
            "Recovery drain must pace 3 inter-batch gaps (~4500ms), actual {:?}",
            t_norm.elapsed()
        );

        srv.abort();
    }

    #[tokio::test]
    async fn wake_critical_dispatches_ioa_alerts_without_waiting_for_180s_slot() {
        let mut cfg = AgentConfig::test_default();
        cfg.egress_profile = EgressProfile::Default;
        cfg.use_batch_ingest = true;
        cfg.serialization_format = SerializationFormat::Protobuf;

        let path = std::env::temp_dir().join(format!("insiedr-wake-crit-{}.sqlite", Uuid::new_v4()));
        let spooler = Arc::new(SqliteSpooler::new(&path, 500).unwrap());
        spooler.init_boot_generation(1_700_000_000).unwrap();

        let (addr, hits, srv) = spawn_stub_batch_server(202, |req| {
            let batch_id = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("x-payload-id:"))
                .and_then(|l| l.split_once(':'))
                .map(|(_, v)| v.trim().to_string())
                .unwrap_or_else(|| "live-crit".to_string());
            serde_json::json!({
                "ok": true,
                "batch_id": batch_id,
                "status": "durably_accepted",
                "accepted_events": 1,
                "rejected_events": 0,
                "duplicate": false
            })
            .to_string()
        })
        .await;
        cfg.server_url = format!("http://{addr}");

        let mut alert = CollectorResult::success(
            "ioa-alerts",
            "2026-11-29T12:00:00Z",
            serde_json::json!({
                "alert_count": 1,
                "threats_detected": 1,
                "alerts": [{"rule_id": "IOA-001", "rule_name": "Recovery Inhibition"}],
            }),
            QualityFlags {
                exact: true,
                partial: false,
                elevated: true,
                heuristic: false,
            },
        );
        alert.status = "critical".to_string();

        let started = std::time::Instant::now();
        freeze_live_collector_batch(
            &cfg,
            &spooler,
            "alice",
            BatchPriority::Critical,
            2,
            None,
            &[alert],
        )
        .unwrap();

        let (tx, rx) = mpsc::channel(8);
        let transport = Arc::new(InsiTransportClient::new(&cfg.server_url));
        let cache = Arc::new(AsyncMutex::new(TelemetryStateCache::new(300)));
        let cfg_arc = Arc::new(cfg.clone());
        let sender_handle = tokio::spawn(run_unified_sender_loop(
            cfg_arc,
            spooler.clone(),
            transport,
            cache,
            HostStatusProvider {
                local_ip: "127.0.0.1".into(),
                config_version: "v1".into(),
            },
            None,
            rx,
            || (Some(1.0), Some(20.0)),
        ));

        tx.send(SenderCommand::WakeCritical).await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while hits.load(Ordering::SeqCst) == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(hits.load(Ordering::SeqCst) >= 1, "WakeCritical must deliver immediately");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(spooler.queue_depth(), 0, "acknowledged critical batch must be retired from spool");

        let _ = tx.send(SenderCommand::Shutdown).await;
        let _ = sender_handle.await;
        srv.abort();
        drop(spooler);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("lock"));
        let _ = std::fs::remove_file(path.with_extension("key"));
    }

    #[tokio::test]
    async fn config_update_rotates_token_and_key_in_memory_without_restart() {
        let mut cfg = AgentConfig::test_default();
        let tmp_cfg = std::env::temp_dir().join(format!("insiedr-rot-mem-{}.json", Uuid::new_v4()));
        std::fs::write(&tmp_cfg, "{}").unwrap();
        cfg.loaded_config_path = Some(tmp_cfg.clone());

        let path = std::env::temp_dir().join(format!("insiedr-rot-sp-{}.sqlite", Uuid::new_v4()));
        let spooler = SqliteSpooler::new(&path, 500).unwrap();
        spooler.init_boot_generation(1_700_000_000).unwrap();
        let transport = InsiTransportClient::new(&cfg.server_url).with_agent_token(Some("old-tok".into()));
        let mut rt = SenderRuntimeState::new();

        let new_aes = vec![0x42u8; 32];
        let new_aes_b64 = URL_SAFE.encode(&new_aes);
        let directive = BatchControlDirective {
            config_update: Some(serde_json::json!({
                "agent_token": "rotated-tok-999",
                "key_id": "key-v2",
                "aes_key_base64": new_aes_b64,
            })),
            ..Default::default()
        };
        apply_control_directive(&cfg, &spooler, &transport, &mut rt, directive).await;

        assert_eq!(rt.active_key_id.as_deref(), Some("key-v2"));
        assert_eq!(rt.active_aes_key_bytes, Some([0x42u8; 32]));
        let eff = effective_config(&cfg, &rt);
        assert_eq!(eff.key_id, "key-v2");
        assert_eq!(eff.aes_key_bytes, new_aes);

        let disk: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&tmp_cfg).unwrap()).unwrap();
        assert_eq!(disk["agent_token"], "rotated-tok-999");
        assert_eq!(disk["key_id"], "key-v2");

        drop(spooler);
        let _ = std::fs::remove_file(&tmp_cfg);
        let _ = std::fs::remove_file(tmp_cfg.with_extension("json.lkg.bak"));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("lock"));
        let _ = std::fs::remove_file(path.with_extension("key"));
    }

    #[test]
    fn peak_retention_rollover_and_480_offline_windows_pack_cleanly() {
        let mut cfg = AgentConfig::test_default();
        cfg.recovery_packing_enabled = true;
        cfg.recovery_pack_max_windows = 9;
        let spooler = SqliteSpooler::new(":memory:", 5000).unwrap();
        spooler.init_boot_generation(1_700_000_000).unwrap();

        let b0 = WindowBounds::for_timestamp_ms(1_700_000_000_000, 0);
        let mut w0 = WindowReducerState::new("ep-480", b0, 1, "v1", 0);
        // Spike poll: 250 processes, 45 suspicious DNS, memory threat
        let spike = CollectorResult::success(
            "process-watcher",
            "2023-11-14T22:13:20Z",
            serde_json::json!({"process_count": 250, "admin_process_count": 12}),
            QualityFlags { exact: true, ..Default::default() },
        );
        w0.ingest_collector_result(CollectorId::ProcessWatcher, &spike);
        // Calm poll later in SAME 180s window: only 15 processes
        let calm = CollectorResult::success(
            "process-watcher",
            "2023-11-14T22:14:50Z",
            serde_json::json!({"process_count": 15, "admin_process_count": 2}),
            QualityFlags { exact: true, ..Default::default() },
        );
        w0.ingest_collector_result(CollectorId::ProcessWatcher, &calm);
        assert_eq!(w0.latched_peaks.get("process-watcher.process_count").copied(), Some(250.0));
        assert_eq!(w0.latched_peaks.get("peak_process_count").copied(), Some(250.0));
        assert_eq!(w0.ending_gauges.get("ending_process_count").and_then(|v| v.as_u64()), Some(15));

        let sealed0 = w0.into_sealed_record(b0.end_unix_ms);
        assert_eq!(sealed0.summary_payload["latched_peaks"]["process-watcher.process_count"], 250.0);
        let b1 = WindowBounds::for_timestamp_ms(b0.end_unix_ms, 0);
        let w1 = w0.start_successor(b1, 1);
        assert!(
            !w1.latched_peaks.contains_key("process-watcher.process_count")
                && !w1.latched_peaks.contains_key("peak_process_count"),
            "successor 180s window must start fresh without prior process spike"
        );

        // Pack 480 offline sealed windows (24h outage simulation)
        let mut b = b0;
        for i in 0..480 {
            let mut w = WindowReducerState::new("ep-480", b, 1, "v1", i);
            w.increment_counter("process_starts", 10 + (i % 7) as u64);
            let s = w.into_sealed_record(b.end_unix_ms);
            spooler.seal_window_atomic(&s, &w, None).unwrap();
            b = WindowBounds::for_timestamp_ms(b.end_unix_ms, 0);
        }
        assert_eq!(spooler.count_windows_by_status("sealed"), 480);

        let rt = SenderRuntimeState::new();
        let mut packed_batches = 0usize;
        let mut packed_windows = 0usize;
        while let Some((_, cnt, wire_len)) =
            pack_sealed_windows_for_recovery(&cfg, &spooler, &rt, "WIN-480", "alice").unwrap()
        {
            assert!(cnt <= 9);
            assert!(wire_len < MAX_WIRE_BATCH_BYTES);
            packed_batches += 1;
            packed_windows += cnt;
        }
        assert_eq!(packed_windows, 480);
        assert_eq!(packed_batches, 54); // 53 * 9 + 1 * 3 = 480
        assert_eq!(spooler.count_windows_by_status("sealed"), 0);
        assert_eq!(spooler.count_windows_by_status("frozen"), 480);
    }
}
