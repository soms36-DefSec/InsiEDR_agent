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
use base64::{engine::general_purpose::URL_SAFE, Engine as _};
use chrono::Utc;
use prost::Message;
use std::collections::HashMap;
use std::io::Write;
use std::net::UdpSocket;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio::time::Instant as TokioInstant;
use uuid::Uuid;

pub const DEFAULT_MAX_RECOVERY_WINDOWS: usize = 9;
pub const MAX_WIRE_BATCH_BYTES: usize = 1_900_000; // Conservative cap strictly under 2 MiB server limit
pub const MAX_DECODED_BATCH_BYTES: usize = 7_500_000; // Conservative cap strictly under 8 MiB server limit

/// Stored batches sent per wake-up under the Default profile. The server limits each PC itself and
/// answers 429 with a waiting time. With 8, catching up after a day without a server took hours.
const MAX_BATCHES_PER_WAKE: usize = 64;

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
    /// Consecutive failed heartbeats (Default profile).
    pub heartbeat_failures: u32,
    /// Event uploads wait until then after a connection problem.
    pub event_retry_after: Option<TokioInstant>,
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
            heartbeat_failures: 0,
            event_retry_after: None,
        }
    }
}

/// Heartbeat period for the Default profile. Capped below the server's 300 s online threshold.
fn heartbeat_interval(config: &AgentConfig) -> Duration {
    Duration::from_secs(config.heartbeat_interval_secs.clamp(30, 240))
}

/// Spreads first heartbeats across the fleet so a mass start does not hit the server at once.
fn first_heartbeat_delay(config: &AgentConfig) -> Duration {
    let offset = crate::core::window::enrollment_phase_offset_secs(&config.agent_id);
    Duration::from_secs(5 + offset % heartbeat_interval(config).as_secs())
}

fn health_status(
    config: &AgentConfig,
    spooler: &SqliteSpooler,
    runtime: &SenderRuntimeState,
) -> String {
    let spool_critical = spooler.pressure(
        config.spool_high_watermark_percent,
        config.spool_critical_watermark_percent,
    ) == SpoolPressure::Critical;
    let update_pending = std::env::current_exe()
        .map(|exe| crate::core::updater::update_pending_verification(&exe))
        .unwrap_or(false);
    crate::core::health::signals()
        .evaluate(
            Utc::now().timestamp_millis(),
            spool_critical,
            update_pending,
            runtime.heartbeat_failures > 0,
        )
        .as_str()
        .to_string()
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
        let aes =
            AesGcmEngine::new(&config.aes_key_bytes).map_err(|e| format!("AES init error: {e}"))?;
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
    custom_headers.insert(
        "Content-Type".to_string(),
        CONTENT_TYPE_PROTOBUF.to_string(),
    );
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
        let aes =
            AesGcmEngine::new(&config.aes_key_bytes).map_err(|e| format!("AES init error: {e}"))?;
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
        config, batch_id, epoch, seq_start, priority, hostname, username, events, None, None,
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
    Ok((
        envelope_bytes,
        true,
        headers_json,
        decoded_bytes,
        wire_bytes,
    ))
}

/// Reads a stored batch back, the reverse of `build_frozen_batch_wire_for_config`.
fn decode_stored_batch(config: &AgentConfig, wire: &[u8]) -> Result<TelemetryBatch, String> {
    let (envelope, format) = if wire.starts_with(b"{") {
        let envelope: WireEnvelope = serde_json::from_slice(wire).map_err(|e| e.to_string())?;
        (envelope, CONTENT_FORMAT_JSON.to_string())
    } else {
        WireEnvelope::from_protobuf_bytes(wire)?
    };
    let mut plain = AesGcmEngine::new(&config.aes_key_bytes)
        .and_then(|aes| aes.decrypt(&envelope.nonce, &envelope.ciphertext))
        .map_err(|e| format!("batch {}: {e}", envelope.payload_id))?;
    if envelope.compression.is_some() {
        plain = zstd::stream::decode_all(plain.as_slice()).map_err(|e| e.to_string())?;
    }
    if format == CONTENT_FORMAT_JSON {
        serde_json::from_slice(&plain).map_err(|e| e.to_string())
    } else {
        TelemetryBatch::from_protobuf_bytes(&plain)
    }
}

/// Writes every event still in the spool to `out`, one JSON object per line, so collected logs can
/// be read on the PC itself without a server. Returns the written events and the unreadable batches.
pub fn export_spool(config: &AgentConfig, out: &Path) -> Result<(usize, usize), String> {
    let failed = |e: std::io::Error| format!("{}: {e}", out.display());
    let mut file = std::io::BufWriter::new(std::fs::File::create(out).map_err(failed)?);
    let (mut events, mut unreadable) = (0, 0);
    SqliteSpooler::for_each_batch_readonly(Path::new(&config.spool_db_path), |wire| {
        let batch = match decode_stored_batch(config, wire) {
            Ok(batch) => batch,
            Err(e) => {
                eprintln!("[Export] Skipped {e}");
                unreadable += 1;
                return Ok(());
            }
        };
        for event in &batch.events {
            let mut line = serde_json::to_value(event).map_err(|e| e.to_string())?;
            line["agent_id"] = batch.endpoint_id.as_str().into();
            line["hostname"] = batch.hostname.as_deref().into();
            line["username"] = batch.username.as_deref().into();
            line["batch_id"] = batch.batch_id.as_str().into();
            writeln!(file, "{line}").map_err(failed)?;
            events += 1;
        }
        Ok(())
    })?;
    file.flush().map_err(failed)?;
    Ok((events, unreadable))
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

/// Envelope for servers without the batch endpoint (`use_batch_ingest = false`).
#[allow(clippy::too_many_arguments)]
fn build_legacy_wire(
    config: &AgentConfig,
    payload_id: &str,
    epoch: &str,
    hostname: &str,
    username: &str,
    seq_start: u64,
    priority: BatchPriority,
    results: &[CollectorResult],
) -> Result<(Vec<u8>, bool, String), String> {
    let created_at = results
        .first()
        .map(|r| r.collected_at.clone())
        .unwrap_or_default();
    let (wire, binary, headers) = match config.serialization_format {
        SerializationFormat::Json => {
            let mut payload = TelemetryPayload::with_username(
                config.agent_id.clone(),
                hostname.into(),
                username.into(),
                payload_id.into(),
                created_at.clone(),
            );
            for (seq, result) in (seq_start..).zip(results) {
                let mut result = result.clone();
                CollectorResult::stamp_record_sequence(&mut result.metrics, seq, epoch);
                payload.add_collector(result);
            }
            let raw = payload
                .to_canonical_json_bytes()
                .map_err(|e| e.to_string())?;
            let (env, headers) =
                encrypt_wire_bytes_for_config(config, payload_id, &raw, created_at)?;
            (
                serde_json::to_vec(&env).map_err(|e| e.to_string())?,
                false,
                headers,
            )
        }
        SerializationFormat::Protobuf => {
            let batch = TelemetryBatch::from_collectors(
                payload_id.into(),
                config.agent_id.clone(),
                epoch.into(),
                hostname.into(),
                username.into(),
                priority,
                seq_start,
                results,
            );
            let (env, headers) = encrypt_wire_proto_for_config(
                config,
                payload_id,
                &batch.to_protobuf_bytes(),
                created_at,
                "",
                CONTENT_FORMAT_PROTOBUF,
            )?;
            (env.encode_to_vec(), true, headers)
        }
    };
    Ok((
        wire,
        binary,
        serde_json::to_string(&headers).map_err(|e| e.to_string())?,
    ))
}

/// Stores event results in the spool, critical ones first. They stay there until the server
/// confirms them. Returns whether a critical batch was stored.
pub fn freeze_event_batches(
    config: &AgentConfig,
    spooler: &SqliteSpooler,
    username: &str,
    results: Vec<CollectorResult>,
) -> Result<bool, String> {
    const MAX_BATCH_BYTES: usize = 1024 * 1024;
    let (critical, normal) = crate::protocol::payload::split_priority_collectors(results);
    let has_critical = !critical.is_empty();
    let session_id = crate::core::session::get_active_interactive_session().map(|(id, _)| id);
    for (priority, items) in [
        (BatchPriority::Critical, critical),
        (BatchPriority::Normal, normal),
    ] {
        let mut batches: Vec<Vec<CollectorResult>> = Vec::new();
        let mut batch_bytes = 0usize;
        for mut item in items {
            if item.hostname.is_empty() {
                item.hostname = config.hostname.clone();
            }
            item.stamp_record_context(username, session_id);
            let bytes = serde_json::to_vec(&item).map(|v| v.len()).unwrap_or(1024);
            match batches.last_mut() {
                Some(batch)
                    if batch.len() < config.batch_max_events.max(1)
                        && batch_bytes + bytes <= MAX_BATCH_BYTES =>
                {
                    batch_bytes += bytes;
                    batch.push(item);
                }
                _ => {
                    batch_bytes = bytes;
                    batches.push(vec![item]);
                }
            }
        }
        for batch in batches {
            let batch_id = Uuid::new_v4().to_string();
            spooler
                .freeze_wire_for_endpoint(
                    &batch_id,
                    batch.len(),
                    priority.spool_level(),
                    &[],
                    None,
                    config.use_batch_ingest,
                    |epoch, seq_start| {
                        if !config.use_batch_ingest {
                            return build_legacy_wire(
                                config,
                                &batch_id,
                                epoch,
                                &config.hostname,
                                username,
                                seq_start,
                                priority,
                                &batch,
                            );
                        }
                        build_frozen_batch_wire_for_config(
                            config,
                            &batch_id,
                            epoch,
                            seq_start,
                            priority,
                            &config.hostname,
                            username,
                            &batch,
                            None,
                            None,
                        )
                        .map(|(wire, is_proto, headers, _, _)| (wire, is_proto, headers))
                    },
                )
                .map_err(|e| format!("event batch not stored: {e}"))?;
        }
    }
    Ok(has_critical)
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
    let replay = config.recovery_packing_enabled
        && config.use_batch_ingest
        && state.allow_background_replay
        && state.server_pressure_state == "normal"
        && pressure == SpoolPressure::Normal;
    let max_k = if replay {
        config
            .recovery_pack_max_windows
            .clamp(1, DEFAULT_MAX_RECOVERY_WINDOWS)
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

    let session_id = crate::core::session::get_active_interactive_session().map(|(id, _)| id);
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
        res.stamp_record_context(username, session_id);
        let item_bytes = serde_json::to_vec(&res)
            .map(|v| v.len())
            .unwrap_or(1024)
            .saturating_add(256);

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

    spooler
        .freeze_wire_for_endpoint(
            &batch_id,
            count,
            BatchPriority::Normal.spool_level(),
            &chosen_ids,
            None,
            config.use_batch_ingest,
            |epoch, seq_start| {
                if !config.use_batch_ingest {
                    let (wire, binary, headers) = build_legacy_wire(
                        config,
                        &batch_id,
                        epoch,
                        hostname,
                        username,
                        seq_start,
                        BatchPriority::Normal,
                        &chosen_results,
                    )?;
                    captured_wire_bytes = wire.len() + headers.len();
                    return Ok((wire, binary, headers));
                }
                let (wire_payload, is_proto, hdr_json, _decoded, wire_len) =
                    build_frozen_batch_wire_for_config(
                        config,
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

fn apply_control_directive(
    config: &AgentConfig,
    spooler: &SqliteSpooler,
    runtime: &mut SenderRuntimeState,
    directive: BatchControlDirective,
) {
    if let Some(p) = directive.pressure_state {
        runtime.server_pressure_state = p;
    }
    if let Some(allow) = directive.allow_background_replay {
        runtime.allow_background_replay = allow;
    }
    if let (Some(matrix_val), Some(sig_hex)) = (directive.policy_matrix, directive.signature_hmac) {
        match crate::engine::policy_matrix::verify_signed_policy_matrix_hmac(
            &matrix_val,
            &sig_hex,
            &config.aes_key_bytes,
        ) {
            Ok(matrix) => {
                let _ = matrix.save_to_path(std::path::Path::new(&config.policy_matrix_path));
                crate::engine::policy_matrix::set_active_policy_matrix(matrix);
            }
            Err(e) => {
                eprintln!("[Sender] Ignoring invalid server PolicyMatrix signature: {e}");
            }
        }
    }
    if let Some(ref upd) = directive.config_update {
        if upd.get("agent_token").is_some()
            || upd.get("key_id").is_some()
            || upd.get("aes_key_base64").is_some()
        {
            eprintln!("[Sender] Static key mode active: ignoring dynamic credential/key rotation directive");
        }
    }
    for task in directive.pending_tasks {
        println!(
            "[ControlPlane] Executing server task: {} (id={})",
            task.command, task.task_id
        );
        let (exit_code, msg) = crate::control::execute_remote_task_with_context(
            &task,
            &config.server_url,
            Some(&config.aes_key_bytes),
            Some(config),
            Some(spooler),
        );
        runtime.pending_task_results.push(TaskResultPayload {
            agent_id: config.agent_id.clone(),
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
    let backlog = match spooler.peek_batch(16) {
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
                eprintln!(
                    "[Sender] Quarantining malformed record {}: {e}",
                    rec.payload_id
                );
                let _ = spooler.quarantine(rec.id, "malformed_headers_json");
                continue;
            }
        };

        if rec.endpoint_kind == "batch" {
            let expected_events =
                (rec.expected_event_count > 0).then_some(rec.expected_event_count);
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
                    let may_register = runtime
                        .auth_retry_after
                        .is_none_or(|until| TokioInstant::now() >= until);
                    let retry_secs = 15;
                    let _ = allow_inline_401_refresh;
                    // Enrollment token system disabled: encryption-only mode for lab deployments.
                    if may_register {
                        runtime.auth_retry_after =
                            Some(TokioInstant::now() + Duration::from_secs(retry_secs));
                    }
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
                eprintln!(
                    "[Sender] Legacy envelope {} not acknowledged: {e}",
                    rec.payload_id
                );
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

/// Address this PC uses to reach the server.
pub fn resolve_local_ip(server_url: &str) -> String {
    // Strip scheme and path to extract host[:port]
    let host_part = server_url
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or("8.8.8.8");

    // Build target: if no port in config, default to 80 for the routing probe
    let target = if host_part.contains(':') {
        host_part.to_string()
    } else {
        format!("{host_part}:80")
    };

    UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect(&target).map(|_| s))
        .and_then(|s| s.local_addr())
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "127.0.0.1".to_string())
}

/// The address changes when a laptop moves between networks. Name resolution can block, so it runs
/// aside and has a limit; on any problem the address from the service start is used.
async fn current_local_ip(config: &AgentConfig, status_provider: &HostStatusProvider) -> String {
    let server_url = config.server_url.clone();
    let lookup = tokio::task::spawn_blocking(move || resolve_local_ip(&server_url));
    match tokio::time::timeout(Duration::from_secs(3), lookup).await {
        Ok(Ok(ip)) if ip != "127.0.0.1" => ip,
        _ => status_provider.local_ip.clone(),
    }
}

/// Sends one heartbeat, applies the server's control reply and returns finished task results.
async fn send_heartbeat_exchange(
    config: &AgentConfig,
    spooler: &SqliteSpooler,
    transport: &InsiTransportClient,
    runtime: &mut SenderRuntimeState,
    status_provider: &HostStatusProvider,
    host_metrics: HostMetrics,
) {
    let hb_req = HeartbeatRequest {
        agent_id: config.agent_id.clone(),
        hostname: config.hostname.clone(),
        ip_address: current_local_ip(config, status_provider).await,
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        status: health_status(config, spooler, runtime),
        metrics: host_metrics,
        config_version: crate::engine::policy_matrix::get_active_policy_matrix().policy_version,
    };
    let hb_resp = match transport.send_heartbeat(&hb_req).await {
        Ok(resp) => resp,
        Err(e) => {
            runtime.heartbeat_failures = runtime.heartbeat_failures.saturating_add(1);
            // Log the start of an outage, not every retry.
            if runtime.heartbeat_failures == 1 {
                eprintln!("[Sender] Heartbeat failed: {e}");
            }
            return;
        }
    };
    if runtime.heartbeat_failures > 0 {
        println!(
            "[Sender] Heartbeat restored after {} failure(s)",
            runtime.heartbeat_failures
        );
        runtime.heartbeat_failures = 0;
    }
    let mut directive = hb_resp.control.unwrap_or_default();
    if directive.pending_tasks.is_empty() && !hb_resp.pending_tasks.is_empty() {
        directive.pending_tasks = hb_resp.pending_tasks;
    }
    if directive.config_update.is_none() {
        directive.config_update = hb_resp.config_update;
    }
    apply_control_directive(config, spooler, runtime, directive);
    flush_task_results(transport, runtime).await;
}

/// Sends finished task results in order. Unsent ones stay queued for the next attempt.
async fn flush_task_results(transport: &InsiTransportClient, runtime: &mut SenderRuntimeState) {
    while let Some(res) = runtime.pending_task_results.first() {
        match transport.send_task_result(res).await {
            Ok(()) => {}
            // Retrying cannot help, and it would block the results behind it.
            Err(TransportError::ServerRejected(code @ (400 | 409 | 413 | 415 | 422), _)) => {
                eprintln!(
                    "[Sender] Server rejected the result of task {} (HTTP {code})",
                    res.task_id
                );
            }
            Err(_) => return,
        }
        runtime.pending_task_results.remove(0);
    }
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

    if config.egress_profile == EgressProfile::Strict {
        // Strict budget = 1 HTTP request total per slot across ALL egress traffic classes.
        // Enrollment token system disabled: encryption-only mode for lab deployments.
        if runtime.needs_token_refresh {
            runtime.needs_token_refresh = false;
        }
        if false {
            if let Some(ref _enroll_tok) = config.enrollment_token {
                // Entire 1-request HTTP budget spent for this slot; telemetry waits cleanly in spool.
                if let Ok(mut reg) = ProcessRegistry::global().lock() {
                    reg.prune_expired(Utc::now().timestamp_millis());
                }
                spooler.maintain();
                return;
            }
        }

        let piggy_hb = PiggybackedHeartbeat {
            hostname: config.hostname.clone(),
            ip_address: current_local_ip(config, status_provider).await,
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            status: health_status(config, spooler, runtime),
            metrics: host_metrics.clone(),
            config_version: crate::engine::policy_matrix::get_active_policy_matrix().policy_version,
        };
        let has_existing_pending = spooler
            .peek_batch(1)
            .map(|v| !v.is_empty())
            .unwrap_or(false);

        let staged_tasks_for_pack =
            if !has_existing_pending && !runtime.pending_task_results.is_empty() {
                Some(runtime.pending_task_results.clone())
            } else {
                None
            };

        let packed_now = if !has_existing_pending
            && (config.use_batch_ingest || staged_tasks_for_pack.is_none())
        {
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

        // If no existing/packed telemetry batch exists but we have queued task results, wrap them with heartbeat
        // into one minimal control-exchange TelemetryBatch so task results + heartbeat + control happen in 1 request.
        if !has_existing_pending && !packed_now && !runtime.pending_task_results.is_empty() {
            let now_rfc = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let status_ev = CollectorResult::success(
                "sensor-health",
                &now_rfc,
                serde_json::json!({
                    "spool_queue_depth": host_metrics.spool_queue_depth,
                    "memory_status": host_metrics.memory_status,
                    "cpu_status": host_metrics.cpu_status,
                }),
                QualityFlags::default(),
            );
            let task_batch_id = Uuid::new_v4().to_string();
            let pending_tasks_copy = runtime.pending_task_results.clone();
            let freeze_res = spooler.freeze_batch_atomic_wire(
                &task_batch_id,
                1,
                BatchPriority::Normal.spool_level(),
                &[],
                None,
                |epoch, seq_start| {
                    let (wire_payload, is_proto, hdr_json, _, _) =
                        build_frozen_batch_wire_for_config(
                            config,
                            &task_batch_id,
                            epoch,
                            seq_start,
                            BatchPriority::Normal,
                            &config.hostname,
                            &active_user,
                            std::slice::from_ref(&status_ev),
                            Some(piggy_hb.clone()),
                            Some(pending_tasks_copy.clone()),
                        )?;
                    Ok((wire_payload, is_proto, hdr_json))
                },
            );
            if freeze_res.is_ok() {
                runtime.pending_task_results.clear();
            }
        } else if packed_now && staged_tasks_for_pack.is_some() {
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
                apply_control_directive(config, spooler, runtime, directive);
            }
        } else {
            // Spool empty & no pending task results: send ONE heartbeat HTTP exchange which also receives policy & control info.
            let hb_req = HeartbeatRequest {
                agent_id: config.agent_id.clone(),
                hostname: config.hostname.clone(),
                ip_address: current_local_ip(config, status_provider).await,
                agent_version: env!("CARGO_PKG_VERSION").to_string(),
                status: health_status(config, spooler, runtime),
                metrics: host_metrics,
                config_version: crate::engine::policy_matrix::get_active_policy_matrix()
                    .policy_version,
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
                    apply_control_directive(config, spooler, runtime, directive);
                }
                Err(TransportError::ServerRejected(401 | 403, _)) => {
                    runtime.needs_token_refresh = true;
                    runtime.auth_retry_after = Some(TokioInstant::now() + Duration::from_secs(15));
                }
                Err(_) => {}
            }
        }

        if let Ok(mut reg) = ProcessRegistry::global().lock() {
            reg.prune_expired(Utc::now().timestamp_millis());
        }
        spooler.maintain();
        return;
    }

    // Default profile: responsive policy + multi-batch recovery + heartbeat + immediate task result delivery
    if let Ok(policy) = transport.fetch_policy(&config.agent_id).await {
        if let Some(th) = policy.throttle_hint {
            runtime.server_pressure_state = th.pressure_state;
            runtime.allow_background_replay = th.allow_background_replay;
        }
        if let (Some(matrix_val), Some(sig_hex)) = (policy.policy_matrix, policy.signature_hmac) {
            match crate::engine::policy_matrix::verify_signed_policy_matrix_hmac(
                &matrix_val,
                &sig_hex,
                &config.aes_key_bytes,
            ) {
                Ok(matrix) => {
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

    for _ in 0..MAX_BATCHES_PER_WAKE {
        let (out, ctrl) =
            drain_spool_slice_inner(config, spooler, transport, state_cache, runtime, None, true)
                .await;
        if let Some(d) = ctrl {
            apply_control_directive(config, spooler, runtime, d);
        }
        match out {
            DrainStepOutcome::SentBatch { .. } => continue,
            _ => break,
        }
    }

    // Flush any pending task results from prior slot before/after heartbeat in Default profile
    flush_task_results(transport, runtime).await;

    send_heartbeat_exchange(
        config,
        spooler,
        transport,
        runtime,
        status_provider,
        host_metrics,
    )
    .await;

    if let Ok(mut reg) = ProcessRegistry::global().lock() {
        reg.prune_expired(Utc::now().timestamp_millis());
    }
    spooler.maintain();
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
    // Results the server has not received yet survive a service restart.
    runtime.pending_task_results = spooler.load_task_results();
    let mut stored_results = task_ids(&runtime);
    let phase_offset_secs = phase_offset_secs.into();
    let initial_wait = duration_until_next_slot(
        Utc::now().timestamp_millis(),
        phase_offset_secs.unwrap_or_default(),
        config.window_interval_secs,
    );
    let mut next_slot = TokioInstant::now() + initial_wait;
    // Strict allows one request per slot, so there the heartbeat stays part of the slot.
    let heartbeat_timer = config.egress_profile != EgressProfile::Strict;
    let mut next_heartbeat = TokioInstant::now() + first_heartbeat_delay(&config);

    loop {
        store_task_results(&spooler, &runtime, &mut stored_results);
        let now_inst = TokioInstant::now();
        let sleep_dur = next_slot.saturating_duration_since(now_inst);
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
                next_heartbeat = TokioInstant::now() + heartbeat_interval(&config);
            }
            _ = tokio::time::sleep_until(next_heartbeat), if heartbeat_timer => {
                let throttled = runtime.throttled_until.is_some_and(|until| TokioInstant::now() < until);
                if !throttled {
                    let (cpu, mem) = sample_host_metrics();
                    let metrics = build_host_metrics(cpu, mem, spooler.queue_depth());
                    send_heartbeat_exchange(
                        &config, &spooler, &transport, &mut runtime, &status_provider, metrics,
                    ).await;
                }
                next_heartbeat = TokioInstant::now() + heartbeat_interval(&config);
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
                                apply_control_directive(&config, &spooler, &mut runtime, d);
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
                        next_heartbeat = TokioInstant::now() + heartbeat_interval(&config);
                    }
                    Some(SenderCommand::WakeRoutine) => {
                        let now = TokioInstant::now();
                        let waiting = [runtime.throttled_until, runtime.auth_retry_after, runtime.event_retry_after]
                            .into_iter()
                            .flatten()
                            .any(|until| now < until);
                        // Strict allows one request per slot, so there the slot does the sending.
                        if waiting || config.egress_profile == EgressProfile::Strict {
                            continue;
                        }
                        for _ in 0..MAX_BATCHES_PER_WAKE {
                            let (outcome, ctrl) = drain_spool_slice_inner(&config, &spooler, &transport, &state_cache, &mut runtime, None, true).await;
                            if let Some(d) = ctrl {
                                apply_control_directive(&config, &spooler, &mut runtime, d);
                            }
                            match outcome {
                                DrainStepOutcome::SentBatch { .. } => continue,
                                DrainStepOutcome::TransientError { retry_after_ms } => {
                                    runtime.event_retry_after =
                                        Some(TokioInstant::now() + Duration::from_millis(retry_after_ms));
                                }
                                _ => {}
                            }
                            break;
                        }
                    }
                    Some(SenderCommand::Shutdown) | None => break,
                }
            }
        }
    }
    store_task_results(&spooler, &runtime, &mut stored_results);
}

fn task_ids(runtime: &SenderRuntimeState) -> Vec<String> {
    runtime
        .pending_task_results
        .iter()
        .map(|r| r.task_id.clone())
        .collect()
}

/// Writes the waiting results only when the list changed.
fn store_task_results(
    spooler: &SqliteSpooler,
    runtime: &SenderRuntimeState,
    stored: &mut Vec<String>,
) {
    let current = task_ids(runtime);
    if current != *stored {
        match spooler.save_task_results(&runtime.pending_task_results) {
            Ok(()) => *stored = current,
            Err(e) => eprintln!("[Sender] Could not store task results: {e}"),
        }
    }
}

#[cfg(test)]
mod integration_tests;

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
    ) -> (
        std::net::SocketAddr,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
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
    fn heartbeat_timing_stays_inside_the_server_online_threshold() {
        let mut cfg = AgentConfig::test_default();
        for (configured, expected) in [(1, 30), (60, 60), (3_600, 240)] {
            cfg.heartbeat_interval_secs = configured;
            assert_eq!(heartbeat_interval(&cfg).as_secs(), expected);
            assert!((5..5 + expected).contains(&first_heartbeat_delay(&cfg).as_secs()));
        }
    }

    #[tokio::test]
    async fn heartbeat_failures_are_counted_and_cleared_on_recovery() {
        let (down, _, h1) = spawn_stub_batch_server(503, |_| "{}".to_string()).await;
        let (up, hits, h2) =
            spawn_stub_batch_server(200, |_| r#"{"status":"acknowledged"}"#.to_string()).await;
        let cfg = AgentConfig::test_default();
        let spooler = SqliteSpooler::new(":memory:", 50).unwrap();
        let mut runtime = SenderRuntimeState::new();
        let sp = HostStatusProvider {
            local_ip: "127.0.0.1".into(),
            config_version: "v1".into(),
        };
        for (addr, expected_failures) in [(down, 1), (down, 2), (up, 0)] {
            let transport = InsiTransportClient::new(&format!("http://{addr}"));
            let metrics = build_host_metrics(None, None, 0);
            send_heartbeat_exchange(&cfg, &spooler, &transport, &mut runtime, &sp, metrics).await;
            assert_eq!(runtime.heartbeat_failures, expected_failures);
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        h1.abort();
        h2.abort();
    }

    #[tokio::test]
    async fn failed_task_results_stay_queued_in_order_and_rejected_ones_do_not_block() {
        let mut runtime = SenderRuntimeState::new();
        // (server status, results left, requests made)
        for (status, left, requests) in [(503, 3, 1), (200, 0, 3), (422, 0, 3)] {
            runtime.pending_task_results = ["a", "b", "c"]
                .map(|id| TaskResultPayload {
                    agent_id: "ep".into(),
                    task_id: id.into(),
                    status: "success".into(),
                    exit_code: 0,
                    message: String::new(),
                    timestamp: "2026-11-26T10:00:00Z".into(),
                })
                .to_vec();
            let (addr, hits, handle) = spawn_stub_batch_server(status, |_| "{}".to_string()).await;
            flush_task_results(
                &InsiTransportClient::new(&format!("http://{addr}")),
                &mut runtime,
            )
            .await;
            assert_eq!(runtime.pending_task_results.len(), left, "{status}");
            assert_eq!(hits.load(Ordering::SeqCst), requests, "{status}");
            if left > 0 {
                assert_eq!(runtime.pending_task_results[0].task_id, "a");
            }
            handle.abort();
        }
    }

    /// Simulated outage: events survive the server being down and an agent restart, then arrive
    /// once, critical first, with the time the activity happened.
    #[tokio::test]
    async fn events_survive_an_outage_and_a_restart_and_keep_their_times() {
        let dir = std::env::temp_dir().join(format!("insiedr-outage-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("spool.db");
        let mut cfg = AgentConfig::test_default();
        cfg.use_batch_ingest = true;
        cfg.serialization_format = SerializationFormat::Json;
        let result = |name: &str, status: &str, time: &str| {
            let mut r = CollectorResult::success(
                name,
                "2026-12-03T10:00:30.000Z",
                serde_json::json!({"events": [{"event_time": time}]}),
                QualityFlags::default(),
            );
            r.status = status.to_string();
            r
        };
        let cache = AsyncMutex::new(TelemetryStateCache::new(300));
        {
            let spooler = SqliteSpooler::new(&path, 500).unwrap();
            let results = vec![
                result("dns-monitor", "success", "2026-12-03T10:00:01.000Z"),
                result("ioa-alerts", "critical", "2026-12-03T10:00:02.000Z"),
            ];
            assert!(freeze_event_batches(&cfg, &spooler, "alice", results).unwrap());
            let (down, _, handle) = spawn_stub_batch_server(503, |_| "{}".to_string()).await;
            let transport = InsiTransportClient::new(&format!("http://{down}"));
            let mut runtime = SenderRuntimeState::new();
            for _ in 0..3 {
                drain_spool_slice(&cfg, &spooler, &transport, &cache, &mut runtime, None).await;
            }
            assert_eq!(spooler.queue_depth(), 2);
            handle.abort();
        }

        let spooler = SqliteSpooler::new(&path, 500).unwrap();
        let aes = AesGcmEngine::new(&cfg.aes_key_bytes).unwrap();
        let stored: Vec<(String, String, String)> = spooler
            .peek_batch(10)
            .unwrap()
            .iter()
            .map(|rec| {
                let env: serde_json::Value = serde_json::from_str(&rec.envelope_json).unwrap();
                let plain = aes
                    .decrypt(
                        env["nonce"].as_str().unwrap(),
                        env["ciphertext"].as_str().unwrap(),
                    )
                    .unwrap();
                let batch: serde_json::Value =
                    serde_json::from_slice(&zstd::stream::decode_all(plain.as_slice()).unwrap())
                        .unwrap();
                let event = &batch["events"][0];
                (
                    rec.payload_id.clone(),
                    event["event_type"].as_str().unwrap().to_string(),
                    event["payload"]["events"][0]["event_time"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                )
            })
            .collect();
        assert_eq!(
            (stored[0].1.as_str(), stored[0].2.as_str()),
            ("ioa-alerts", "2026-12-03T10:00:02.000Z")
        );
        assert_eq!(
            (stored[1].1.as_str(), stored[1].2.as_str()),
            ("dns-monitor", "2026-12-03T10:00:01.000Z")
        );

        let received = Arc::new(StdMutex::new(Vec::<String>::new()));
        let log = received.clone();
        let ids: Vec<String> = stored.iter().map(|s| s.0.clone()).collect();
        let known = ids.clone();
        let (up, _, handle) = spawn_stub_batch_server(202, move |req| {
            let id = known.iter().find(|id| req.contains(id.as_str())).unwrap().clone();
            log.lock().unwrap().push(id.clone());
            serde_json::json!({
                "ok": true, "batch_id": id, "status": "durably_accepted", "accepted_events": 1, "duplicate": false,
            })
            .to_string()
        })
        .await;
        let transport = InsiTransportClient::new(&format!("http://{up}"));
        let mut runtime = SenderRuntimeState::new();
        for _ in 0..4 {
            drain_spool_slice(&cfg, &spooler, &transport, &cache, &mut runtime, None).await;
        }
        assert_eq!(*received.lock().unwrap(), ids);
        assert_eq!(spooler.queue_depth(), 0);
        handle.abort();
        drop(spooler);
        let _ = std::fs::remove_dir_all(&dir);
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
        assert_eq!(
            hits_401.load(Ordering::SeqCst),
            0,
            "Strict profile must not transmit out-of-slot"
        );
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
        let sig_hex: String = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let task_obj = crate::protocol::heartbeat::RemoteTask {
            task_id: Uuid::new_v4().to_string(),
            command: "unknown_test_control_cmd".to_string(),
            params: serde_json::json!({}),
            signature: None,
        };
        let mut signed_task = task_obj.clone();
        signed_task.signature =
            Some(crate::control::sign_task(&task_obj, &cfg.aes_key_bytes).unwrap());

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
        execute_scheduled_slot(
            &cfg_live,
            &spooler,
            &transport,
            &cache,
            &mut runtime,
            &sp,
            || (Some(2.0), Some(40.0)),
        )
        .await;
        assert_eq!(
            transport.http_request_count(),
            1,
            "Strict Slot 1 must issue exactly 1 HTTP request total"
        );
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
        execute_scheduled_slot(
            &cfg_live,
            &spooler,
            &transport,
            &cache,
            &mut runtime,
            &sp,
            || (Some(2.0), Some(40.0)),
        )
        .await;
        assert_eq!(
            transport.http_request_count(),
            2,
            "Strict Slot 2 must issue at most 1 HTTP request total including failed retries"
        );
        assert_eq!(requests_seen.lock().unwrap().len(), 2);

        // Slot 3 (while throttled_until active): 0 HTTP requests
        execute_scheduled_slot(
            &cfg_live,
            &spooler,
            &transport,
            &cache,
            &mut runtime,
            &sp,
            || (None, None),
        )
        .await;
        assert_eq!(transport.http_request_count(), 2);

        let _ = std::fs::remove_file(&cfg.policy_matrix_path);
        srv.abort();
    }
}
