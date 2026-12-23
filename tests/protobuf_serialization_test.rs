use futures_util::{SinkExt, StreamExt};
use insiedr_core::core::config::{AgentConfig, SerializationFormat};
use insiedr_core::crypto::aesgcm::AesGcmEngine;
use insiedr_core::crypto::hpke::HpkeEngine;
use insiedr_core::engine::evaluator::SecurityAlert;
use insiedr_core::engine::rules::RuleSeverity;
use insiedr_core::protocol::envelope::WireEnvelope;
use insiedr_core::protocol::heartbeat::{HostMetrics, PiggybackedHeartbeat, TaskResultPayload};
use insiedr_core::protocol::payload::{
    BatchPriority, CollectorError, QualityFlags, TelemetryBatch, TelemetryEvent,
};
use insiedr_core::protocol::proto::{
    alert_from_proto, alert_to_proto, config_envelope, ed25519_keypair_from_seed,
    sign_config_envelope_ed25519, telemetry_event_proto, verify_config_envelope_ed25519,
    ConfigEnvelope, ConfigEnvelopeDirection, ConfigPayload, ConfigPullRequest, PolicyMatrixProto,
    PolicyRuleProto, TelemetryBatchProto, WireEnvelopeProto,
};
use insiedr_core::protocol::{CONTENT_TYPE_JSON, CONTENT_TYPE_PROTOBUF};
use insiedr_core::transport::client::{
    build_tls13_client_config, BatchUploadOutcome, InsiTransportClient, ALLOWED_TLS13_CIPHER_SUITES,
};
use insiedr_core::transport::sender::build_frozen_batch_wire_for_config;
use prost::Message;
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::handshake::server::{
    Request as WsRequest, Response as WsResponse,
};
use tokio_tungstenite::tungstenite::Message as WsMessage;

fn make_event(
    seq: u64,
    uuid_suffix: u32,
    event_type: &str,
    event_action: &str,
    priority: BatchPriority,
    payload: serde_json::Value,
) -> TelemetryEvent {
    let mut fq = BTreeMap::new();
    fq.insert("source".to_string(), "exact".to_string());
    TelemetryEvent {
        event_id: format!("00000000-0000-4000-8000-{uuid_suffix:012}"),
        sequence: seq,
        event_time: "2026-11-27T12:00:00.123Z".to_string(),
        event_type: event_type.to_string(),
        event_action: event_action.to_string(),
        priority,
        status: Some("success".to_string()),
        user_name: Some("alice".to_string()),
        process_name: Some("powershell.exe".to_string()),
        quality: Some(QualityFlags {
            exact: true,
            partial: false,
            elevated: false,
            heuristic: false,
        }),
        feature_quality: Some(fq),
        error: None,
        payload,
    }
}

fn build_all_event_types_batch(batch_id: &str) -> TelemetryBatch {
    let events = vec![
        make_event(
            1,
            1,
            "process-watcher",
            "process_created",
            BatchPriority::Normal,
            json!({
                "pid": 4242,
                "parent_pid": 1024,
                "process_guid": "guid-proc-4242",
                "name": "powershell.exe",
                "image_path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "command_line": "powershell.exe -NoProfile -Command Get-Date",
                "cmd_redacted": false,
                "user_sid": "S-1-5-21-1001",
                "user_name": "alice",
                "session_id": 1,
                "session_type": "console",
                "signature_status": "SignedVerified",
                "source": "etw",
                "action": "start",
                "exit_code": 0,
                "process_count": 48,
                "extra_marker": "preserved_residual"
            }),
        ),
        make_event(
            2,
            2,
            "network",
            "flow_recorded",
            BatchPriority::Normal,
            json!({
                "action": "connect",
                "family": "ipv4",
                "local_addr": "10.0.0.15:51422",
                "remote_addr": "198.51.100.44:443",
                "pid": 4242,
                "process_name": "powershell.exe",
                "process_guid": "guid-proc-4242",
                "user_name": "alice",
                "session_id": 1,
                "connections_opened": 5,
                "connections_closed": 2,
                "rx_bytes_delta": 16384,
                "tx_bytes_delta": 4096,
                "ending_active_connections": 3,
                "listening_sockets_count": 7
            }),
        ),
        make_event(
            3,
            3,
            "dns-monitor",
            "dns_query",
            BatchPriority::Normal,
            json!({
                "query_name": "c2.example-telemetry.invalid",
                "query_type": 16,
                "query_results": "198.51.100.44",
                "status": 0,
                "failed": false,
                "pid": 4242,
                "process_name": "powershell.exe",
                "process_guid": "guid-proc-4242",
                "user_name": "alice",
                "session_id": 1,
                "suspicious": true,
                "tunneling_detected": false,
                "total_queries_captured": 19
            }),
        ),
        make_event(
            4,
            4,
            "file-integrity-monitor",
            "file_modified",
            BatchPriority::Normal,
            json!({
                "op": "rename",
                "path": "C:\\Users\\alice\\Documents\\quarterly_report.docx",
                "new_path": "E:\\Backup\\quarterly_report.docx",
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "old_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "target_type": "removable_usb",
                "pid": 4242,
                "process_name": "powershell.exe",
                "bytes_delta": 1048576,
                "total_bytes": 2097152,
                "channel": "usb",
                "sensitivity_tag": "Confidential"
            }),
        ),
        make_event(
            5,
            5,
            "persistence-monitor",
            "registry_set",
            BatchPriority::Critical,
            json!({
                "action": "modified",
                "kind": "registry_run_key",
                "key_path": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "value_name": "UpdaterHelper",
                "value_data": "C:\\Users\\alice\\AppData\\Local\\updater.exe",
                "old_value_data": "",
                "entries_added": 1,
                "entries_removed": 0,
                "entries_modified": 0,
                "modifications_detected": true
            }),
        ),
        make_event(
            6,
            6,
            "keystroke-collector",
            "keystroke_window",
            BatchPriority::Background,
            json!({
                "session_id": 1,
                "username": "alice",
                "keystroke_timings": [[92.5, 134.0], [88.0, 121.5], [101.25, 145.75]],
                "backspace_count": 2,
                "total_keys_sampled": 120,
                "mean_dwell_time_ms": 93.9,
                "std_dwell_time_ms": 6.7,
                "mean_flight_time_ms": 133.75,
                "std_flight_time_ms": 12.1,
                "typing_speed_cpm": 310.5,
                "backspace_ratio": 0.0166
            }),
        ),
        make_event(
            7,
            7,
            "ioa-alerts",
            "rule_matched",
            BatchPriority::Critical,
            json!({
                "alert_id": "alert-ioa-001",
                "severity": "critical",
                "mitre_technique": "T1059.001",
                "rule_id": "IOA-PS-ENC-001",
                "rule_name": "Encoded PowerShell Execution",
                "offending_pid": 4242,
                "process_name": "powershell.exe",
                "evidence": "Detected base64 command line staging",
                "action_taken": "terminated",
                "containment_success": true
            }),
        ),
        TelemetryEvent {
            event_id: "00000000-0000-4000-8000-000000000008".to_string(),
            sequence: 8,
            event_time: "2026-11-27T12:00:01.000Z".to_string(),
            event_type: "clipboard".to_string(),
            event_action: "clipboard_sample".to_string(),
            priority: BatchPriority::Background,
            status: Some("failed".to_string()),
            user_name: Some("alice".to_string()),
            process_name: None,
            quality: Some(QualityFlags {
                exact: false,
                partial: true,
                elevated: false,
                heuristic: true,
            }),
            feature_quality: None,
            error: Some(CollectorError {
                error_type: "AccessDenied".to_string(),
                message: "Session 0 desktop unavailable".to_string(),
            }),
            payload: json!({
                "clipboard_changes": 3,
                "note": "generic collector fallback"
            }),
        },
    ];

    TelemetryBatch {
        schema_version: 1,
        batch_id: batch_id.to_string(),
        endpoint_id: "ep-rust-test-01".to_string(),
        agent_epoch: "epoch-rust-1".to_string(),
        hostname: Some("WORKSTATION-TEST".to_string()),
        username: Some("alice".to_string()),
        sequence_start: 1,
        sequence_end: 8,
        event_count: events.len(),
        priority: BatchPriority::Critical,
        events,
        heartbeat: Some(PiggybackedHeartbeat {
            hostname: "WORKSTATION-TEST".to_string(),
            ip_address: "10.0.0.15".to_string(),
            agent_version: "2.0.0".to_string(),
            status: "healthy".to_string(),
            metrics: HostMetrics {
                cpu_percent: Some(14.5),
                cpu_status: "ok".to_string(),
                memory_mb: Some(128.25),
                memory_status: "ok".to_string(),
                spool_queue_depth: 0,
            },
            config_version: "cfg-v2".to_string(),
        }),
        task_results: Some(vec![TaskResultPayload {
            agent_id: "ep-rust-test-01".to_string(),
            task_id: "task-001".to_string(),
            status: "completed".to_string(),
            exit_code: 0,
            message: "ok".to_string(),
            timestamp: "2026-11-27T12:00:00Z".to_string(),
        }]),
    }
}

#[test]
fn test_protobuf_roundtrip_all_event_types_and_size_reduction() {
    let batch = build_all_event_types_batch("11111111-1111-4111-8111-111111111111");
    let proto = batch.to_proto();

    assert_eq!(proto.events.len(), 8);
    assert!(matches!(
        proto.events[0].payload,
        Some(telemetry_event_proto::Payload::Process(_))
    ));
    assert!(matches!(
        proto.events[1].payload,
        Some(telemetry_event_proto::Payload::Network(_))
    ));
    assert!(matches!(
        proto.events[2].payload,
        Some(telemetry_event_proto::Payload::Dns(_))
    ));
    assert!(matches!(
        proto.events[3].payload,
        Some(telemetry_event_proto::Payload::File(_))
    ));
    assert!(matches!(
        proto.events[4].payload,
        Some(telemetry_event_proto::Payload::Registry(_))
    ));
    assert!(matches!(
        proto.events[5].payload,
        Some(telemetry_event_proto::Payload::Keystroke(_))
    ));
    assert!(matches!(
        proto.events[6].payload,
        Some(telemetry_event_proto::Payload::Alert(_))
    ));
    assert!(matches!(
        proto.events[7].payload,
        Some(telemetry_event_proto::Payload::Generic(_))
    ));

    let first_hdr = proto.events[0].header.as_ref().expect("header present");
    assert_eq!(first_hdr.host_id, "WORKSTATION-TEST");
    assert_eq!(first_hdr.schema_version, 1);
    assert!(first_hdr.timestamp_ns > 0);
    assert_eq!(first_hdr.event_uuid, "00000000-0000-4000-8000-000000000001");

    let pb_bytes = batch.to_protobuf_bytes();
    let json_bytes = serde_json::to_vec(&batch).expect("json serialize");
    assert!(
        pb_bytes.len() < json_bytes.len(),
        "expected protobuf ({}) < json ({})",
        pb_bytes.len(),
        json_bytes.len()
    );

    let decoded = TelemetryBatch::from_protobuf_bytes(&pb_bytes).expect("decode protobuf batch");
    assert_eq!(decoded.batch_id, batch.batch_id);
    assert_eq!(decoded.endpoint_id, batch.endpoint_id);
    assert_eq!(decoded.events.len(), batch.events.len());
    assert_eq!(decoded.events[0].payload["pid"], 4242);
    assert_eq!(
        decoded.events[0].payload["extra_marker"],
        "preserved_residual"
    );
    assert_eq!(decoded.events[1].payload["rx_bytes_delta"], 16384);
    assert_eq!(
        decoded.events[2].payload["query_name"],
        "c2.example-telemetry.invalid"
    );
    assert_eq!(decoded.events[3].payload["sensitivity_tag"], "Confidential");
    assert_eq!(
        decoded.events[4].payload["key_path"],
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    );
    assert_eq!(decoded.events[5].payload["typing_speed_cpm"], 310.5);
    assert_eq!(decoded.events[6].payload["mitre_technique"], "T1059.001");
    assert_eq!(decoded.events[7].payload["clipboard_changes"], 3);
    assert_eq!(
        decoded.events[7]
            .error
            .as_ref()
            .map(|e| e.error_type.as_str()),
        Some("AccessDenied")
    );
    assert_eq!(
        decoded
            .heartbeat
            .as_ref()
            .and_then(|h| h.metrics.cpu_percent),
        Some(14.5)
    );
    assert_eq!(
        decoded.task_results.as_ref().map(|t| t[0].task_id.as_str()),
        Some("task-001")
    );

    // Direct SecurityAlert -> AlertPayload -> SecurityAlert roundtrip
    let alert = SecurityAlert {
        alert_id: "al-99".to_string(),
        timestamp: chrono::Utc::now(),
        rule_id: "R-100".to_string(),
        rule_name: "LSASS Dump".to_string(),
        mitre_technique: "T1003.001".to_string(),
        severity: RuleSeverity::Critical,
        offending_pid: 9012,
        process_name: "procdump.exe".to_string(),
        evidence: "Opened PROCESS_VM_READ handle on lsass.exe".to_string(),
        action_taken: "blocked".to_string(),
        containment_success: true,
    };
    let alert_pb = alert_to_proto(
        &alert,
        "WORKSTATION-TEST",
        r#"{"handle_access":"0x1410"}"#.to_string(),
    );
    assert_eq!(alert_pb.context_json, r#"{"handle_access":"0x1410"}"#);
    let alert_rt = alert_from_proto(&alert_pb);
    assert_eq!(alert_rt.rule_id, "R-100");
    assert_eq!(alert_rt.mitre_technique, "T1003.001");
    assert_eq!(alert_rt.severity, RuleSeverity::Critical);
    assert!(alert_rt.containment_success);
}

#[test]
fn records_that_list_events_decode_without_invented_zeros() {
    let mut batch = build_all_event_types_batch("22222222-2222-4222-8222-222222222222");
    batch.events = [
        "process-watcher",
        "network",
        "dns-monitor",
        "persistence-monitor",
    ]
    .into_iter()
    .map(|collector| {
        let payload = json!({"events": [{"event_id": "e-1", "pid": 0}]});
        make_event(1, 1, collector, "collected", BatchPriority::Normal, payload)
    })
    .collect();
    let decoded = TelemetryBatch::from_protobuf_bytes(&batch.to_protobuf_bytes()).expect("decode");
    assert_eq!(decoded.events.len(), 4);
    for (sent, got) in batch.events.iter().zip(&decoded.events) {
        let fields = got.payload.as_object().expect("object payload");
        assert_eq!(fields["events"], sent.payload["events"]);
        assert!(
            fields.iter().all(|(k, v)| k == "events" || v.is_null()),
            "{}: {fields:?}",
            sent.event_type
        );
    }
}

#[test]
fn test_wire_envelope_proto_aesgcm_and_hpke_roundtrip() {
    let key = [0x42u8; 32];
    let enc = AesGcmEngine::new(&key).expect("aesgcm key");
    let batch = build_all_event_types_batch("22222222-2222-4222-8222-222222222222");

    let pb_payload = batch.to_protobuf_bytes();
    let zstd_pb = zstd::bulk::compress(&pb_payload, 3).expect("zstd compress pb");
    let (nonce, ciphertext) = enc.encrypt_raw(&zstd_pb).expect("encrypt raw");
    let wire_pb = WireEnvelopeProto::new_aesgcm_raw(
        batch.batch_id.clone(),
        "v1".to_string(),
        nonce,
        ciphertext,
        "2026-11-27T12:00:00Z".to_string(),
        "zstd".to_string(),
        "protobuf".to_string(),
    );
    let wire_pb_bytes = wire_pb.encode_to_vec();

    // JSON comparison envelope
    let json_payload = serde_json::to_vec(&batch).expect("json");
    let zstd_json = zstd::bulk::compress(&json_payload, 3).expect("zstd compress json");
    let (j_nonce, j_ct) = enc.encrypt(&zstd_json).expect("encrypt b64");
    let wire_json_bytes = serde_json::to_vec(
        &WireEnvelope::new_aesgcm(
            batch.batch_id.clone(),
            "v1".to_string(),
            j_nonce,
            j_ct,
            "2026-11-27T12:00:00Z".to_string(),
        )
        .with_compression("zstd"),
    )
    .expect("json wire");

    assert!(
        wire_pb_bytes.len() < wire_json_bytes.len(),
        "expected protobuf wire ({}) < json base64 wire ({})",
        wire_pb_bytes.len(),
        wire_json_bytes.len()
    );

    let decoded_env =
        WireEnvelopeProto::decode(wire_pb_bytes.as_slice()).expect("decode wire proto");
    assert_eq!(decoded_env.content_format, "protobuf");
    let plain_zstd = enc
        .decrypt_raw(&decoded_env.nonce, &decoded_env.ciphertext)
        .expect("decrypt raw");
    let plain_pb = zstd::stream::decode_all(plain_zstd.as_slice()).expect("zstd decompress");
    let rt_batch = TelemetryBatch::from_protobuf_bytes(&plain_pb).expect("decode inner batch");
    assert_eq!(rt_batch.events.len(), 8);

    // WireEnvelope <-> WireEnvelopeProto conversion check
    let (native_env, fmt) = WireEnvelope::from_proto(&decoded_env).expect("to native WireEnvelope");
    assert_eq!(fmt, "protobuf");
    let native_pb_bytes = native_env.to_protobuf_bytes(&fmt).expect("encode native");
    let (rt_native, rt_fmt) =
        WireEnvelope::from_protobuf_bytes(&native_pb_bytes).expect("roundtrip native");
    assert_eq!(rt_fmt, "protobuf");
    assert_eq!(rt_native.payload_id, batch.batch_id);
    assert_eq!(rt_native.scheme, "aes-256-gcm");

    // HPKE raw WireEnvelopeProto construction
    let mut hpke_secret = [0u8; 32];
    SystemRandom::new().fill(&mut hpke_secret).expect("rng");
    let server_priv = x25519_dalek::StaticSecret::from(hpke_secret);
    let server_pub = x25519_dalek::PublicKey::from(&server_priv);
    let hpke = HpkeEngine::new(server_pub.as_bytes(), "hpke-v1").expect("hpke");
    let (encapped, h_nonce, h_ct) = hpke.encrypt_raw(&zstd_pb).expect("hpke raw encrypt");
    let hpke_wire = WireEnvelopeProto::new_hpke_raw(
        batch.batch_id.clone(),
        "hpke-v1".to_string(),
        encapped,
        h_nonce,
        h_ct,
        "2026-11-27T12:00:00Z".to_string(),
        "zstd".to_string(),
        "protobuf".to_string(),
    );
    let hpke_decoded =
        WireEnvelopeProto::decode(hpke_wire.encode_to_vec().as_slice()).expect("decode hpke wire");
    assert_eq!(hpke_decoded.encapped_key.len(), 32);
    assert_eq!(hpke_decoded.scheme, "hpke");
}

#[test]
fn test_config_envelope_ed25519_push_pull_signature_and_tamper_rejection() {
    let seed = [0x77u8; 32];
    let (keypair, pub_bytes) = ed25519_keypair_from_seed(&seed).expect("ed25519 seed");

    let push_payload = ConfigPayload {
        config_version: "2026.11.27-1".to_string(),
        issued_at_ns: 1_764_244_800_000_000_000,
        expires_at_ns: 1_764_331_200_000_000_000,
        heartbeat_interval_seconds: 15,
        batch_max_events: 100,
        batch_max_uncompressed_bytes: 524_288,
        batch_flush_interval_ms: 2500,
        compression_algorithm: "zstd".to_string(),
        compression_level: 3,
        serialization_format: "protobuf".to_string(),
        policy_matrix: Some(PolicyMatrixProto {
            policy_version: "pm-v1".to_string(),
            audit_only_mode: true,
            warn_timeout_secs: 30,
            offline_warn_fallback: "audit".to_string(),
            rules: vec![PolicyRuleProto {
                id: "rule-usb-block".to_string(),
                sensitivity: "Confidential".to_string(),
                channel: "usb".to_string(),
                destination_trust: "untrusted".to_string(),
                user_scope: "*".to_string(),
                action: "block".to_string(),
                reason: "Prevent removable USB exfiltration".to_string(),
            }],
        }),
        raw_config_json: String::new(),
    };

    let push_env = sign_config_envelope_ed25519(
        "cfg-push-001",
        "ep-rust-test-01",
        ConfigEnvelopeDirection::ConfigDirectionPush,
        "cfg-ed25519-k1",
        config_envelope::Body::ConfigPayload(push_payload),
        &keypair,
    );
    let encoded_push = push_env.encode_to_vec();
    let decoded_push = ConfigEnvelope::decode(encoded_push.as_slice()).expect("decode push env");
    verify_config_envelope_ed25519(&decoded_push, &pub_bytes).expect("valid push signature");

    // Pull envelope verification
    let pull_env = sign_config_envelope_ed25519(
        "cfg-pull-001",
        "ep-rust-test-01",
        ConfigEnvelopeDirection::ConfigDirectionPull,
        "cfg-ed25519-k1",
        config_envelope::Body::PullRequest(ConfigPullRequest {
            host_id: "ep-rust-test-01".to_string(),
            current_config_version: "2026.11.27-1".to_string(),
            requested_at_ns: 1_764_244_810_000_000_000,
            nonce: "nonce-pull-123".to_string(),
        }),
        &keypair,
    );
    let decoded_pull =
        ConfigEnvelope::decode(pull_env.encode_to_vec().as_slice()).expect("decode pull env");
    verify_config_envelope_ed25519(&decoded_pull, &pub_bytes).expect("valid pull signature");

    // Missing body must be rejected even if payload_bytes signature were valid
    let mut missing_body = decoded_push.clone();
    missing_body.body = None;
    assert!(verify_config_envelope_ed25519(&missing_body, &pub_bytes).is_err());

    // Tampered envelope header metadata fields must all fail verification
    let mut bad_host = decoded_push.clone();
    bad_host.host_id = "ep-attacker-99".to_string();
    assert!(verify_config_envelope_ed25519(&bad_host, &pub_bytes).is_err());

    let mut bad_dir = decoded_push.clone();
    bad_dir.direction = ConfigEnvelopeDirection::ConfigDirectionPull as i32;
    assert!(verify_config_envelope_ed25519(&bad_dir, &pub_bytes).is_err());

    let mut bad_env_id = decoded_push.clone();
    bad_env_id.envelope_id = "cfg-push-999".to_string();
    assert!(verify_config_envelope_ed25519(&bad_env_id, &pub_bytes).is_err());

    let mut bad_ts = decoded_push.clone();
    bad_ts.timestamp_ns += 1;
    assert!(verify_config_envelope_ed25519(&bad_ts, &pub_bytes).is_err());

    let mut bad_kid = decoded_push.clone();
    bad_kid.signer_key_id = "rogue-key".to_string();
    assert!(verify_config_envelope_ed25519(&bad_kid, &pub_bytes).is_err());

    let mut bad_schema = decoded_push.clone();
    bad_schema.schema_version = 2;
    assert!(verify_config_envelope_ed25519(&bad_schema, &pub_bytes).is_err());

    // Pull request host_id mismatch must fail
    let pull_mismatch = sign_config_envelope_ed25519(
        "cfg-pull-002",
        "ep-rust-test-01",
        ConfigEnvelopeDirection::ConfigDirectionPull,
        "cfg-ed25519-k1",
        config_envelope::Body::PullRequest(ConfigPullRequest {
            host_id: "ep-other-host".to_string(),
            current_config_version: "2026.11.27-1".to_string(),
            requested_at_ns: 1_764_244_810_000_000_000,
            nonce: "nonce-pull-456".to_string(),
        }),
        &keypair,
    );
    assert!(verify_config_envelope_ed25519(&pull_mismatch, &pub_bytes).is_err());

    // Tampered signature must fail
    let mut bad_sig = decoded_push.clone();
    bad_sig.ed25519_signature[0] ^= 0xff;
    assert!(verify_config_envelope_ed25519(&bad_sig, &pub_bytes).is_err());

    // Tampered payload_bytes must fail
    let mut bad_bytes = decoded_push.clone();
    bad_bytes.payload_bytes[0] ^= 0x01;
    assert!(verify_config_envelope_ed25519(&bad_bytes, &pub_bytes).is_err());

    // Body mismatch against payload_bytes must fail
    let mut body_mismatch = decoded_push;
    if let Some(config_envelope::Body::ConfigPayload(ref mut cp)) = body_mismatch.body {
        cp.batch_max_events = 9999;
    }
    assert!(verify_config_envelope_ed25519(&body_mismatch, &pub_bytes).is_err());
}

fn collector_result_from_event(
    ev: &TelemetryEvent,
) -> insiedr_core::protocol::payload::CollectorResult {
    insiedr_core::protocol::payload::CollectorResult {
        name: ev.event_type.clone(),
        collected_at: ev.event_time.clone(),
        hostname: "WORKSTATION-TEST".to_string(),
        status: ev.status.clone().unwrap_or_else(|| "success".to_string()),
        success: true,
        error: ev.error.clone(),
        metrics: ev.payload.clone(),
        quality: ev.quality.clone().unwrap_or_default(),
        feature_quality: ev.feature_quality.clone().unwrap_or_default(),
    }
}

async fn read_http_request_head_and_body<S>(stream: &mut S) -> (String, Vec<u8>)
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.expect("read http");
        assert!(n > 0, "unexpected eof before http headers");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let content_len = header_str
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await.expect("read http body");
        assert!(n > 0, "unexpected eof reading body");
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[header_end..header_end + content_len].to_vec();
    (header_str, body)
}

#[allow(clippy::result_large_err)]
#[tokio::test]
async fn test_http_and_websocket_transport_content_type_and_json_fallback() {
    type CapturedRequests = Arc<Mutex<Vec<(String, Vec<u8>)>>>;
    let mut cfg = AgentConfig::test_default();
    cfg.agent_id = "ep-rust-test-01".to_string();
    cfg.hostname = "WORKSTATION-TEST".to_string();
    cfg.aes_key_bytes = vec![0x33u8; 32];
    cfg.compression_level = 3;
    cfg.serialization_format = SerializationFormat::Protobuf;

    let sample = build_all_event_types_batch("33333333-3333-4333-8333-333333333333");
    let collectors: Vec<_> = sample
        .events
        .iter()
        .map(collector_result_from_event)
        .collect();

    // 1. Mock HTTP server capturing Content-Type for Protobuf & JSON fallback
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let captured_http: CapturedRequests = Arc::new(Mutex::new(Vec::new()));
    let captured_http_srv = Arc::clone(&captured_http);

    tokio::spawn(async move {
        for expected_batch in [
            "33333333-3333-4333-8333-333333333333",
            "44444444-4444-4444-8444-444444444444",
        ] {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let (head, body) = read_http_request_head_and_body(&mut sock).await;
            captured_http_srv.lock().unwrap().push((head, body));
            let ack = format!(
                r#"{{"ok":true,"status":"durably_accepted","batch_id":"{expected_batch}","accepted_events":8,"duplicate":false}}"#
            );
            let resp = format!(
                "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                ack.len(),
                ack
            );
            sock.write_all(resp.as_bytes()).await.expect("write resp");
        }
    });

    cfg.server_url = format!("http://127.0.0.1:{port}");
    let client = InsiTransportClient::from_config(&cfg);

    // Protobuf request
    let (pb_wire, is_pb, hdrs_json, _, _) = build_frozen_batch_wire_for_config(
        &cfg,
        "33333333-3333-4333-8333-333333333333",
        "epoch-1",
        1,
        BatchPriority::Normal,
        &cfg.hostname,
        "alice",
        &collectors,
        None,
        None,
    )
    .expect("build pb wire");
    assert!(is_pb);
    let hdrs: HashMap<String, String> = serde_json::from_str(&hdrs_json).expect("hdrs json");
    let out1 = client
        .send_batch_wire(
            &pb_wire,
            is_pb,
            &hdrs,
            "33333333-3333-4333-8333-333333333333",
            Some(8),
            false,
            3,
        )
        .await
        .expect("send pb http");
    assert!(matches!(out1, BatchUploadOutcome::Accepted(_)));

    // JSON fallback request
    cfg.serialization_format = SerializationFormat::Json;
    let (json_wire, is_pb_fallback, json_hdrs_json, _, _) = build_frozen_batch_wire_for_config(
        &cfg,
        "44444444-4444-4444-8444-444444444444",
        "epoch-1",
        9,
        BatchPriority::Normal,
        &cfg.hostname,
        "alice",
        &collectors,
        None,
        None,
    )
    .expect("build json wire");
    assert!(!is_pb_fallback);
    let json_hdrs: HashMap<String, String> =
        serde_json::from_str(&json_hdrs_json).expect("json hdrs");
    let out2 = client
        .send_batch_wire(
            &json_wire,
            is_pb_fallback,
            &json_hdrs,
            "44444444-4444-4444-8444-444444444444",
            Some(8),
            false,
            3,
        )
        .await
        .expect("send json http");
    assert!(matches!(out2, BatchUploadOutcome::Accepted(_)));

    {
        let recorded = captured_http.lock().unwrap();
        assert!(recorded[0]
            .0
            .to_ascii_lowercase()
            .contains(&format!("content-type: {CONTENT_TYPE_PROTOBUF}")));
        let rx_env =
            WireEnvelopeProto::decode(recorded[0].1.as_slice()).expect("decode http pb wire");
        let dec = AesGcmEngine::new(&cfg.aes_key_bytes).unwrap();
        let plain_zstd = dec.decrypt_raw(&rx_env.nonce, &rx_env.ciphertext).unwrap();
        let plain_pb = if rx_env.compression == "zstd" {
            zstd::stream::decode_all(plain_zstd.as_slice()).expect("zstd decode")
        } else {
            plain_zstd
        };
        let rx_batch = TelemetryBatchProto::decode(plain_pb.as_slice()).expect("decode inner pb");
        assert_eq!(rx_batch.events.len(), 8);

        assert!(recorded[1]
            .0
            .to_ascii_lowercase()
            .contains(&format!("content-type: {CONTENT_TYPE_JSON}")));
        let json_val: serde_json::Value =
            serde_json::from_slice(&recorded[1].1).expect("valid json wire");
        assert_eq!(json_val["scheme"], "aes-256-gcm");
    }

    // 2. WebSocket binary Protobuf frame transport with connection reuse & rejection status parsing
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws");
    let ws_port = ws_listener.local_addr().unwrap().port();
    let ws_seen = Arc::new(Mutex::new((String::new(), Vec::<Vec<u8>>::new())));
    let ws_seen_srv = Arc::clone(&ws_seen);

    tokio::spawn(async move {
        // First connection serves 3 sequential frames persistently: 202, 202, and 403 error
        let (stream, _) = ws_listener.accept().await.expect("accept ws 1");
        let ws_seen_hdr = Arc::clone(&ws_seen_srv);
        let mut ws = tokio_tungstenite::accept_hdr_async(
            stream,
            move |req: &WsRequest, resp: WsResponse| {
                let ct = req
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                ws_seen_hdr.lock().unwrap().0 = ct;
                Ok(resp)
            },
        )
        .await
        .expect("ws accept 1");
        let replies = [
            r#"{"ok":true,"status_code":202,"status":"durably_accepted","batch_id":"55555555-5555-4555-8555-555555555555","accepted_events":8,"duplicate":false}"#,
            r#"{"ok":true,"status_code":202,"status":"durably_accepted","batch_id":"55555555-5555-4555-8555-555555555556","accepted_events":8,"duplicate":false}"#,
            r#"{"ok":false,"status_code":403,"error":"identity mismatch"}"#,
        ];
        for reply in replies {
            if let Some(Ok(WsMessage::Binary(bin))) = ws.next().await {
                ws_seen_srv.lock().unwrap().1.push(bin.to_vec());
                ws.send(WsMessage::Text(reply.into()))
                    .await
                    .expect("send ws reply");
            }
        }
        let _ = ws.close(None).await;

        // Second connection returns 401 and a third returns ok=false without status_code
        for reply in [
            r#"{"ok":false,"status_code":401,"error":"token expired"}"#,
            r#"{"ok":false,"error":"missing status code"}"#,
        ] {
            let (s2, _) = ws_listener.accept().await.expect("accept ws err");
            let mut ws2 = tokio_tungstenite::accept_async(s2).await.expect("ws2");
            if let Some(Ok(WsMessage::Binary(_))) = ws2.next().await {
                ws2.send(WsMessage::Text(reply.into()))
                    .await
                    .expect("send err reply");
            }
        }
    });

    cfg.server_url = format!("http://127.0.0.1:{ws_port}");
    cfg.use_websocket_transport = true;
    cfg.serialization_format = SerializationFormat::Protobuf;
    let ws_client = InsiTransportClient::from_config(&cfg);
    let (ws_wire, ws_is_pb, ws_hdrs_json, _, _) = build_frozen_batch_wire_for_config(
        &cfg,
        "55555555-5555-4555-8555-555555555555",
        "epoch-1",
        17,
        BatchPriority::Normal,
        &cfg.hostname,
        "alice",
        &collectors,
        None,
        None,
    )
    .expect("build ws pb");
    assert!(ws_is_pb);
    let ws_hdrs: HashMap<String, String> = serde_json::from_str(&ws_hdrs_json).expect("ws hdrs");
    let ws_out1 = ws_client
        .send_batch_wire(
            &ws_wire,
            ws_is_pb,
            &ws_hdrs,
            "55555555-5555-4555-8555-555555555555",
            Some(8),
            false,
            3,
        )
        .await
        .expect("send ws pb 1");
    assert!(matches!(ws_out1, BatchUploadOutcome::Accepted(_)));

    let ws_out2 = ws_client
        .send_batch_wire(
            &ws_wire,
            ws_is_pb,
            &ws_hdrs,
            "55555555-5555-4555-8555-555555555556",
            Some(8),
            false,
            3,
        )
        .await
        .expect("send ws pb 2");
    assert!(matches!(ws_out2, BatchUploadOutcome::Accepted(_)));
    // Must reuse the persistent WebSocket connection across sequential batches
    assert_eq!(ws_client.ws_connect_count(), 1);

    // 403 over WS must map to AuthExpired { status: 403 } (NOT ServerRejected(202))
    let ws_out_403 = ws_client
        .send_batch_wire(
            &ws_wire,
            ws_is_pb,
            &ws_hdrs,
            "55555555-5555-4555-8555-555555555557",
            Some(8),
            false,
            3,
        )
        .await
        .expect("send ws 403");
    assert!(matches!(
        ws_out_403,
        BatchUploadOutcome::AuthExpired { status: 403, .. }
    ));

    // 401 over WS must map to AuthExpired { status: 401 }
    let ws_out_401 = ws_client
        .send_batch_wire(
            &ws_wire,
            ws_is_pb,
            &ws_hdrs,
            "55555555-5555-4555-8555-555555555558",
            Some(8),
            false,
            3,
        )
        .await
        .expect("send ws 401");
    assert!(matches!(
        ws_out_401,
        BatchUploadOutcome::AuthExpired { status: 401, .. }
    ));

    // ok=false without status_code must fail closed (PermanentRejected(400)), never 202
    let ws_out_no_status = ws_client
        .send_batch_wire(
            &ws_wire,
            ws_is_pb,
            &ws_hdrs,
            "55555555-5555-4555-8555-555555555559",
            Some(8),
            false,
            3,
        )
        .await
        .expect("send ws no status");
    assert!(matches!(
        ws_out_no_status,
        BatchUploadOutcome::PermanentRejected { status: 400, .. }
    ));

    let ws_guard = ws_seen.lock().unwrap();
    assert_eq!(ws_guard.0, CONTENT_TYPE_PROTOBUF);
    let ws_env =
        WireEnvelopeProto::decode(ws_guard.1[0].as_slice()).expect("decode ws pb envelope");
    assert_eq!(ws_env.payload_id, "55555555-5555-4555-8555-555555555555");
}

#[tokio::test]
async fn test_tls13_cipher_suites_enforced_and_tls12_or_aes128_rejected() {
    assert_eq!(
        ALLOWED_TLS13_CIPHER_SUITES,
        ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"]
    );
    let ck =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("self signed cert");
    let cert_pem = ck.cert.pem();
    let cert_der = CertificateDer::from(ck.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));

    let client_cfg =
        Arc::new(build_tls13_client_config(Some(cert_pem.as_bytes())).expect("client tls cfg"));

    async fn probe_handshake(
        client_cfg: Arc<rustls::ClientConfig>,
        suite: rustls::SupportedCipherSuite,
        proto_versions: &[&'static rustls::SupportedProtocolVersion],
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> Result<(rustls::ProtocolVersion, rustls::CipherSuite), String> {
        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites = vec![suite];
        let srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(proto_versions)
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .map_err(|e| e.to_string())?;
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;

        let srv_task = tokio::spawn(async move {
            if let Ok((sock, _)) = listener.accept().await {
                let _ = acceptor.accept(sock).await;
            }
        });

        let tcp = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| e.to_string())?;
        let connector = TlsConnector::from(client_cfg);
        let sni = ServerName::try_from("localhost").unwrap();
        let tls_stream = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| e.to_string())?;
        let (_, conn) = tls_stream.get_ref();
        let pv = conn.protocol_version().ok_or("no protocol version")?;
        let cs = conn
            .negotiated_cipher_suite()
            .ok_or("no cipher suite")?
            .suite();
        let _ = srv_task.await;
        Ok((pv, cs))
    }

    // 1. Approved TLS 1.3 AES-256-GCM-SHA384 succeeds
    let (pv1, cs1) = probe_handshake(
        Arc::clone(&client_cfg),
        rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
        &[&rustls::version::TLS13],
        cert_der.clone(),
        key_der.clone_key(),
    )
    .await
    .expect("TLS13_AES_256_GCM_SHA384 must succeed");
    assert_eq!(pv1, rustls::ProtocolVersion::TLSv1_3);
    assert_eq!(cs1, rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);

    // 2. Approved TLS 1.3 CHACHA20-POLY1305-SHA256 succeeds
    let (pv2, cs2) = probe_handshake(
        Arc::clone(&client_cfg),
        rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        &[&rustls::version::TLS13],
        cert_der.clone(),
        key_der.clone_key(),
    )
    .await
    .expect("TLS13_CHACHA20_POLY1305_SHA256 must succeed");
    assert_eq!(pv2, rustls::ProtocolVersion::TLSv1_3);
    assert_eq!(cs2, rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);

    // 3. Disallowed TLS 1.3 AES-128-GCM-SHA256 MUST fail
    let res_aes128 = probe_handshake(
        Arc::clone(&client_cfg),
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
        &[&rustls::version::TLS13],
        cert_der.clone(),
        key_der.clone_key(),
    )
    .await;
    assert!(
        res_aes128.is_err(),
        "TLS_AES_128_GCM_SHA256 must be rejected"
    );

    // 4. Disallowed TLS 1.2 MUST fail
    let res_tls12 = probe_handshake(
        Arc::clone(&client_cfg),
        rustls::crypto::ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        &[&rustls::version::TLS12],
        cert_der.clone(),
        key_der.clone_key(),
    )
    .await;
    assert!(res_tls12.is_err(), "TLS 1.2 must be rejected");

    // 5. End-to-end InsiTransportClient HTTPS + TLS 1.3 Protobuf upload
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384];
    let srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind https");
    let https_port = tls_listener.local_addr().unwrap().port();
    let observed_ct = Arc::new(Mutex::new(String::new()));
    let observed_ct_srv = Arc::clone(&observed_ct);

    tokio::spawn(async move {
        let (tcp, _) = tls_listener.accept().await.expect("accept https");
        let mut tls = acceptor.accept(tcp).await.expect("tls accept");
        let (head, _body) = read_http_request_head_and_body(&mut tls).await;
        *observed_ct_srv.lock().unwrap() = head;
        let ack = r#"{"ok":true,"status":"durably_accepted","batch_id":"66666666-6666-4666-8666-666666666666","accepted_events":1,"duplicate":false}"#;
        let resp = format!(
            "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            ack.len(),
            ack
        );
        tls.write_all(resp.as_bytes())
            .await
            .expect("write tls resp");
        tls.shutdown().await.ok();
    });

    let pem_path =
        std::env::temp_dir().join(format!("insiedr_tls13_ca_{}.pem", std::process::id()));
    std::fs::write(&pem_path, cert_pem.as_bytes()).expect("write pem");
    let mut https_cfg = AgentConfig::test_default();
    https_cfg.agent_id = "ep-tls13-01".to_string();
    https_cfg.hostname = "WORKSTATION-TEST".to_string();
    https_cfg.aes_key_bytes = vec![0x55u8; 32];
    https_cfg.server_url = format!("https://localhost:{https_port}");
    https_cfg.tls_ca_cert_path = Some(pem_path.to_string_lossy().to_string());
    https_cfg.serialization_format = SerializationFormat::Protobuf;

    let https_client = InsiTransportClient::from_config(&https_cfg);
    let sample = build_all_event_types_batch("66666666-6666-4666-8666-666666666666");
    let collectors = vec![collector_result_from_event(&sample.events[0])];
    let (wire, is_pb, hdrs_json, _, _) = build_frozen_batch_wire_for_config(
        &https_cfg,
        "66666666-6666-4666-8666-666666666666",
        "epoch-tls",
        1,
        BatchPriority::Normal,
        &https_cfg.hostname,
        "alice",
        &collectors,
        None,
        None,
    )
    .unwrap();
    let hdrs: HashMap<String, String> = serde_json::from_str(&hdrs_json).expect("https hdrs");
    let https_out = https_client
        .send_batch_wire(
            &wire,
            is_pb,
            &hdrs,
            "66666666-6666-4666-8666-666666666666",
            Some(1),
            false,
            3,
        )
        .await
        .expect("HTTPS TLS 1.3 protobuf upload must succeed");
    let _ = std::fs::remove_file(&pem_path);
    assert!(matches!(https_out, BatchUploadOutcome::Accepted(_)));
    assert!(observed_ct
        .lock()
        .unwrap()
        .to_ascii_lowercase()
        .contains(&format!("content-type: {CONTENT_TYPE_PROTOBUF}")));
}

#[test]
fn benchmark_protobuf_vs_json_serialization() {
    let base = build_all_event_types_batch("77777777-7777-4777-8777-777777777777");
    let mut events = Vec::with_capacity(64);
    for round in 0..8u64 {
        for (idx, ev) in base.events.iter().enumerate() {
            let mut cloned = ev.clone();
            let seq = round * 8 + idx as u64 + 1;
            cloned.sequence = seq;
            cloned.event_id = format!("00000000-0000-4000-8000-{seq:012}");
            events.push(cloned);
        }
    }
    let large_batch = TelemetryBatch {
        schema_version: 1,
        batch_id: "77777777-7777-4777-8777-777777777777".to_string(),
        endpoint_id: "ep-bench-01".to_string(),
        agent_epoch: "epoch-bench".to_string(),
        hostname: Some("BENCH-WIN11".to_string()),
        username: Some("alice".to_string()),
        sequence_start: 1,
        sequence_end: 64,
        event_count: events.len(),
        priority: BatchPriority::Normal,
        events,
        heartbeat: base.heartbeat.clone(),
        task_results: base.task_results.clone(),
    };

    const ITERS: usize = 100;
    let enc = AesGcmEngine::new(&[0x99u8; 32]).unwrap();

    // Measure JSON serialize + deserialize
    let mut json_raw_len = 0usize;
    let mut json_wire_len = 0usize;
    let t_json_start = Instant::now();
    for _ in 0..ITERS {
        let j = serde_json::to_vec(&large_batch).unwrap();
        json_raw_len = j.len();
        let _: TelemetryBatch = serde_json::from_slice(&j).unwrap();
        let z = zstd::bulk::compress(&j, 3).unwrap();
        let (nonce, ct) = enc.encrypt(&z).unwrap();
        let w = serde_json::to_vec(
            &WireEnvelope::new_aesgcm(
                large_batch.batch_id.clone(),
                "v1".to_string(),
                nonce,
                ct,
                "2026-11-27T12:00:00Z".to_string(),
            )
            .with_compression("zstd"),
        )
        .unwrap();
        json_wire_len = w.len();
    }
    let json_elapsed = t_json_start.elapsed();

    // Measure Protobuf serialize + deserialize
    let mut pb_raw_len = 0usize;
    let mut pb_wire_len = 0usize;
    let t_pb_start = Instant::now();
    for _ in 0..ITERS {
        let p = large_batch.to_protobuf_bytes();
        pb_raw_len = p.len();
        let _ = TelemetryBatch::from_protobuf_bytes(&p).unwrap();
        let z = zstd::bulk::compress(&p, 3).unwrap();
        let (nonce, ct) = enc.encrypt_raw(&z).unwrap();
        let w = WireEnvelopeProto::new_aesgcm_raw(
            large_batch.batch_id.clone(),
            "v1".to_string(),
            nonce,
            ct,
            "2026-11-27T12:00:00Z".to_string(),
            "zstd".to_string(),
            "protobuf".to_string(),
        )
        .encode_to_vec();
        pb_wire_len = w.len();
    }
    let pb_elapsed = t_pb_start.elapsed();

    let raw_reduction_pct = (1.0 - (pb_raw_len as f64 / json_raw_len as f64)) * 100.0;
    let wire_reduction_pct = (1.0 - (pb_wire_len as f64 / json_wire_len as f64)) * 100.0;
    println!(
        "[RUST BENCHMARK 64-event batch x {ITERS}] \
JSON raw={json_raw_len}B wire={json_wire_len}B time={:.2}ms | \
Protobuf raw={pb_raw_len}B wire={pb_wire_len}B time={:.2}ms | \
Raw reduction={raw_reduction_pct:.1}% Wire reduction={wire_reduction_pct:.1}%",
        json_elapsed.as_secs_f64() * 1000.0,
        pb_elapsed.as_secs_f64() * 1000.0,
    );

    assert!(pb_raw_len < json_raw_len);
    assert!(pb_wire_len < json_wire_len);
}

#[tokio::test]
async fn e2e_rust_agent_tls13_durable_ingest_and_retry() {
    let Ok(base_url) = std::env::var("INSIEDR_E2E_TLS_URL") else {
        // Executed via cross-repo E2E suite when a live server URL is supplied.
        return;
    };
    let ca_path = std::env::var("INSIEDR_E2E_CA_PEM").expect("INSIEDR_E2E_CA_PEM");
    let enroll_tok = std::env::var("INSIEDR_E2E_ENROLL_TOKEN").expect("INSIEDR_E2E_ENROLL_TOKEN");
    let aes_hex = std::env::var("INSIEDR_E2E_AES_HEX").expect("INSIEDR_E2E_AES_HEX");
    let seed_hex =
        std::env::var("INSIEDR_E2E_ED25519_SEED_HEX").expect("INSIEDR_E2E_ED25519_SEED_HEX");

    fn hex_to_32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("valid hex");
        }
        out
    }

    let mut cfg = AgentConfig::test_default();
    cfg.server_url = base_url.clone();
    cfg.agent_id = "ep-e2e-rust-01".to_string();
    cfg.hostname = "WORKSTATION-E2E".to_string();
    cfg.aes_key_bytes = hex_to_32(&aes_hex).to_vec();
    cfg.key_id = "v1".to_string();
    cfg.tls_ca_cert_path = Some(ca_path.clone());
    cfg.serialization_format = SerializationFormat::Protobuf;
    cfg.compression_level = 3;

    // 1. Enroll over real TLS 1.3 HTTPS
    let http_client = InsiTransportClient::from_config(&cfg);
    let token = http_client
        .register_agent(&cfg.agent_id, &cfg.hostname, "epoch-e2e-1", &enroll_tok)
        .await
        .expect("agent enroll over TLS 1.3")
        .expect("issued agent token");
    cfg.agent_token = Some(token.clone());

    let sample = build_all_event_types_batch("88888888-8888-4888-8888-888888888881");
    let collectors: Vec<_> = sample
        .events
        .iter()
        .map(collector_result_from_event)
        .collect();

    // 2. HTTP Protobuf upload + retry (same batch_id must be durable then duplicate=true)
    let (wire_http, is_pb, hdrs_json, _, _) = build_frozen_batch_wire_for_config(
        &cfg,
        "88888888-8888-4888-8888-888888888881",
        "epoch-e2e-1",
        1,
        BatchPriority::Normal,
        &cfg.hostname,
        "alice",
        &collectors,
        None,
        None,
    )
    .unwrap();
    let hdrs: HashMap<String, String> = serde_json::from_str(&hdrs_json).unwrap();
    let r1 = http_client
        .send_batch_wire(
            &wire_http,
            is_pb,
            &hdrs,
            "88888888-8888-4888-8888-888888888881",
            Some(8),
            false,
            3,
        )
        .await
        .expect("HTTP E2E upload");
    assert!(
        matches!(r1, BatchUploadOutcome::Accepted(ref a) if !a.duplicate && a.accepted_events == 8)
    );

    let r1_retry = http_client
        .send_batch_wire(
            &wire_http,
            is_pb,
            &hdrs,
            "88888888-8888-4888-8888-888888888881",
            Some(8),
            false,
            3,
        )
        .await
        .expect("HTTP E2E retry");
    assert!(
        matches!(r1_retry, BatchUploadOutcome::Accepted(ref a) if a.duplicate && a.accepted_events == 8)
    );

    // 3. Persistent TLS 1.3 WebSocket Protobuf upload (>4 KiB multi-event batch) + retry
    cfg.use_websocket_transport = true;
    let ws_client = InsiTransportClient::from_config(&cfg);
    let mut big_collectors = Vec::with_capacity(32);
    let mut entropy = [0u8; 256];
    let rng = SystemRandom::new();
    for _ in 0..4 {
        for base_c in &collectors {
            let mut c = base_c.clone();
            rng.fill(&mut entropy).expect("rng entropy");
            let hex_pad: String = entropy.iter().map(|b| format!("{b:02x}")).collect();
            if let Some(obj) = c.metrics.as_object_mut() {
                obj.insert(
                    "e2e_entropy_pad".to_string(),
                    serde_json::Value::String(hex_pad),
                );
            }
            big_collectors.push(c);
        }
    }
    let (wire_ws, ws_pb, ws_hdrs_json, _, _) = build_frozen_batch_wire_for_config(
        &cfg,
        "88888888-8888-4888-8888-888888888882",
        "epoch-e2e-1",
        9,
        BatchPriority::Critical,
        &cfg.hostname,
        "alice",
        &big_collectors,
        None,
        None,
    )
    .unwrap();
    assert!(
        wire_ws.len() > 4096,
        "expected >4KiB frame to exercise --ws-max-size (got {})",
        wire_ws.len()
    );
    let ws_hdrs: HashMap<String, String> = serde_json::from_str(&ws_hdrs_json).unwrap();
    let ws1 = ws_client
        .send_batch_wire(
            &wire_ws,
            ws_pb,
            &ws_hdrs,
            "88888888-8888-4888-8888-888888888882",
            Some(32),
            false,
            3,
        )
        .await
        .expect("WSS E2E upload");
    assert!(
        matches!(ws1, BatchUploadOutcome::Accepted(ref a) if !a.duplicate && a.accepted_events == 32)
    );

    let ws1_retry = ws_client
        .send_batch_wire(
            &wire_ws,
            ws_pb,
            &ws_hdrs,
            "88888888-8888-4888-8888-888888888882",
            Some(32),
            false,
            3,
        )
        .await
        .expect("WSS E2E retry");
    assert!(
        matches!(ws1_retry, BatchUploadOutcome::Accepted(ref a) if a.duplicate && a.accepted_events == 32)
    );
    assert_eq!(
        ws_client.ws_connect_count(),
        1,
        "WSS retry must reuse open connection"
    );

    // 4. Spoofed identity batch over WSS must return AuthExpired { status: 403 }
    let mut spoof_cfg = cfg.clone();
    spoof_cfg.agent_id = "ep-spoofed-99".to_string();
    let (wire_spoof, _, spoof_hdrs_json, _, _) = build_frozen_batch_wire_for_config(
        &spoof_cfg,
        "88888888-8888-4888-8888-888888888883",
        "epoch-e2e-1",
        41,
        BatchPriority::Normal,
        &cfg.hostname,
        "alice",
        &collectors,
        None,
        None,
    )
    .unwrap();
    let spoof_hdrs: HashMap<String, String> = serde_json::from_str(&spoof_hdrs_json).unwrap();
    let ws_spoof = ws_client
        .send_batch_wire(
            &wire_spoof,
            true,
            &spoof_hdrs,
            "88888888-8888-4888-8888-888888888883",
            Some(8),
            false,
            3,
        )
        .await
        .expect("WSS spoof reply received cleanly");
    assert!(matches!(
        ws_spoof,
        BatchUploadOutcome::AuthExpired { status: 403, .. }
    ));

    // 5. Cross-language Ed25519 ConfigEnvelope signed in Rust -> verified by Python server over TLS 1.3
    let seed = hex_to_32(&seed_hex);
    let (kp, _) = ed25519_keypair_from_seed(&seed).expect("seed");
    let cfg_env = sign_config_envelope_ed25519(
        "e2e-cfg-rust-1",
        &cfg.agent_id,
        ConfigEnvelopeDirection::ConfigDirectionPush,
        "cfg-k1",
        config_envelope::Body::ConfigPayload(ConfigPayload {
            config_version: "e2e-v1".to_string(),
            issued_at_ns: 1_764_244_800_000_000_000,
            expires_at_ns: 1_764_331_200_000_000_000,
            heartbeat_interval_seconds: 15,
            batch_max_events: 200,
            batch_max_uncompressed_bytes: 524_288,
            batch_flush_interval_ms: 2000,
            compression_algorithm: "zstd".to_string(),
            compression_level: 3,
            serialization_format: "protobuf".to_string(),
            policy_matrix: None,
            raw_config_json: String::new(),
        }),
        &kp,
    );
    let ca_pem = std::fs::read(&ca_path).expect("read CA PEM");
    let tls_cfg = build_tls13_client_config(Some(&ca_pem)).expect("tls13 config");
    let raw_http = reqwest::Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .no_proxy()
        .build()
        .unwrap();
    let cfg_resp = raw_http
        .post(format!("{base_url}/api/v1/agent/config/verify"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .body(cfg_env.encode_to_vec())
        .send()
        .await
        .expect("POST config verify");
    assert_eq!(cfg_resp.status().as_u16(), 200);
    let cfg_json: serde_json::Value = cfg_resp.json().await.expect("json");
    assert_eq!(cfg_json["verified"], true);

    // 5b. Live server MUST reject attacker-supplied X-Config-Pubkey-Hex, altered metadata, and missing body
    let mut attacker_seed = [0u8; 32];
    SystemRandom::new()
        .fill(&mut attacker_seed)
        .expect("attacker seed");
    let (attacker_kp, attacker_pub) =
        ed25519_keypair_from_seed(&attacker_seed).expect("attacker kp");
    let attacker_pub_hex: String = attacker_pub.iter().map(|b| format!("{b:02x}")).collect();
    let attacker_env = sign_config_envelope_ed25519(
        "e2e-cfg-attacker-1",
        &cfg.agent_id,
        ConfigEnvelopeDirection::ConfigDirectionPush,
        "attacker-k1",
        cfg_env.body.clone().unwrap(),
        &attacker_kp,
    );
    let attacker_resp = raw_http
        .post(format!("{base_url}/api/v1/agent/config/verify"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("X-Config-Pubkey-Hex", attacker_pub_hex)
        .body(attacker_env.encode_to_vec())
        .send()
        .await
        .expect("POST config verify attacker header");
    assert_eq!(attacker_resp.status().as_u16(), 403);
    assert_eq!(
        attacker_resp.json::<serde_json::Value>().await.unwrap()["verified"],
        false
    );

    let mut bad_meta_cases: Vec<(&str, ConfigEnvelope)> = Vec::new();
    let mut m_eid = cfg_env.clone();
    m_eid.envelope_id = "e2e-cfg-tampered".to_string();
    bad_meta_cases.push(("envelope_id", m_eid));

    let mut m_ts = cfg_env.clone();
    m_ts.timestamp_ns += 1;
    bad_meta_cases.push(("timestamp_ns", m_ts));

    let mut m_kid = cfg_env.clone();
    m_kid.signer_key_id = "tampered-key".to_string();
    bad_meta_cases.push(("signer_key_id", m_kid));

    let mut m_dir = cfg_env.clone();
    m_dir.direction = ConfigEnvelopeDirection::ConfigDirectionPull as i32;
    bad_meta_cases.push(("direction", m_dir));

    let mut missing_body = cfg_env.clone();
    missing_body.body = None;
    bad_meta_cases.push(("missing_body", missing_body));

    for (label, bad_env) in bad_meta_cases {
        let bad_r = raw_http
            .post(format!("{base_url}/api/v1/agent/config/verify"))
            .header("Authorization", format!("Bearer {token}"))
            .header("Content-Type", CONTENT_TYPE_PROTOBUF)
            .body(bad_env.encode_to_vec())
            .send()
            .await
            .expect("POST config verify negative case");
        assert_eq!(
            bad_r.status().as_u16(),
            403,
            "expected 403 for live negative case {label}"
        );
        assert_eq!(
            bad_r.json::<serde_json::Value>().await.unwrap()["verified"],
            false
        );
    }
}
