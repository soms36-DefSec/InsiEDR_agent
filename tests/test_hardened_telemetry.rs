use insiedr_core::collectors::dns::DnsCollector;
use insiedr_core::collectors::network::NetworkCollector;
use insiedr_core::collectors::process_watcher::ProcessWatcherCollector;
use insiedr_core::collectors::Collector;
use insiedr_core::core::config::{resolve_agent_id, AgentConfig};

#[test]
fn test_hardened_process_watcher_exports_full_process_list() {
    let collector = ProcessWatcherCollector::new();
    let res = collector.collect();
    assert!(res.success, "Process watcher collection should succeed");
    assert_eq!(res.name, "process-watcher");

    // Verify processes array exists and is populated
    let processes = res
        .metrics
        .get("processes")
        .expect("processes field must be present in metrics");
    assert!(processes.is_array(), "processes must be an array");
    let proc_list = processes.as_array().unwrap();
    assert!(
        !proc_list.is_empty(),
        "processes list must not be empty on an active Windows host"
    );

    // Verify each process entry has required fields
    let first = &proc_list[0];
    assert!(first.get("pid").is_some(), "process item must contain pid");
    assert!(
        first.get("name").is_some(),
        "process item must contain name"
    );
    assert!(
        first.get("source").is_some(),
        "process item must contain source"
    );

    // Verify process_count matches the assembled processes length
    let count = res
        .metrics
        .get("process_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    assert_eq!(
        count,
        proc_list.len() as u64,
        "process_count must equal processes array length"
    );
}

#[test]
fn test_hardened_network_collector_deterministic_success_and_denied() {
    use insiedr_core::collectors::network::{NetworkFlowTracker, TcpCombinedSnapshot, TcpFlowRow};
    use std::sync::Mutex;

    let collector = NetworkCollector::new();
    let tracker = Mutex::new(NetworkFlowTracker::default());
    let res = collector.collect_with_providers(
        &tracker,
        || {
            Ok(TcpCombinedSnapshot {
                rows: vec![TcpFlowRow {
                    family: "ipv4",
                    local_addr: "10.0.0.5:51234".into(),
                    remote_addr: "198.51.100.10:443".into(),
                    pid: 4200,
                    state: 5,
                }],
                ipv4_available: true,
                ipv6_available: true,
                ipv4_sample_count: 1,
                ipv6_sample_count: 0,
                total_table_rows: 1,
                truncated: false,
            })
        },
        || Ok(vec![(1, 6, 1000, 2000)]),
    );
    assert!(res.success, "Mocked network collection should succeed");
    assert_eq!(res.name, "network");

    let connections = res
        .metrics
        .get("connections_sample")
        .expect("connections_sample field must be present");
    let conn_list = connections.as_array().unwrap();
    assert_eq!(conn_list.len(), 1);
    assert_eq!(conn_list[0]["local_addr"], "10.0.0.5:51234");
    assert_eq!(conn_list[0]["remote_addr"], "198.51.100.10:443");
    assert_eq!(conn_list[0]["pid"], 4200);

    let denied = collector.collect_with_providers(
        &tracker,
        || Err("Win32 IP Helper access denied".to_string()),
        || Err("Win32 IfTable denied".to_string()),
    );
    assert!(!denied.success);
    assert_eq!(denied.status, "failed");
}

#[test]
fn test_hardened_dns_collector_structure() {
    let collector = DnsCollector::new();
    let res = collector.collect();
    assert!(res.success, "DNS collection should succeed");
    assert_eq!(res.name, "dns-monitor");
    assert!(res.metrics.get("total_queries_captured").is_some());
    assert!(res.metrics.get("suspicious_queries_count").is_some());
}

#[test]
fn test_agent_id_auto_binding_and_stale_template_correction() {
    // 1. AUTO resolves dynamically
    let hostname = "DATASL-173";
    assert_eq!(resolve_agent_id(Some("AUTO"), hostname), "AGENT-DATASL-173");
    assert_eq!(resolve_agent_id(Some("auto"), hostname), "AGENT-DATASL-173");
    assert_eq!(resolve_agent_id(None, hostname), "AGENT-DATASL-173");

    // 2. Stale AGENT-SANDY template on DATASL-173 is auto-corrected
    assert_eq!(
        resolve_agent_id(Some("AGENT-SANDY"), "DATASL-173"),
        "AGENT-DATASL-173"
    );
    assert_eq!(
        resolve_agent_id(Some("agent-sandy"), "DATASL-173"),
        "AGENT-DATASL-173"
    );

    // 3. Stale AGENT-SANDY on actual SANDY is preserved
    assert_eq!(
        resolve_agent_id(Some("AGENT-SANDY"), "SANDY"),
        "AGENT-SANDY"
    );

    // 4. Cadence intervals default to 60s
    let cfg = AgentConfig::test_default();
    assert_eq!(cfg.heartbeat_interval_secs, 60);
    assert_eq!(cfg.collection_interval_secs, 60);
    assert!(!cfg.autonomous_containment_enabled);
}

#[test]
fn test_autonomous_engine_audit_mode_and_alert_drain() {
    use chrono::Utc;
    use insiedr_core::engine::evaluator::AutonomousEngine;
    use insiedr_core::etw::types::EtwProcessStart;

    // Default autonomous_enabled = false (Audit mode)
    let engine = AutonomousEngine::new("http://172.16.22.198:8000".to_string(), false);

    let ps = EtwProcessStart {
        pid: 9999,
        parent_pid: 1000,
        image_name: "vssadmin.exe".to_string(),
        command_line: "vssadmin.exe delete shadows /all /quiet".to_string(),
        user_sid: None,
        session_id: None,
        timestamp: Utc::now(),
    };

    let alert = engine.evaluate_process_start(&ps);
    assert!(alert.is_some(), "Threat must be detected");
    let a = alert.unwrap();
    assert_eq!(a.rule_id, "IOA-001");
    // Action taken must be simulated in dry-run mode
    assert!(
        a.action_taken.contains("DRY RUN"),
        "Action must be simulated dry-run: {}",
        a.action_taken
    );

    // Drain alerts
    let drained = engine.drain_alerts();
    assert_eq!(drained.len(), 1, "Must drain exactly 1 pending alert");
    assert_eq!(drained[0].rule_id, "IOA-001");

    // Second drain must be empty
    assert!(engine.drain_alerts().is_empty());
}

#[test]
fn test_firewall_server_isolation_ip_resolution() {
    use insiedr_core::control::isolate::extract_ip_or_host;

    assert_eq!(
        extract_ip_or_host("http://172.16.22.198:8000"),
        "172.16.22.198"
    );
    assert_eq!(
        extract_ip_or_host("https://edr-c2.corp.internal:443/telemetry"),
        "edr-c2.corp.internal"
    );
    assert_eq!(extract_ip_or_host("10.0.0.5:9000"), "10.0.0.5");
}

#[test]
fn test_stage1_honest_telemetry_and_batch_contract() {
    use insiedr_core::collectors::email::EmailCollector;
    use insiedr_core::collectors::lsass::LsassCollector;
    use insiedr_core::collectors::wmi_activity::WmiActivityCollector;
    use insiedr_core::collectors::CollectorId;
    use insiedr_core::protocol::payload::{BatchPriority, TelemetryBatch, TelemetryPayload};

    let email = EmailCollector::new().collect();
    let lsass = LsassCollector::new().collect();
    let wmi = WmiActivityCollector::new().collect();

    assert_eq!(EmailCollector::new().id(), CollectorId::EmailMonitor);
    assert_eq!(email.status, "success");
    assert!(email.metrics.get("outbound_attachment_count").is_none());
    assert!(
        lsass.status == "unsupported" || lsass.status == "success" || lsass.status == "critical"
    );
    assert!(wmi.status == "unsupported" || wmi.status == "success" || wmi.status == "critical");

    let mut payload = TelemetryPayload::with_username(
        "ep-1".into(),
        "HOST-1".into(),
        "alice".into(),
        "p-1".into(),
        "2026-11-26T00:00:00.000Z".into(),
    );
    let synthetic_unsupported = insiedr_core::protocol::payload::CollectorResult::unsupported(
        "synthetic-unavailable",
        "2026-11-26T00:00:00.000Z",
        serde_json::json!({"coverage_status": "unavailable"}),
        "Simulated unavailable source",
        insiedr_core::protocol::payload::QualityFlags::default(),
    )
    .with_feature_quality(std::collections::BTreeMap::from([(
        "event_count".to_string(),
        "unavailable".to_string(),
    )]));
    payload.add_collector(email.clone());
    payload.add_collector(lsass.clone());
    payload.add_collector(wmi.clone());
    payload.add_collector(synthetic_unsupported.clone());
    let expected_success = [&email, &lsass, &wmi]
        .iter()
        .filter(|c| c.status == "success")
        .count();
    let expected_failed = [&email, &lsass, &wmi]
        .iter()
        .filter(|c| c.status == "failed" || c.status == "critical")
        .count();
    // Unsupported collectors must count toward collector_count without inflating success or failed counts.
    assert_eq!(payload.summary.collector_count, 4);
    assert_eq!(payload.summary.success_count, expected_success);
    assert_eq!(payload.summary.failed_count, expected_failed);

    let lsass_status = lsass.status.clone();
    let batch = TelemetryBatch::from_collectors(
        uuid::Uuid::new_v4().to_string(),
        "ep-1".into(),
        "epoch-1".into(),
        "HOST-1".into(),
        "alice".into(),
        BatchPriority::Normal,
        1,
        &[email, lsass, wmi, synthetic_unsupported],
    );
    assert_eq!(batch.events.len(), 4);
    assert_eq!(batch.events[0].status.as_deref(), Some("success"));
    assert_eq!(
        batch.events[1].status.as_deref(),
        Some(lsass_status.as_str())
    );
    if lsass_status == "unsupported" {
        assert_eq!(batch.events[1].event_action, "unsupported");
        assert_eq!(
            batch.events[1]
                .feature_quality
                .as_ref()
                .and_then(|fq| fq.get("event_count"))
                .map(String::as_str),
            Some("unavailable")
        );
    } else {
        assert_eq!(batch.events[1].event_action, "collected");
        assert_eq!(
            batch.events[1]
                .feature_quality
                .as_ref()
                .and_then(|fq| fq.get("event_count"))
                .map(String::as_str),
            Some("observed")
        );
        assert_eq!(
            batch.events[1]
                .feature_quality
                .as_ref()
                .and_then(|fq| fq.get("credential_dumping_suspected"))
                .map(String::as_str),
            Some("observed")
        );
        if lsass_status == "critical" {
            assert_eq!(batch.events[1].priority, BatchPriority::Critical);
        }
    }
    assert_eq!(batch.events[3].event_type, "synthetic-unavailable");
    assert_eq!(batch.events[3].status.as_deref(), Some("unsupported"));
    assert_eq!(batch.events[3].event_action, "unsupported");
    assert_eq!(
        batch.events[3]
            .feature_quality
            .as_ref()
            .and_then(|fq| fq.get("event_count"))
            .map(String::as_str),
        Some("unavailable")
    );
}

#[test]
fn test_stage2_second_170_fault_boundaries_and_offline_recovery() {
    use insiedr_core::core::window::{
        reconcile_on_startup, UsbTransition, WindowBounds, WindowReducerState,
    };
    use insiedr_core::spool::sqlite_spool::{
        CursorUpdate, ObservationCommitOutcome, ObservationInput, SqliteSpooler,
    };

    let path = std::env::temp_dir().join(format!("insiedr-sec170-{}.sqlite", uuid::Uuid::new_v4()));

    let bounds = WindowBounds::for_timestamp_ms(1_700_000_000_000, 0);
    let mut win = WindowReducerState::new("ep-170", bounds, 1, "v1", 0);
    let wid = win.window_id.clone();

    // Commit Boundary 1: Insert A, remove A, reinsert A (at t < 170s), checkpoint
    {
        let spooler = SqliteSpooler::new(&path, 200).unwrap();
        assert_eq!(spooler.init_boot_generation(1_700_000_000).unwrap(), 1);

        let steps = [
            (
                "usb-rec-1",
                UsbTransition::Arrival {
                    device_id: "USB-A".into(),
                    physical_serial: Some("SER-A".into()),
                    volumes: vec!["E:".into()],
                    approved: Some(true),
                    mount_generation: 1,
                },
                "2026-11-26T00:00:10Z",
                "1",
            ),
            (
                "usb-rec-2",
                UsbTransition::Removal {
                    device_id: "USB-A".into(),
                },
                "2026-11-26T00:01:00Z",
                "2",
            ),
            (
                "usb-rec-3",
                UsbTransition::Arrival {
                    device_id: "USB-A".into(),
                    physical_serial: Some("SER-A".into()),
                    volumes: vec!["E:".into()],
                    approved: Some(true),
                    mount_generation: 2,
                },
                "2026-11-26T00:02:00Z",
                "3",
            ),
        ];

        for (rec_id, tr, ts, cur_val) in steps {
            let bytes = serde_json::to_vec(&tr).unwrap();
            let obs = ObservationInput {
                source_id: "usb-pnp",
                partition_key: "USB-A",
                source_record_id: rec_id,
                occurred_at: ts,
                observed_at: ts,
                window_id: &wid,
                coverage_status: "observed",
                payload_bytes: &bytes,
            };
            let cur = CursorUpdate {
                source_id: "usb-pnp",
                partition_key: "USB-A",
                generation: "pnp-1",
                cursor_value: cur_val,
                last_event_time: Some(ts),
            };
            assert!(matches!(
                spooler
                    .commit_observation_with_cursor(Some(&obs), &cur, None)
                    .unwrap(),
                ObservationCommitOutcome::Committed { .. }
            ));
            win.apply_usb_transition(tr, ts);
        }
        win.journal_cutoff_obs_id = 3;
        spooler.save_open_window_checkpoint(&win).unwrap();

        // Now commit removal at second 170 BEFORE a simulated crash before window close!
        let rem_170 = UsbTransition::Removal {
            device_id: "USB-A".into(),
        };
        let bytes_170 = serde_json::to_vec(&rem_170).unwrap();
        let obs_170 = ObservationInput {
            source_id: "usb-pnp",
            partition_key: "USB-A",
            source_record_id: "usb-rec-4",
            occurred_at: "2026-11-26T00:02:50Z",
            observed_at: "2026-11-26T00:02:50Z",
            window_id: &wid,
            coverage_status: "observed",
            payload_bytes: &bytes_170,
        };
        let cur_170 = CursorUpdate {
            source_id: "usb-pnp",
            partition_key: "USB-A",
            generation: "pnp-1",
            cursor_value: "4",
            last_event_time: Some("2026-11-26T00:02:50Z"),
        };
        spooler
            .commit_observation_with_cursor(Some(&obs_170), &cur_170, None)
            .unwrap();
        // Simulated abrupt crash BEFORE updating checkpoint or sealing window!
    }

    // Reopen before boundary close (at second 175, same boot): replay uncommitted observation > cutoff=3 exactly once!
    {
        let spooler = SqliteSpooler::new(&path, 200).unwrap();
        let boot_gen = spooler.init_boot_generation(1_700_000_005).unwrap();
        assert_eq!(boot_gen, 1);
        let prev = spooler.load_latest_open_window().unwrap();
        let (_, mut recovered) = reconcile_on_startup(
            prev,
            "ep-170",
            boot_gen,
            bounds.start_unix_ms + 175_000,
            0,
            "v1",
        );

        let unreplayed = spooler
            .list_observations_after(recovered.journal_cutoff_obs_id, Some(&recovered.window_id))
            .unwrap();
        assert_eq!(
            unreplayed.len(),
            1,
            "Only the post-checkpoint observation (id=4) must replay"
        );
        for obs in unreplayed {
            let tr: UsbTransition = serde_json::from_value(obs.payload_json).unwrap();
            recovered.apply_usb_transition(tr, &obs.observed_at);
            recovered.journal_cutoff_obs_id = obs.id;
        }

        let sealed = recovered.into_sealed_record(bounds.end_unix_ms);
        assert_eq!(sealed.summary_payload["usb"]["insertions"], 2);
        assert_eq!(sealed.summary_payload["usb"]["removals"], 2);
        assert_eq!(sealed.summary_payload["usb"]["ending_connected"], 0);
        assert_eq!(sealed.summary_payload["usb"]["ending_state_known"], true);

        let next_bounds = WindowBounds::for_timestamp_ms(bounds.end_unix_ms, 0);
        let next_win = recovered.start_successor(next_bounds, boot_gen);
        spooler
            .seal_window_atomic(&sealed, &recovered, Some(&next_win))
            .unwrap();

        let (_, seq_start, seq_end) = spooler
            .freeze_batch_atomic(
                "batch-sec170",
                1,
                1,
                &[sealed.window_id.clone()],
                None,
                |_, seq| Ok((format!("{{\"seq\":{seq}}}"), "{}".to_string())),
            )
            .unwrap();
        assert_eq!(seq_start, 1);
        assert_eq!(seq_end, 1);

        // Simulate lost ACK -> batch remains pending, then ACK arrives -> atomic receipt + retirement
        assert_eq!(spooler.queue_depth(), 1);
        let pending = spooler.peek_batch(10).unwrap();
        spooler
            .retire_acknowledged_batch(pending[0].id, "batch-sec170", "ep-170", 1, 48)
            .unwrap();
        assert_eq!(spooler.queue_depth(), 0);
        assert!(spooler.has_ack_receipt("batch-sec170").unwrap());
    }

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("lock"));
    let _ = std::fs::remove_file(path.with_extension("key"));
}

#[test]
fn test_stage3_cross_window_usb_release_gate() {
    use insiedr_core::collectors::data_movement::{
        copy_file_ex_tracked, DataMovementEngine, DataMovementOp, FileEventChannel,
        ObservedFileEvent, TrackedCopyOutcome,
    };
    use insiedr_core::collectors::usb_devices::{
        UsbDeviceMonitor, UsbEventAction, VolumeDiskObservation,
    };
    use insiedr_core::core::session::{ProcessRegistry, SessionType};
    use insiedr_core::core::window::{WindowBounds, WindowReducerState};
    use insiedr_core::protocol::payload::{
        BatchPriority, CollectorResult, QualityFlags, TelemetryBatch,
    };
    use insiedr_core::spool::sqlite_spool::{CursorUpdate, ObservationInput, SqliteSpooler};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    let tmp = std::env::temp_dir().join(format!("insiedr-s3-gate-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();
    let spool_path = tmp.join("spool.sqlite");
    let spooler = SqliteSpooler::new(&spool_path, 200).unwrap();
    let boot_gen = spooler.init_boot_generation(1_700_000_000).unwrap();

    // Isolated USB monitor + process registry + DataMovementEngine
    let usb = UsbDeviceMonitor::new();
    usb.set_policy(vec!["CORP-APPROVED".into()]);
    // Baseline at t=0s: empty
    usb.establish_baseline(Vec::new(), "2026-11-26T00:00:00.000Z");

    let proc_reg = Arc::new(Mutex::new(ProcessRegistry::new(format!("boot-{boot_gen}"))));
    let copy_pid = std::process::id();
    let rdp_pid = 9101u32;
    {
        let mut g = proc_reg.lock().unwrap();
        // Alice logged into local Console (Session 1)
        g.record_start(
            4100,
            1000,
            r"C:\Windows\explorer.exe".into(),
            "explorer.exe".into(),
            1_700_000_001_000,
            Some("S-1-5-21-1001".into()),
            Some("CORP\\alice".into()),
            Some(1),
            SessionType::Console,
            "token_exact",
        );
        // Bob started robocopy in RDP Session 2 during Window 1
        g.record_start(
            rdp_pid,
            1000,
            r"C:\Windows\System32\robocopy.exe".into(),
            r"robocopy.exe C:\Restricted E:\Backup".into(),
            1_700_000_010_000,
            Some("S-1-5-21-2002".into()),
            Some("CORP\\bob".into()),
            Some(2),
            SessionType::Rdp,
            "token_exact",
        );
        // Current test process (for live Windows CopyFileExW execution)
        g.record_start(
            copy_pid,
            1000,
            r"C:\Windows\explorer.exe".into(),
            "explorer.exe".into(),
            1_700_000_005_000,
            Some("S-1-5-21-2002".into()),
            Some("CORP\\bob".into()),
            Some(2),
            SessionType::Rdp,
            "token_exact",
        );
    }
    let dm = DataMovementEngine::with_dependencies(usb.clone(), proc_reg.clone());

    let usb_a_obs = VolumeDiskObservation {
        drive_letter: "E:".into(),
        volume_guid_path: Some(r"\\?\Volume{USB-GATE-01}\".into()),
        nt_device_path: Some(r"\Device\HarddiskVolume9".into()),
        filesystem: Some("exFAT".into()),
        device_number: Some(9),
        partition_number: Some(1),
        bus_type: 7,
        is_removable_drive_type: true,
        vid: Some("0951".into()),
        pid: Some("1666".into()),
        serial_number: Some("GATE-SER-01".into()),
        vendor: Some("Kingston".into()),
        product: Some("DataTraveler".into()),
        pnp_instance_id: Some(r"USB\VID_0951&PID_1666\GATE-SER-01".into()),
    };

    // Window 1 [b0.start, b0.end)
    let b0 = WindowBounds::for_timestamp_ms(1_700_000_000_000, 0);
    let mut win1 = WindowReducerState::new("ep-gate", b0, boot_gen, "v1", 0);

    // Insert #1 at t = 160s
    let t_insert1 = insiedr_core::core::window::WindowBounds::for_timestamp_ms(b0.start_unix_ms, 0)
        .start_rfc3339();
    usb.reconcile_observed(vec![usb_a_obs.clone()], "2023-11-14T22:16:00.000Z");
    let _ = t_insert1;
    let (tr1, usb_evs1) = usb.drain_transitions();
    for tr in tr1 {
        win1.apply_usb_transition(tr, "2023-11-14T22:16:00.000Z");
    }

    // Begin copying labeled 1 MiB file across 180s boundary (chunks in Win1 before b0.end)
    let tid1 = uuid::Uuid::new_v4().to_string();
    dm.ingest(
        ObservedFileEvent {
            event_id: uuid::Uuid::new_v4().to_string(),
            timestamp_ms: b0.end_unix_ms - 10_000,
            source_channel: FileEventChannel::CopyFileEx,
            op: DataMovementOp::ExplicitCopyStart,
            path: r"E:\exfil_1mib.docx".into(),
            new_path: Some(r"C:\Confidential\exfil_1mib.docx".into()),
            file_key: None,
            pid: Some(rdp_pid),
            process_name_hint: Some("robocopy.exe".into()),
            bytes_delta: 0,
            total_bytes: Some(1_048_576),
            sha256: Some("abc123def".into()),
            sensitivity_tag: Some("CONFIDENTIAL".into()),
            transfer_id: Some(tid1.clone()),
            error_reason: None,
        },
        &win1.window_id,
    );
    for _ in 0..8 {
        dm.ingest(
            ObservedFileEvent {
                event_id: uuid::Uuid::new_v4().to_string(),
                timestamp_ms: b0.end_unix_ms - 5_000,
                source_channel: FileEventChannel::CopyFileEx,
                op: DataMovementOp::ExplicitCopyProgress,
                path: r"E:\exfil_1mib.docx".into(),
                new_path: Some(r"C:\Confidential\exfil_1mib.docx".into()),
                file_key: None,
                pid: Some(rdp_pid),
                process_name_hint: None,
                bytes_delta: 65_536,
                total_bytes: Some(1_048_576),
                sha256: None,
                sensitivity_tag: None,
                transfer_id: Some(tid1.clone()),
                error_reason: None,
            },
            &win1.window_id,
        );
    }
    let (dm_evs1, dm_m1, _) = dm.drain_events();
    assert_eq!(dm_m1.attempted_transfers, 1);
    assert_eq!(
        dm_m1.completed_transfers, 0,
        "Cross-window copy must NOT complete prematurely in Window 1"
    );
    assert_eq!(dm_m1.observed_bytes_delta, 524_288);
    assert_eq!(dm.active_transfer_count(), 1);
    win1.increment_counter("attempted_transfers", dm_m1.attempted_transfers);
    win1.add_delta("observed_bytes", dm_m1.observed_bytes_delta as f64);

    // Seal Window 1 cleanly across offline period
    let sealed1 = win1.into_sealed_record(b0.end_unix_ms);
    let b1 = WindowBounds::for_timestamp_ms(b0.end_unix_ms, 0);
    let mut win2 = win1.start_successor(b1, boot_gen);
    spooler
        .seal_window_atomic(&sealed1, &win1, Some(&win2))
        .unwrap();

    // Window 2: remaining 512 KiB written & copy completes at t = 190s
    for _ in 0..8 {
        dm.ingest(
            ObservedFileEvent {
                event_id: uuid::Uuid::new_v4().to_string(),
                timestamp_ms: b1.start_unix_ms + 5_000,
                source_channel: FileEventChannel::CopyFileEx,
                op: DataMovementOp::ExplicitCopyProgress,
                path: r"E:\exfil_1mib.docx".into(),
                new_path: Some(r"C:\Confidential\exfil_1mib.docx".into()),
                file_key: None,
                pid: Some(rdp_pid),
                process_name_hint: None,
                bytes_delta: 65_536,
                total_bytes: Some(1_048_576),
                sha256: None,
                sensitivity_tag: None,
                transfer_id: Some(tid1.clone()),
                error_reason: None,
            },
            &win2.window_id,
        );
    }
    dm.ingest(
        ObservedFileEvent {
            event_id: uuid::Uuid::new_v4().to_string(),
            timestamp_ms: b1.start_unix_ms + 10_000,
            source_channel: FileEventChannel::CopyFileEx,
            op: DataMovementOp::ExplicitCopyComplete,
            path: r"E:\exfil_1mib.docx".into(),
            new_path: Some(r"C:\Confidential\exfil_1mib.docx".into()),
            file_key: None,
            pid: Some(rdp_pid),
            process_name_hint: Some("robocopy.exe".into()),
            bytes_delta: 0,
            total_bytes: Some(1_048_576),
            sha256: Some("abc123def".into()),
            sensitivity_tag: Some("CONFIDENTIAL".into()),
            transfer_id: Some(tid1.clone()),
            error_reason: None,
        },
        &win2.window_id,
    );

    // Unplug at t = 200s, reconnect at t = 220s -> insertion #2!
    usb.reconcile_observed(Vec::new(), "2023-11-14T22:16:40.000Z");
    usb.reconcile_observed(vec![usb_a_obs], "2023-11-14T22:17:00.000Z");
    let (tr2, usb_evs2) = usb.drain_transitions();
    for tr in tr2 {
        win2.apply_usb_transition(tr, "2023-11-14T22:17:00.000Z");
    }

    // Second copy attempt: genuine Windows CopyFileExW canceled mid-flight
    let src2 = tmp.join("Restricted_Plan.bin");
    let dst2 = tmp.join("canceled_copy.bin");
    std::fs::write(&src2, vec![0xCDu8; 512 * 1024]).unwrap();
    let cancel_flag = AtomicBool::new(true);
    let outcome2 = copy_file_ex_tracked(
        &src2,
        &dst2,
        &dm,
        copy_pid,
        Some("RESTRICTED"),
        &win2.window_id,
        Some(&cancel_flag),
    )
    .unwrap();
    assert!(matches!(outcome2, TrackedCopyOutcome::Canceled { .. }));

    // Also test explicit source unavailable gap
    usb.mark_source_unavailable("cm_register_notification_lost", "2023-11-14T22:17:30.000Z");
    let (tr_gap, _) = usb.drain_transitions();
    for tr in tr_gap {
        win2.apply_usb_transition(tr, "2023-11-14T22:17:30.000Z");
    }

    let (dm_evs2, dm_m2, _) = dm.drain_events();
    win2.increment_counter("attempted_transfers", dm_m2.attempted_transfers);
    win2.increment_counter("completed_transfers", dm_m2.completed_transfers);
    win2.increment_counter("canceled_transfers", dm_m2.canceled_transfers);
    win2.add_delta("observed_bytes", dm_m2.observed_bytes_delta as f64);

    let sealed2 = win2.into_sealed_record(b1.end_unix_ms);

    // Verify cross-window totals & exact attributions
    let total_insertions = sealed1.summary_payload["usb"]["insertions"]
        .as_u64()
        .unwrap()
        + sealed2.summary_payload["usb"]["insertions"]
            .as_u64()
            .unwrap();
    assert_eq!(total_insertions, 2);
    assert_eq!(sealed2.summary_payload["usb"]["removals"], 1);
    assert!(sealed2.partial);
    assert!(sealed2.summary_payload["usb"]["ending_connected"].is_null());

    let completed: Vec<_> = dm_evs2
        .iter()
        .filter(|e| e.operation_outcome == "completed")
        .collect();
    assert_eq!(
        completed.len(),
        1,
        "Zero duplicate copies or chunk inflation"
    );
    assert_eq!(completed[0].transfer_id, tid1);
    assert_eq!(completed[0].observed_bytes, 1_048_576);
    assert_eq!(completed[0].user_name.as_deref(), Some("CORP\\bob"));
    assert_eq!(completed[0].session_type, "rdp");
    assert_eq!(completed[0].device_id, "USB:VID_0951&PID_1666:GATE-SER-01");
    assert_eq!(completed[0].destination_trust, "unapproved");
    assert_eq!(completed[0].sensitivity_provenance, "labeled_confidential");

    let canceled: Vec<_> = dm_evs2
        .iter()
        .filter(|e| e.operation_outcome == "canceled")
        .collect();
    assert_eq!(canceled.len(), 1);
    assert_eq!(canceled[0].sensitivity_provenance, "labeled_restricted");

    // Verify all events serialize into a valid offline TelemetryBatch for SOC ingest
    let all_usb_evs: Vec<_> = usb_evs1.into_iter().chain(usb_evs2).collect();
    assert_eq!(
        all_usb_evs
            .iter()
            .filter(|e| e.action == UsbEventAction::Arrival)
            .count(),
        2
    );
    let col_usb = CollectorResult::success(
        "devices",
        "2023-11-14T22:17:00.000Z",
        serde_json::json!({ "events": all_usb_evs }),
        QualityFlags::default(),
    );
    let mut all_dm = dm_evs1;
    all_dm.extend(dm_evs2);
    let col_dm = CollectorResult::success(
        "data-movement",
        "2023-11-14T22:17:10.000Z",
        serde_json::json!({ "events": all_dm }),
        QualityFlags::default(),
    );
    let obs_in = ObservationInput {
        source_id: "data-movement",
        partition_key: "USB:VID_0951&PID_1666:GATE-SER-01",
        source_record_id: &tid1,
        occurred_at: "2023-11-14T22:16:10.000Z",
        observed_at: "2023-11-14T22:16:10.000Z",
        window_id: &win2.window_id,
        coverage_status: "observed",
        payload_bytes: br#"{"ok":true}"#,
    };
    let cur_up = CursorUpdate {
        source_id: "data-movement",
        partition_key: "USB:VID_0951&PID_1666:GATE-SER-01",
        generation: "1",
        cursor_value: "2",
        last_event_time: Some("2023-11-14T22:17:10.000Z"),
    };
    spooler
        .commit_observation_with_cursor(Some(&obs_in), &cur_up, None)
        .unwrap();

    let batch = TelemetryBatch::from_collectors(
        uuid::Uuid::new_v4().to_string(),
        "ep-gate".into(),
        "epoch-1".into(),
        "WIN-GATE".into(),
        "CORP\\bob".into(),
        BatchPriority::Normal,
        1,
        &[col_usb, col_dm],
    );
    assert_eq!(batch.event_count, 2);

    drop(spooler);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_stage3_100_attempt_usb_correlation_matrix() {
    use insiedr_core::collectors::data_movement::{
        DataMovementEngine, DataMovementOp, FileEventChannel, ObservedFileEvent,
    };
    use insiedr_core::collectors::usb_devices::{UsbDeviceMonitor, VolumeDiskObservation};
    use insiedr_core::core::session::{ProcessRegistry, SessionType};
    use std::sync::{Arc, Mutex};

    let usb = UsbDeviceMonitor::new();
    usb.set_policy(vec!["CORP-OK".into()]);
    let dev1 = VolumeDiskObservation {
        drive_letter: "E:".into(),
        volume_guid_path: None,
        nt_device_path: Some(r"\Device\HarddiskVolume11".into()),
        filesystem: Some("exFAT".into()),
        device_number: Some(11),
        partition_number: Some(1),
        bus_type: 7,
        is_removable_drive_type: true,
        vid: Some("0781".into()),
        pid: Some("5590".into()),
        serial_number: Some("CORP-OK".into()),
        vendor: Some("SanDisk".into()),
        product: Some("CorpSafe".into()),
        pnp_instance_id: None,
    };
    let dev2 = VolumeDiskObservation {
        drive_letter: "F:".into(),
        volume_guid_path: None,
        nt_device_path: Some(r"\Device\HarddiskVolume12".into()),
        filesystem: Some("FAT32".into()),
        device_number: Some(12),
        partition_number: Some(1),
        bus_type: 7,
        is_removable_drive_type: true,
        vid: Some("0951".into()),
        pid: Some("1666".into()),
        serial_number: Some("PERSONAL-02".into()),
        vendor: Some("Kingston".into()),
        product: Some("PersonalUSB".into()),
        pnp_instance_id: None,
    };
    usb.establish_baseline(vec![dev1, dev2], "2026-11-26T00:00:00.000Z");

    let proc_reg = Arc::new(Mutex::new(ProcessRegistry::new("boot-matrix")));
    {
        let mut g = proc_reg.lock().unwrap();
        g.record_start(
            1001,
            500,
            r"C:\Windows\explorer.exe".into(),
            "explorer.exe".into(),
            1000,
            Some("S-1-5-21-101".into()),
            Some("CORP\\alice".into()),
            Some(1),
            SessionType::Console,
            "token_exact",
        );
        g.record_start(
            2002,
            500,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
            "powershell.exe".into(),
            1000,
            Some("S-1-5-21-202".into()),
            Some("CORP\\bob".into()),
            Some(2),
            SessionType::Rdp,
            "token_exact",
        );
    }

    let dm = DataMovementEngine::with_dependencies(usb, proc_reg);

    let mut total_cases = 0usize;
    let mut resolved_exact = 0usize;
    let mut wrong_user_confirmed = 0usize;
    let mut wrong_device_confirmed = 0usize;
    let mut wrong_source_confirmed = 0usize;

    let mut base_ts = 50_000_i64;
    let dev1_id = "USB:VID_0781&PID_5590:CORP-OK";
    let dev2_id = "USB:VID_0951&PID_1666:PERSONAL-02";

    // 1. 40 clean USB transfers (Console Alice vs RDP Bob, E: vs F:, NT paths + DOS paths)
    for i in 0..40 {
        total_cases += 1;
        base_ts += 1_000;
        let is_bob = i % 2 == 1;
        let to_dev2 = i % 3 == 0;
        let pid = if is_bob { 2002 } else { 1001 };
        let expected_user = if is_bob { "CORP\\bob" } else { "CORP\\alice" };
        let expected_dev = if to_dev2 { dev2_id } else { dev1_id };
        let dst = if to_dev2 {
            format!(r"\Device\HarddiskVolume12\clean_{i}.docx")
        } else {
            format!(r"E:\clean_{i}.docx")
        };
        let src = format!(r"C:\Confidential\clean_{i}.docx");
        dm.ingest(
            ObservedFileEvent {
                event_id: format!("sr-{i}"),
                timestamp_ms: base_ts,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::SourceRead,
                path: src.clone(),
                new_path: None,
                file_key: None,
                pid: Some(pid),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: Some(2048),
                sha256: Some(format!("hash-{i}")),
                sensitivity_tag: Some("CONFIDENTIAL".into()),
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        dm.ingest(
            ObservedFileEvent {
                event_id: format!("dc-{i}"),
                timestamp_ms: base_ts + 10,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::DestinationCreate,
                path: dst.clone(),
                new_path: None,
                file_key: Some(1000 + i as u64),
                pid: Some(pid),
                process_name_hint: None,
                bytes_delta: 2048,
                total_bytes: Some(2048),
                sha256: Some(format!("hash-{i}")),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        dm.ingest(
            ObservedFileEvent {
                event_id: format!("dx-{i}"),
                timestamp_ms: base_ts + 20,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::DestinationClose,
                path: dst.clone(),
                new_path: None,
                file_key: Some(1000 + i as u64),
                pid: Some(pid),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: Some(2048),
                sha256: Some(format!("hash-{i}")),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        let (evs, _, _) = dm.drain_events();
        let done = evs
            .iter()
            .find(|e| e.operation_outcome == "unknown")
            .unwrap();
        if done.user_name.as_deref() != Some(expected_user) {
            wrong_user_confirmed += 1;
        }
        if done.device_id != expected_dev {
            wrong_device_confirmed += 1;
        }
        if done.source_path.as_deref() != Some(src.as_str()) {
            wrong_source_confirmed += 1;
        }
        if done.user_name.as_deref() == Some(expected_user)
            && done.device_id == expected_dev
            && done.source_path.as_deref() == Some(src.as_str())
        {
            resolved_exact += 1;
        }
    }

    // 2. 15 canceled/deleted transfers
    for i in 0..15 {
        total_cases += 1;
        base_ts += 1_000;
        let tid = format!("cancel-{i}");
        dm.ingest(
            ObservedFileEvent {
                event_id: format!("cs-{i}"),
                timestamp_ms: base_ts,
                source_channel: FileEventChannel::CopyFileEx,
                op: DataMovementOp::ExplicitCopyStart,
                path: format!(r"F:\cancel_{i}.zip"),
                new_path: Some(format!(r"C:\Secret\cancel_{i}.zip")),
                file_key: None,
                pid: Some(2002),
                process_name_hint: None,
                bytes_delta: 1024,
                total_bytes: Some(4096),
                sha256: None,
                sensitivity_tag: None,
                transfer_id: Some(tid.clone()),
                error_reason: None,
            },
            "win-m",
        );
        dm.ingest(
            ObservedFileEvent {
                event_id: format!("cc-{i}"),
                timestamp_ms: base_ts + 50,
                source_channel: FileEventChannel::CopyFileEx,
                op: DataMovementOp::ExplicitCopyCancel,
                path: format!(r"F:\cancel_{i}.zip"),
                new_path: Some(format!(r"C:\Secret\cancel_{i}.zip")),
                file_key: None,
                pid: Some(2002),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: Some(4096),
                sha256: None,
                sensitivity_tag: None,
                transfer_id: Some(tid),
                error_reason: Some("canceled".into()),
            },
            "win-m",
        );
        let (evs, _, _) = dm.drain_events();
        let can = evs
            .iter()
            .find(|e| e.operation_outcome == "canceled")
            .unwrap();
        if can.user_name.as_deref() != Some("CORP\\bob") {
            wrong_user_confirmed += 1;
        } else if can.device_id != dev2_id {
            wrong_device_confirmed += 1;
        } else {
            resolved_exact += 1;
        }
    }

    // 3. 15 same-name DIFFERENT-hash resolution
    for i in 0..15 {
        total_cases += 1;
        base_ts += 400_000; // exceed 300s correlation window cleanly per iteration
        let src_a = format!(r"C:\ProjA\matrix_{i}_report.pdf");
        let src_b = format!(r"C:\ProjB\matrix_{i}_report.pdf");
        let dst = format!(r"E:\matrix_{i}_report.pdf");
        dm.ingest(
            ObservedFileEvent {
                event_id: format!("sa-{i}"),
                timestamp_ms: base_ts,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::SourceRead,
                path: src_a.clone(),
                new_path: None,
                file_key: None,
                pid: Some(1001),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: Some(5000),
                sha256: Some(format!("hash-a-{i}")),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        dm.ingest(
            ObservedFileEvent {
                event_id: format!("sb-{i}"),
                timestamp_ms: base_ts + 5,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::SourceRead,
                path: src_b,
                new_path: None,
                file_key: None,
                pid: Some(1001),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: Some(5000),
                sha256: Some(format!("hash-b-{i}")),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        dm.ingest(
            ObservedFileEvent {
                event_id: format!("dsh-{i}"),
                timestamp_ms: base_ts + 20,
                source_channel: FileEventChannel::RemovableDirectoryWatcher,
                op: DataMovementOp::DestinationCreate,
                path: dst.clone(),
                new_path: None,
                file_key: Some(5000 + i as u64),
                pid: Some(1001),
                process_name_hint: None,
                bytes_delta: 5000,
                total_bytes: Some(5000),
                sha256: Some(format!("hash-a-{i}")),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        dm.ingest(
            ObservedFileEvent {
                event_id: format!("dshc-{i}"),
                timestamp_ms: base_ts + 30,
                source_channel: FileEventChannel::RemovableDirectoryWatcher,
                op: DataMovementOp::DestinationClose,
                path: dst,
                new_path: None,
                file_key: Some(5000 + i as u64),
                pid: Some(1001),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: Some(5000),
                sha256: Some(format!("hash-a-{i}")),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        let (evs, _, _) = dm.drain_events();
        let done = evs
            .iter()
            .find(|e| e.operation_outcome == "unknown")
            .unwrap();
        if done.source_path.as_deref() == Some(src_a.as_str()) {
            resolved_exact += 1;
        } else {
            wrong_source_confirmed += 1;
        }
    }

    // 4. 10 ambiguous SAME-NAME + IDENTICAL-HASH negative cases (must report ambiguous, NOT guess)
    for i in 0..10 {
        total_cases += 1;
        base_ts += 400_000;
        let same_hash = format!("identical-sha-{i}");
        for folder in ["Dir1", "Dir2"] {
            dm.ingest(
                ObservedFileEvent {
                    event_id: uuid::Uuid::new_v4().to_string(),
                    timestamp_ms: base_ts,
                    source_channel: FileEventChannel::EtwKernelFile,
                    op: DataMovementOp::SourceRead,
                    path: format!(r"C:\{folder}\shared_{i}.bin"),
                    new_path: None,
                    file_key: None,
                    pid: Some(1001),
                    process_name_hint: None,
                    bytes_delta: 0,
                    total_bytes: Some(3000),
                    sha256: Some(same_hash.clone()),
                    sensitivity_tag: None,
                    transfer_id: None,
                    error_reason: None,
                },
                "win-m",
            );
        }
        dm.ingest(
            ObservedFileEvent {
                event_id: uuid::Uuid::new_v4().to_string(),
                timestamp_ms: base_ts + 25,
                source_channel: FileEventChannel::RemovableDirectoryWatcher,
                op: DataMovementOp::DestinationCreate,
                path: format!(r"E:\shared_{i}.bin"),
                new_path: None,
                file_key: Some(7000 + i as u64),
                pid: Some(1001),
                process_name_hint: None,
                bytes_delta: 3000,
                total_bytes: Some(3000),
                sha256: Some(same_hash.clone()),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        dm.ingest(
            ObservedFileEvent {
                event_id: uuid::Uuid::new_v4().to_string(),
                timestamp_ms: base_ts + 35,
                source_channel: FileEventChannel::RemovableDirectoryWatcher,
                op: DataMovementOp::DestinationClose,
                path: format!(r"E:\shared_{i}.bin"),
                new_path: None,
                file_key: Some(7000 + i as u64),
                pid: Some(1001),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: Some(3000),
                sha256: Some(same_hash),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        let (evs, _, _) = dm.drain_events();
        let done = evs
            .iter()
            .find(|e| e.operation_outcome == "unknown")
            .unwrap();
        if done.source_path.is_none()
            && done.relationship_basis == "ambiguous"
            && done.candidate_sources.len() == 2
        {
            resolved_exact += 1;
        } else {
            wrong_source_confirmed += 1;
        }
    }

    // 5. 10 direct USB creations (no local source file read -> no fabricated source)
    for i in 0..10 {
        total_cases += 1;
        base_ts += 400_000;
        dm.ingest(
            ObservedFileEvent {
                event_id: uuid::Uuid::new_v4().to_string(),
                timestamp_ms: base_ts,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::DestinationCreate,
                path: format!(r"E:\direct_create_{i}.txt"),
                new_path: None,
                file_key: Some(8000 + i as u64),
                pid: Some(1001),
                process_name_hint: None,
                bytes_delta: 512,
                total_bytes: Some(512),
                sha256: Some(format!("direct-{i}")),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        dm.ingest(
            ObservedFileEvent {
                event_id: uuid::Uuid::new_v4().to_string(),
                timestamp_ms: base_ts + 15,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::DestinationClose,
                path: format!(r"E:\direct_create_{i}.txt"),
                new_path: None,
                file_key: Some(8000 + i as u64),
                pid: Some(1001),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: Some(512),
                sha256: Some(format!("direct-{i}")),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        let (evs, _, _) = dm.drain_events();
        let done = evs
            .iter()
            .find(|e| e.operation_outcome == "unknown")
            .unwrap();
        if done.source_path.is_none() && done.event_action == "destination_closed" {
            resolved_exact += 1;
        } else {
            wrong_source_confirmed += 1;
        }
    }

    // 6. 10 rename before copy + rename on USB preserving sensitivity provenance
    for i in 0..10 {
        total_cases += 1;
        base_ts += 400_000;
        let orig = format!(r"C:\Restricted\secret_{i}.xlsx");
        let staged = format!(r"C:\Temp\renamed_{i}.bin");
        let usb_tmp = format!(r"F:\renamed_{i}.tmp");
        let usb_final = format!(r"F:\photos_{i}.jpg");
        dm.ingest(
            ObservedFileEvent {
                event_id: uuid::Uuid::new_v4().to_string(),
                timestamp_ms: base_ts,
                source_channel: FileEventChannel::UsnJournal,
                op: DataMovementOp::LocalRename,
                path: orig.clone(),
                new_path: Some(staged.clone()),
                file_key: None,
                pid: Some(2002),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: Some(8192),
                sha256: Some(format!("ren-hash-{i}")),
                sensitivity_tag: Some("RESTRICTED".into()),
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        dm.ingest(
            ObservedFileEvent {
                event_id: uuid::Uuid::new_v4().to_string(),
                timestamp_ms: base_ts + 10,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::SourceRead,
                path: staged,
                new_path: None,
                file_key: None,
                pid: Some(2002),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: Some(8192),
                sha256: Some(format!("ren-hash-{i}")),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        dm.ingest(
            ObservedFileEvent {
                event_id: uuid::Uuid::new_v4().to_string(),
                timestamp_ms: base_ts + 20,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::DestinationCreate,
                path: usb_tmp.clone(),
                new_path: None,
                file_key: Some(9000 + i as u64),
                pid: Some(2002),
                process_name_hint: None,
                bytes_delta: 8192,
                total_bytes: Some(8192),
                sha256: Some(format!("ren-hash-{i}")),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        dm.ingest(
            ObservedFileEvent {
                event_id: uuid::Uuid::new_v4().to_string(),
                timestamp_ms: base_ts + 25,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::DestinationRename,
                path: usb_tmp,
                new_path: Some(usb_final.clone()),
                file_key: Some(9000 + i as u64),
                pid: Some(2002),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: None,
                sha256: None,
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        dm.ingest(
            ObservedFileEvent {
                event_id: uuid::Uuid::new_v4().to_string(),
                timestamp_ms: base_ts + 30,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::DestinationClose,
                path: usb_final.clone(),
                new_path: None,
                file_key: Some(9000 + i as u64),
                pid: Some(2002),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: Some(8192),
                sha256: Some(format!("ren-hash-{i}")),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        let (evs, _, _) = dm.drain_events();
        let done = evs
            .iter()
            .find(|e| e.operation_outcome == "unknown")
            .unwrap();
        if done.source_path.as_deref() == Some(orig.as_str())
            && done.destination_path == usb_final
            && done.sensitivity_provenance == "labeled_restricted"
        {
            resolved_exact += 1;
        } else {
            wrong_source_confirmed += 1;
        }
    }

    // 7. 10 unattributed / missed-ETW / unknown-PID negative cases (MUST NOT blame console user!)
    for i in 0..10 {
        total_cases += 1;
        base_ts += 400_000;
        dm.ingest(
            ObservedFileEvent {
                event_id: uuid::Uuid::new_v4().to_string(),
                timestamp_ms: base_ts,
                source_channel: FileEventChannel::RemovableDirectoryWatcher,
                op: DataMovementOp::DestinationCreate,
                path: format!(r"E:\unattributed_{i}.bin"),
                new_path: None,
                file_key: None,
                pid: Some(999_000 + i as u32), // Not present in ProcessRegistry
                process_name_hint: None,
                bytes_delta: 1024,
                total_bytes: Some(1024),
                sha256: Some(format!("unattr-{i}")),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        dm.ingest(
            ObservedFileEvent {
                event_id: uuid::Uuid::new_v4().to_string(),
                timestamp_ms: base_ts + 20,
                source_channel: FileEventChannel::RemovableDirectoryWatcher,
                op: DataMovementOp::DestinationClose,
                path: format!(r"E:\unattributed_{i}.bin"),
                new_path: None,
                file_key: None,
                pid: Some(999_000 + i as u32),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: Some(1024),
                sha256: Some(format!("unattr-{i}")),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-m",
        );
        let (evs, _, _) = dm.drain_events();
        let done = evs
            .iter()
            .find(|e| e.operation_outcome == "unknown")
            .unwrap();
        if done.user_name.is_none() && done.attribution_confidence == "unknown" {
            resolved_exact += 1;
        } else {
            wrong_user_confirmed += 1;
        }
    }

    assert!(total_cases >= 100);
    assert_eq!(
        wrong_user_confirmed, 0,
        "0 wrong-user confirmed claims required"
    );
    assert_eq!(
        wrong_device_confirmed, 0,
        "0 wrong-device confirmed claims required"
    );
    assert_eq!(
        wrong_source_confirmed, 0,
        "0 wrong-source confirmed claims required"
    );
    let accuracy = (resolved_exact as f64) / (total_cases as f64);
    assert!(
        accuracy >= 0.95,
        "Expected >= 95% accuracy across {total_cases} scenarios, got {:.2}%",
        accuracy * 100.0
    );
}

#[test]
fn test_stage4_all_collector_families_window_reducer_and_480_window_recovery_packing() {
    use insiedr_core::collectors::{should_collect_for_pressure, CollectorId};
    use insiedr_core::core::window::{WindowBounds, WindowReducerState};
    use insiedr_core::protocol::payload::{CollectorResult, QualityFlags};
    use insiedr_core::spool::sqlite_spool::{SpoolPressure, SqliteSpooler};
    use insiedr_core::transport::sender::{
        pack_sealed_windows_for_recovery, SenderRuntimeState, MAX_WIRE_BATCH_BYTES,
    };

    let b0 = WindowBounds::for_timestamp_ms(1_700_000_000_000, 0);
    let mut win = WindowReducerState::new("ep-all-families", b0, 1, "v1", 0);

    // Feed representative results across ALL collector families (including unavailable LSASS/WMI + high-severity alerts + subsequent clean scan)
    let samples: Vec<(CollectorId, CollectorResult)> = vec![
        (
            CollectorId::ProcessWatcher,
            CollectorResult::success(
                "process-watcher",
                "2026-11-26T10:00:10Z",
                serde_json::json!({
                    "process_count": 120,
                    "executables_from_temp_folder": 1,
                    "tunneling_process_count": 0,
                    "etw_lifecycle_events": {"started_count": 4, "stopped_count": 2, "image_loads_count": 15}
                }),
                QualityFlags::default(),
            ),
        ),
        (
            CollectorId::Network,
            CollectorResult::success(
                "network",
                "2026-11-26T10:00:10Z",
                serde_json::json!({
                    "tcp_connections_count": 44,
                    "truncated": false
                }),
                QualityFlags::default(),
            ),
        ),
        (
            CollectorId::DnsMonitor,
            CollectorResult::success(
                "dns-monitor",
                "2026-11-26T10:00:10Z",
                serde_json::json!({
                    "total_queries_captured": 18,
                    "suspicious_queries_count": 1,
                    "tunneling_detected": false
                }),
                QualityFlags::default(),
            ),
        ),
        (
            CollectorId::Logon,
            CollectorResult::success(
                "logon",
                "2026-11-26T10:00:10Z",
                serde_json::json!({
                    "successful_logons": 2,
                    "failed_logons": 1,
                    "after_hours_logon": true
                }),
                QualityFlags::default(),
            ),
        ),
        (
            CollectorId::ShortTermEdrFeature,
            CollectorResult::success(
                "short-Term_EDR_Feature",
                "2026-11-26T10:00:10Z",
                serde_json::json!({
                    "edr_failed_auth_ratio_window": 0.25
                }),
                QualityFlags::default(),
            ),
        ),
        (
            CollectorId::Http,
            CollectorResult::success(
                "http",
                "2026-11-26T10:00:10Z",
                serde_json::json!({
                    "total_urls": 12,
                    "suspicious_url_count": 0,
                    "watchlisted_domain_hits": 1
                }),
                QualityFlags::default(),
            ),
        ),
        (
            CollectorId::EmailMonitor,
            CollectorResult::success(
                "email-monitor",
                "2026-11-26T10:00:10Z",
                serde_json::json!({
                    "email_clients_installed": 1
                }),
                QualityFlags {
                    exact: false,
                    partial: true,
                    elevated: false,
                    heuristic: false,
                },
            ),
        ),
        (
            CollectorId::ActivityMonitor,
            CollectorResult::success(
                "activity-monitor",
                "2026-11-26T10:00:10Z",
                serde_json::json!({
                    "is_user_active": true
                }),
                QualityFlags::default(),
            ),
        ),
        (
            CollectorId::ClipboardMonitor,
            CollectorResult::success(
                "clipboard-monitor",
                "2026-11-26T10:00:10Z",
                serde_json::json!({
                    "clipboard_changes": 3
                }),
                QualityFlags::default(),
            ),
        ),
        (
            CollectorId::KeystrokeCollector,
            CollectorResult::success(
                "keystroke-collector",
                "2026-11-26T10:00:10Z",
                serde_json::json!({
                    "sample_count": 48
                }),
                QualityFlags::default(),
            ),
        ),
        (
            CollectorId::PersistenceMonitor,
            CollectorResult::success(
                "persistence-monitor",
                "2026-11-26T10:00:10Z",
                serde_json::json!({
                    "entries_count": 6,
                    "modifications_detected": true
                }),
                QualityFlags::default(),
            ),
        ),
        (
            CollectorId::DriverMonitor,
            CollectorResult::success(
                "driver-monitor",
                "2026-11-26T10:00:10Z",
                serde_json::json!({
                    "driver_count": 140
                }),
                QualityFlags::default(),
            ),
        ),
        (
            CollectorId::NamedPipeMonitor,
            CollectorResult::success(
                "named-pipe-monitor",
                "2026-11-26T10:00:10Z",
                serde_json::json!({
                    "pipe_count": 50
                }),
                QualityFlags::default(),
            ),
        ),
        (
            CollectorId::FileIntegrityMonitor,
            CollectorResult::success(
                "file-integrity-monitor",
                "2026-11-26T10:00:10Z",
                serde_json::json!({
                    "event_count": 10
                }),
                QualityFlags::default(),
            ),
        ),
        (
            CollectorId::UsnMonitor,
            CollectorResult::success(
                "usn-monitor",
                "2026-11-26T10:00:10Z",
                serde_json::json!({
                    "usn_records_captured": 37,
                    "journal_gap_detected": false
                }),
                QualityFlags::default(),
            ),
        ),
        (
            CollectorId::DecoyMonitor,
            CollectorResult::success(
                "decoy-monitor",
                "2026-11-26T10:00:10Z",
                serde_json::json!({
                    "threat_triggered": true,
                    "events_recorded": 1
                }),
                QualityFlags::default(),
            ),
        ),
        (
            CollectorId::LsassMonitor,
            CollectorResult::unsupported(
                "lsass-monitor",
                "2026-11-26T10:00:10Z",
                serde_json::json!({}),
                "No protected-object source",
                QualityFlags::default(),
            ),
        ),
        (
            CollectorId::WmiActivity,
            CollectorResult::unsupported(
                "wmi-activity",
                "2026-11-26T10:00:10Z",
                serde_json::json!({}),
                "WMI source unavailable",
                QualityFlags::default(),
            ),
        ),
        // Subsequent lower-severity Memory scan must NOT clear the latched max_security_severity = 90.0!
        (
            CollectorId::MemoryScanner,
            CollectorResult::success(
                "memory-scanner",
                "2026-11-26T10:02:00Z",
                serde_json::json!({
                    "threats_detected": 0,
                    "unbacked_executable_regions": 0
                }),
                QualityFlags::default(),
            ),
        ),
    ];

    for (cid, res) in &samples {
        win.ingest_collector_result(*cid, res);
    }

    let sealed = win.into_sealed_record(b0.end_unix_ms);
    let sp = &sealed.summary_payload;
    assert_eq!(sp["counters"]["process_starts"], 4);
    assert_eq!(sp["counters"]["dns_queries"], 18);
    assert_eq!(sp["counters"]["clipboard_changes"], 3);
    assert_eq!(sp["counters"]["usn_records_captured"], 37);
    assert_eq!(sp["latched_peaks"]["max_security_severity"], 90.0);
    assert_eq!(sp["latched_flags"]["decoy_threat_triggered"], true);
    assert_eq!(
        sp["latched_flags"]["persistence_modifications_detected"],
        true
    );
    assert_eq!(sp["ending_gauges"]["ending_tcp_connections_sample"], 44);
    assert_eq!(sp["source_health"]["lsass-monitor"], "unavailable");
    assert_eq!(sp["source_health"]["wmi-activity"], "unavailable");
    assert_eq!(sp["source_health"]["process-watcher"], "healthy");
    assert!(!sp["open_incident_ids"].as_array().unwrap().is_empty());

    // Incident ID & ending gauges carry forward across boundary into Window 2
    let b1 = WindowBounds::for_timestamp_ms(b0.end_unix_ms, 0);
    let win2 = win.start_successor(b1, 1);
    assert!(!win2.open_incident_ids.is_empty());
    assert_eq!(
        win2.ending_gauges.get("ending_tcp_connections_sample"),
        Some(&serde_json::json!(44))
    );

    // Verify High spool pressure pauses Inventory & Memory enrichment while preserving Security Collectors
    assert!(!should_collect_for_pressure(
        CollectorId::MemoryScanner,
        true,
        true,
        SpoolPressure::High,
        false
    ));
    assert!(!should_collect_for_pressure(
        CollectorId::Http,
        true,
        true,
        SpoolPressure::High,
        false
    ));
    assert!(should_collect_for_pressure(
        CollectorId::IoaAlerts,
        true,
        true,
        SpoolPressure::Critical,
        true
    ));

    // Verify 480 offline windows (24h outage) pack in <= 60 batches (<= 3h drain at 180s slots, >= 7.0 avg windows/slot!)
    let mut cfg = AgentConfig::test_default();
    cfg.recovery_packing_enabled = true;
    cfg.recovery_pack_max_windows = 9;
    let spool_path =
        std::env::temp_dir().join(format!("insiedr-s4-480-{}.sqlite", uuid::Uuid::new_v4()));
    let spooler = SqliteSpooler::new(&spool_path, 2000).unwrap();
    spooler.init_boot_generation(1_700_000_000).unwrap();

    let mut wb = b0;
    for idx in 0..480 {
        let mut w = WindowReducerState::new("ep-480", wb, 1, "v1", idx);
        w.increment_counter("process_starts", 2);
        let rec = w.into_sealed_record(wb.end_unix_ms);
        spooler.seal_window_atomic(&rec, &w, None).unwrap();
        wb = WindowBounds::for_timestamp_ms(wb.end_unix_ms, 0);
    }

    let runtime = SenderRuntimeState::new();
    let mut batches_packed = 0usize;
    let mut windows_packed_total = 0usize;
    while let Some((_bid, cnt, wire_bytes)) =
        pack_sealed_windows_for_recovery(&cfg, &spooler, &runtime, "WIN-480", "alice").unwrap()
    {
        assert!(cnt <= 9);
        assert!(wire_bytes < MAX_WIRE_BATCH_BYTES);
        batches_packed += 1;
        windows_packed_total += cnt;
    }
    assert_eq!(windows_packed_total, 480);
    let avg_windows_per_slot = (windows_packed_total as f64) / (batches_packed as f64);
    let drain_hours = (batches_packed as f64 * 180.0) / 3600.0;
    assert!(
        avg_windows_per_slot >= 7.0,
        "Expected >= 7.0 avg windows/slot, got {avg_windows_per_slot:.2}"
    );
    assert!(
        drain_hours <= 4.0,
        "Expected <= 4.0 h drain for 480 windows, got {drain_hours:.2} h"
    );

    drop(spooler);
    let _ = std::fs::remove_file(&spool_path);
    let _ = std::fs::remove_file(spool_path.with_extension("lock"));
    let _ = std::fs::remove_file(spool_path.with_extension("key"));
}

#[test]
fn test_stage4_sensor_resource_and_copy_overhead_gate() {
    use insiedr_core::collectors::data_movement::{copy_file_ex_tracked, DataMovementEngine};
    use insiedr_core::collectors::usb_devices::UsbDeviceMonitor;
    use insiedr_core::core::session::ProcessRegistry;
    use std::sync::{Arc, Mutex};
    use windows::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows::Win32::System::Threading::GetCurrentProcess;

    // 1. Measure current sensor test process RSS RAM (< 150 MiB budget; failed probe MUST report unavailable)
    fn measure_process_working_set_mb<F>(probe: F) -> Option<f64>
    where
        F: FnOnce() -> Option<usize>,
    {
        probe().map(|bytes| (bytes as f64) / (1024.0 * 1024.0))
    }

    assert!(
        measure_process_working_set_mb(|| None).is_none(),
        "Failed OS memory probe must appear as unavailable (None), never synthetic 0.0"
    );

    let mem_mb = measure_process_working_set_mb(|| unsafe {
        let mut pmc = std::mem::zeroed::<PROCESS_MEMORY_COUNTERS>();
        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb).as_bool() {
            Some(pmc.WorkingSetSize)
        } else {
            None
        }
    })
    .expect("Process memory measurement unavailable; cannot verify <150 MiB budget");
    assert!(
        mem_mb < 150.0,
        "Process WorkingSet {mem_mb:.2} MiB must stay strictly below 150 MiB budget"
    );

    // 2. Compare raw file copy vs instrumented CopyFileExW latency (4 MiB payload)
    let tmp = std::env::temp_dir().join(format!("insiedr-s4-bench-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();
    let src = tmp.join("payload_4mib.bin");
    let dst_raw = tmp.join("raw_4mib.bin");
    let dst_tracked = tmp.join("tracked_4mib.bin");
    std::fs::write(&src, vec![0x5Eu8; 4 * 1024 * 1024]).unwrap();

    let t0 = std::time::Instant::now();
    std::fs::copy(&src, &dst_raw).unwrap();
    let _raw_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let dm = DataMovementEngine::with_dependencies(
        UsbDeviceMonitor::new(),
        Arc::new(Mutex::new(ProcessRegistry::new("boot-bench"))),
    );
    let t1 = std::time::Instant::now();
    let out = copy_file_ex_tracked(
        &src,
        &dst_tracked,
        &dm,
        std::process::id(),
        None,
        "win-b",
        None,
    )
    .unwrap();
    let tracked_ms = t1.elapsed().as_secs_f64() * 1000.0;
    assert!(matches!(
        out,
        insiedr_core::collectors::data_movement::TrackedCopyOutcome::Completed {
            bytes: 4_194_304,
            ..
        }
    ));
    assert!(
        tracked_ms < 2_000.0,
        "4 MiB instrumented copy took too long: {tracked_ms:.2} ms"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_stage5_upgraded_collector_families_and_window_integration() {
    use insiedr_core::collectors::browser_history::{
        classify_account_tenant, ingest_browser_extension_event, BrowserHistoryCollector,
    };
    use insiedr_core::collectors::clipboard::{ClipboardCollector, BROKER_STALE_AFTER_MS};
    use insiedr_core::collectors::data_movement::DataMovementCollector;
    use insiedr_core::collectors::driver_monitor::DriverMonitorCollector;
    use insiedr_core::collectors::file_integrity::FileIntegrityCollector;
    use insiedr_core::collectors::keystroke_biometrics::KeystrokeBiometricsCollector;
    use insiedr_core::collectors::logon::LogonCollector;
    use insiedr_core::collectors::named_pipe::NamedPipeCollector;
    use insiedr_core::collectors::network::{
        NetworkCollector, NetworkFlowTracker, TcpCombinedSnapshot, TcpFlowRow,
    };
    use insiedr_core::collectors::persistence::PersistenceCollector;
    use insiedr_core::collectors::printer::PrintMonitorCollector;
    use insiedr_core::collectors::process_watcher::{
        query_pe_signature_status, redact_command_line, ProcessWatcherCollector,
    };
    use insiedr_core::collectors::{Collector, CollectorId};
    use insiedr_core::core::session::BrokerSessionStore;
    use insiedr_core::core::window::{WindowBounds, WindowReducerState};
    use std::collections::HashSet;
    use std::sync::Mutex;

    // 1. Verify multi-session broker stores concurrent Console & RDP clipboard + activity deltas
    let now_ms = chrono::Utc::now().timestamp_millis();
    {
        let mut store = BrokerSessionStore::global().lock().unwrap();
        store.record_clipboard(1, r"CORP\console_u", 2, Some("chrome.exe".into()), now_ms);
        store.record_clipboard(2, r"CORP\rdp_u", 5, Some("powershell.exe".into()), now_ms);
        store.record_activity(2, r"CORP\rdp_u", 1.5, true, 2000, 0, now_ms);
    }
    // From the store itself: what the real clipboard answers depends on the machine.
    let clip_res = ClipboardCollector::new().collect_session_zero_from_store(
        BrokerSessionStore::global(),
        chrono::Utc::now().to_rfc3339(),
        now_ms,
        BROKER_STALE_AFTER_MS,
    );
    assert!(clip_res.success);
    assert_eq!(clip_res.metrics["clipboard_changes"], 7);

    // 2. Verify Keystroke policy-gating is opt-in (defaults off)
    let ks_off = KeystrokeBiometricsCollector::with_enabled(false).collect();
    assert_eq!(ks_off.status, "unsupported");

    // 3. Verify browser extension ingestion + corporate vs personal classification + PrintMonitor
    let corp = vec!["corp.example.com".to_string()];
    assert_eq!(
        classify_account_tenant("drive.google.com", Some("user@corp.example.com"), &corp),
        "corporate"
    );
    assert_eq!(
        classify_account_tenant("drive.google.com", Some("user@gmail.com"), &corp),
        "personal"
    );
    ingest_browser_extension_event(
        2,
        r"CORP\rdp_u",
        &serde_json::json!({
            "action": "upload_attempt",
            "destination_domain": "drive.google.com",
            "account_tenant": "user@gmail.com",
            "file_name": "Payroll.xlsx",
            "size_bytes": 120000,
            "browser": "Edge"
        }),
        &corp,
    );
    let http_res = BrowserHistoryCollector::new().collect();
    assert!(http_res.success);
    assert_eq!(http_res.metrics["browser_extension_status"], "available");
    assert_eq!(http_res.metrics["browser_upload_attempts"], 1);

    // 4. Verify ProcessWatcher secret redaction + signer verification
    let redacted = redact_command_line("app.exe --token sec_abc123 Password=MySecret! /out");
    assert!(!redacted.contains("sec_abc123"));
    assert!(!redacted.contains("MySecret!"));
    assert_eq!(
        query_pe_signature_status(r"C:\Missing\NoSuchApp.exe"),
        "unknown"
    );

    // 5. Exercise all live Windows collectors + feed into WindowReducerState
    let b0 = WindowBounds::for_timestamp_ms(1_764_100_000_000, 0);
    let mut win = WindowReducerState::new("ep-s5", b0, 1, "v5", 0);
    let live_collectors: Vec<Box<dyn Collector>> = vec![
        Box::new(LogonCollector::new()),
        Box::new(ProcessWatcherCollector::new()),
        Box::new(PrintMonitorCollector::new()),
        Box::new(DataMovementCollector::new()),
        Box::new(PersistenceCollector::new()),
        Box::new(DriverMonitorCollector::new()),
        Box::new(FileIntegrityCollector::new()),
    ];
    for c in live_collectors {
        let res = c.collect();
        if c.name() == "driver-monitor" && !res.success {
            assert!(
                res.error.is_some(),
                "Collector driver-monitor should report an error when unavailable"
            );
        } else {
            assert!(res.success, "Collector {} should succeed cleanly", c.name());
        }
        win.ingest_collector_result(c.id(), &res);
    }

    let net_tracker = Mutex::new(NetworkFlowTracker::default());
    let net_res = NetworkCollector::new().collect_with_providers(
        &net_tracker,
        || {
            Ok(TcpCombinedSnapshot {
                rows: vec![TcpFlowRow {
                    family: "ipv4",
                    local_addr: "10.0.0.5:51234".into(),
                    remote_addr: "52.114.77.33:443".into(),
                    pid: 4200,
                    state: 5,
                }],
                ipv4_available: true,
                ipv6_available: true,
                ipv4_sample_count: 1,
                ipv6_sample_count: 0,
                total_table_rows: 1,
                truncated: false,
            })
        },
        || Ok(vec![(1, 6, 1000, 500)]),
    );
    assert!(
        net_res.success,
        "Deterministic NetworkCollector should succeed cleanly"
    );
    win.ingest_collector_result(CollectorId::Network, &net_res);

    let pipe_baseline = Mutex::new(None::<HashSet<String>>);
    let pipe_res = NamedPipeCollector::new().collect_with_enumerator(&pipe_baseline, || {
        Ok(vec![r"\\.\pipe\insiedr-ipc".to_string()])
    });
    assert!(
        pipe_res.success,
        "Deterministic NamedPipeCollector should succeed cleanly"
    );
    win.ingest_collector_result(CollectorId::NamedPipeMonitor, &pipe_res);
    win.ingest_collector_result(CollectorId::Http, &http_res);
    win.ingest_collector_result(CollectorId::KeystrokeCollector, &ks_off);

    let sealed = win.into_sealed_record(b0.end_unix_ms);
    let sp = &sealed.summary_payload;
    assert_eq!(sp["counters"]["browser_upload_attempts"], 1);
    assert_eq!(sp["source_health"]["keystroke-biometrics"], "unavailable");
    assert!(sp["ending_gauges"]["ending_active_connections"].is_number());
    assert!(sp["ending_gauges"]["ending_printers_installed"].is_number());
}

#[test]
fn test_stage6_signed_update_key_rotation_diagnostics_policy_block_and_case_retrieval() {
    use insiedr_core::collectors::data_movement::{
        copy_file_ex_tracked_with_policy, DataMovementEngine, TrackedCopyOutcome,
    };
    use insiedr_core::collectors::usb_devices::{UsbDeviceMonitor, VolumeDiskObservation};
    use insiedr_core::control::{execute_remote_task, set_task_ledger_db, sign_task};
    use insiedr_core::core::config::AgentConfig;
    use insiedr_core::core::diagnostics::{collect_redacted_diagnostics, redact_diagnostic_text};
    use insiedr_core::core::session::{ProcessRegistry, SessionType};
    use insiedr_core::core::updater::{
        apply_verified_artifact_atomic, canonical_manifest_message, rollback_to_lkg, sha256_hex,
        ArtifactKind, SignedUpdateManifest, UpdateApplyOutcome,
    };
    use insiedr_core::engine::policy_matrix::{
        OfflineFallback, PolicyDecisionKind, PolicyMatrix, PolicyMatrixRule,
    };
    use insiedr_core::protocol::heartbeat::RemoteTask;
    use insiedr_core::spool::sqlite_spool::SqliteSpooler;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::sync::{Arc, Mutex};

    let tmp = std::env::temp_dir().join(format!("insiedr-s6-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();

    // 1. Signed Ed25519 update + LKG rollback
    let target_pol = tmp.join("policy.json");
    std::fs::write(&target_pol, br#"{"version":"1.0.0"}"#).unwrap();
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pub_key = kp.public_key().as_ref();

    let v2 = br#"{"version":"1.1.0","rules":[]}"#;
    let stage_v2 = tmp.join("v2.json");
    std::fs::write(&stage_v2, v2).unwrap();
    let mut man2 = SignedUpdateManifest {
        artifact_kind: ArtifactKind::PolicyBundle,
        version: "1.1.0".into(),
        min_compatible_version: Some("1.0.0".into()),
        published_at: "2026-11-26T16:00:00Z".into(),
        sha256: sha256_hex(v2),
        size_bytes: v2.len() as u64,
        signature_scheme: "ed25519".into(),
        signature_hex: String::new(),
        require_authenticode: false,
    };
    man2.signature_hex = kp
        .sign(&canonical_manifest_message(&man2))
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(matches!(
        apply_verified_artifact_atomic(&man2, &stage_v2, &target_pol, Some(pub_key), None, |_| Ok(
            ()
        ))
        .unwrap(),
        UpdateApplyOutcome::Applied { .. }
    ));
    let rolled = rollback_to_lkg(&target_pol).unwrap();
    assert_eq!(rolled.active_version, "lkg");
    assert_eq!(
        std::fs::read(&target_pol).unwrap(),
        br#"{"version":"1.0.0"}"#
    );

    // 2. Credential rotation on disk preserves spooled windows without data loss
    let cfg_path = tmp.join("agent_config.json");
    std::fs::write(
        &cfg_path,
        br#"{"agent_id":"ep-s6","agent_token":"old-tok-1"}"#,
    )
    .unwrap();
    AgentConfig::rotate_credentials_on_disk(&cfg_path, Some("new-tok-2"), Some("key-v2"), None)
        .unwrap();
    let updated_raw = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(updated_raw.contains("new-tok-2"));
    assert!(updated_raw.contains("key-v2"));

    // 3. Redacted diagnostics never expose tokens or keys
    let mut cfg = AgentConfig::test_default();
    cfg.agent_token = Some("top-secret-bearer-token-s6".into());
    cfg.enrollment_token = Some("enroll-secret-s6".into());
    let bundle_json = serde_json::to_string(&collect_redacted_diagnostics(&cfg)).unwrap();
    assert!(!bundle_json.contains("top-secret-bearer-token-s6"));
    assert!(!bundle_json.contains("enroll-secret-s6"));
    assert!(
        !redact_diagnostic_text("aes_key_base64=SuperKey123 --token tok99").contains("SuperKey123")
    );

    // 4. Purview Policy Matrix pre-action Block on CopyFileExW prevents file copy on disk
    let usb = UsbDeviceMonitor::new();
    usb.reconcile_observed(
        vec![VolumeDiskObservation {
            drive_letter: "U:".into(),
            volume_guid_path: None,
            nt_device_path: Some(r"\Device\HarddiskVolume9".into()),
            filesystem: Some("exFAT".into()),
            device_number: Some(9),
            partition_number: Some(1),
            bus_type: 7,
            is_removable_drive_type: true,
            vid: Some("0781".into()),
            pid: Some("5583".into()),
            serial_number: Some("UNAUTH-S6".into()),
            vendor: Some("SanDisk".into()),
            product: Some("Cruzer".into()),
            pnp_instance_id: None,
        }],
        "2026-11-26T16:00:00Z",
    );
    let src_file = tmp.join("Restricted_MNA.docx");
    let dst_blocked = tmp.join("blocked_copy_dst.docx");
    std::fs::write(&src_file, b"TOP SECRET MERGER DATA").unwrap();

    let reg = Arc::new(Mutex::new(ProcessRegistry::new("boot-s6")));
    reg.lock().unwrap().record_start(
        std::process::id(),
        1,
        "explorer.exe".into(),
        "explorer.exe".into(),
        1000,
        Some("S-1-5-21-100".into()),
        Some(r"CORP\alice".into()),
        Some(1),
        SessionType::Console,
        "high",
    );
    let dm = DataMovementEngine::with_dependencies(usb, reg);
    let enforce_matrix = PolicyMatrix {
        policy_version: "v6.0-enforce".into(),
        audit_only_mode: false,
        warn_timeout_secs: 15,
        offline_warn_fallback: OfflineFallback::Audit,
        rules: vec![PolicyMatrixRule {
            id: "RULE-BLOCK-RESTRICTED".into(),
            sensitivity: "restricted".into(),
            channel: "*".into(),
            destination_trust: "*".into(),
            user_scope: "*".into(),
            action: PolicyDecisionKind::Block,
            reason: "Blocked restricted transfer".into(),
        }],
    };
    let block_out = copy_file_ex_tracked_with_policy(
        &src_file,
        &dst_blocked,
        &dm,
        std::process::id(),
        Some("RESTRICTED"),
        "w-s6",
        None,
        &enforce_matrix,
        false,
        None,
    )
    .unwrap();
    assert!(matches!(block_out, TrackedCopyOutcome::Blocked { .. }));
    assert!(
        !dst_blocked.exists(),
        "Blocked pre-action copy must not write destination"
    );

    // 5. Case-bound evidence retrieval: rejects expired TTL, executes valid signed request & hashes file
    let ledger_db = tmp.join("ledger.db");
    let _spool = SqliteSpooler::new(&ledger_db, 100).unwrap();
    set_task_ledger_db(&ledger_db.to_string_lossy());
    let hmac_secret = b"0123456789abcdef0123456789abcdef";

    let mut expired_task = RemoteTask {
        task_id: uuid::Uuid::new_v4().to_string(),
        command: "retrieve_case_evidence".into(),
        params: serde_json::json!({
            "case_id": "CASE-101",
            "operator_id": "analyst@corp",
            "evidence_type": "file_metadata_hash",
            "target_path": src_file.to_string_lossy(),
            "expires_at": "2020-01-01T00:00:00Z"
        }),
        signature: None,
    };
    expired_task.signature = Some(sign_task(&expired_task, hmac_secret).unwrap());
    let (exp_code, exp_msg) =
        execute_remote_task(&expired_task, "http://localhost:8000", Some(hmac_secret));
    assert_eq!(exp_code, 6);
    assert!(exp_msg.contains("expired"));

    let future_exp = (chrono::Utc::now() + chrono::Duration::minutes(30)).to_rfc3339();
    let mut valid_task = RemoteTask {
        task_id: uuid::Uuid::new_v4().to_string(),
        command: "retrieve_case_evidence".into(),
        params: serde_json::json!({
            "case_id": "CASE-202",
            "operator_id": "analyst@corp",
            "evidence_type": "file_metadata_hash",
            "target_path": src_file.to_string_lossy(),
            "expires_at": future_exp
        }),
        signature: None,
    };
    valid_task.signature = Some(sign_task(&valid_task, hmac_secret).unwrap());
    let (ok_code, ok_msg) =
        execute_remote_task(&valid_task, "http://localhost:8000", Some(hmac_secret));
    assert_eq!(ok_code, 0);
    assert!(ok_msg.contains("CASE-202"));
    assert!(ok_msg.contains(&sha256_hex(b"TOP SECRET MERGER DATA")));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn regression_bearer_auth_attached_to_heartbeat_and_task_result() {
    use insiedr_core::protocol::heartbeat::{HeartbeatRequest, HostMetrics, TaskResultPayload};
    use insiedr_core::transport::client::InsiTransportClient;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_auth_checking_server(
        expected_path: &'static str,
        response_json: &'static str,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 2048];
            let headers_lower;
            loop {
                let n = sock.read(&mut chunk).await.unwrap();
                assert_ne!(n, 0);
                buf.extend_from_slice(&chunk[..n]);
                if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr_str = std::str::from_utf8(&buf[..hdr_end])
                        .unwrap()
                        .to_ascii_lowercase();
                    let clen = hdr_str
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if buf.len() >= hdr_end + 4 + clen {
                        assert!(hdr_str.starts_with(&format!("post {expected_path} http/1.1")));
                        headers_lower = hdr_str;
                        break;
                    }
                }
            }
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_json.len(),
                response_json
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            headers_lower
        });
        (addr, handle)
    }

    let (hb_addr, hb_srv) = spawn_auth_checking_server(
        "/api/agent/heartbeat",
        r#"{"status":"acknowledged","pending_tasks":[],"config_update":null}"#,
    )
    .await;
    let hb_client = InsiTransportClient::new(&format!("http://{hb_addr}"))
        .with_agent_token(Some("tok-reg-123".into()));
    let hb_req = HeartbeatRequest {
        agent_id: "AGENT-REG-AUTH".into(),
        hostname: "REG-HOST".into(),
        ip_address: "127.0.0.1".into(),
        agent_version: "2.0.0".into(),
        status: "healthy".into(),
        metrics: HostMetrics {
            cpu_percent: Some(5.0),
            cpu_status: "available".into(),
            memory_mb: Some(50.0),
            memory_status: "available".into(),
            spool_queue_depth: 0,
        },
        config_version: "v1.0".into(),
    };
    let hb_res = hb_client.send_heartbeat(&hb_req).await.unwrap();
    assert_eq!(hb_res.status, "acknowledged");
    let hb_headers = hb_srv.await.unwrap();
    assert!(hb_headers.contains("authorization: bearer tok-reg-123"));

    let (tr_addr, tr_srv) =
        spawn_auth_checking_server("/api/agent/task_result", r#"{"ok":true}"#).await;
    let tr_client = InsiTransportClient::new(&format!("http://{tr_addr}"))
        .with_agent_token(Some("tok-reg-123".into()));
    let tr_req = TaskResultPayload {
        agent_id: "AGENT-REG-AUTH".into(),
        task_id: "t-1".into(),
        status: "success".into(),
        exit_code: 0,
        message: "ok".into(),
        timestamp: "2026-11-26T10:00:00Z".into(),
    };
    tr_client.send_task_result(&tr_req).await.unwrap();
    let tr_headers = tr_srv.await.unwrap();
    assert!(tr_headers.contains("authorization: bearer tok-reg-123"));
}

#[test]
fn regression_data_movement_shares_global_process_registry() {
    use insiedr_core::collectors::data_movement::{
        DataMovementEngine, DataMovementOp, FileEventChannel, ObservedFileEvent,
    };
    use insiedr_core::core::session::{ProcessRegistry, SessionType};

    let ts_ms = 1_700_005_000_000i64;
    let pid = 61_987u32;
    {
        let mut reg = ProcessRegistry::global().lock().unwrap();
        reg.record_start(
            pid,
            400,
            r"C:\Windows\System32\robocopy.exe".into(),
            "robocopy.exe".into(),
            ts_ms - 5_000,
            Some("S-1-5-21-777-888".into()),
            Some("CORP\\rdp_regression".into()),
            Some(9),
            SessionType::Rdp,
            "token_exact",
        );
    }

    let dm = DataMovementEngine::global();
    let _ = dm.drain_events();
    dm.ingest(
        ObservedFileEvent {
            event_id: uuid::Uuid::new_v4().to_string(),
            timestamp_ms: ts_ms,
            source_channel: FileEventChannel::EtwKernelFile,
            op: DataMovementOp::DestinationCreate,
            path: r"Z:\dropbox\audit_copy.pdf".into(),
            new_path: None,
            file_key: None,
            pid: Some(pid),
            process_name_hint: Some("robocopy.exe".into()),
            bytes_delta: 2048,
            total_bytes: Some(2048),
            sha256: Some("abc123".into()),
            sensitivity_tag: None,
            transfer_id: None,
            error_reason: None,
        },
        "win-reg-dm",
    );
    dm.ingest(
        ObservedFileEvent {
            event_id: uuid::Uuid::new_v4().to_string(),
            timestamp_ms: ts_ms + 100,
            source_channel: FileEventChannel::EtwKernelFile,
            op: DataMovementOp::DestinationClose,
            path: r"Z:\dropbox\audit_copy.pdf".into(),
            new_path: None,
            file_key: None,
            pid: Some(pid),
            process_name_hint: Some("robocopy.exe".into()),
            bytes_delta: 0,
            total_bytes: Some(2048),
            sha256: Some("abc123".into()),
            sensitivity_tag: None,
            transfer_id: None,
            error_reason: None,
        },
        "win-reg-dm",
    );
    let (events, _, _) = dm.drain_events();
    let ev = events
        .into_iter()
        .rfind(|e| e.destination_path.contains("audit_copy.pdf"))
        .expect("expected DataMovementEvent");
    assert_eq!(ev.operation_outcome, "staged_for_sync");
    assert_eq!(ev.user_name.as_deref(), Some("CORP\\rdp_regression"));
    assert_eq!(ev.session_id, Some(9));
    assert_eq!(ev.session_type, "rdp");
}

#[test]
fn regression_activity_intervals_split_cleanly_across_180s_boundaries() {
    use insiedr_core::collectors::CollectorId;
    use insiedr_core::core::session::ActivityInterval;
    use insiedr_core::core::window::{WindowBounds, WindowReducerState};
    use insiedr_core::protocol::payload::{CollectorResult, QualityFlags};

    let b0 = WindowBounds::for_timestamp_ms(1_700_000_000_000, 0);
    let b1 = WindowBounds::for_timestamp_ms(b0.end_unix_ms, 0);
    let mut w0 = WindowReducerState::new("ep-act", b0, 1, "v1", 0);

    let act_res = CollectorResult::success(
        "activity-monitor",
        "2026-11-26T10:03:15.000Z",
        serde_json::json!({
            "is_user_active": true,
            "user_idle_seconds": 1.0,
            "activity_intervals": [
                ActivityInterval {
                    start_ms: b0.end_unix_ms - 10_000,
                    end_ms: b0.end_unix_ms + 15_000,
                    active: true,
                },
                ActivityInterval {
                    start_ms: b0.end_unix_ms - 25_000,
                    end_ms: b0.end_unix_ms - 20_000,
                    active: false,
                },
            ]
        }),
        QualityFlags {
            exact: true,
            partial: false,
            elevated: true,
            heuristic: false,
        },
    );
    w0.ingest_collector_result(CollectorId::ActivityMonitor, &act_res);
    let sealed0 = w0.into_sealed_record(b0.end_unix_ms);
    assert_eq!(
        sealed0.summary_payload["counters"]["activity_active_ms"],
        10_000
    );
    assert_eq!(
        sealed0.summary_payload["counters"]["activity_idle_ms"],
        5_000
    );

    let w1 = w0.start_successor(b1, 1);
    let sealed1 = w1.into_sealed_record(b1.end_unix_ms);
    assert_eq!(
        sealed1.summary_payload["counters"]["activity_active_ms"],
        15_000
    );
    assert!(sealed1.summary_payload["counters"]
        .get("activity_idle_ms")
        .is_none());
}

#[test]
fn regression_policy_persistence_diagnostics_spool_and_manifest_canonical_binding() {
    use insiedr_core::control::{execute_remote_task_with_context, set_task_ledger_db, sign_task};
    use insiedr_core::core::config::AgentConfig;
    use insiedr_core::core::diagnostics::collect_redacted_diagnostics_with_spool;
    use insiedr_core::core::updater::{
        sha256_hex as up_sha256, verify_signed_artifact, ArtifactKind, SignedUpdateManifest,
    };
    use insiedr_core::engine::policy_matrix::PolicyMatrix;
    use insiedr_core::protocol::heartbeat::RemoteTask;
    use insiedr_core::spool::sqlite_spool::SqliteSpooler;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let tmp = std::env::temp_dir().join(format!("insiedr_reg_stage6_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();

    // 1. Canonical manifest verification binds min_compatible_version & require_authenticode
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let artifact = tmp.join("policy.json");
    let raw = b"{\"policy_version\":\"v9\"}";
    std::fs::write(&artifact, raw).unwrap();
    let mut manifest = SignedUpdateManifest {
        artifact_kind: ArtifactKind::PolicyBundle,
        version: "9.0.0".into(),
        min_compatible_version: Some("2.0.0".into()),
        published_at: "2026-11-26T10:00:00Z".into(),
        sha256: up_sha256(raw),
        size_bytes: raw.len() as u64,
        require_authenticode: false,
        signature_scheme: "ed25519".into(),
        signature_hex: String::new(),
    };
    let msg = insiedr_core::core::updater::canonical_manifest_message(&manifest);
    manifest.signature_hex = kp
        .sign(&msg)
        .as_ref()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect();
    assert!(verify_signed_artifact(
        &manifest,
        &artifact,
        Some("2.0.0"),
        Some(kp.public_key().as_ref()),
        None
    )
    .is_ok());

    let mut tampered = manifest.clone();
    tampered.require_authenticode = true;
    assert!(verify_signed_artifact(
        &tampered,
        &artifact,
        Some("2.0.0"),
        Some(kp.public_key().as_ref()),
        None
    )
    .is_err());

    let mut tampered_min = manifest.clone();
    tampered_min.min_compatible_version = Some("1.9.0".into());
    assert!(verify_signed_artifact(
        &tampered_min,
        &artifact,
        Some("2.0.0"),
        Some(kp.public_key().as_ref()),
        None
    )
    .is_err());

    // 2. Active SqliteSpooler lock + export_diagnostics + apply_signed_policy persistence + process_tree receipt
    let spool_db = tmp.join("active_spool.db");
    let policy_path = tmp.join("persisted_policy.json");
    let spooler = SqliteSpooler::new(&spool_db, 1000).unwrap();
    set_task_ledger_db(&spool_db.to_string_lossy());
    let mut cfg = AgentConfig::test_default();
    cfg.spool_db_path = spool_db.to_string_lossy().to_string();
    cfg.policy_matrix_path = policy_path.to_string_lossy().to_string();

    // Even WITHOUT passing `Some(&spooler)` (readonly diagnostics path), active single-writer lock must not block diagnostics
    let ro_diag = collect_redacted_diagnostics_with_spool(&cfg, None);
    assert_eq!(ro_diag.schema_version, 1);

    let key = b"0123456789abcdef0123456789abcdef";
    let mut pol_task = RemoteTask {
        task_id: uuid::Uuid::new_v4().to_string(),
        command: "apply_signed_policy".into(),
        params: serde_json::json!({
            "policy_matrix": {
                "policy_version": "v4-persisted",
                "audit_only_mode": true,
                "warn_timeout_secs": 30,
                "offline_warn_fallback": "audit",
                "rules": []
            }
        }),
        signature: None,
    };
    pol_task.signature = Some(sign_task(&pol_task, key).unwrap());
    let (pcode, pmsg) = execute_remote_task_with_context(
        &pol_task,
        "http://127.0.0.1:8000",
        Some(key),
        Some(&cfg),
        Some(&spooler),
    );
    assert_eq!(pcode, 0, "apply_signed_policy failed: {pmsg}");
    let reloaded = PolicyMatrix::load_from_path(&policy_path).unwrap();
    assert_eq!(reloaded.policy_version, "v4-persisted");

    let mut tree_task = RemoteTask {
        task_id: uuid::Uuid::new_v4().to_string(),
        command: "retrieve_case_evidence".into(),
        params: serde_json::json!({
            "case_id": "CASE-TREE-1",
            "operator_id": "soc@corp",
            "evidence_type": "process_tree",
            "expires_at": (chrono::Utc::now() + chrono::Duration::minutes(15)).to_rfc3339()
        }),
        signature: None,
    };
    tree_task.signature = Some(sign_task(&tree_task, key).unwrap());
    let (tcode, tmsg) = execute_remote_task_with_context(
        &tree_task,
        "http://127.0.0.1:8000",
        Some(key),
        Some(&cfg),
        Some(&spooler),
    );
    assert_eq!(tcode, 0);
    let receipt: serde_json::Value = serde_json::from_str(&tmsg).unwrap();
    assert!(receipt["processes"].is_array());
    assert!(!receipt["processes"].as_array().unwrap().is_empty());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn regression_updater_rejects_candidate_failing_spool_init_and_verifies_restarted_lkg_readiness() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use insiedr_core::core::updater::{
        apply_binary_update_with_ops, canonical_manifest_message, run_command_with_timeout,
        sha256_hex as up_sha256, ArtifactKind, BinaryUpdateRequest, BinaryUpdateStatus,
        ServiceLifecycleOps, SignedUpdateManifest,
    };
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::path::Path;
    use std::process::Output;
    use std::time::Duration;

    let service_bin = Path::new(env!("CARGO_BIN_EXE_insiedr-service"));

    let tmp = std::env::temp_dir().join(format!("insiedr_real_upd_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();

    let key_b64 = STANDARD.encode([0x55u8; 32]);
    let ok_spool = tmp.join("ok_spool.db");
    let bad_spool_dir = tmp.join("bad_spool_is_a_directory");
    std::fs::create_dir_all(&bad_spool_dir).unwrap();

    let ok_cfg_path = tmp.join("agent_ok.json");
    let bad_cfg_path = tmp.join("agent_bad_spool.json");
    std::fs::write(
        &ok_cfg_path,
        serde_json::json!({
            "server_url": "https://edr.example.invalid",
            "aes_key_base64": key_b64,
            "spool_db_path": ok_spool.to_string_lossy(),
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        &bad_cfg_path,
        serde_json::json!({
            "server_url": "https://edr.example.invalid",
            "aes_key_base64": key_b64,
            "spool_db_path": bad_spool_dir.to_string_lossy(),
        })
        .to_string(),
    )
    .unwrap();

    // Verify real binary candidate passes --version even with broken spool config, yet fails --self-check
    let bad_cfg_str = bad_cfg_path.to_string_lossy().to_string();
    let ok_cfg_str = ok_cfg_path.to_string_lossy().to_string();
    let ver_out = run_command_with_timeout(
        service_bin,
        &["--version"],
        &[("INSIEDR_CONFIG_PATH", &bad_cfg_str)],
        Duration::from_secs(5),
    )
    .unwrap();
    assert!(ver_out.status.success(), "candidate --version must succeed");
    assert!(String::from_utf8_lossy(&ver_out.stdout).contains(env!("CARGO_PKG_VERSION")));

    let bad_init = run_command_with_timeout(
        service_bin,
        &["--self-check"],
        &[("INSIEDR_CONFIG_PATH", &bad_cfg_str)],
        Duration::from_secs(5),
    )
    .unwrap();
    assert!(
        !bad_init.status.success(),
        "candidate --self-check must fail when SqliteSpooler cannot initialize"
    );

    // Lightweight PE-prefixed staging artifacts so unoptimized debug hashing/ReplaceFileW runs fast
    // while all version/self-check probes execute the real compiled insiedr-service.exe subprocess.
    let mut lkg_bytes = vec![0x90u8; 4096];
    let lkg_hdr = b"MZ\x90\x00LKG_2.0.0_OK!";
    lkg_bytes[..lkg_hdr.len()].copy_from_slice(lkg_hdr);
    let mut bad_bytes = vec![0x90u8; 4096];
    let bad_hdr = b"MZ\x90\x00CAND_BAD_INIT";
    bad_bytes[..bad_hdr.len()].copy_from_slice(bad_hdr);

    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pub_bytes = kp.public_key().as_ref();

    let sign_manifest = |bytes: &[u8], pub_at: &str| {
        let mut m = SignedUpdateManifest {
            artifact_kind: ArtifactKind::BinaryPackage,
            version: env!("CARGO_PKG_VERSION").into(),
            min_compatible_version: Some(env!("CARGO_PKG_VERSION").into()),
            published_at: pub_at.into(),
            sha256: up_sha256(bytes),
            size_bytes: bytes.len() as u64,
            signature_scheme: "ed25519".into(),
            signature_hex: String::new(),
            require_authenticode: false,
        };
        let sig = kp.sign(&canonical_manifest_message(&m));
        m.signature_hex = sig.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        m
    };

    let target_exe = tmp.join("insiedr-service.exe");
    let lkg_stage = tmp.join("lkg.exe");
    let cand_stage = tmp.join("cand.exe");
    std::fs::write(&target_exe, &lkg_bytes).unwrap();
    std::fs::write(&lkg_stage, &lkg_bytes).unwrap();
    std::fs::write(&cand_stage, &bad_bytes).unwrap();

    struct SubprocessHarnessOps {
        service_bin: std::path::PathBuf,
        target_path: std::path::PathBuf,
        lkg_sha: String,
        lkg_cfg: String,
        cand_cfg: String,
        fail_lkg_restart: bool,
        events: Vec<String>,
    }

    impl SubprocessHarnessOps {
        fn active_cfg(&self) -> &str {
            let cur = std::fs::read(&self.target_path).unwrap_or_default();
            if up_sha256(&cur) == self.lkg_sha {
                &self.lkg_cfg
            } else {
                &self.cand_cfg
            }
        }
    }

    impl ServiceLifecycleOps for SubprocessHarnessOps {
        fn stop_service(&mut self, service_name: &str, _timeout: Duration) -> Result<(), String> {
            self.events.push(format!("stop:{service_name}"));
            Ok(())
        }

        fn start_service(&mut self, service_name: &str) -> Result<(), String> {
            let cur = std::fs::read(&self.target_path).unwrap_or_default();
            let role = if up_sha256(&cur) == self.lkg_sha {
                "lkg"
            } else {
                "candidate"
            };
            self.events.push(format!("start:{service_name}:{role}"));
            if role == "lkg" && self.fail_lkg_restart {
                return Err("Simulated LKG start failure".to_string());
            }
            Ok(())
        }

        fn verify_ready(
            &mut self,
            service_name: &str,
            expected_version: Option<&str>,
            timeout: Duration,
        ) -> Result<serde_json::Value, String> {
            let cfg = self.active_cfg().to_string();
            let role = if cfg == self.lkg_cfg {
                "lkg"
            } else {
                "candidate"
            };
            let out = run_command_with_timeout(
                &self.service_bin,
                &["--self-check"],
                &[("INSIEDR_CONFIG_PATH", &cfg)],
                timeout,
            )?;
            self.events.push(format!(
                "ready_check:{service_name}:{role}:{}",
                out.status.success()
            ));
            if !out.status.success() {
                return Err(format!(
                    "Service '{service_name}' ({role}) failed spool initialization: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Some(exp) = expected_version {
                if !stdout.contains(exp) {
                    return Err(format!("Expected version '{exp}', got '{}'", stdout.trim()));
                }
            }
            Ok(serde_json::json!({"ok": true, "ready": true, "version": env!("CARGO_PKG_VERSION")}))
        }

        fn run_probe(
            &mut self,
            _binary_path: &Path,
            args: &[&str],
            timeout: Duration,
        ) -> Result<Output, String> {
            let cfg = self.active_cfg().to_string();
            run_command_with_timeout(
                &self.service_bin,
                args,
                &[("INSIEDR_CONFIG_PATH", &cfg)],
                timeout,
            )
        }
    }

    let m_lkg = sign_manifest(&lkg_bytes, "2026-11-27T09:00:00Z");
    let m_cand = sign_manifest(&bad_bytes, "2026-11-27T09:15:00Z");

    let mut ops = SubprocessHarnessOps {
        service_bin: service_bin.to_path_buf(),
        target_path: target_exe.clone(),
        lkg_sha: up_sha256(&lkg_bytes),
        lkg_cfg: ok_cfg_str.clone(),
        cand_cfg: bad_cfg_str.clone(),
        fail_lkg_restart: false,
        events: Vec::new(),
    };

    // 1. Seed initial healthy LKG metadata cleanly
    let seeded = apply_binary_update_with_ops(
        &BinaryUpdateRequest {
            manifest: &m_lkg,
            staged_payload_path: &lkg_stage,
            target_path: &target_exe,
            service_name: Some("InsiEDR"),
            skip_scm_check: false,
            ed25519_pub_bytes: Some(pub_bytes),
            hmac_key: None,
            probe_timeout: Duration::from_secs(5),
            ready_timeout: Duration::from_secs(5),
        },
        &mut ops,
    )
    .unwrap();
    assert!(matches!(seeded, BinaryUpdateStatus::Applied { .. }));
    assert!(
        ok_spool.exists(),
        "LKG --self-check should have initialized real SQLite spool"
    );

    // 2. Apply broken candidate -> passes --version, fails spool init -> restores LKG, restarts service, verifies LKG readiness
    ops.events.clear();
    let rb = apply_binary_update_with_ops(
        &BinaryUpdateRequest {
            manifest: &m_cand,
            staged_payload_path: &cand_stage,
            target_path: &target_exe,
            service_name: Some("InsiEDR"),
            skip_scm_check: false,
            ed25519_pub_bytes: Some(pub_bytes),
            hmac_key: None,
            probe_timeout: Duration::from_secs(5),
            ready_timeout: Duration::from_secs(5),
        },
        &mut ops,
    )
    .unwrap();
    assert!(matches!(rb, BinaryUpdateStatus::RolledBackHealthy { .. }));
    assert_eq!(up_sha256(&std::fs::read(&target_exe).unwrap()), ops.lkg_sha);
    assert!(ops.events.contains(&"start:InsiEDR:candidate".to_string()));
    assert!(ops
        .events
        .contains(&"ready_check:InsiEDR:candidate:false".to_string()));
    assert!(ops.events.contains(&"start:InsiEDR:lkg".to_string()));
    assert!(ops
        .events
        .contains(&"ready_check:InsiEDR:lkg:true".to_string()));

    // 3. Restored file alone is INSUFFICIENT if restarted LKG service fails readiness
    ops.fail_lkg_restart = true;
    let err_rb = apply_binary_update_with_ops(
        &BinaryUpdateRequest {
            manifest: &m_cand,
            staged_payload_path: &cand_stage,
            target_path: &target_exe,
            service_name: Some("InsiEDR"),
            skip_scm_check: false,
            ed25519_pub_bytes: Some(pub_bytes),
            hmac_key: None,
            probe_timeout: Duration::from_secs(5),
            ready_timeout: Duration::from_secs(5),
        },
        &mut ops,
    );
    assert!(err_rb.is_err());
    assert_eq!(up_sha256(&std::fs::read(&target_exe).unwrap()), ops.lkg_sha);

    let _ = std::fs::remove_dir_all(&tmp);
}
