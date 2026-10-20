#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use insiedr_core::collectors::activity::ActivityCollector;
use insiedr_core::collectors::browser_history::BrowserHistoryCollector;
use insiedr_core::collectors::clipboard::ClipboardCollector;
use insiedr_core::collectors::decoy::DecoyCollector;
use insiedr_core::collectors::dns::DnsCollector;
use insiedr_core::collectors::driver_monitor::DriverMonitorCollector;
use insiedr_core::collectors::email::EmailCollector;
use insiedr_core::collectors::file_integrity::FileIntegrityCollector;
use insiedr_core::collectors::keystroke_biometrics::KeystrokeBiometricsCollector;
use insiedr_core::collectors::logon::LogonCollector;
use insiedr_core::collectors::lsass::LsassCollector;
use insiedr_core::collectors::named_pipe::NamedPipeCollector;
use insiedr_core::collectors::network::NetworkCollector;
use insiedr_core::collectors::persistence::PersistenceCollector;
use insiedr_core::collectors::process_watcher::ProcessWatcherCollector;
use insiedr_core::collectors::short_term_edr::ShortTermEdrCollector;
use insiedr_core::collectors::usb_devices::UsbDeviceCollector;
use insiedr_core::collectors::usn::UsnCollector;
use insiedr_core::collectors::wmi_activity::WmiActivityCollector;
use insiedr_core::collectors::memory_scanner::MemoryScannerCollector;
use insiedr_core::collectors::Collector;
use insiedr_core::control::execute_remote_task;
use insiedr_core::core::config::AgentConfig;
use insiedr_core::core::governor::set_cpu_rate_cap;
use insiedr_core::core::state_cache::{PendingState, TelemetryStateCache};
use insiedr_core::crypto::aesgcm::AesGcmEngine;
use insiedr_core::crypto::hpke::HpkeEngine;
use insiedr_core::protocol::envelope::WireEnvelope;
use insiedr_core::protocol::heartbeat::{HeartbeatRequest, HostMetrics, TaskResultPayload};
use insiedr_core::protocol::payload::{CollectorResult, QualityFlags, TelemetryPayload};
use insiedr_core::protocol::{
    HEADER_AGENT_ID, HEADER_CRYPTO_SCHEME, HEADER_ENCAPPED_KEY, HEADER_KEY_ID, HEADER_PAYLOAD_ID,
    HEADER_PROTOCOL_VERSION, PROTOCOL_VERSION,
};
use insiedr_core::spool::sqlite_spool::SqliteSpooler;
use insiedr_core::transport::client::InsiTransportClient;
use std::collections::HashMap;
use std::env;
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

use windows::Win32::Foundation::FILETIME;
use windows::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

/// Resolves the machine's outbound LAN IP by probing a UDP route to the server.
/// No packet is actually sent — this is a routing-table lookup trick (zero network traffic).
fn resolve_local_ip(server_url: &str) -> String {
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

fn get_process_memory_mb() -> f32 {
    unsafe {
        let mut pmc = std::mem::zeroed::<PROCESS_MEMORY_COUNTERS>();
        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if K32GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut pmc,
            std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ).as_bool() {
            ((pmc.WorkingSetSize as f64) / (1024.0 * 1024.0)) as f32
        } else {
            8.5
        }
    }
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

struct CpuTracker {
    last_sample: Instant,
    last_process_cpu_time: u64,
    num_cpus: usize,
}

impl CpuTracker {
    fn new() -> Self {
        let num_cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
        let last_process_cpu_time = Self::read_process_cpu_time();
        Self {
            last_sample: Instant::now(),
            last_process_cpu_time,
            num_cpus,
        }
    }

    fn read_process_cpu_time() -> u64 {
        unsafe {
            let mut creation = FILETIME::default();
            let mut exit = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();
            if GetProcessTimes(GetCurrentProcess(), &mut creation, &mut exit, &mut kernel, &mut user).is_ok() {
                filetime_to_u64(kernel) + filetime_to_u64(user)
            } else {
                0
            }
        }
    }

    fn get_cpu_percent(&mut self) -> f32 {
        let now = Instant::now();
        let elapsed_secs = now.duration_since(self.last_sample).as_secs_f64();
        let current_cpu_time = Self::read_process_cpu_time();

        if elapsed_secs <= 0.001 {
            return 0.1;
        }

        let cpu_delta_100ns = current_cpu_time.saturating_sub(self.last_process_cpu_time) as f64;
        let total_possible_100ns = elapsed_secs * 10_000_000.0 * (self.num_cpus as f64);

        self.last_sample = now;
        self.last_process_cpu_time = current_cpu_time;

        if total_possible_100ns > 0.0 {
            let pct = (cpu_delta_100ns / total_possible_100ns) * 100.0;
            ((pct as f32) * 10.0).round() / 10.0
        } else {
            0.1
        }
    }
}

/// Heartbeats run separately so quiet telemetry and slow/retrying uploads do not
/// suppress fleet liveness or the existing server-command downlink.
async fn heartbeat_cycle(
    config: &AgentConfig,
    local_ip: &str,
    transport: &InsiTransportClient,
    spooler: &SqliteSpooler,
    cpu_tracker: &tokio::sync::Mutex<CpuTracker>,
) {
    let cpu_pct = cpu_tracker.lock().await.get_cpu_percent();
    let mem_mb = get_process_memory_mb();

    let hb_req = HeartbeatRequest {
        agent_id: config.agent_id.clone(),
        hostname: config.hostname.clone(),
        ip_address: local_ip.to_string(),
        agent_version: "2.0.0".to_string(),
        status: "healthy".to_string(),
        metrics: HostMetrics {
            cpu_percent: cpu_pct,
            memory_mb: mem_mb,
            spool_queue_depth: spooler.queue_depth(),
        },
        config_version: "v1.0".to_string(),
    };
    match transport.send_heartbeat(&hb_req).await {
        Ok(hb_resp) => {
            for task in hb_resp.pending_tasks {
                println!("[ControlPlane] Executing server task: {} (id={})", task.command, task.task_id);
                let (exit_code, msg) = execute_remote_task(&task, &config.server_url, Some(&config.aes_key_bytes));
                let result = TaskResultPayload {
                    agent_id: config.agent_id.clone(),
                    task_id: task.task_id,
                    status: if exit_code == 0 { "success".into() } else { "failed".into() },
                    exit_code,
                    message: msg,
                    timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                };
                let _ = transport.send_task_result(&result).await;
            }
        }
        Err(e) => eprintln!("[ControlPlane] Heartbeat failed (non-fatal): {e}"),
    }
}

/// Retry durable records even when this collection cycle produces no delta.
/// Malformed records stay queued for repair; they are never silently discarded.
async fn drain_spool(
    spooler: &SqliteSpooler,
    transport: &InsiTransportClient,
    state_cache: &mut TelemetryStateCache,
    next_upload_at: &mut Instant,
) {
    if Instant::now() < *next_upload_at { return; }
    let backlog = match spooler.peek_batch(10) {
        Ok(records) => records,
        Err(e) => {
            eprintln!("[Spool] Unable to read pending telemetry: {e}");
            *next_upload_at = Instant::now() + Duration::from_secs(5);
            return;
        }
    };
    for rec in backlog {
        let headers = match serde_json::from_str::<HashMap<String, String>>(&rec.headers_json) {
            Ok(headers) => headers,
            Err(e) => {
                eprintln!("[Spool] Retaining malformed record {} for repair: {e}", rec.payload_id);
                *next_upload_at = Instant::now() + Duration::from_secs(60);
                return;
            }
        };
        if let Err(e) = transport.send_telemetry(&rec.envelope_json, &headers).await {
            eprintln!("[Transport] Pending envelope {} not acknowledged: {e}", rec.payload_id);
            if let Err(e) = spooler.increment_retry(rec.id) {
                eprintln!("[Spool] Could not update retry count: {e}");
            }
            let delay = 5u64 * (1u64 << rec.retry_count.clamp(0, 6) as u32);
            *next_upload_at = Instant::now() + Duration::from_secs(delay.min(300));
            return;
        }
        // Deleting only after the matching durable ACK makes a crash before this
        // point retry the same payload ID, which the server handles idempotently.
        if let Err(e) = spooler.acknowledge(rec.id) {
            eprintln!("[Spool] ACK received but record deletion failed: {e}");
            *next_upload_at = Instant::now() + Duration::from_secs(5);
            return;
        }
        if let Some(state_json) = rec.state_json {
            match serde_json::from_str::<PendingState>(&state_json) {
                Ok(pending) => state_cache.commit_transmission(pending),
                Err(e) => eprintln!("[Spool] State metadata invalid; baseline will be resent: {e}"),
            }
        }
        println!("[Transport] Acknowledged envelope {} (HTTP 202)", rec.payload_id);
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    println!("=== InsiEDR Enterprise Agent v2.0.0 (Native Rust Sensor) ===");

    // 0. Enable Windows Enterprise EDR Privileges (SeDebugPrivilege, SeSecurityPrivilege, SeBackupPrivilege)
    insiedr_core::core::privileges::enable_core_edr_privileges();
    println!("[Privileges] Windows SeDebugPrivilege, SeSecurityPrivilege & SeBackupPrivilege enabled");

    // 1. Enforce Resource Governor (Max 3.00% CPU via Windows Job Object hard cap)
    if let Err(e) = set_cpu_rate_cap(300) {
        eprintln!("[Governor] Note: Job Object CPU rate limiting skipped: {e}");
    } else {
        println!("[Governor] Windows Job Object CPU rate cap enforced at 3.00%");
    }

    let config = AgentConfig::load()?;
    println!("[Config] Agent ID  : {}", config.agent_id);
    println!("[Config] Server URL: {}", config.server_url);
    println!("[Config] Crypto    : {}", config.crypto_scheme);
    println!("[Config] Heartbeat : {}s", config.heartbeat_interval_secs);
    println!("[Config] Collection: {}s", config.collection_interval_secs);
    println!("[Config] Autonomous: {}", if config.autonomous_containment_enabled { "ACTIVE (Containment Enabled)" } else { "AUDIT ONLY (Dry-Run Mode)" });

    // Enforce Service DACL anti-tamper protection if running as a Windows Service
    if let Err(e) = insiedr_core::core::defense::harden_service_dacl("InsiEDR") {
        eprintln!("[Defense] Note: DACL hardening skipped (not running as InsiEDR service or insufficient access): {e}");
    } else {
        println!("[Defense] Anti-tamper DACL enforced for InsiEDR Service");
    }

    // Resolve real LAN IP for fleet-management heartbeat (server-side agent table)
    let local_ip = resolve_local_ip(&config.server_url);
    println!("[Config] Local IP  : {local_ip}");

    // 2. Initialize Real-Time Kernel ETW & Autonomous IOA Detection Engine
    // Server URL is used so isolation firewall rules properly whitelist the management server IP!
    let autonomous_engine = Arc::new(insiedr_core::engine::evaluator::AutonomousEngine::new(
        config.server_url.clone(),
        config.autonomous_containment_enabled,
    ));
    let _etw_session = insiedr_core::etw::initialize_etw();
    if let Some(ref session) = _etw_session {
        println!("[ETW] Real-time Kernel ETW Session active with Autonomous IOA Engine");
        let mut rx = session.subscribe();
        let engine_clone = autonomous_engine.clone();
        tokio::spawn(async move {
            while let Ok(event) = rx.recv().await {
                if let insiedr_core::etw::EtwEvent::ProcessStart(ref ps) = event {
                    if let Some(alert) = engine_clone.evaluate_process_start(ps) {
                        println!("[IOA-ALERT] Autonomous engine detected threat: {} (Rule {})", alert.rule_name, alert.rule_id);
                    }
                }
            }
        });
    } else {
        println!("[ETW] Running in user-mode snapshot baseline mode");
    }

    // 3. Session 0 IPC Named Pipe Server (for insiedr-broker user-session telemetry bridge)
    tokio::task::spawn_blocking(move || {
        loop {
            match insiedr_core::core::ipc::NamedPipeServer::create(insiedr_core::core::ipc::IPC_PIPE_NAME) {
                Ok(server) => {
                    if server.wait_for_client() {
                        std::thread::spawn(move || {
                            while let Ok(msg_bytes) = server.read_message() {
                                if let Ok(msg_str) = std::str::from_utf8(&msg_bytes) {
                                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(msg_str) {
                                        let src = val.get("source").and_then(|s| s.as_str());
                                        if src == Some("insiedr-amsi-provider") {
                                            println!("[AMSI-IPC] AMSI telemetry received: {}", msg_str.trim());
                                        } else if src == Some("insiedr-broker-keystrokes") {
                                            // Kernel-level pipe client authentication & session binding
                                            let (client_pid, verified_sid) = match server.get_client_credentials() {
                                                Ok(creds) => creds,
                                                Err(e) => {
                                                    eprintln!("[Security] Failed to verify pipe client credentials: {e}. Dropping unauthenticated telemetry.");
                                                    continue;
                                                }
                                            };

                                            // Enforce strict kernel-verified interactive session requirements:
                                            // 1. Client process must run in an interactive user session (verified_sid > 0)
                                            if verified_sid == 0 {
                                                eprintln!(
                                                    "[Security] Rejected keystroke packet from client PID {client_pid}: client is in non-interactive Session 0."
                                                );
                                                continue;
                                            }

                                            // 2. Packet MUST supply a non-zero session_id that exactly matches kernel-verified SID
                                            let claimed_sid = match val.get("session_id").and_then(|s| s.as_u64()) {
                                                Some(sid) if sid > 0 => sid as u32,
                                                _ => {
                                                    eprintln!(
                                                        "[Security] Rejected keystroke packet from client PID {client_pid}: missing or zero session_id."
                                                    );
                                                    continue;
                                                }
                                            };

                                            if claimed_sid != verified_sid {
                                                eprintln!(
                                                    "[Security] Keystroke spoof attempt! Claimed session {claimed_sid} does not match verified kernel session {verified_sid} for client PID {client_pid}. Dropping packet."
                                                );
                                                continue;
                                            }

                                            // 3. Resolve verified username strictly from WTS for this verified session.
                                            // Reject the packet if WTS cannot resolve the session username (no trust in packet claims).
                                            let verified_user = match insiedr_core::core::session::get_session_username(verified_sid) {
                                                Some(real_user) if !real_user.trim().is_empty() => real_user,
                                                _ => {
                                                    eprintln!(
                                                        "[Security] Rejected keystroke packet from verified session {verified_sid} (PID {client_pid}): WTS could not resolve session username. Packet dropped."
                                                    );
                                                    continue;
                                                }
                                            };

                                            // 4. If packet optionally claims a username, it must match the verified user
                                            if let Some(claimed_user) = val.get("username").and_then(|u| u.as_str()) {
                                                if !claimed_user.is_empty() && !claimed_user.eq_ignore_ascii_case(&verified_user) {
                                                    eprintln!(
                                                        "[Security] Keystroke spoof attempt! Claimed user '{}' does not match verified session {} user '{}'. Dropping packet.",
                                                        claimed_user, verified_sid, verified_user
                                                    );
                                                    continue;
                                                }
                                            }

                                            if let Some(pairs_val) = val.get("pairs").and_then(|p| p.as_array()) {
                                                let backspace_count = val.get("backspace_count").and_then(|b| b.as_u64()).unwrap_or(0) as u32;
                                                let total_keys = val.get("total_keys").and_then(|t| t.as_u64()).unwrap_or(0) as u32;

                                                let mut pairs = Vec::new();
                                                for item in pairs_val {
                                                    if let Some(arr) = item.as_array() {
                                                        if arr.len() == 2 {
                                                            if let (Some(d), Some(f)) = (arr[0].as_f64(), arr[1].as_f64()) {
                                                                pairs.push([d, f]);
                                                            }
                                                        }
                                                    }
                                                }
                                                if !pairs.is_empty() {
                                                    println!(
                                                        "[Broker-IPC] Ingested {} keystroke pairs from verified session {} for user '{}' (backspaces: {}, total_keys: {})",
                                                        pairs.len(), verified_sid, verified_user, backspace_count, total_keys
                                                    );
                                                    insiedr_core::collectors::keystroke_biometrics::ingest_broker_keystroke_telemetry(
                                                        verified_sid,
                                                        verified_user,
                                                        pairs,
                                                        backspace_count,
                                                        total_keys,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            server.disconnect();
                        });
                    }
                }
                Err(e) => {
                    eprintln!("[AMSI-IPC] Named Pipe server warning: {e}");
                    std::thread::sleep(Duration::from_secs(2));
                }
            }
        }
    });
    println!("[AMSI-IPC] Named Pipe Server active ({})", insiedr_core::core::ipc::IPC_PIPE_NAME);

    // 4. Initialize SQLite WAL Spooler & Durable Command Ledger
    insiedr_core::control::set_task_ledger_db(&config.spool_db_path);
    let spooler = Arc::new(SqliteSpooler::new(&config.spool_db_path, 50_000)?);
    println!("[Spool] SQLite WAL queue & task ledger initialized ({})", config.spool_db_path);

    // 5. Initialize Transport Client
    let transport = Arc::new(InsiTransportClient::new(&config.server_url));

    // 6. Initialize all 20 telemetry collectors
    let collectors: Vec<Box<dyn Collector>> = vec![
        Box::new(LogonCollector::new()),
        Box::new(NetworkCollector::new()),
        Box::new(UsbDeviceCollector::new()),
        Box::new(BrowserHistoryCollector::new()),
        Box::new(KeystrokeBiometricsCollector::new()),
        Box::new(ActivityCollector::new()),
        Box::new(ClipboardCollector::new()),
        Box::new(NamedPipeCollector::new()),
        Box::new(DriverMonitorCollector::new()),
        Box::new(PersistenceCollector::new()),
        Box::new(DecoyCollector::new()),
        Box::new(UsnCollector::new()),
        Box::new(ProcessWatcherCollector::new()),
        Box::new(FileIntegrityCollector::new()),
        Box::new(ShortTermEdrCollector::new()),
        Box::new(EmailCollector::new()),
        Box::new(DnsCollector::new()),
        Box::new(LsassCollector::new()),
        Box::new(WmiActivityCollector::new()),
        Box::new(MemoryScannerCollector::new()),
    ];

    let once_mode = env::args().any(|arg| arg == "--once");

    let mut state_cache = TelemetryStateCache::new(config.snapshot_interval_secs);
    let mut next_upload_at = Instant::now();
    let mut collection_interval = tokio::time::interval(Duration::from_secs(config.collection_interval_secs.max(1)));
    collection_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let cpu_tracker = Arc::new(tokio::sync::Mutex::new(CpuTracker::new()));

    if !once_mode {
        let hb_config = config.clone();
        let hb_transport = transport.clone();
        let hb_spooler = spooler.clone();
        let hb_ip = local_ip.clone();
        let hb_cpu = cpu_tracker.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(hb_config.heartbeat_interval_secs.max(1)));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                heartbeat_cycle(&hb_config, &hb_ip, &hb_transport, &hb_spooler, &hb_cpu).await;
            }
        });
    }

    // Stagger startup telemetry uploads across 0..45s to avoid thunder-herd on server
    if !once_mode && !cfg!(test) {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        std::hash::Hash::hash(&config.agent_id, &mut hasher);
        std::hash::Hash::hash(&std::time::SystemTime::now(), &mut hasher);
        let jitter_secs = (std::hash::Hasher::finish(&hasher) % 45) as u64;
        if jitter_secs > 0 {
            println!("[Jitter] Staggering initial collection start by {}s to distribute fleet traffic", jitter_secs);
            tokio::time::sleep(Duration::from_secs(jitter_secs)).await;
        }
    }

    // Tiered scheduling timestamps (initialized in past so first cycle collects complete baseline)
    let mut last_inventory_run = Instant::now() - Duration::from_secs(3600);
    let mut last_memory_run = Instant::now() - Duration::from_secs(3600);

    // ─── Main Collection Loop ────────────────────────────────────────────────
    // DESIGN PRINCIPLE: This loop ONLY observes and transmits.
    // It NEVER takes autonomous action against the host system.
    // Response actions (isolate/kill/lock/rollback) happen ONLY in the heartbeat task
    // when the server explicitly commands them via heartbeat task downlink.
    loop {
        collection_interval.tick().await;
        drain_spool(&spooler, &transport, &mut state_cache, &mut next_upload_at).await;
        let payload_id = Uuid::new_v4().to_string();
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let mut pending = state_cache.begin_batch(Instant::now());

        let now_instant = Instant::now();
        // Tier C (Inventory: Browser history, Persistence, USB) runs every 15 minutes (900s)
        let run_inventory = once_mode || now_instant.duration_since(last_inventory_run) >= Duration::from_secs(900);
        // Tier D (Heavy memory scanning) runs every 30 minutes (1800s)
        let run_memory = once_mode || now_instant.duration_since(last_memory_run) >= Duration::from_secs(1800);

        if run_inventory {
            last_inventory_run = now_instant;
        }
        if run_memory {
            last_memory_run = now_instant;
        }

        let active_username = insiedr_core::core::session::get_active_console_username()
            .unwrap_or_else(|| config.username.clone());

        // Step A: Collect Telemetry — pure passive observation, zero host interference
        let mut telemetry = TelemetryPayload::with_username(
            config.agent_id.clone(),
            config.hostname.clone(),
            active_username,
            payload_id.clone(),
            now.clone(),
        );

        for c in &collectors {
            let name = c.name();
            if (name == "browser-history" || name == "persistence" || name == "usb-devices") && !run_inventory {
                continue;
            }
            if name == "memory-scanner" && !run_memory {
                continue;
            }

            let mut res = c.collect();
            res.prune_null_fields();
            if res.hostname.is_empty() { res.hostname = config.hostname.clone(); }
            println!("[Collector] {} → {}", res.name, res.status);
            let bypass = !config.telemetry_optimization_enabled
                || c.is_security_event_collector()
                || c.has_security_events(&res)
                || c.has_active_threat(&res);
            if state_cache.stage_result(&mut pending, &res, bypass)? {
                telemetry.add_collector(res);
            }
        }

        // Drain pending IOA detections from AutonomousEngine and forward to SOC telemetry
        let ioa_alerts = autonomous_engine.drain_alerts();
        if !ioa_alerts.is_empty() {
            let alerts_count = ioa_alerts.len();
            let alerts_json = serde_json::to_value(&ioa_alerts).unwrap_or_else(|_| serde_json::json!([]));
            let mut alert_res = CollectorResult::success(
                "ioa-alerts",
                &now,
                serde_json::json!({
                    "alert_count": alerts_count,
                    "threats_detected": alerts_count,
                    "alerts": alerts_json,
                }),
                QualityFlags {
                    exact: true,
                    partial: false,
                    elevated: true,
                    heuristic: false,
                },
            );
            alert_res.hostname = config.hostname.clone();
            println!("[AutonomousEngine] Flushed {} IOA security alert(s) into telemetry batch", alerts_count);
            // Bypass optimization so IOA alerts are guaranteed never to be dropped by deduplication
            if state_cache.stage_result(&mut pending, &alert_res, true)? {
                telemetry.add_collector(alert_res);
            }
        }

        if !telemetry.collectors.is_empty() {
        let plaintext_json = telemetry.to_canonical_json_bytes()?;

        // Step B: Encrypt Envelope (AES-256-GCM or HPKE)
        let mut custom_headers = HashMap::new();
        custom_headers.insert(HEADER_PROTOCOL_VERSION.to_string(), PROTOCOL_VERSION.to_string());
        custom_headers.insert(HEADER_AGENT_ID.to_string(), config.agent_id.clone());
        custom_headers.insert(HEADER_PAYLOAD_ID.to_string(), payload_id.clone());
        custom_headers.insert(HEADER_KEY_ID.to_string(), config.key_id.clone());

        let envelope = if config.crypto_scheme == "hpke" {
            let hpke = HpkeEngine::new(&config.hpke_server_pub_bytes, &config.key_id)?;
            let (encapped_b64, nonce_b64, cipher_b64) = hpke.encrypt(&plaintext_json)?;
            custom_headers.insert(HEADER_CRYPTO_SCHEME.to_string(), "hpke".to_string());
            custom_headers.insert(HEADER_ENCAPPED_KEY.to_string(), encapped_b64.clone());
            WireEnvelope::new_hpke(payload_id.clone(), config.key_id.clone(), encapped_b64, nonce_b64, cipher_b64, now)
        } else {
            let aes = AesGcmEngine::new(&config.aes_key_bytes)?;
            let (nonce_b64, cipher_b64) = aes.encrypt(&plaintext_json)?;
            custom_headers.insert(HEADER_CRYPTO_SCHEME.to_string(), "aes-256-gcm".to_string());
            WireEnvelope::new_aesgcm(payload_id.clone(), config.key_id.clone(), nonce_b64, cipher_b64, now)
        };

        let envelope_json = serde_json::to_string(&envelope)?;

        // Persist before network I/O, including the exact state staged in this envelope.
        let headers_json = serde_json::to_string(&custom_headers)?;
        let state_json = serde_json::to_string(&pending)?;
        loop {
            match spooler.enqueue_with_state(&payload_id, &envelope_json, &headers_json, 1, Some(&state_json)) {
                Ok(()) => break,
                Err(e) => {
                    // Apply backpressure while retaining this collected batch in memory.
                    // A full/damaged disk cannot support an unlimited no-loss guarantee.
                    eprintln!("[Spool] Cannot persist telemetry; collection paused until storage recovers: {e}");
                    drain_spool(&spooler, &transport, &mut state_cache, &mut next_upload_at).await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
        drain_spool(&spooler, &transport, &mut state_cache, &mut next_upload_at).await;
        } else {
            println!("[Telemetry] Unchanged baseline; telemetry upload suppressed");
        }

        if once_mode {
            heartbeat_cycle(&config, &local_ip, &transport, &spooler, &cpu_tracker).await;
            println!("[Execution] One-shot cycle complete (--once). Exiting.");
            std::process::exit(0);
        }

    }

    #[allow(unreachable_code)]
    Ok(())
}
