#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use insiedr_core::collectors::activity::ActivityCollector;
use insiedr_core::collectors::browser_history::BrowserHistoryCollector;
use insiedr_core::collectors::clipboard::ClipboardCollector;
use insiedr_core::collectors::data_movement::{
    DataMovementCollector, DataMovementEngine, DataMovementOp, FileEventChannel,
    ObservedFileEvent, RemovableVolumeWatcherManager,
};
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
use insiedr_core::collectors::printer::PrintMonitorCollector;
use insiedr_core::collectors::process_watcher::ProcessWatcherCollector;
use insiedr_core::collectors::sensor_health::SensorHealthCollector;
use insiedr_core::collectors::short_term_edr::ShortTermEdrCollector;
use insiedr_core::collectors::usb_devices::{UsbDeviceCollector, UsbDeviceMonitor};
use insiedr_core::collectors::usn::UsnCollector;
use insiedr_core::collectors::wmi_activity::WmiActivityCollector;
use insiedr_core::collectors::memory_scanner::MemoryScannerCollector;
use insiedr_core::collectors::{should_collect_for_pressure, Collector, CollectorId};
use insiedr_core::core::config::{AgentConfig, SerializationFormat};
use insiedr_core::core::governor::set_cpu_rate_cap;
use insiedr_core::core::state_cache::TelemetryStateCache;
use insiedr_core::protocol::payload::{
    BatchPriority, CollectorResult, QualityFlags, TelemetryBatch, TelemetryPayload,
};
use insiedr_core::protocol::CONTENT_FORMAT_PROTOBUF;
use insiedr_core::spool::sqlite_spool::{SpoolPressure, SqliteSpooler};
use insiedr_core::transport::client::InsiTransportClient;
use insiedr_core::transport::sender::{
    build_frozen_batch_wire_for_config, drain_spool_slice, encrypt_wire_bytes_for_config,
    encrypt_wire_proto_for_config, execute_scheduled_slot, run_unified_sender_loop,
    HostStatusProvider, SenderCommand, SenderRuntimeState,
};
use prost::Message;
use ring::rand::{SecureRandom, SystemRandom};
use std::env;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex};
use uuid::Uuid;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, FILETIME};
use windows::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
    SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW,
    SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const SERVICE_NAME: &str = "InsiEDR";

static SCM_MANAGED: AtomicBool = AtomicBool::new(false);
static SERVICE_READY: AtomicBool = AtomicBool::new(false);
static SCM_STATUS_HANDLE: OnceLock<isize> = OnceLock::new();
static SHUTDOWN_TX: OnceLock<watch::Sender<bool>> = OnceLock::new();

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

fn get_process_memory_mb() -> Option<f32> {
    unsafe {
        let mut pmc = std::mem::zeroed::<PROCESS_MEMORY_COUNTERS>();
        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if K32GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut pmc,
            std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
        .as_bool()
        {
            Some(((pmc.WorkingSetSize as f64) / (1024.0 * 1024.0)) as f32)
        } else {
            None
        }
    }
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

struct CpuTracker {
    last_sample: Instant,
    last_process_cpu_time: Option<u64>,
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

    fn read_process_cpu_time() -> Option<u64> {
        unsafe {
            let mut creation = FILETIME::default();
            let mut exit = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();
            if GetProcessTimes(GetCurrentProcess(), &mut creation, &mut exit, &mut kernel, &mut user)
                .is_ok()
            {
                Some(filetime_to_u64(kernel) + filetime_to_u64(user))
            } else {
                None
            }
        }
    }

    fn get_cpu_percent(&mut self) -> Option<f32> {
        let now = Instant::now();
        let elapsed_secs = now.duration_since(self.last_sample).as_secs_f64();
        let current_cpu_time = Self::read_process_cpu_time()?;
        let prev_cpu_time = self.last_process_cpu_time?;

        if elapsed_secs <= 0.001 {
            self.last_process_cpu_time = Some(current_cpu_time);
            return None;
        }

        let cpu_delta_100ns = current_cpu_time.saturating_sub(prev_cpu_time) as f64;
        let total_possible_100ns = elapsed_secs * 10_000_000.0 * (self.num_cpus as f64);

        self.last_sample = now;
        self.last_process_cpu_time = Some(current_cpu_time);

        if total_possible_100ns > 0.0 {
            let pct = (cpu_delta_100ns / total_possible_100ns) * 100.0;
            Some(((pct as f32) * 10.0).round() / 10.0)
        } else {
            None
        }
    }
}

fn update_scm_status(
    state: SERVICE_STATUS_CURRENT_STATE,
    win32_exit_code: u32,
    wait_hint_ms: u32,
    accept_controls: bool,
) {
    let Some(&raw_h) = SCM_STATUS_HANDLE.get() else {
        return;
    };
    let handle = SERVICE_STATUS_HANDLE(raw_h as *mut std::ffi::c_void);
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if accept_controls {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: win32_exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint_ms,
    };
    unsafe {
        let _ = SetServiceStatus(handle, &status);
    }
}

unsafe extern "system" fn service_control_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut std::ffi::c_void,
    _context: *mut std::ffi::c_void,
) -> u32 {
    match control {
        c if c == SERVICE_CONTROL_STOP || c == SERVICE_CONTROL_SHUTDOWN => {
            update_scm_status(SERVICE_STOP_PENDING, 0, 10_000, false);
            if let Some(tx) = SHUTDOWN_TX.get() {
                let _ = tx.send(true);
            }
            0
        }
        _ => 0,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let svc_w: Vec<u16> = SERVICE_NAME.encode_utf16().chain(Some(0)).collect();
    let handle = match RegisterServiceCtrlHandlerExW(
        PCWSTR(svc_w.as_ptr()),
        Some(service_control_handler),
        None,
    ) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("[SCM] RegisterServiceCtrlHandlerExW failed: {e}");
            return;
        }
    };
    let _ = SCM_STATUS_HANDLE.set(handle.0 as isize);
    SCM_MANAGED.store(true, AtomicOrdering::SeqCst);
    update_scm_status(SERVICE_START_PENDING, 0, 15_000, false);

    let (tx, rx) = watch::channel(false);
    let _ = SHUTDOWN_TX.set(tx);

    let exit_code = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => match rt.block_on(run_sensor_runtime(true, false, rx)) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("[SCM] Service runtime failed: {e}");
                1
            }
        },
        Err(e) => {
            eprintln!("[SCM] Failed creating Tokio runtime: {e}");
            1
        }
    };

    update_scm_status(SERVICE_STOPPED, exit_code, 0, false);
}

fn random_u64() -> u64 {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 8];
    if rng.fill(&mut bytes).is_ok() {
        u64::from_le_bytes(bytes)
    } else {
        17
    }
}

async fn spool_batch_chunks(
    config: &AgentConfig,
    spooler: &SqliteSpooler,
    sender_tx: &mpsc::Sender<SenderCommand>,
    once_mode: bool,
    transport: &InsiTransportClient,
    state_cache: &AsyncMutex<TelemetryStateCache>,
    priority: BatchPriority,
    hostname: &str,
    username: &str,
    items: &[CollectorResult],
    member_window_ids: &[String],
    commit_state_json: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    if items.is_empty() {
        return Ok(());
    }

    let mut chunks: Vec<&[CollectorResult]> = Vec::new();
    let mut start = 0usize;
    let mut approx_bytes = 0usize;
    for (idx, item) in items.iter().enumerate() {
        let est = serde_json::to_vec(item)
            .map(|v| v.len())
            .unwrap_or(512)
            .saturating_add(128);
        let would_overflow_count = (idx - start) >= config.batch_max_events;
        let would_overflow_bytes =
            (idx > start) && (approx_bytes + est > config.batch_max_uncompressed_bytes);
        if would_overflow_count || would_overflow_bytes {
            chunks.push(&items[start..idx]);
            start = idx;
            approx_bytes = 0;
        }
        approx_bytes = approx_bytes.saturating_add(est);
    }
    if start < items.len() {
        chunks.push(&items[start..]);
    }

    let num_chunks = chunks.len();
    for (chunk_idx, chunk) in chunks.into_iter().enumerate() {
        let batch_id = Uuid::new_v4().to_string();
        let chunk_state = if chunk_idx + 1 == num_chunks {
            commit_state_json
        } else {
            None
        };
        let window_refs: &[String] = if chunk_idx == 0 {
            member_window_ids
        } else {
            &[]
        };

        loop {
            let freeze_res = spooler.freeze_batch_atomic_wire(
                &batch_id,
                chunk.len(),
                priority.spool_level(),
                window_refs,
                chunk_state,
                |epoch, seq_start| {
                    let (wire_payload, is_proto, hdr_json, _, _) =
                        build_frozen_batch_wire_for_config(
                            config,
                            &batch_id,
                            epoch,
                            seq_start,
                            priority,
                            hostname,
                            username,
                            chunk,
                            None,
                            None,
                        )?;
                    Ok((wire_payload, is_proto, hdr_json))
                },
            );

            match freeze_res {
                Ok(_) => break,
                Err(e) => {
                    eprintln!("[Spool] Spool full/backpressure while freezing {batch_id}: {e}");
                    let _ = sender_tx.try_send(SenderCommand::WakeRoutine);
                    if once_mode {
                        let mut rt = SenderRuntimeState::new();
                        let _ = drain_spool_slice(
                            config,
                            spooler,
                            transport,
                            state_cache,
                            &mut rt,
                            None,
                        )
                        .await;
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        }
    }
    if priority == BatchPriority::Critical {
        let _ = sender_tx.try_send(SenderCommand::WakeCritical);
    } else {
        let _ = sender_tx.try_send(SenderCommand::WakeRoutine);
    }
    Ok(())
}

fn print_version() {
    println!("insiedr-service {AGENT_VERSION}");
}

#[allow(clippy::type_complexity)]
fn init_spooler_and_window(
    config: &AgentConfig,
) -> Result<
    (
        Arc<SqliteSpooler>,
        String,
        u64,
        u64,
        insiedr_core::core::window::WindowReducerState,
        Vec<insiedr_core::core::window::SealedWindowRecord>,
    ),
    Box<dyn std::error::Error>,
> {
    insiedr_core::control::set_task_ledger_db(&config.spool_db_path);
    let max_spool_bytes = config.spool_max_size_mb.saturating_mul(1024 * 1024);
    let spooler = Arc::new(
        SqliteSpooler::new(&config.spool_db_path, 50_000)?.with_byte_budget(max_spool_bytes),
    );
    let epoch = spooler.ensure_epoch()?;
    let boot_generation = spooler.init_boot_generation(
        insiedr_core::core::window::current_boot_time_unix_secs(),
    )?;
    let phase_offset_secs =
        insiedr_core::core::window::enrollment_phase_offset_secs(&config.agent_id);
    let (open_window, pending_sealed_windows) = {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let prev_open = spooler.load_latest_open_window()?;
        let (expired_sealed, active_win) = insiedr_core::core::window::reconcile_on_startup(
            prev_open,
            &config.agent_id,
            boot_generation,
            now_ms,
            phase_offset_secs,
            "v1.0",
        );
        let mut initial_sealed = Vec::new();
        if let Some(sealed) = expired_sealed {
            let mut snapshot = active_win.clone();
            snapshot.window_id = sealed.window_id.clone();
            snapshot.bounds = sealed.bounds;
            snapshot.partial = sealed.partial;
            snapshot.gap_reasons = sealed.gap_reasons.clone();
            spooler.seal_window_atomic(&sealed, &snapshot, Some(&active_win))?;
            println!(
                "[Window] Reconciled expired window {} on startup (partial={}, gaps={:?})",
                sealed.window_id, sealed.partial, sealed.gap_reasons
            );
            initial_sealed.push(sealed);
        } else {
            spooler.save_open_window_checkpoint(&active_win)?;
        }
        (active_win, initial_sealed)
    };
    Ok((
        spooler,
        epoch,
        boot_generation,
        phase_offset_secs,
        open_window,
        pending_sealed_windows,
    ))
}

fn run_self_check() -> Result<(), Box<dyn std::error::Error>> {
    let config = AgentConfig::load()?;
    let (_spooler, epoch, boot_gen, _, _, _) = init_spooler_and_window(&config)?;
    println!(
        "insiedr-service {AGENT_VERSION} ready (spool={}, epoch={epoch}, boot_gen={boot_gen})",
        config.spool_db_path
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        print_version();
        return Ok(());
    }
    if args.iter().any(|a| a == "--self-check") {
        if let Err(e) = run_self_check() {
            eprintln!("[SelfCheck] Initialization failed: {e}");
            std::process::exit(1);
        }
        return Ok(());
    }

    let once_mode = args.iter().any(|a| a == "--once");
    let console_mode = args.iter().any(|a| a == "--console") || once_mode;

    if console_mode {
        let (tx, rx) = watch::channel(false);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        rt.spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = tx.send(true);
        });
        return rt.block_on(run_sensor_runtime(false, once_mode, rx));
    }

    let mut svc_w: Vec<u16> = SERVICE_NAME.encode_utf16().chain(Some(0)).collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(svc_w.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];

    let dispatch_res = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if let Err(e) = dispatch_res {
        if e.code() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT.to_hresult() {
            eprintln!("[SCM] StartServiceCtrlDispatcherW failed (ERROR_FAILED_SERVICE_CONTROLLER_CONNECT). Start via 'sc start {SERVICE_NAME}' or pass --console / --once.");
            std::process::exit(1);
        }
        return Err(format!("StartServiceCtrlDispatcherW failed: {e}").into());
    }
    Ok(())
}

async fn run_sensor_runtime(
    scm_managed: bool,
    once_mode: bool,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error>> {
    SERVICE_READY.store(false, AtomicOrdering::SeqCst);
    println!("=== InsiEDR Enterprise Agent v{} ({}) ===", AGENT_VERSION, if scm_managed { "SCM Service" } else { "Console" });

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
        let rx = session.subscribe();
        let engine_clone = autonomous_engine.clone();
        tokio::spawn(async move {
            insiedr_core::engine::evaluator::run_ioa_etw_loop(
                rx,
                engine_clone,
                insiedr_core::etw::EtwCollectorHub::global(),
            )
            .await;
        });
    } else {
        println!("[ETW] Running in user-mode snapshot baseline mode");
    }

    // 3. Session 0 IPC Named Pipe Server (create first pipe instance synchronously before reporting SERVICE_RUNNING)
    // Run the blocking ConnectNamedPipe accept loop on a dedicated OS thread rather than
    // `tokio::task::spawn_blocking`, so Tokio runtime drop on `--once`/service stop cannot hang.
    let keystrokes_policy_enabled = config.keystroke_biometrics_enabled;
    let initial_pipe_server = insiedr_core::core::ipc::NamedPipeServer::create(insiedr_core::core::ipc::IPC_PIPE_NAME)
        .map_err(|e| format!("Failed creating Session 0 IPC pipe: {e}"))?;
    let pipe_shutdown_rx = shutdown_rx.clone();
    std::thread::Builder::new()
        .name("insiedr-ipc-accept".to_string())
        .spawn(move || {
        fn verify_broker_session(
            server: &insiedr_core::core::ipc::NamedPipeServer,
            val: &serde_json::Value,
            src_name: &str,
        ) -> Option<(u32, String)> {
            let (client_pid, verified_sid) = match server.get_client_credentials() {
                Ok(creds) => creds,
                Err(e) => {
                    eprintln!("[Security] Failed to verify pipe client credentials ({src_name}): {e}. Dropping packet.");
                    return None;
                }
            };
            if verified_sid == 0 {
                eprintln!("[Security] Rejected {src_name} packet from client PID {client_pid}: Session 0 is non-interactive.");
                return None;
            }
            let claimed_sid = match val.get("session_id").and_then(|s| s.as_u64()) {
                Some(sid) if sid > 0 => sid as u32,
                _ => {
                    eprintln!("[Security] Rejected {src_name} packet from client PID {client_pid}: missing or zero session_id.");
                    return None;
                }
            };
            if claimed_sid != verified_sid {
                eprintln!(
                    "[Security] Session spoof attempt ({src_name})! Claimed {claimed_sid} != verified {verified_sid} (PID {client_pid})."
                );
                return None;
            }
            let verified_user = match insiedr_core::core::session::get_session_username(verified_sid) {
                Some(real_user) if !real_user.trim().is_empty() => real_user,
                _ => {
                    eprintln!(
                        "[Security] Rejected {src_name} packet from SID {verified_sid} (PID {client_pid}): WTS username unresolved."
                    );
                    return None;
                }
            };
            if let Some(claimed_user) = val.get("username").and_then(|u| u.as_str()) {
                if !claimed_user.is_empty() && !claimed_user.eq_ignore_ascii_case(&verified_user) {
                    eprintln!(
                        "[Security] User spoof attempt ({src_name})! Claimed '{claimed_user}' != verified '{verified_user}' (SID {verified_sid})."
                    );
                    return None;
                }
            }
            Some((verified_sid, verified_user))
        }

        let mut next_server = Some(initial_pipe_server);
        loop {
            if *pipe_shutdown_rx.borrow() {
                break;
            }
            let server_res = match next_server.take() {
                Some(srv) => Ok(srv),
                None => insiedr_core::core::ipc::NamedPipeServer::create(insiedr_core::core::ipc::IPC_PIPE_NAME),
            };
            match server_res {
                Ok(server) => {
                    if server.wait_for_client() {
                        std::thread::spawn(move || {
                            while let Ok(msg_bytes) = server.read_message() {
                                if let Ok(msg_str) = std::str::from_utf8(&msg_bytes) {
                                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(msg_str) {
                                        let src = val.get("source").and_then(|s| s.as_str());
                                        match src {
                                            Some("insiedr-status-query") => {
                                                let status_resp = serde_json::json!({
                                                    "ok": true,
                                                    "ready": SERVICE_READY.load(AtomicOrdering::SeqCst),
                                                    "service": SERVICE_NAME,
                                                    "version": AGENT_VERSION,
                                                    "pid": std::process::id(),
                                                    "scm_managed": SCM_MANAGED.load(AtomicOrdering::SeqCst),
                                                });
                                                let _ = server.write_message(status_resp.to_string().as_bytes());
                                            }
                                            Some("insiedr-amsi-provider") => {
                                                println!("[AMSI-IPC] AMSI telemetry received: {}", msg_str.trim());
                                            }
                                            Some("insiedr-broker-clipboard") => {
                                                if let Some((verified_sid, verified_user)) = verify_broker_session(&server, &val, "clipboard") {
                                                    let changes = val.get("clipboard_changes").and_then(|v| v.as_u64()).unwrap_or(0);
                                                    let fg_app = val.get("foreground_app").and_then(|v| v.as_str()).map(|s| s.to_string());
                                                    let now_ms = chrono::Utc::now().timestamp_millis();
                                                    if let Ok(mut store) = insiedr_core::core::session::BrokerSessionStore::global().lock() {
                                                        store.record_clipboard(verified_sid, &verified_user, changes, fg_app, now_ms);
                                                    }
                                                }
                                            }
                                            Some("insiedr-broker-activity") => {
                                                if let Some((verified_sid, verified_user)) = verify_broker_session(&server, &val, "activity") {
                                                    let idle_seconds = val.get("idle_seconds").and_then(|v| v.as_f64()).unwrap_or(0.0);
                                                    let is_user_active = val.get("is_user_active").and_then(|v| v.as_bool()).unwrap_or(false);
                                                    let active_ms = val.get("active_ms_delta").and_then(|v| v.as_u64()).unwrap_or(0);
                                                    let idle_ms = val.get("idle_ms_delta").and_then(|v| v.as_u64()).unwrap_or(0);
                                                    let now_ms = chrono::Utc::now().timestamp_millis();
                                                    let interval_end_ms = val
                                                        .get("interval_end_ms")
                                                        .and_then(|v| v.as_i64())
                                                        .unwrap_or(now_ms);
                                                    let total_ms = active_ms.saturating_add(idle_ms) as i64;
                                                    let interval_start_ms = val
                                                        .get("interval_start_ms")
                                                        .and_then(|v| v.as_i64())
                                                        .unwrap_or_else(|| interval_end_ms.saturating_sub(total_ms));
                                                    if let Ok(mut store) = insiedr_core::core::session::BrokerSessionStore::global().lock() {
                                                        store.record_activity_interval(
                                                            verified_sid,
                                                            &verified_user,
                                                            idle_seconds,
                                                            is_user_active,
                                                            active_ms,
                                                            idle_ms,
                                                            interval_start_ms,
                                                            interval_end_ms,
                                                        );
                                                    }
                                                }
                                            }
                                            Some("insiedr-browser-extension") => {
                                                if let Some((verified_sid, verified_user)) = verify_broker_session(&server, &val, "browser-extension") {
                                                    let corp_domains = AgentConfig::load()
                                                        .map(|c| c.corporate_domains)
                                                        .unwrap_or_default();
                                                    insiedr_core::collectors::browser_history::ingest_browser_extension_event(
                                                        verified_sid,
                                                        &verified_user,
                                                        &val,
                                                        &corp_domains,
                                                    );
                                                }
                                            }
                                            Some("insiedr-broker-keystrokes") => {
                                                if !keystrokes_policy_enabled {
                                                    continue;
                                                }
                                                if let Some((verified_sid, verified_user)) = verify_broker_session(&server, &val, "keystrokes") {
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
                                            _ => {}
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
    })
    .map_err(|e| format!("Failed spawning Session 0 IPC listener thread: {e}"))?;
    println!("[AMSI-IPC] Named Pipe Server active ({})", insiedr_core::core::ipc::IPC_PIPE_NAME);

    let loaded_matrix = insiedr_core::engine::policy_matrix::PolicyMatrix::load_or_default(
        std::path::Path::new(&config.policy_matrix_path),
    );
    let active_policy_version = loaded_matrix.policy_version.clone();
    insiedr_core::engine::policy_matrix::set_active_policy_matrix(loaded_matrix);

    // 4. Initialize SQLite WAL Spooler & Durable Command Ledger
    let (
        spooler,
        epoch,
        boot_generation,
        phase_offset_secs,
        mut open_window,
        mut pending_sealed_windows,
    ) = init_spooler_and_window(&config)?;
    println!(
        "[Spool] SQLite WAL queue & task ledger initialized ({}, epoch={}, boot_gen={}, phase={}s, budget={}MB)",
        config.spool_db_path, epoch, boot_generation, phase_offset_secs, config.spool_max_size_mb
    );

    if let Ok(mut reg) = insiedr_core::core::session::ProcessRegistry::global().lock() {
        reg.set_boot_id(format!("boot-{boot_generation}"));
        reg.seed_from_os();
    }
    let usb_monitor = UsbDeviceMonitor::global();
    usb_monitor.set_policy(config.approved_usb_ids.clone());
    usb_monitor.start_monitoring();
    {
        let now_boot = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let (startup_usb_tr, _) = usb_monitor.drain_transitions();
        for tr in startup_usb_tr {
            open_window.apply_usb_transition(tr, &now_boot);
        }
        RemovableVolumeWatcherManager::global()
            .sync_watchers(&usb_monitor.mounted_usb_volumes(), &open_window.window_id);
    }

    // 5. Initialize Transport Client (+ optional first-boot enrollment)
    let transport = Arc::new(InsiTransportClient::from_config(&config));
    if config.agent_token.is_none() {
        if let Some(ref enroll_tok) = config.enrollment_token {
            match transport
                .register_agent(&config.agent_id, &config.hostname, &epoch, enroll_tok)
                .await
            {
                Ok(Some(new_token)) => {
                    if let Some(cfg_path) = config.active_config_path() {
                        if let Err(e) = AgentConfig::rotate_credentials_on_disk(
                            &cfg_path,
                            Some(&new_token),
                            None,
                            None,
                        ) {
                            eprintln!("[Auth] Failed persisting enrolled token to disk: {e}");
                        }
                    }
                    println!("[Auth] Enrolled endpoint '{}' with per-agent bearer credential", config.agent_id);
                }
                Ok(None) => println!("[Auth] Endpoint '{}' registered without new token", config.agent_id),
                Err(e) => eprintln!("[Auth] Deferred endpoint enrollment (offline/non-fatal): {e}"),
            }
        }
    }

    // 6. Initialize all telemetry collectors + sensor health reporter
    let collectors: Vec<Box<dyn Collector>> = vec![
        Box::new(LogonCollector::new()),
        Box::new(NetworkCollector::new()),
        Box::new(UsbDeviceCollector::new()),
        Box::new(BrowserHistoryCollector::new()),
        Box::new(KeystrokeBiometricsCollector::with_enabled(config.keystroke_biometrics_enabled)),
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
        Box::new(DataMovementCollector::new()),
        Box::new(PrintMonitorCollector::new()),
        Box::new(SensorHealthCollector::new()),
    ];

    let state_cache = Arc::new(AsyncMutex::new(TelemetryStateCache::new(config.snapshot_interval_secs)));
    let (sender_tx, sender_rx) = mpsc::channel::<SenderCommand>(64);
    let mut collection_interval = tokio::time::interval(Duration::from_secs(config.collection_interval_secs.max(1)));
    collection_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let cpu_tracker = Arc::new(tokio::sync::Mutex::new(CpuTracker::new()));

    let mut sender_handle = if !once_mode {
        let sender_cfg = Arc::new(config.clone());
        let sender_spool = spooler.clone();
        let sender_transport = transport.clone();
        let sender_cache = state_cache.clone();
        let status_provider = HostStatusProvider {
            local_ip: local_ip.clone(),
            config_version: active_policy_version.clone(),
        };
        let mut sender_cpu = CpuTracker::new();
        let handle = tokio::spawn(run_unified_sender_loop(
            sender_cfg,
            sender_spool,
            sender_transport,
            sender_cache,
            status_provider,
            phase_offset_secs,
            sender_rx,
            move || (sender_cpu.get_cpu_percent(), get_process_memory_mb()),
        ));
        println!(
            "[Sender] Unified outbound sender active (profile={}, phase_offset={}s, recovery_packing={})",
            config.egress_profile.as_str(),
            phase_offset_secs,
            config.recovery_packing_enabled
        );
        Some(handle)
    } else {
        drop(sender_rx);
        None
    };

    SERVICE_READY.store(true, AtomicOrdering::SeqCst);
    if scm_managed {
        update_scm_status(SERVICE_RUNNING, 0, 0, true);
    }

    // Stagger startup telemetry uploads across 0..5s flush jitter window
    if !once_mode && !cfg!(test) {
        let jitter_ms = if config.batch_flush_jitter_ms > 0 {
            random_u64() % config.batch_flush_jitter_ms
        } else {
            0
        };
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        std::hash::Hash::hash(&config.agent_id, &mut hasher);
        std::hash::Hash::hash(&std::time::SystemTime::now(), &mut hasher);
        let startup_secs = (std::hash::Hasher::finish(&hasher) % 45) as u64;
        if startup_secs > 0 || jitter_ms > 0 {
            println!("[Jitter] Staggering initial collection start by {}s+{}ms to distribute fleet traffic", startup_secs, jitter_ms);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(startup_secs) + Duration::from_millis(jitter_ms)) => {}
                _ = shutdown_rx.changed() => {}
            }
        }
    }

    // Tiered scheduling timestamps (initialized in past so first cycle collects complete baseline)
    let mut last_inventory_run = Instant::now() - Duration::from_secs(3600);
    let mut last_memory_run = Instant::now() - Duration::from_secs(3600);
    let mut last_checkpoint_run = Instant::now();
    let mut last_tick_instant = Instant::now();

    // ─── Main Collection Loop ────────────────────────────────────────────────
    // DESIGN PRINCIPLE: This loop ONLY observes and stages telemetry.
    // It NEVER takes autonomous action against the host system.
    // Response actions (isolate/kill/lock/rollback) happen ONLY in the heartbeat task
    // when the server explicitly commands them via heartbeat task downlink.
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = collection_interval.tick() => {}
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        }
        if config.batch_flush_jitter_ms > 0 && !once_mode {
            let jitter_ms = random_u64() % config.batch_flush_jitter_ms;
            if jitter_ms > 0 {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(jitter_ms)) => {}
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        }
        let payload_id = Uuid::new_v4().to_string();
        let now_dt = chrono::Utc::now();
        let now = now_dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let now_ms = now_dt.timestamp_millis();
        let mut pending = state_cache.lock().await.begin_batch(Instant::now());

        let now_instant = Instant::now();
        let elapsed_ms = now_instant.saturating_duration_since(last_tick_instant).as_millis() as u64;
        last_tick_instant = now_instant;

        let mut sealed_window_ids: Vec<String> = Vec::new();
        if now_ms >= open_window.bounds.end_unix_ms {
            if now_ms.saturating_sub(open_window.bounds.end_unix_ms) > 5_000 {
                open_window.add_gap_reason("missed_window_boundary_or_sleep");
            }
            if open_window.covered_ms < (insiedr_core::core::window::WINDOW_DURATION_MS as u64).saturating_sub(15_000) {
                open_window.add_gap_reason("incomplete_window_coverage");
            }
            let seal_ts = open_window.bounds.end_unix_ms.min(now_ms);
            let sealed = open_window.into_sealed_record(seal_ts);
            let next_bounds =
                insiedr_core::core::window::WindowBounds::for_timestamp_ms(now_ms, phase_offset_secs);
            let mut next_open = open_window.start_successor(next_bounds, boot_generation);
            if next_bounds.start_unix_ms > open_window.bounds.end_unix_ms {
                next_open.add_gap_reason("skipped_window_interval_after_sleep");
            }
            spooler.seal_window_atomic(&sealed, &open_window, Some(&next_open))?;
            pending_sealed_windows.push(sealed);
            open_window = next_open;
            RemovableVolumeWatcherManager::global().set_window_id(&open_window.window_id);
            last_checkpoint_run = now_instant;
        }

        open_window.covered_ms = open_window
            .covered_ms
            .saturating_add(elapsed_ms)
            .min(insiedr_core::core::window::WINDOW_DURATION_MS as u64);

        // Drain real-time ETW Kernel-File events & reconcile USB PnP state into the open 180s window
        for fio in insiedr_core::etw::EtwCollectorHub::global().drain_file_events() {
            let ts_ms = fio.timestamp.timestamp_millis();
            let ts_iso = fio.timestamp.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let is_usb = usb_monitor.resolve_path_to_usb(&fio.file_path, Some(&ts_iso)).is_some();
            let op_mapped = match (is_usb, fio.op) {
                (true, insiedr_core::etw::types::EtwFileOp::Create) => DataMovementOp::DestinationCreate,
                (true, insiedr_core::etw::types::EtwFileOp::Write) => DataMovementOp::DestinationWrite,
                (true, insiedr_core::etw::types::EtwFileOp::Rename) => DataMovementOp::DestinationRename,
                (true, insiedr_core::etw::types::EtwFileOp::Delete) => DataMovementOp::DestinationDelete,
                (true, insiedr_core::etw::types::EtwFileOp::Close) => DataMovementOp::DestinationClose,
                (false, insiedr_core::etw::types::EtwFileOp::Read)
                | (false, insiedr_core::etw::types::EtwFileOp::Create) => DataMovementOp::SourceRead,
                _ => continue,
            };
            DataMovementEngine::global().ingest(
                ObservedFileEvent {
                    event_id: Uuid::new_v4().to_string(),
                    timestamp_ms: ts_ms,
                    source_channel: FileEventChannel::EtwKernelFile,
                    op: op_mapped,
                    path: fio.file_path,
                    new_path: None,
                    file_key: (fio.file_key != 0).then_some(fio.file_key),
                    pid: Some(fio.pid),
                    process_name_hint: None,
                    bytes_delta: fio.io_size,
                    total_bytes: None,
                    sha256: None,
                    sensitivity_tag: None,
                    transfer_id: None,
                    error_reason: None,
                },
                &open_window.window_id,
            );
        }

        let _ = usb_monitor.reconcile_from_os();
        let (live_usb_tr, mut live_usb_events) = usb_monitor.drain_transitions();
        if !live_usb_tr.is_empty() {
            for tr in live_usb_tr {
                open_window.apply_usb_transition(tr, &now);
            }
            RemovableVolumeWatcherManager::global()
                .sync_watchers(&usb_monitor.mounted_usb_volumes(), &open_window.window_id);
        }

        let mut pending_win_results = Vec::new();
        for sealed in pending_sealed_windows.drain(..) {
            if !config.recovery_packing_enabled || once_mode {
                sealed_window_ids.push(sealed.window_id.clone());
                pending_win_results.push(sealed.into_collector_result(&config.hostname));
            }
        }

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

        let spool_pressure = spooler.pressure(
            config.spool_high_watermark_percent,
            config.spool_critical_watermark_percent,
        );
        if spool_pressure == SpoolPressure::Critical {
            eprintln!("[Spool] Critical watermark reached ({} bytes used); skipping routine non-critical deltas", spooler.bytes_used());
        }

        // Step A: Collect Telemetry — pure passive observation, zero host interference
        let mut telemetry = TelemetryPayload::with_username(
            config.agent_id.clone(),
            config.hostname.clone(),
            active_username.clone(),
            payload_id.clone(),
            now.clone(),
        );
        for win_res in pending_win_results {
            let guard = state_cache.lock().await;
            if guard.stage_result(&mut pending, &win_res, true)? {
                telemetry.add_collector(win_res);
            }
        }

        for c in &collectors {
            let has_live_usb = c.id() == CollectorId::Devices && !live_usb_events.is_empty();
            if !has_live_usb
                && !should_collect_for_pressure(
                    c.id(),
                    run_inventory,
                    run_memory,
                    spool_pressure,
                    c.is_security_event_collector(),
                )
            {
                continue;
            }

            let mut res = if c.id() == CollectorId::Devices {
                UsbDeviceCollector::new().collect_from_events(std::mem::take(&mut live_usb_events))
            } else {
                c.collect_with_spool(Some(spooler.as_ref()), &open_window.window_id)
            };
            if res.hostname.is_empty() { res.hostname = config.hostname.clone(); }
            open_window.ingest_collector_result(c.id(), &res);
            println!("[Collector] {} → {}", res.name, res.status);
            let bypass = has_live_usb
                || !config.telemetry_optimization_enabled
                || c.is_security_event_collector()
                || c.has_security_events(&res)
                || c.has_active_threat(&res);
            let guard = state_cache.lock().await;
            if guard.stage_result(&mut pending, &res, bypass)? {
                telemetry.add_collector(res);
            }
        }

        // Boundary 2a: Persist open window checkpoint at the configured checkpoint interval (default 5s)
        if now_instant.duration_since(last_checkpoint_run)
            >= Duration::from_secs(config.checkpoint_interval_secs)
        {
            if let Err(e) = spooler.save_open_window_checkpoint(&open_window) {
                eprintln!("[Window] Checkpoint write warning: {e}");
            }
            last_checkpoint_run = now_instant;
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
            alert_res.status = "critical".to_string();
            open_window.ingest_collector_result(CollectorId::IoaAlerts, &alert_res);
            println!("[AutonomousEngine] Flushed {} IOA security alert(s) into telemetry batch", alerts_count);
            // Bypass optimization so IOA alerts are guaranteed never to be dropped by deduplication
            let guard = state_cache.lock().await;
            if guard.stage_result(&mut pending, &alert_res, true)? {
                telemetry.add_collector(alert_res);
            }
        }

        if !telemetry.collectors.is_empty() {
            let state_json = serde_json::to_string(&pending)?;
            if config.use_batch_ingest {
                let (critical_items, normal_items) = insiedr_core::protocol::payload::split_priority_collectors(telemetry.collectors);
                let crit_state = if normal_items.is_empty() {
                    Some(state_json.as_str())
                } else {
                    None
                };
                if !critical_items.is_empty() {
                    let crit_windows = if normal_items.is_empty() {
                        &sealed_window_ids[..]
                    } else {
                        &[]
                    };
                    spool_batch_chunks(
                        &config,
                        &spooler,
                        &sender_tx,
                        once_mode,
                        &transport,
                        &state_cache,
                        BatchPriority::Critical,
                        &config.hostname,
                        &active_username,
                        &critical_items,
                        crit_windows,
                        crit_state,
                    )
                    .await?;
                }
                if !normal_items.is_empty() {
                    spool_batch_chunks(
                        &config,
                        &spooler,
                        &sender_tx,
                        once_mode,
                        &transport,
                        &state_cache,
                        BatchPriority::Normal,
                        &config.hostname,
                        &active_username,
                        &normal_items,
                        &sealed_window_ids,
                        Some(state_json.as_str()),
                    )
                    .await?;
                }
            } else {
                if config.serialization_format == SerializationFormat::Protobuf {
                    let batch = TelemetryBatch::from_collectors(
                        payload_id.clone(),
                        config.agent_id.clone(),
                        epoch.clone(),
                        config.hostname.clone(),
                        active_username.clone(),
                        BatchPriority::Normal,
                        1,
                        &telemetry.collectors,
                    );
                    let raw_proto = batch.to_protobuf_bytes();
                    let (env_proto, custom_headers) = encrypt_wire_proto_for_config(
                        &config,
                        &payload_id,
                        &raw_proto,
                        now,
                        "",
                        CONTENT_FORMAT_PROTOBUF,
                    )?;
                    let env_bytes = env_proto.encode_to_vec();
                    let headers_json = serde_json::to_string(&custom_headers)?;
                    loop {
                        match spooler.enqueue_wire_with_state(&payload_id, &env_bytes, &headers_json, 1, Some(&state_json)) {
                            Ok(()) => break,
                            Err(e) => {
                                eprintln!("[Spool] Cannot persist telemetry; collection paused until storage recovers: {e}");
                                let _ = sender_tx.try_send(SenderCommand::WakeRoutine);
                                tokio::select! {
                                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                                    _ = shutdown_rx.changed() => {
                                        if *shutdown_rx.borrow() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    let plaintext_json = telemetry.to_canonical_json_bytes()?;
                    let (envelope, custom_headers) =
                        encrypt_wire_bytes_for_config(&config, &payload_id, &plaintext_json, now)?;
                    let envelope_json = serde_json::to_string(&envelope)?;
                    let headers_json = serde_json::to_string(&custom_headers)?;
                    loop {
                        match spooler.enqueue_with_state(&payload_id, &envelope_json, &headers_json, 1, Some(&state_json)) {
                            Ok(()) => break,
                            Err(e) => {
                                eprintln!("[Spool] Cannot persist telemetry; collection paused until storage recovers: {e}");
                                let _ = sender_tx.try_send(SenderCommand::WakeRoutine);
                                tokio::select! {
                                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                                    _ = shutdown_rx.changed() => {
                                        if *shutdown_rx.borrow() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                let _ = sender_tx.try_send(SenderCommand::WakeRoutine);
            }
            if once_mode {
                let mut rt = SenderRuntimeState::new();
                let mut once_cpu = cpu_tracker.lock().await;
                let sp = HostStatusProvider {
                    local_ip: local_ip.clone(),
                    config_version: active_policy_version.clone(),
                };
                execute_scheduled_slot(
                    &config,
                    &spooler,
                    &transport,
                    &state_cache,
                    &mut rt,
                    &sp,
                    || (once_cpu.get_cpu_percent(), get_process_memory_mb()),
                )
                .await;
            }
        } else {
            println!("[Telemetry] Unchanged baseline; telemetry upload suppressed");
        }

        if once_mode || *shutdown_rx.borrow() {
            break;
        }
    }

    SERVICE_READY.store(false, AtomicOrdering::SeqCst);
    if let Err(e) = spooler.save_open_window_checkpoint(&open_window) {
        eprintln!("[Window] Final shutdown checkpoint warning: {e}");
    }
    let _ = sender_tx.send(SenderCommand::Shutdown).await;
    if let Some(handle) = sender_handle.take() {
        let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
    }
    if once_mode {
        println!("[Execution] One-shot cycle complete (--once). Exiting.");
    } else {
        println!("[SCM] Service shutdown complete.");
    }

    Ok(())
}
