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
use insiedr_core::collectors::keystroke_biometrics::{
    runtime_keystroke_policy_flag, set_runtime_keystroke_policy_enabled,
    KeystrokeBiometricsCollector,
};
use insiedr_core::collectors::logon::LogonCollector;
use insiedr_core::collectors::lsass::LsassCollector;
use insiedr_core::collectors::named_pipe::NamedPipeCollector;
use insiedr_core::collectors::network::NetworkCollector;
use insiedr_core::collectors::persistence::PersistenceCollector;
use insiedr_core::collectors::printer::PrintMonitorCollector;
use insiedr_core::collectors::process_watcher::{
    runtime_redact_command_lines_flag, set_runtime_redact_command_lines, ProcessWatcherCollector,
};
use insiedr_core::collectors::sensor_health::SensorHealthCollector;
use insiedr_core::collectors::short_term_edr::ShortTermEdrCollector;
use insiedr_core::collectors::usb_devices::{UsbDeviceCollector, UsbDeviceMonitor};
use insiedr_core::collectors::usn::UsnCollector;
use insiedr_core::collectors::wmi_activity::WmiActivityCollector;
use insiedr_core::collectors::memory_scanner::{MemoryScannerCollector, MemoryThreat};
use insiedr_core::collectors::{CollectionTier, Collector, CollectorId};
use insiedr_core::core::config::{AgentConfig, EgressProfile};
use insiedr_core::core::window::{WindowBounds, WindowReducerState, WINDOW_DURATION_MS};
use insiedr_core::core::governor::set_cpu_rate_cap;
use insiedr_core::core::state_cache::TelemetryStateCache;
use insiedr_core::protocol::payload::{BatchPriority, CollectorResult, QualityFlags};
use insiedr_core::spool::sqlite_spool::SqliteSpooler;
use insiedr_core::transport::client::InsiTransportClient;
use insiedr_core::transport::sender::{
    execute_scheduled_slot, freeze_live_collector_batch, run_unified_sender_loop,
    HostStatusProvider, SenderCommand, SenderRuntimeState,
};
use std::env;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex};
use uuid::Uuid;

static MIDWINDOW_MEMORY_SCAN: AtomicBool = AtomicBool::new(false);
static MIDWINDOW_PERSISTENCE_SCAN: AtomicBool = AtomicBool::new(false);
static LAST_MIDWINDOW_SCAN_MS: AtomicI64 = AtomicI64::new(0);
const MIDWINDOW_SCAN_COOLDOWN_MS: i64 = 15_000;

fn request_midwindow_scans() {
    MIDWINDOW_MEMORY_SCAN.store(true, AtomicOrdering::Release);
    MIDWINDOW_PERSISTENCE_SCAN.store(true, AtomicOrdering::Release);
}

fn is_high_risk_image_or_cmd(name: &str, cmd: &str) -> bool {
    let img_l = name.to_ascii_lowercase();
    let cmd_l = cmd.to_ascii_lowercase();
    const TRIGGERS: &[&str] = &[
        "powershell",
        "pwsh",
        "cmd.exe",
        "mshta",
        "rundll32",
        "regsvr32",
        "wscript",
        "cscript",
        "certutil",
        "schtasks",
        "sc.exe",
        "reg.exe",
        "wmic",
        "bitsadmin",
    ];
    TRIGGERS
        .iter()
        .any(|t| img_l.contains(t) || cmd_l.contains(t))
}

fn security_alerts_to_collector_result(
    alerts: &[insiedr_core::engine::evaluator::SecurityAlert],
    now: &str,
) -> CollectorResult {
    let alerts_count = alerts.len();
    let alerts_json = serde_json::to_value(alerts).unwrap_or_else(|_| serde_json::json!([]));
    let mut res = CollectorResult::success(
        "ioa-alerts",
        now,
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
    res.status = "critical".to_string();
    res
}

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
        WindowReducerState,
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
    let open_window = {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let prev_open = spooler.load_latest_open_window()?;
        let (expired_sealed, active_win) = insiedr_core::core::window::reconcile_on_startup(
            prev_open.clone(),
            &config.agent_id,
            boot_generation,
            now_ms,
            phase_offset_secs,
            "v1.0",
        );
        if let (Some(sealed), Some(mut snapshot)) = (expired_sealed, prev_open) {
            snapshot.partial = sealed.partial;
            snapshot.gap_reasons = sealed.gap_reasons.clone();
            snapshot.usb_ending_known = sealed
                .summary_payload
                .get("usb")
                .and_then(|u| u.get("ending_state_known"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            spooler.seal_window_atomic(&sealed, &snapshot, Some(&active_win))?;
            println!(
                "[Window] Reconciled expired window {} on startup (partial={}, gaps={:?})",
                sealed.window_id, sealed.partial, sealed.gap_reasons
            );
        } else {
            spooler.save_open_window_checkpoint(&active_win)?;
        }
        active_win
    };
    Ok((
        spooler,
        epoch,
        boot_generation,
        phase_offset_secs,
        open_window,
    ))
}

fn run_self_check() -> Result<(), Box<dyn std::error::Error>> {
    let config = AgentConfig::load()?;
    let (_spooler, epoch, boot_gen, _, _) = init_spooler_and_window(&config)?;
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

/// Serializes admission and rollover. A collector holds no window lock while probing Windows.
struct ServiceWindow {
    open: WindowReducerState,
    accounted_until_ms: i64,
    phase_offset_secs: u64,
    spooler: Arc<SqliteSpooler>,
    sender: mpsc::Sender<SenderCommand>,
    dirty_seq: u64,
    last_checkpoint_seq: u64,
}

impl ServiceWindow {
    fn update_coverage(&mut self, now: i64) {
        let end = self.open.bounds.end_unix_ms;
        let covered_until = now.min(end);
        let elapsed = covered_until.saturating_sub(self.accounted_until_ms).max(0) as u64;
        self.open.covered_ms = self
            .open
            .covered_ms
            .saturating_add(elapsed)
            .min(WINDOW_DURATION_MS as u64);
        self.accounted_until_ms = self.accounted_until_ms.max(covered_until);
    }

    fn mark_dirty(&mut self) {
        self.dirty_seq = self.dirty_seq.saturating_add(1);
    }

    /// The locked handoff of a completed sample determines its observation window.
    fn active_mut(&mut self) -> rusqlite::Result<&mut WindowReducerState> {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let end = self.open.bounds.end_unix_ms;
        if now_ms.saturating_sub(end) <= 5_000 {
            self.update_coverage(now_ms);
        }
        if now_ms >= end {
            self.seal_open_window(now_ms)?;
        }
        Ok(&mut self.open)
    }

    fn seal_open_window(&mut self, now: i64) -> rusqlite::Result<()> {
        let end = self.open.bounds.end_unix_ms;
        let missed_boundary = now - end > 5_000;
        if missed_boundary {
            self.open.add_gap_reason("missed_window_boundary_or_sleep");
            self.open.usb_ending_known = false;
        }
        if self.open.covered_ms < (WINDOW_DURATION_MS as u64).saturating_sub(1_000) {
            self.open.add_gap_reason("incomplete_window_coverage");
        }
        let bounds = WindowBounds::for_timestamp_ms(now, self.phase_offset_secs);
        let mut next = self.open.start_successor(bounds, self.open.boot_generation);
        if bounds.start_unix_ms > end {
            next.add_gap_reason("skipped_window_interval_after_sleep");
        }
        let sealed = self.open.into_sealed_record(end);
        self.spooler.seal_window_atomic(&sealed, &self.open, Some(&next))?;
        self.accounted_until_ms = if missed_boundary { now } else { end };
        self.open = next;
        self.dirty_seq = self.dirty_seq.saturating_add(1);
        self.last_checkpoint_seq = self.dirty_seq;
        RemovableVolumeWatcherManager::global().set_window_id(&self.open.window_id);
        // A full channel already has a pending slot. SQLite owns every sealed record.
        let _ = self.sender.try_send(SenderCommand::FlushOnce);
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_cycle(
    cfg: &AgentConfig,
    collectors: &[Box<dyn Collector>],
    window: &Mutex<ServiceWindow>,
    spooler: &SqliteSpooler,
    state_cache: &AsyncMutex<TelemetryStateCache>,
    sender_tx: &mpsc::Sender<SenderCommand>,
    autonomous_engine: &insiedr_core::engine::evaluator::AutonomousEngine,
) -> rusqlite::Result<()> {
    let usb_monitor = UsbDeviceMonitor::global();
    let window_id = window.lock().unwrap().active_mut()?.window_id.clone();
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
            &window_id,
        );
    }

    let _ = usb_monitor.reconcile_from_os();
    let (transitions, mut usb_events) = usb_monitor.drain_transitions();
    if !transitions.is_empty() {
        let id = {
            let mut guard = window.lock().unwrap();
            let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            {
                let active = guard.active_mut()?;
                for transition in transitions {
                    active.apply_usb_transition(transition, &now);
                }
            }
            guard.mark_dirty();
            guard.open.window_id.clone()
        };
        RemovableVolumeWatcherManager::global().sync_watchers(&usb_monitor.mounted_usb_volumes(), &id);
    }

    let now_ms = chrono::Utc::now().timestamp_millis();
    let cooldown_ready =
        now_ms.saturating_sub(LAST_MIDWINDOW_SCAN_MS.load(AtomicOrdering::Relaxed)) >= MIDWINDOW_SCAN_COOLDOWN_MS;
    let trigger_mem_mid = cooldown_ready && MIDWINDOW_MEMORY_SCAN.swap(false, AtomicOrdering::AcqRel);
    let trigger_pers_mid = cooldown_ready && MIDWINDOW_PERSISTENCE_SCAN.swap(false, AtomicOrdering::AcqRel);
    if trigger_mem_mid || trigger_pers_mid {
        LAST_MIDWINDOW_SCAN_MS.store(now_ms, AtomicOrdering::Release);
    }

    // Snapshot due status under one short lock before parallel collection
    let (active_window_id, due_flags) = {
        let mut guard = window.lock().unwrap();
        let active = guard.active_mut()?;
        let flags: Vec<(usize, CollectorId, bool)> = collectors
            .iter()
            .enumerate()
            .map(|(idx, c)| {
                let id = c.id();
                let due = match id {
                    CollectorId::Http => !active.latched_peaks.contains_key("http.profiles_scanned"),
                    CollectorId::Devices => !active.latched_peaks.contains_key("devices.usbstor_registry_count"),
                    CollectorId::MemoryScanner => {
                        trigger_mem_mid
                            || !active.window_collectors_seen.iter().any(|name| name == id.as_str())
                    }
                    CollectorId::PersistenceMonitor => {
                        trigger_pers_mid
                            || !active.window_collectors_seen.iter().any(|name| name == id.as_str())
                    }
                    _ => {
                        id.tier() == CollectionTier::Routine
                            || !active.window_collectors_seen.iter().any(|name| name == id.as_str())
                    }
                };
                (idx, id, due)
            })
            .collect();
        (active.window_id.clone(), flags)
    };

    let mut special_results: Vec<(usize, CollectorId, CollectorResult)> = Vec::new();
    let mut regular_tasks: Vec<(usize, CollectorId)> = Vec::new();
    let mut sensor_health_slot: Option<(usize, CollectorId)> = None;

    for (idx, id, due) in due_flags {
        if id == CollectorId::SensorHealth && due {
            sensor_health_slot = Some((idx, id));
        } else if id == CollectorId::Http && !due {
            if let Some(events) = BrowserHistoryCollector::collect_pending_extension_events() {
                special_results.push((idx, id, events));
            }
        } else if id == CollectorId::Devices {
            let live_usb = !usb_events.is_empty();
            if due || live_usb {
                special_results.push((
                    idx,
                    id,
                    UsbDeviceCollector::new().collect_observations(std::mem::take(&mut usb_events), due),
                ));
            }
        } else if due {
            regular_tasks.push((idx, id));
        }
    }

    // Run independent due collectors concurrently across up to 4 scoped worker threads
    let collected_regular: Mutex<Vec<(usize, CollectorId, CollectorResult)>> =
        Mutex::new(Vec::with_capacity(regular_tasks.len()));
    let next_task = AtomicUsize::new(0);
    let worker_count = regular_tasks.len().min(4).max(1);
    if !regular_tasks.is_empty() {
        std::thread::scope(|s| {
            for _ in 0..worker_count {
                s.spawn(|| {
                    while let Some(&(idx, id)) = {
                        let i = next_task.fetch_add(1, AtomicOrdering::Relaxed);
                        regular_tasks.get(i)
                    } {
                        let res = collectors[idx].collect_with_spool(Some(spooler), &active_window_id);
                        collected_regular.lock().unwrap().push((idx, id, res));
                    }
                });
            }
        });
    }

    let mut all_collected = collected_regular.into_inner().unwrap();
    all_collected.extend(special_results);
    // Run SensorHealth after other collectors so ETW/drop stats reflect the cycle accurately.
    if let Some((idx, id)) = sensor_health_slot {
        let res = collectors[idx].collect_with_spool(Some(spooler), &active_window_id);
        all_collected.push((idx, id, res));
    }
    all_collected.sort_by_key(|(idx, _, _)| *idx);

    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let mut high_risk_proc_seen = false;
    let mut critical_events: Vec<CollectorResult> = Vec::new();
    let mut routine_candidates: Vec<CollectorResult> = Vec::new();

    for (_, id, mut result) in all_collected {
        result.hostname = cfg.hostname.clone();
        if id == CollectorId::ProcessWatcher {
            let etw_proc_active = insiedr_core::etw::EtwCollectorHub::global().is_kernel_process_active();
            static SEEN_FALLBACK_PIDS: std::sync::OnceLock<Mutex<std::collections::HashSet<(u32, String)>>> =
                std::sync::OnceLock::new();
            let seen_cache = SEEN_FALLBACK_PIDS.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
            if let Some(procs) = result.metrics.get("processes").and_then(|v| v.as_array()) {
                for p in procs {
                    let src = p.get("source").and_then(|v| v.as_str()).unwrap_or("");
                    let name = p.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let cmd = p
                        .get("cmd")
                        .or_else(|| p.get("command_line"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if src == "etw-kernel-realtime" {
                        if is_high_risk_image_or_cmd(name, cmd) {
                            high_risk_proc_seen = true;
                            break;
                        }
                    } else if src == "snapshot-fallback" && !etw_proc_active {
                        let pid = p.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                        let ppid = p.get("ppid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                        let is_new = if let Ok(mut guard) = seen_cache.lock() {
                            if guard.len() > 4096 {
                                guard.clear();
                            }
                            guard.insert((pid, name.to_string()))
                        } else {
                            false
                        };
                        if is_new {
                            if is_high_risk_image_or_cmd(name, cmd) {
                                high_risk_proc_seen = true;
                            }
                            if !cmd.is_empty() {
                                let ps = insiedr_core::etw::types::EtwProcessStart {
                                    pid,
                                    parent_pid: ppid,
                                    image_name: name.to_string(),
                                    command_line: cmd.to_string(),
                                    user_sid: None,
                                    timestamp: chrono::Utc::now(),
                                };
                                let _ = autonomous_engine.evaluate_process_start(&ps);
                            }
                        }
                    }
                }
            }
        } else if id == CollectorId::DecoyMonitor && result.status == "critical" {
            let affected = result
                .metrics
                .get("affected_object")
                .and_then(|v| v.as_str())
                .unwrap_or("decoy");
            let _ = autonomous_engine.evaluate_decoy_tampering(affected, None);
            request_midwindow_scans();
        } else if id == CollectorId::MemoryScanner && result.status == "critical" {
            static SEEN_MEM_ALERTS: std::sync::OnceLock<Mutex<std::collections::HashSet<(u32, String)>>> =
                std::sync::OnceLock::new();
            let seen_mem = SEEN_MEM_ALERTS.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
            if let Some(threats) = result.metrics.get("sample_threats").and_then(|v| v.as_array()) {
                for tv in threats.iter().take(5) {
                    if let Ok(threat) = serde_json::from_value::<MemoryThreat>(tv.clone()) {
                        let ttype_low = threat.threat_type.to_ascii_lowercase();
                        let pname_low = threat.process_name.to_ascii_lowercase();
                        let is_jit_host = [
                            "powershell", "dotnet", "w3wp", "node", "electron", "teams", "slack", "chrome", "msedge",
                        ]
                        .iter()
                        .any(|&j| pname_low.contains(j));
                        let high_conf = ttype_low.contains("reflective pe")
                            || ttype_low.contains("hollowing")
                            || !is_jit_host;
                        if high_conf {
                            let is_new = if let Ok(mut guard) = seen_mem.lock() {
                                if guard.len() > 2048 {
                                    guard.clear();
                                }
                                guard.insert((threat.pid, threat.base_address.clone()))
                            } else {
                                true
                            };
                            if is_new {
                                let _ = autonomous_engine.evaluate_memory_threat(&threat);
                            }
                        }
                    }
                }
            }
        }

        if result.status == "critical" {
            critical_events.push(result.clone());
        } else {
            routine_candidates.push(result.clone());
        }

        // Put back temporarily by mutating tuple isn't needed; re-ingest cleanly below.
        window
            .lock()
            .unwrap()
            .active_mut()?
            .ingest_collector_result(id, &result);
    }
    if high_risk_proc_seen {
        request_midwindow_scans();
    }

    let ioa_alerts = autonomous_engine.drain_alerts();
    if !ioa_alerts.is_empty() {
        request_midwindow_scans();
        let mut alert_res = security_alerts_to_collector_result(&ioa_alerts, &now);
        alert_res.hostname = cfg.hostname.clone();
        window
            .lock()
            .unwrap()
            .active_mut()?
            .ingest_collector_result(CollectorId::IoaAlerts, &alert_res);
        critical_events.push(alert_res);
    }

    window.lock().unwrap().mark_dirty();

    // Under Default egress profile, freeze immediate critical alerts (priority >= 2)
    // and state-cached routine streams for responsive server ingestion & dashboards,
    // while keeping EgressProfile::Strict strictly within its 1-request-per-slot envelope.
    if cfg.egress_profile != EgressProfile::Strict {
        let username = insiedr_core::core::session::get_active_console_username()
            .unwrap_or_else(|| cfg.username.clone());
        if !critical_events.is_empty() {
            match freeze_live_collector_batch(
                cfg,
                spooler,
                &username,
                BatchPriority::Critical,
                2,
                None,
                &critical_events,
            ) {
                Ok(_) => {
                    let _ = sender_tx.try_send(SenderCommand::WakeCritical);
                }
                Err(e) => eprintln!("[Spool] Critical live batch freeze failed: {e}"),
            }
        }
        if !routine_candidates.is_empty() {
            let (pending_json, to_send) = {
                let mut cache = state_cache.blocking_lock();
                let mut pending = cache.begin_batch(Instant::now());
                let mut kept = Vec::new();
                for ev in routine_candidates {
                    if cache.stage_result(&mut pending, &ev, false).unwrap_or(true) {
                        kept.push(ev);
                    }
                }
                let p_json = serde_json::to_string(&pending).ok();
                (p_json, kept)
            };
            if !to_send.is_empty() {
                match freeze_live_collector_batch(
                    cfg,
                    spooler,
                    &username,
                    BatchPriority::Normal,
                    1,
                    pending_json.as_deref(),
                    &to_send,
                ) {
                    Ok(_) => {
                        let _ = sender_tx.try_send(SenderCommand::WakeRoutine);
                    }
                    Err(e) => eprintln!("[Spool] Routine live batch freeze failed: {e}"),
                }
            }
        }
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
    let (enabled_privs, failed_privs) = insiedr_core::core::privileges::enable_core_edr_privileges();
    if failed_privs.is_empty() {
        println!("[Privileges] Enabled all core privileges: {:?}", enabled_privs);
    } else {
        println!(
            "[Privileges] Enabled {:?}; unavailable {:?} (user-mode/limited token drops unsupported privileges cleanly)",
            enabled_privs, failed_privs
        );
    }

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
    insiedr_core::engine::evaluator::register_active_engine(&autonomous_engine);
    set_runtime_keystroke_policy_enabled(config.keystroke_biometrics_enabled);
    set_runtime_redact_command_lines(config.redact_command_lines);
    let (crit_alert_tx, mut crit_alert_rx) =
        mpsc::unbounded_channel::<insiedr_core::engine::evaluator::SecurityAlert>();
    let _etw_session = insiedr_core::etw::initialize_etw();
    if let Some(ref session) = _etw_session {
        println!("[ETW] Real-time Kernel ETW Session active with Autonomous IOA Engine");
        let rx = session.subscribe();
        let engine_clone = autonomous_engine.clone();
        let alert_tx_etw = crit_alert_tx.clone();
        tokio::spawn(async move {
            insiedr_core::engine::evaluator::run_ioa_etw_loop_with_notifier(
                rx,
                engine_clone,
                insiedr_core::etw::EtwCollectorHub::global(),
                Some(alert_tx_etw),
            )
            .await;
        });
    } else {
        println!("[ETW] Running in user-mode snapshot baseline mode");
    }

    // 3. Session 0 IPC Named Pipe Server (create first pipe instance synchronously before reporting SERVICE_RUNNING)
    // Run the blocking ConnectNamedPipe accept loop on a dedicated OS thread rather than
    // `tokio::task::spawn_blocking`, so Tokio runtime drop on `--once`/service stop cannot hang.
    let keystroke_flag_ipc = Arc::clone(runtime_keystroke_policy_flag());
    let corp_domains_ipc = Arc::new(config.corporate_domains.clone());
    let engine_ipc = autonomous_engine.clone();
    let crit_ipc_tx = crit_alert_tx.clone();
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
                        let engine_ipc = Arc::clone(&engine_ipc);
                        let crit_ipc_tx = crit_ipc_tx.clone();
                        let corp_domains_ipc = Arc::clone(&corp_domains_ipc);
                        let keystroke_flag_ipc = Arc::clone(&keystroke_flag_ipc);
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
                                                let blocked = val
                                                    .get("blocked")
                                                    .and_then(|v| v.as_bool())
                                                    .unwrap_or_else(|| {
                                                        val.get("result")
                                                            .and_then(|v| v.as_str())
                                                            .map(|s| !matches!(s.to_ascii_lowercase().as_str(), "clean" | "allowed"))
                                                            .unwrap_or(true)
                                                    });
                                                if blocked {
                                                    let reason = val
                                                        .get("reason")
                                                        .and_then(|v| v.as_str())
                                                        .unwrap_or("malicious_script_detected");
                                                    let pid = val.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                                                    let proc_name = val
                                                        .get("process_name")
                                                        .and_then(|v| v.as_str())
                                                        .unwrap_or("script-host");
                                                    let content_len = val
                                                        .get("content_len")
                                                        .and_then(|v| v.as_u64())
                                                        .unwrap_or(0) as usize;
                                                    let alert = engine_ipc.evaluate_amsi_threat(
                                                        reason,
                                                        pid,
                                                        proc_name,
                                                        content_len,
                                                    );
                                                    engine_ipc.pop_alert_by_id(&alert.alert_id);
                                                    let _ = crit_ipc_tx.send(alert);
                                                    request_midwindow_scans();
                                                }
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
                                                    insiedr_core::collectors::browser_history::ingest_browser_extension_event(
                                                        verified_sid,
                                                        &verified_user,
                                                        &val,
                                                        &corp_domains_ipc,
                                                    );
                                                }
                                            }
                                            Some("insiedr-broker-keystrokes") => {
                                                if !keystroke_flag_ipc.load(AtomicOrdering::Relaxed) {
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
        if usb_monitor.is_healthy() {
            // Refresh ending presence after downtime while retaining this window's peaks.
            open_window.present_usb_devices.clear();
            open_window.usb_ending_known = true;
        }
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
        Box::new(BrowserHistoryCollector::with_corporate_domains(config.corporate_domains.clone())),
        Box::new(KeystrokeBiometricsCollector::with_shared_policy_flag(Arc::clone(
            runtime_keystroke_policy_flag(),
        ))),
        Box::new(ActivityCollector::new()),
        Box::new(ClipboardCollector::new()),
        Box::new(NamedPipeCollector::new()),
        Box::new(DriverMonitorCollector::new()),
        Box::new(PersistenceCollector::new()),
        Box::new(DecoyCollector::new()),
        Box::new(UsnCollector::new()),
        Box::new(ProcessWatcherCollector::with_shared_redact(Arc::clone(
            runtime_redact_command_lines_flag(),
        ))),
        Box::new(FileIntegrityCollector::new()),
        Box::new(ShortTermEdrCollector::new()),
        Box::new(EmailCollector::with_corporate_domains(config.corporate_domains.clone())),
        Box::new(DnsCollector::new()),
        Box::new(LsassCollector::new()),
        Box::new(WmiActivityCollector::new()),
        Box::new(MemoryScannerCollector::new()),
        Box::new(DataMovementCollector::new()),
        Box::new(PrintMonitorCollector::new()),
        Box::new(SensorHealthCollector::new()),
    ];

    let config_arc = Arc::new(config.clone());
    let state_cache = Arc::new(AsyncMutex::new(TelemetryStateCache::new(config.snapshot_interval_secs)));
    let (sender_tx, sender_rx) = mpsc::channel::<SenderCommand>(16);
    let initial_window_dirty = open_window.window_collectors_seen.len() as u64;
    let window = Arc::new(Mutex::new(ServiceWindow {
        open: open_window,
        accounted_until_ms: chrono::Utc::now().timestamp_millis(),
        phase_offset_secs,
        spooler: spooler.clone(),
        sender: sender_tx.clone(),
        dirty_seq: initial_window_dirty,
        last_checkpoint_seq: initial_window_dirty,
    }));
    let status_provider = HostStatusProvider { local_ip, config_version: active_policy_version };
    let mut cpu_tracker = CpuTracker::new();
    let sender_handle = if once_mode {
        drop(sender_rx);
        None
    } else {
        Some(tokio::spawn(run_unified_sender_loop(
            config_arc.clone(), spooler.clone(), transport.clone(), state_cache.clone(),
            status_provider.clone(), Some(phase_offset_secs), sender_rx,
            move || (cpu_tracker.get_cpu_percent(), get_process_memory_mb()),
        )))
    };

    // Real-time critical IOA/AMSI alert lane: dispatches alerts within < 1s via WakeCritical
    // while latching them into the active 180s window.
    {
        let crit_window = window.clone();
        let crit_spooler = spooler.clone();
        let crit_cfg = config_arc.clone();
        let crit_sender = sender_tx.clone();
        tokio::spawn(async move {
            while let Some(alert) = crit_alert_rx.recv().await {
                request_midwindow_scans();
                let mut batch = vec![alert];
                while let Ok(more) = crit_alert_rx.try_recv() {
                    batch.push(more);
                    if batch.len() >= 32 {
                        break;
                    }
                }
                let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
                let mut alert_res = security_alerts_to_collector_result(&batch, &now);
                alert_res.hostname = crit_cfg.hostname.clone();
                if let Ok(mut guard) = crit_window.lock() {
                    if let Ok(active) = guard.active_mut() {
                        active.ingest_collector_result(CollectorId::IoaAlerts, &alert_res);
                    }
                    guard.mark_dirty();
                }
                if crit_cfg.egress_profile != EgressProfile::Strict {
                    let username = insiedr_core::core::session::get_active_console_username()
                        .unwrap_or_else(|| crit_cfg.username.clone());
                    match freeze_live_collector_batch(
                        &crit_cfg,
                        &crit_spooler,
                        &username,
                        BatchPriority::Critical,
                        2,
                        None,
                        &[alert_res],
                    ) {
                        Ok(_) => {
                            let _ = crit_sender.try_send(SenderCommand::WakeCritical);
                        }
                        Err(e) => eprintln!("[IOA-Spool] Critical alert freeze failed: {e}"),
                    }
                }
            }
        });
    }

    SERVICE_READY.store(true, AtomicOrdering::SeqCst);
    if scm_managed {
        update_scm_status(SERVICE_RUNNING, 0, 0, true);
    }

    let collectors = Arc::new(collectors);
    let mut cycles = tokio::task::JoinSet::new();
    let sample_secs = config.collection_interval_secs.max(1);
    let mut sample = tokio::time::interval(Duration::from_secs(sample_secs));
    sample.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut checkpoint = tokio::time::interval(Duration::from_secs(config.checkpoint_interval_secs.max(1)));
    checkpoint.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut sampled_bounds = None;
    while !*shutdown_rx.borrow() {
        let bounds = window.lock().unwrap().active_mut()?.bounds;
        let now_ms = chrono::Utc::now().timestamp_millis();
        if now_ms < bounds.start_unix_ms {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = tokio::time::sleep(Duration::from_millis((bounds.start_unix_ms - now_ms) as u64)) => continue,
            }
        }
        if sampled_bounds != Some(bounds) {
            sample.reset_immediately();
        }
        let wait_ms = bounds.end_unix_ms.saturating_sub(now_ms).max(0);
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            _ = tokio::time::sleep(Duration::from_millis(wait_ms as u64)) => continue,
            _ = checkpoint.tick() => {
                let mut guard = window.lock().unwrap();
                if guard.dirty_seq != guard.last_checkpoint_seq {
                    let target_seq = guard.dirty_seq;
                    if let Err(e) = spooler.save_open_window_checkpoint(guard.active_mut()?) {
                        eprintln!("[Window] Checkpoint write warning: {e}");
                    } else {
                        guard.last_checkpoint_seq = target_seq;
                    }
                }
            }
            Some(done) = cycles.join_next(), if !cycles.is_empty() => {
                done??;
                if once_mode { break; }
            }
            _ = sample.tick(), if cycles.is_empty() => {
                sampled_bounds = Some(bounds);
                let cfg_c = config_arc.clone();
                let collectors = collectors.clone();
                let window = window.clone();
                let spooler = spooler.clone();
                let state_cache = state_cache.clone();
                let sender_tx = sender_tx.clone();
                let engine = autonomous_engine.clone();
                cycles.spawn_blocking(move || {
                    collect_cycle(&cfg_c, &collectors, &window, &spooler, &state_cache, &sender_tx, &engine)
                });
            }
        }
    }
    while let Some(done) = cycles.join_next().await {
        done??;
    }

    SERVICE_READY.store(false, AtomicOrdering::SeqCst);
    spooler.save_open_window_checkpoint(window.lock().unwrap().active_mut()?)?;
    if let Some(handle) = sender_handle {
        let _ = sender_tx.send(SenderCommand::Shutdown).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
    } else {
        let mut cpu = CpuTracker::new();
        execute_scheduled_slot(&config, &spooler, &transport, &state_cache,
            &mut SenderRuntimeState::new(), &status_provider,
            || (cpu.get_cpu_percent(), get_process_memory_mb())).await;
    }
    if once_mode {
        println!("[Execution] One-shot cycle complete (--once). Exiting.");
    } else {
        println!("[SCM] Service shutdown complete.");
    }

    Ok(())
}
