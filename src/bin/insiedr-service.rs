// A console program: services have no window anyway, and administrator commands such as
// --seal-config, --unseal-config and --version must print their result and set the exit code.

use insiedr_core::collectors::activity::ActivityCollector;
use insiedr_core::collectors::browser_history::BrowserHistoryCollector;
use insiedr_core::collectors::clipboard::ClipboardCollector;
use insiedr_core::collectors::data_movement::{
    DataMovementCollector, DataMovementEngine, DataMovementOp, FileEventChannel, ObservedFileEvent,
    RemovableVolumeWatcherManager,
};
use insiedr_core::collectors::decoy::DecoyCollector;
use insiedr_core::collectors::dns::DnsCollector;
use insiedr_core::collectors::driver_monitor::DriverMonitorCollector;
use insiedr_core::collectors::email::EmailCollector;
use insiedr_core::collectors::file_integrity::FileIntegrityCollector;
use insiedr_core::collectors::keystroke_biometrics::KeystrokeBiometricsCollector;
use insiedr_core::collectors::logon::LogonCollector;
use insiedr_core::collectors::lsass::LsassCollector;
use insiedr_core::collectors::memory_scanner::MemoryScannerCollector;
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
use insiedr_core::collectors::{CollectionTier, Collector, CollectorId};
use insiedr_core::core::config::{AgentConfig, EgressProfile};
use insiedr_core::core::governor::set_cpu_rate_cap;
use insiedr_core::core::health;
use insiedr_core::core::state_cache::TelemetryStateCache;
use insiedr_core::core::supervisor::{Late, Outcome, TaskSupervisor};
use insiedr_core::core::window::{WindowBounds, WindowReducerState, WINDOW_DURATION_MS};
use insiedr_core::protocol::payload::{CollectorResult, QualityFlags};
use insiedr_core::spool::sqlite_spool::SqliteSpooler;
use insiedr_core::transport::client::InsiTransportClient;
use insiedr_core::transport::sender::{
    execute_scheduled_slot, export_spool, freeze_event_batches, resolve_local_ip,
    run_unified_sender_loop, HostStatusProvider, SenderCommand, SenderRuntimeState,
};
use std::env;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex};
use uuid::Uuid;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, FILETIME,
};
use windows::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_PRESHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const SERVICE_NAME: &str = "InsiEDR";

/// Longest wait for one collector. It keeps running after this and its result is used next cycle.
const COLLECTOR_TIMEOUT: Duration = Duration::from_secs(60);
/// Once a cycle has used this much time, each remaining collector gets only `MIN_COLLECTOR_WAIT`.
const CYCLE_BUDGET: Duration = Duration::from_secs(120);
const MIN_COLLECTOR_WAIT: Duration = Duration::from_secs(1);
/// Consecutive failed cycles or window seals before exiting so SCM recovery restarts the service.
const MAX_CONSECUTIVE_FAILURES: u32 = 12;
const SEAL_RETRY_DELAY: Duration = Duration::from_secs(5);
/// Shutdown waits. Their sum must stay below `STOP_WAIT_HINT_MS`.
const STOP_COLLECTION_WAIT: Duration = Duration::from_secs(8);
const STOP_SENDER_WAIT: Duration = Duration::from_secs(5);
const STOP_RUNTIME_WAIT: Duration = Duration::from_secs(2);
const START_WAIT_HINT_MS: u32 = 60_000;
const STOP_WAIT_HINT_MS: u32 = 30_000;
const BROKER_STALE_AFTER_MS: i64 = 30_000;

static SCM_MANAGED: AtomicBool = AtomicBool::new(false);
static SERVICE_READY: AtomicBool = AtomicBool::new(false);
static SCM_STATUS_HANDLE: OnceLock<isize> = OnceLock::new();
const CONFIG_SEAL_DELAY: Duration = Duration::from_secs(600);
static SHUTDOWN_TX: OnceLock<watch::Sender<bool>> = OnceLock::new();
static BROKER_CHECK_IN_FLIGHT: OnceLock<Arc<AtomicBool>> = OnceLock::new();

fn broker_check_in_flight() -> &'static Arc<AtomicBool> {
    BROKER_CHECK_IN_FLIGHT.get_or_init(|| Arc::new(AtomicBool::new(false)))
}

struct BrokerCheckGuard(Arc<AtomicBool>);

impl Drop for BrokerCheckGuard {
    fn drop(&mut self) {
        self.0.store(false, AtomicOrdering::SeqCst);
    }
}

fn spawn_broker_supervision_check(
    broker_exe: &std::path::Path,
    in_flight: &Arc<AtomicBool>,
    shutdown_rx: &watch::Receiver<bool>,
) {
    if *shutdown_rx.borrow() {
        return;
    }
    if in_flight
        .compare_exchange(false, true, AtomicOrdering::SeqCst, AtomicOrdering::SeqCst)
        .is_err()
    {
        return;
    }
    let guard = BrokerCheckGuard(in_flight.clone());
    let exe = broker_exe.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let _guard = guard;
        insiedr_core::core::session::ensure_interactive_brokers_running(&exe);
    });
}

fn build_status_query_response(keystroke_biometrics_enabled: bool) -> serde_json::Value {
    let now_ms = chrono::Utc::now().timestamp_millis();
    let coverage = insiedr_core::core::session::inspect_broker_coverage();
    let active_interactive_sessions: Vec<u32> = coverage
        .active_sessions
        .iter()
        .map(|s| s.session_id)
        .collect();
    let connected_broker_sessions = insiedr_core::core::session::BrokerSessionStore::global()
        .lock()
        .map(|store| store.connected_session_ids(now_ms, BROKER_STALE_AFTER_MS))
        .unwrap_or_default();

    serde_json::json!({
        "ok": true,
        "ready": SERVICE_READY.load(AtomicOrdering::SeqCst),
        "service": SERVICE_NAME,
        "version": AGENT_VERSION,
        "pid": std::process::id(),
        "scm_managed": SCM_MANAGED.load(AtomicOrdering::SeqCst),
        "health": health::signals()
            .evaluate(now_ms, false, false, false)
            .as_str(),
        "etw_active": insiedr_core::etw::EtwCollectorHub::global().is_active(),
        "keystroke_biometrics_enabled": keystroke_biometrics_enabled,
        "service_session_id": insiedr_core::core::session::get_current_process_session_id(),
        "active_interactive_sessions": active_interactive_sessions,
        "running_broker_sessions": coverage.running_broker_sessions,
        "connected_broker_sessions": connected_broker_sessions,
        "session_zero_broker_pids": coverage.session_zero_pids,
        "supervisor_privilege_unavailable": coverage.supervisor_privilege_unavailable,
        "broker_supervisor_error": coverage.last_supervisor_error,
    })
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
        let num_cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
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
            if GetProcessTimes(
                GetCurrentProcess(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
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
            // Pre-shutdown gives more time than the plain shutdown notification.
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN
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
        c if c == SERVICE_CONTROL_STOP || c == SERVICE_CONTROL_PRESHUTDOWN => {
            update_scm_status(SERVICE_STOP_PENDING, 0, STOP_WAIT_HINT_MS, false);
            if let Some(tx) = SHUTDOWN_TX.get() {
                let _ = tx.send(true);
            }
            0
        }
        c if c == SERVICE_CONTROL_INTERROGATE => 0,
        _ => ERROR_CALL_NOT_IMPLEMENTED.0,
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
    update_scm_status(SERVICE_START_PENDING, 0, START_WAIT_HINT_MS, false);

    let log_path = insiedr_core::core::service_log::default_log_path();
    // On failure the sensor still runs; its output is discarded as before.
    let _ = insiedr_core::core::service_log::redirect_output(&log_path, || {
        chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    });

    let (tx, rx) = watch::channel(false);
    let _ = SHUTDOWN_TX.set(tx);
    let stop_requested = rx.clone();

    let mut exit_code = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => {
            let result = rt
                .block_on(run_sensor_runtime(true, false, rx))
                .map_err(|e| e.to_string());
            // Dropping the runtime would wait forever for a hung blocking task.
            rt.shutdown_timeout(STOP_RUNTIME_WAIT);
            match result {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("[SCM] Service runtime failed: {e}");
                    1
                }
            }
        }
        Err(e) => {
            eprintln!("[SCM] Failed creating Tokio runtime: {e}");
            1
        }
    };
    // A non-zero code triggers SCM recovery, which must not undo an administrator's stop.
    if *stop_requested.borrow() {
        exit_code = 0;
    }
    // Let the log thread write the final lines before the process exits.
    std::thread::sleep(Duration::from_millis(100));

    update_scm_status(SERVICE_STOPPED, exit_code, 0, false);
}

fn print_version() {
    println!("insiedr-service {AGENT_VERSION}");
}

#[allow(clippy::type_complexity)]
fn init_spooler_and_window(
    config: &AgentConfig,
) -> Result<(Arc<SqliteSpooler>, String, u64, u64, WindowReducerState), Box<dyn std::error::Error>>
{
    insiedr_core::control::set_task_ledger_db(&config.spool_db_path);
    let max_spool_bytes = config.spool_max_size_mb.saturating_mul(1024 * 1024);
    let spooler = Arc::new(
        SqliteSpooler::new(&config.spool_db_path, 50_000)?.with_byte_budget(max_spool_bytes),
    );
    let epoch = spooler.ensure_epoch()?;
    let boot_generation =
        spooler.init_boot_generation(insiedr_core::core::window::current_boot_time_unix_secs())?;
    let phase_offset_secs =
        insiedr_core::core::window::enrollment_phase_offset_secs(&config.agent_id);
    let open_window = {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let prev_open = spooler.load_latest_open_window()?;
        let (expired_sealed, mut active_win) = insiedr_core::core::window::reconcile_on_startup(
            prev_open.clone(),
            &config.agent_id,
            boot_generation,
            now_ms,
            phase_offset_secs,
            "v1.0",
        );
        for reason in spooler.take_recovery_reasons() {
            active_win.add_gap_reason(reason);
        }
        if let (Some(sealed), Some(mut snapshot)) = (expired_sealed, prev_open) {
            snapshot.partial = sealed.partial;
            snapshot.gap_reasons = sealed.gap_reasons.clone();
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
    let (enabled_privs, failed_privs) =
        insiedr_core::core::privileges::enable_core_edr_privileges();
    if !enabled_privs.is_empty() {
        println!("[Privileges] Enabled: {}", enabled_privs.join(", "));
    }
    for (priv_name, err) in &failed_privs {
        eprintln!("[Privileges] Note: {priv_name} unavailable ({err})");
    }
    let config = AgentConfig::load()?;
    let (_spooler, epoch, boot_gen, _, _) = init_spooler_and_window(&config)?;
    println!(
        "insiedr-service {AGENT_VERSION} ready (spool={}, epoch={epoch}, boot_gen={boot_gen}, keystroke_biometrics_enabled={})",
        config.spool_db_path, config.keystroke_biometrics_enabled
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
    let seal = args.iter().any(|a| a == "--seal-config");
    if seal || args.iter().any(|a| a == "--unseal-config") {
        // Unseal before going back to a version that cannot read encrypted values. Seal encrypts
        // at once instead of 10 minutes after the service starts.
        let path = std::path::Path::new(insiedr_core::core::config::PRODUCTION_CONFIG_PATH);
        match AgentConfig::convert_secrets_on_disk(path, seal) {
            Ok(changed) if seal => {
                println!("[Config] Encrypted {changed} secret(s) in the configuration file")
            }
            Ok(changed) => println!("[Config] {changed} secret(s) are stored in plain text again"),
            Err(e) => {
                eprintln!("[Config] {e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }
    if args.iter().any(|a| a == "--self-check") {
        if let Err(e) = run_self_check() {
            eprintln!("[SelfCheck] Initialization failed: {e}");
            std::process::exit(1);
        }
        return Ok(());
    }

    if let Some(i) = args.iter().position(|a| a == "--export") {
        let out = args.get(i + 1).ok_or("--export needs a file name")?;
        let (events, unreadable) = export_spool(&AgentConfig::load()?, std::path::Path::new(out))?;
        println!("[Export] {events} event(s) written to {out}");
        if unreadable > 0 {
            return Err(format!("{unreadable} stored batch(es) need another key").into());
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
        let result = rt.block_on(run_sensor_runtime(false, once_mode, rx));
        rt.shutdown_timeout(STOP_RUNTIME_WAIT);
        return result;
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

    /// Returns the open window without implicitly rolling over mid-cycle.
    /// Rollover is coordinated at window boundaries after in-flight cycles complete.
    fn active_mut(&mut self) -> &mut WindowReducerState {
        let now = chrono::Utc::now().timestamp_millis();
        self.update_coverage(now);
        &mut self.open
    }

    fn seal_open_window(&mut self, now: i64) -> rusqlite::Result<()> {
        let end = self.open.bounds.end_unix_ms;
        self.update_coverage(now);
        let missed_boundary = now - end > 5_000;
        if missed_boundary {
            self.open.add_gap_reason("missed_window_boundary_or_sleep");
            self.open.usb_ending_known = false;
        }
        if self.open.covered_ms < (WINDOW_DURATION_MS as u64).saturating_sub(1_000) {
            self.open.add_gap_reason("incomplete_window_coverage");
        }
        let next_anchor = now.max(end);
        let bounds = WindowBounds::for_timestamp_ms(next_anchor, self.phase_offset_secs);
        let mut next = self.open.start_successor(bounds, self.open.boot_generation);
        if bounds.start_unix_ms > end {
            next.add_gap_reason("skipped_window_interval_after_sleep");
        }
        let sealed = self.open.into_sealed_record(end.min(now));
        self.spooler
            .seal_window_atomic(&sealed, &self.open, Some(&next))?;
        self.accounted_until_ms = if now < end || missed_boundary {
            now
        } else {
            end
        };
        self.open = next;
        RemovableVolumeWatcherManager::global().set_window_id(&self.open.window_id);
        // A full channel already has a pending slot. SQLite owns every sealed record.
        let _ = self.sender.try_send(SenderCommand::FlushOnce);
        Ok(())
    }
}

/// A panic elsewhere must not make every later window access panic too.
fn lock_window(window: &Mutex<ServiceWindow>) -> MutexGuard<'_, ServiceWindow> {
    window.lock().unwrap_or_else(|e| e.into_inner())
}

fn format_once_collector_summary(result: &CollectorResult) -> String {
    let is_logon = result.name == "logon" || result.name == "logon-monitor";
    let coverage = result
        .metrics
        .get("coverage_status")
        .and_then(|v| v.as_str())
        .or_else(|| {
            if is_logon {
                result
                    .metrics
                    .get("security_log_status")
                    .and_then(|v| v.as_str())
            } else {
                None
            }
        })
        .or_else(|| {
            result
                .metrics
                .get("print_jobs_status")
                .and_then(|v| v.as_str())
        })
        .unwrap_or("-");

    let sanitize = |s: &str| s.replace(['\r', '\n'], " ");

    let mut details = Vec::new();
    if result.name == "usn-monitor" {
        if let Some(volumes_read) = result.metrics.get("volumes_read").filter(|v| !v.is_null()) {
            details.push(format!(
                "volumes_read={}",
                sanitize(&volumes_read.to_string())
            ));
        }
        if let Some(errors) = result.metrics.get("errors").filter(|v| !v.is_null()) {
            details.push(format!("errors={}", sanitize(&errors.to_string())));
        }
    }
    if is_logon {
        if let Some(err) = result
            .metrics
            .get("security_log_error")
            .filter(|v| !v.is_null())
        {
            let text = err
                .as_str()
                .map(|s| s.to_string())
                .unwrap_or_else(|| err.to_string());
            details.push(format!("security_log_error={}", sanitize(&text)));
        }
    }
    if let Some(reason) = result
        .metrics
        .get("availability_reason")
        .filter(|v| !v.is_null())
    {
        let text = reason
            .as_str()
            .map(|s| s.to_string())
            .unwrap_or_else(|| reason.to_string());
        details.push(format!("availability_reason={}", sanitize(&text)));
    }
    if let Some(reason) = result.metrics.get("reason").filter(|v| !v.is_null()) {
        let text = reason
            .as_str()
            .map(|s| s.to_string())
            .unwrap_or_else(|| reason.to_string());
        details.push(format!("reason={}", sanitize(&text)));
    }
    if let Some(err) = result.error.as_ref() {
        details.push(format!(
            "error={}:{}",
            sanitize(&err.error_type),
            sanitize(&err.message)
        ));
    }

    let detail = if details.is_empty() {
        "-".to_string()
    } else {
        details.join(" ")
    };

    format!(
        "{}: status={} success={} exact={} partial={} elevated={} coverage={} detail={}",
        result.name,
        result.status,
        result.success,
        result.quality.exact,
        result.quality.partial,
        result.quality.elevated,
        coverage,
        detail
    )
}

fn ingest_collector_outcome(
    ctx: &CycleContext,
    id: CollectorId,
    outcome: Result<CollectorResult, String>,
) {
    health::signals().collector(id.as_str(), outcome.is_ok());
    let result = outcome.unwrap_or_else(|message| {
        eprintln!("[Collector] {} failed: {message}", id.as_str());
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        CollectorResult::failed(
            id.as_str(),
            now,
            "CollectorPanic",
            message,
            QualityFlags::default(),
        )
    });
    if ctx.once_mode {
        if id == CollectorId::LsassMonitor {
            if let Ok(json) = serde_json::to_string(&result) {
                println!("[Once] lsass-monitor: {json}");
            }
        } else {
            println!("[Once] {}", format_once_collector_summary(&result));
        }
    }
    if id == CollectorId::LsassMonitor {
        if result.status == "critical" {
            let severity = result
                .metrics
                .get("severity")
                .and_then(|v| v.as_u64())
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let events = result.metrics.get("events").and_then(|v| v.as_array());
            let suspicious_events: Vec<&serde_json::Value> = events
                .map(|arr| {
                    arr.iter()
                        .filter(|ev| {
                            ev.get("suspicious")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false)
                        })
                        .collect()
                })
                .unwrap_or_default();
            let log_finding = |ev: Option<&serde_json::Value>| {
                let suspicious = ev
                    .and_then(|e| e.get("suspicious").and_then(|v| v.as_bool()))
                    .or_else(|| {
                        result
                            .metrics
                            .get("credential_dumping_suspected")
                            .and_then(|v| v.as_bool())
                    })
                    .unwrap_or(true);
                let win_event_id = ev
                    .and_then(|e| e.get("win_event_id").and_then(|v| v.as_u64()))
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                let incident_id = ev
                    .and_then(|e| e.get("incident_id").and_then(|v| v.as_str()))
                    .unwrap_or("unknown");
                let source_process = ev
                    .and_then(|e| e.get("source_process").and_then(|v| v.as_str()))
                    .unwrap_or("unknown");
                let target_object = ev
                    .and_then(|e| e.get("target_object").and_then(|v| v.as_str()))
                    .unwrap_or("lsass.exe");
                let access_mask = ev
                    .and_then(|e| e.get("access_mask").and_then(|v| v.as_str()))
                    .unwrap_or("unknown");
                println!(
                    "[LSASS-Alert] status={} severity={} suspicious={} win_event_id={} incident_id={} source_process={} target_object={} access_mask={}",
                    result.status,
                    severity,
                    suspicious,
                    win_event_id,
                    incident_id,
                    source_process,
                    target_object,
                    access_mask
                );
            };
            if suspicious_events.is_empty() {
                log_finding(events.and_then(|arr| arr.first()));
            } else {
                for ev in suspicious_events {
                    log_finding(Some(ev));
                }
            }
        }
    }
    ingest_result(ctx, id, &result);
}

/// Folds a result into the window summary and queues its individual events for sending.
fn ingest_result(ctx: &CycleContext, id: CollectorId, result: &CollectorResult) {
    lock_window(&ctx.window)
        .active_mut()
        .ingest_collector_result(id, result);
    // Strict sends one request per slot: there only critical events go out besides the summary.
    let wanted = ctx.config.event_telemetry_enabled
        && (ctx.config.egress_profile != EgressProfile::Strict || result.status == "critical");
    if wanted {
        ctx.outbox.lock().unwrap_or_else(|e| e.into_inner()).extend(
            insiedr_core::collectors::event_view::event_results(id, result),
        );
    }
    // These sources remember how far they were read, so a crash before storing would skip the
    // events for good. Alerts must not wait for slower collectors either.
    let store_now = result.status == "critical"
        || matches!(
            id,
            CollectorId::Logon
                | CollectorId::LsassMonitor
                | CollectorId::WmiActivity
                | CollectorId::PrintMonitor
                | CollectorId::EmailMonitor
                | CollectorId::Http
        );
    if store_now {
        flush_events(ctx);
    }
}

/// Alerts are found the moment a process starts. This moves them from memory into the spool.
fn store_ioa_alerts(ctx: &CycleContext) {
    let alerts = ctx.engine.drain_alerts();
    if alerts.is_empty() {
        return;
    }
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let mut result = CollectorResult::success(
        "ioa-alerts",
        &now,
        serde_json::json!({
            "alert_count": alerts.len(),
            "threats_detected": alerts.len(),
            "alerts": serde_json::to_value(&alerts).unwrap_or_else(|_| serde_json::json!([])),
        }),
        QualityFlags {
            exact: true,
            partial: false,
            elevated: true,
            heuristic: false,
        },
    );
    result.status = "critical".to_string();
    ingest_result(ctx, CollectorId::IoaAlerts, &result);
}

/// Stores the cycle's events durably, then asks the sender to deliver them.
fn flush_events(ctx: &CycleContext) {
    let results = std::mem::take(&mut *ctx.outbox.lock().unwrap_or_else(|e| e.into_inner()));
    if results.is_empty() {
        return;
    }
    let username = insiedr_core::core::session::get_active_console_username()
        .unwrap_or_else(|| ctx.config.username.clone());
    let command = match freeze_event_batches(&ctx.config, &ctx.spooler, &username, results) {
        Ok(true) => SenderCommand::WakeCritical,
        Ok(false) => SenderCommand::WakeRoutine,
        Err(e) => {
            eprintln!("[Events] {e}");
            lock_window(&ctx.window)
                .active_mut()
                .add_gap_reason("event_storage_failed");
            SenderCommand::WakeRoutine
        }
    };
    // One slot stays free for the window flush. Whatever is stored goes with the next wake-up.
    if ctx.sender.capacity() > 1 {
        let _ = ctx.sender.try_send(command);
    }
}

/// Everything one collection cycle needs, shared with its blocking task.
struct CycleContext {
    collectors: Vec<Arc<dyn Collector>>,
    supervisor: TaskSupervisor<CollectorResult>,
    window: Arc<Mutex<ServiceWindow>>,
    spooler: Arc<SqliteSpooler>,
    engine: Arc<insiedr_core::engine::evaluator::AutonomousEngine>,
    stop: watch::Receiver<bool>,
    config: AgentConfig,
    sender: mpsc::Sender<SenderCommand>,
    once_mode: bool,
    /// Events of the running cycle, not yet in the spool.
    outbox: Mutex<Vec<CollectorResult>>,
}

/// Logs a finished cycle and returns the number of consecutive failures so far.
fn settle_cycle(
    done: Result<(), tokio::task::JoinError>,
    failures: u32,
    window: &Mutex<ServiceWindow>,
) -> u32 {
    let failures = match done {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("[Collector] Collection cycle failed: {e}");
            lock_window(window)
                .open
                .add_gap_reason("collection_cycle_failed");
            failures + 1
        }
    };
    health::signals().cycle_finished(chrono::Utc::now().timestamp_millis(), failures);
    failures
}

/// Waits for running cycles. Returns false if a stop was requested first.
async fn wait_for_cycles(
    cycles: &mut tokio::task::JoinSet<()>,
    shutdown_rx: &mut watch::Receiver<bool>,
    failures: &mut u32,
    window: &Mutex<ServiceWindow>,
) -> bool {
    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => return false,
            done = cycles.join_next() => match done {
                Some(done) => *failures = settle_cycle(done, *failures, window),
                None => return true,
            }
        }
    }
}

fn collect_cycle(ctx: &CycleContext, inv_mem_due: bool) {
    let window = &*ctx.window;
    let deadline = Instant::now() + CYCLE_BUDGET;
    let usb_monitor = UsbDeviceMonitor::global();
    let window_id = lock_window(window).active_mut().window_id.clone();
    if let Ok(mut reg) = insiedr_core::core::session::ProcessRegistry::global().lock() {
        reg.seed_from_os();
    }
    // First the drives, so the files copied to a stick that was just plugged in are recognized below.
    let _ = usb_monitor.reconcile_from_os();
    // Drain real-time ETW Kernel-File events & reconcile USB PnP state into the open 180s window
    for fio in insiedr_core::etw::EtwCollectorHub::global().drain_file_events() {
        let ts_ms = fio.timestamp.timestamp_millis();
        let ts_iso = fio
            .timestamp
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let proc_name_hint = insiedr_core::core::session::ProcessRegistry::global()
            .lock()
            .ok()
            .and_then(|reg| reg.resolve_at(fio.pid, ts_ms).map(|inst| inst.image_path.clone()));
        // Classify removable USB, network/UNC shares, mapped drives, Bluetooth, cloud-sync staging, and archive staging.
        let leaves_pc = fio.file_path.starts_with(r"\\")
            || usb_monitor
                .resolve_path_to_usb(&fio.file_path, Some(&ts_iso))
                .is_some()
            || insiedr_core::collectors::data_movement::classify_non_usb_destination_with(
                &fio.file_path,
                proc_name_hint.as_deref(),
                insiedr_core::collectors::data_movement::resolve_mapped_drive_unc,
            )
            .is_some();
        let op_mapped = match (leaves_pc, fio.op) {
            (true, insiedr_core::etw::types::EtwFileOp::Create) => {
                DataMovementOp::DestinationCreate
            }
            (true, insiedr_core::etw::types::EtwFileOp::Write) => DataMovementOp::DestinationWrite,
            (true, insiedr_core::etw::types::EtwFileOp::Rename) => {
                DataMovementOp::DestinationRename
            }
            (true, insiedr_core::etw::types::EtwFileOp::Delete) => {
                DataMovementOp::DestinationDelete
            }
            (true, insiedr_core::etw::types::EtwFileOp::Close) => DataMovementOp::DestinationClose,
            (false, insiedr_core::etw::types::EtwFileOp::Read) => DataMovementOp::SourceRead,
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
                process_name_hint: proc_name_hint,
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
    DataMovementEngine::global()
        .close_idle_transfers(chrono::Utc::now().timestamp_millis(), &window_id);

    let (transitions, mut usb_events) = usb_monitor.drain_transitions();
    if !transitions.is_empty() {
        let id = {
            let mut guard = lock_window(window);
            let active = guard.active_mut();
            let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            for transition in transitions {
                active.apply_usb_transition(transition, &now);
            }
            active.window_id.clone()
        };
        RemovableVolumeWatcherManager::global()
            .sync_watchers(&usb_monitor.mounted_usb_volumes(), &id);
    }

    for c in &ctx.collectors {
        if *ctx.stop.borrow() {
            break;
        }
        let id = c.id();
        match ctx.supervisor.poll_late(id.as_str()) {
            Late::Idle => {}
            Late::StillRunning => {
                health::signals().collector(id.as_str(), false);
                lock_window(window)
                    .active_mut()
                    .add_gap_reason(format!("{}_collector_hung", id.as_str()));
                continue;
            }
            Late::Finished(outcome) => ingest_collector_outcome(ctx, id, outcome),
        }
        let (window_id, due) = {
            let mut guard = lock_window(window);
            let active = guard.active_mut();
            let due = match id.tier() {
                CollectionTier::Routine => true,
                CollectionTier::Inventory | CollectionTier::Memory => !active
                    .window_collectors_seen
                    .iter()
                    .any(|name| name == id.as_str())
                    || inv_mem_due
                    || (id == CollectorId::Http
                        && insiedr_core::collectors::browser_history::has_pending_extension_events(
                        )),
            };
            (active.window_id.clone(), due)
        };
        let live_usb = id == CollectorId::Devices && !usb_events.is_empty();
        if !due && !live_usb {
            continue;
        }
        let timeout = deadline
            .saturating_duration_since(Instant::now())
            .clamp(MIN_COLLECTOR_WAIT, COLLECTOR_TIMEOUT);
        let outcome = if id == CollectorId::Devices {
            let events = std::mem::take(&mut usb_events);
            ctx.supervisor.run(id.as_str(), timeout, move || {
                UsbDeviceCollector::new().collect_observations(events, due)
            })
        } else {
            let collector = c.clone();
            let spooler = ctx.spooler.clone();
            ctx.supervisor.run(id.as_str(), timeout, move || {
                collector.collect_with_spool(Some(&*spooler), &window_id)
            })
        };
        match outcome {
            Outcome::Done(result) => ingest_collector_outcome(ctx, id, Ok(result)),
            Outcome::Failed(message) => ingest_collector_outcome(ctx, id, Err(message)),
            Outcome::TimedOut => {
                health::signals().collector(id.as_str(), false);
                eprintln!(
                    "[Collector] {} still running after {}s",
                    id.as_str(),
                    timeout.as_secs()
                );
                lock_window(window)
                    .active_mut()
                    .add_gap_reason(format!("{}_collector_timeout", id.as_str()));
            }
        }
    }

    store_ioa_alerts(ctx);
    flush_events(ctx);
}

/// Idempotently enables the specified Windows Event Log channel via `wevtapi.dll`.
/// Returns `Ok(true)` if newly enabled, `Ok(false)` if already enabled,
/// or `Err` if unavailable or unprivileged (e.g., `ERROR_ACCESS_DENIED`).
fn ensure_event_log_channel_enabled(channel_name: &str) -> Result<bool, String> {
    use std::ffi::c_void;
    use std::ptr;

    const EVT_CHANNEL_CONFIG_ENABLED: u32 = 0;
    const EVT_VAR_TYPE_BOOLEAN: u32 = 13;

    #[repr(C)]
    struct EvtVariant {
        u_val: u64,
        count: u32,
        type_id: u32,
    }

    type EvtOpenChannelConfigFn =
        unsafe extern "system" fn(*mut c_void, *const u16, u32) -> *mut c_void;
    type EvtGetChannelConfigPropertyFn =
        unsafe extern "system" fn(*mut c_void, u32, u32, u32, *mut EvtVariant, *mut u32) -> i32;
    type EvtSetChannelConfigPropertyFn =
        unsafe extern "system" fn(*mut c_void, u32, u32, *const EvtVariant) -> i32;
    type EvtSaveChannelConfigFn = unsafe extern "system" fn(*mut c_void, u32) -> i32;
    type EvtCloseFn = unsafe extern "system" fn(*mut c_void) -> i32;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> isize;
        fn FreeLibrary(h_lib_module: isize) -> i32;
        fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
        fn GetLastError() -> u32;
    }

    struct LibGuard(isize);
    impl Drop for LibGuard {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    FreeLibrary(self.0);
                }
            }
        }
    }

    struct EvtHandleGuard(*mut c_void, EvtCloseFn);
    impl Drop for EvtHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    (self.1)(self.0);
                }
            }
        }
    }

    unsafe {
        let dll_w: Vec<u16> = "wevtapi.dll\0".encode_utf16().collect();
        let h_mod = LoadLibraryW(dll_w.as_ptr());
        if h_mod == 0 {
            return Err("wevtapi.dll unavailable".to_string());
        }
        let _lib = LibGuard(h_mod);

        let p_open = GetProcAddress(h_mod, b"EvtOpenChannelConfig\0".as_ptr());
        let p_get = GetProcAddress(h_mod, b"EvtGetChannelConfigProperty\0".as_ptr());
        let p_set = GetProcAddress(h_mod, b"EvtSetChannelConfigProperty\0".as_ptr());
        let p_save = GetProcAddress(h_mod, b"EvtSaveChannelConfig\0".as_ptr());
        let p_close = GetProcAddress(h_mod, b"EvtClose\0".as_ptr());
        if p_open.is_null()
            || p_get.is_null()
            || p_set.is_null()
            || p_save.is_null()
            || p_close.is_null()
        {
            return Err("wevtapi.dll channel config exports missing".to_string());
        }

        let evt_open: EvtOpenChannelConfigFn = std::mem::transmute(p_open);
        let evt_get: EvtGetChannelConfigPropertyFn = std::mem::transmute(p_get);
        let evt_set: EvtSetChannelConfigPropertyFn = std::mem::transmute(p_set);
        let evt_save: EvtSaveChannelConfigFn = std::mem::transmute(p_save);
        let evt_close: EvtCloseFn = std::mem::transmute(p_close);

        let channel_w: Vec<u16> = channel_name.encode_utf16().chain(Some(0)).collect();
        let h_cfg = evt_open(ptr::null_mut(), channel_w.as_ptr(), 0);
        if h_cfg.is_null() {
            return Err(format!(
                "EvtOpenChannelConfig failed (err={})",
                GetLastError()
            ));
        }
        let _cfg = EvtHandleGuard(h_cfg, evt_close);

        let mut prop = EvtVariant {
            u_val: 0,
            count: 0,
            type_id: 0,
        };
        let mut used: u32 = 0;
        if evt_get(
            h_cfg,
            EVT_CHANNEL_CONFIG_ENABLED,
            0,
            std::mem::size_of::<EvtVariant>() as u32,
            &mut prop,
            &mut used,
        ) == 0
        {
            return Err(format!(
                "EvtGetChannelConfigProperty failed (err={})",
                GetLastError()
            ));
        }

        if prop.u_val != 0 {
            return Ok(false);
        }

        let enable_val = EvtVariant {
            u_val: 1,
            count: 0,
            type_id: EVT_VAR_TYPE_BOOLEAN,
        };
        if evt_set(h_cfg, EVT_CHANNEL_CONFIG_ENABLED, 0, &enable_val) == 0 {
            return Err(format!(
                "EvtSetChannelConfigProperty failed (err={})",
                GetLastError()
            ));
        }
        if evt_save(h_cfg, 0) == 0 {
            return Err(format!(
                "EvtSaveChannelConfig failed (err={})",
                GetLastError()
            ));
        }

        Ok(true)
    }
}

async fn run_sensor_runtime(
    scm_managed: bool,
    once_mode: bool,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error>> {
    SERVICE_READY.store(false, AtomicOrdering::SeqCst);
    println!(
        "=== InsiEDR Enterprise Agent v{} ({}) ===",
        AGENT_VERSION,
        if scm_managed {
            "SCM Service"
        } else {
            "Console"
        }
    );

    // 0. Enable Windows Enterprise EDR Privileges (SeDebugPrivilege, SeSecurityPrivilege, SeBackupPrivilege, etc.)
    let (enabled_privs, failed_privs) =
        insiedr_core::core::privileges::enable_core_edr_privileges();
    if !enabled_privs.is_empty() {
        println!("[Privileges] Enabled: {}", enabled_privs.join(", "));
    }
    for (priv_name, err) in &failed_privs {
        eprintln!("[Privileges] Note: {priv_name} unavailable ({err})");
    }

    // 0b. Ensure Object Access auditing (Kernel Object / Handle Manipulation) is active for LSASS Security 4656/4663
    if let Err(e) = insiedr_core::core::privileges::ensure_object_access_auditing_enabled() {
        eprintln!("[AuditPolicy] Note: Object Access auditing not configured ({e}); ETW Kernel-Audit-API-Calls will provide LSASS coverage if active");
    } else {
        println!("[AuditPolicy] Windows Object Access auditing (Kernel Object / Handle Manipulation) active");
    }
    if let Err(e) = insiedr_core::core::privileges::ensure_security_log_auditing_enabled() {
        eprintln!("[AuditPolicy] Note: Logon/Process Creation auditing not configured ({e})");
    } else {
        println!("[AuditPolicy] Windows Security auditing (Logon, Credential Validation, Process Creation) active");
    }

    // 0c. Ensure Microsoft-Windows-WMI-Activity/Operational and Microsoft-Windows-PrintService/Operational channels are enabled
    match ensure_event_log_channel_enabled("Microsoft-Windows-WMI-Activity/Operational") {
        Ok(true) => println!("[WmiActivity] Enabled Microsoft-Windows-WMI-Activity/Operational event log channel"),
        Ok(false) => println!("[WmiActivity] Microsoft-Windows-WMI-Activity/Operational event log channel active"),
        Err(e) => eprintln!("[WmiActivity] Note: Microsoft-Windows-WMI-Activity/Operational channel not enabled ({e}); wmi-activity collector may report unsupported"),
    }
    match ensure_event_log_channel_enabled("Microsoft-Windows-PrintService/Operational") {
        Ok(true) => println!("[Print] Enabled Microsoft-Windows-PrintService/Operational event log channel"),
        Ok(false) => println!("[Print] Microsoft-Windows-PrintService/Operational event log channel active"),
        Err(e) => eprintln!("[Print] Note: Microsoft-Windows-PrintService/Operational channel not enabled ({e}); print-monitor collector may report unsupported"),
    }

    // 1. Enforce Resource Governor (Max 3.00% CPU via Windows Job Object hard cap)
    if let Err(e) = set_cpu_rate_cap(300) {
        eprintln!("[Governor] Note: Job Object CPU rate limiting skipped: {e}");
    } else {
        println!("[Governor] Windows Job Object CPU rate cap enforced at 3.00%");
    }

    let config = AgentConfig::load()?;
    AgentConfig::set_shared(&config);
    insiedr_core::collectors::keystroke_biometrics::set_runtime_keystroke_policy_enabled(
        config.keystroke_biometrics_enabled,
    );
    let production_config =
        std::path::PathBuf::from(insiedr_core::core::config::PRODUCTION_CONFIG_PATH);
    if !once_mode && config.active_config_path().as_ref() == Some(&production_config) {
        tokio::spawn(async move {
            // An update that fails is rolled back within minutes to a version that may not be
            // able to read encrypted values.
            tokio::time::sleep(CONFIG_SEAL_DELAY).await;
            match AgentConfig::convert_secrets_on_disk(&production_config, true) {
                Ok(0) => {}
                Ok(changed) => {
                    println!("[Config] Encrypted {changed} secret(s) in the configuration file")
                }
                Err(e) => eprintln!("[Config] Secrets stay in plain text: {e}"),
            }
        });
    }
    insiedr_core::control::isolate::resume_after_restart();
    println!("[Config] Agent ID  : {}", config.agent_id);
    println!("[Config] Server URL: {}", config.server_url);
    println!("[Config] Crypto    : {}", config.crypto_scheme);
    println!("[Config] Heartbeat : {}s", config.heartbeat_interval_secs);
    println!("[Config] Collection: {}s", config.collection_interval_secs);
    println!(
        "[Config] Autonomous: {}",
        if config.autonomous_containment_enabled {
            "ACTIVE (Containment Enabled)"
        } else {
            "AUDIT ONLY (Dry-Run Mode)"
        }
    );

    // Enforce Service DACL anti-tamper protection only when running as an SCM-managed Windows Service
    if scm_managed {
        if let Err(e) = insiedr_core::core::defense::harden_service_dacl("InsiEDR") {
            eprintln!("[Defense] Note: DACL hardening skipped (not running as InsiEDR service or insufficient access): {e}");
        } else {
            println!("[Defense] Anti-tamper DACL enforced for InsiEDR Service");
        }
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
        let (k_proc, dns, k_file) = session.provider_flags();
        let k_audit = session.is_kernel_audit_api_active();
        if k_proc && dns && k_file && k_audit {
            println!(
                "[ETW] Real-time Kernel ETW Session active with Autonomous IOA Engine (kernel_process={}, dns_client={}, kernel_file={}, kernel_audit_api={})",
                k_proc, dns, k_file, k_audit
            );
        } else {
            println!(
                "[ETW] Real-time Kernel ETW Session partial with Autonomous IOA Engine (kernel_process={}, dns_client={}, kernel_file={}, kernel_audit_api={})",
                k_proc, dns, k_file, k_audit
            );
        }
        if k_audit {
            println!("[ETW] Microsoft-Windows-Kernel-Audit-API-Calls: active");
        } else {
            eprintln!("[ETW] Microsoft-Windows-Kernel-Audit-API-Calls: unavailable (EnableTraceEx2 failed; requires Administrator/SYSTEM privileges)");
        }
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
        eprintln!(
            "[ETW] ETW Kernel Session unavailable (kernel_process=false, dns_client=false, kernel_file=false, kernel_audit_api=false); running in user-mode snapshot baseline mode"
        );
        eprintln!(
            "[ETW] Microsoft-Windows-Kernel-Audit-API-Calls: unavailable (ETW kernel session did not start)"
        );
    }
    if once_mode {
        if let Some(ref session) = _etw_session {
            let (k_proc, dns, k_file) = session.provider_flags();
            let k_audit = session.is_kernel_audit_api_active();
            let status = if k_proc && dns && k_file && k_audit {
                "success"
            } else if k_proc || dns || k_file || k_audit {
                "partial"
            } else {
                "unsupported"
            };
            println!(
                "[Once] etw: status={status} kernel_process={k_proc} dns_client={dns} kernel_file={k_file} kernel_audit_api={k_audit}"
            );
        } else {
            println!(
                "[Once] etw: status=unsupported kernel_process=false dns_client=false kernel_file=false kernel_audit_api=false"
            );
        }
    }

    // 3. Session 0 IPC Named Pipe Server (create first pipe instance synchronously before reporting SERVICE_RUNNING)
    // Run the blocking ConnectNamedPipe accept loop on a dedicated OS thread rather than
    // `tokio::task::spawn_blocking`, so Tokio runtime drop on `--once`/service stop cannot hang.
    let keystrokes_policy_flag =
        insiedr_core::collectors::keystroke_biometrics::runtime_keystroke_policy_flag().clone();
    // Another program holding the name must not stop collection, so the accept loop keeps trying.
    let initial_pipe_server = insiedr_core::core::ipc::NamedPipeServer::create_first(
        insiedr_core::core::ipc::IPC_PIPE_NAME,
    )
    .map_err(|e| eprintln!("[IPC] Pipe not available yet, possibly held by another program: {e}"))
    .ok();
    let initial_pipe_active = initial_pipe_server.is_some();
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

        let mut name_is_ours = initial_pipe_server.is_some();
        let mut next_server = initial_pipe_server;
        loop {
            if *pipe_shutdown_rx.borrow() {
                break;
            }
            let server_res = match next_server.take() {
                Some(srv) => Ok(srv),
                None if name_is_ours => {
                    insiedr_core::core::ipc::NamedPipeServer::create(insiedr_core::core::ipc::IPC_PIPE_NAME)
                }
                None => insiedr_core::core::ipc::NamedPipeServer::create_first(insiedr_core::core::ipc::IPC_PIPE_NAME),
            };
            match server_res {
                Ok(server) => {
                    name_is_ours = true;
                    if server.wait_for_client() {
                        // Before this instance can close: without any instance the name is free to take.
                        next_server =
                            insiedr_core::core::ipc::NamedPipeServer::create(insiedr_core::core::ipc::IPC_PIPE_NAME).ok();
                        let keystrokes_policy_flag = keystrokes_policy_flag.clone();
                        std::thread::spawn(move || {
                            while let Ok(msg_bytes) = server.read_message() {
                                if let Ok(msg_str) = std::str::from_utf8(&msg_bytes) {
                                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(msg_str) {
                                        let src = val.get("source").and_then(|s| s.as_str());
                                        match src {
                                            Some("insiedr-status-query") => {
                                                let status_resp = build_status_query_response(
                                                    keystrokes_policy_flag.load(AtomicOrdering::SeqCst),
                                                );
                                                let _ = server.write_message(status_resp.to_string().as_bytes());
                                            }
                                            Some("insiedr-amsi-provider") => {
                                                // Content is not logged: it can include script text and output is kept on disk.
                                                println!("[AMSI-IPC] AMSI telemetry received ({} bytes)", msg_str.len());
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
                                                    let corp_domains = AgentConfig::shared()
                                                        .map(|c| c.corporate_domains.clone())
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
                                                if !keystrokes_policy_flag.load(AtomicOrdering::SeqCst) {
                                                    continue;
                                                }
                                                if let Some((verified_sid, verified_user)) = verify_broker_session(&server, &val, "keystrokes") {
                                                    if let Some(pairs_val) = val.get("pairs").and_then(|p| p.as_array()) {
                                                        let backspace_count = val.get("backspace_count").and_then(|b| b.as_u64()).unwrap_or(0) as u32;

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
                                                        let total_keys = val
                                                            .get("total_keys")
                                                            .and_then(|t| t.as_u64())
                                                            .unwrap_or(pairs.len() as u64) as u32;
                                                        if !pairs.is_empty() || total_keys > 0 {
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
    println!(
        "[AMSI-IPC] Named Pipe Server active ({})",
        insiedr_core::core::ipc::IPC_PIPE_NAME
    );

    let loaded_matrix = insiedr_core::engine::policy_matrix::PolicyMatrix::load_or_default(
        std::path::Path::new(&config.policy_matrix_path),
    );
    let active_policy_version = loaded_matrix.policy_version.clone();
    insiedr_core::engine::policy_matrix::set_active_policy_matrix(loaded_matrix);

    // 4. Initialize SQLite WAL Spooler & Durable Command Ledger
    let (spooler, epoch, boot_generation, phase_offset_secs, mut open_window) =
        init_spooler_and_window(&config)?;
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

    // 5. Initialize Transport Client (encryption-only mode; enrollment disabled)
    let transport = Arc::new(InsiTransportClient::from_config(&config));

    // 6. Initialize all telemetry collectors + sensor health reporter
    let collectors: Vec<Arc<dyn Collector>> = vec![
        Arc::new(LogonCollector::new()),
        Arc::new(NetworkCollector::new()),
        Arc::new(UsbDeviceCollector::new()),
        Arc::new(BrowserHistoryCollector::new()),
        Arc::new(KeystrokeBiometricsCollector::with_shared_policy_flag(
            insiedr_core::collectors::keystroke_biometrics::runtime_keystroke_policy_flag().clone(),
        )),
        Arc::new(ActivityCollector::new()),
        Arc::new(ClipboardCollector::new()),
        Arc::new(NamedPipeCollector::new()),
        Arc::new(DriverMonitorCollector::new()),
        Arc::new(PersistenceCollector::new()),
        Arc::new(DecoyCollector::new()),
        Arc::new(UsnCollector::new()),
        Arc::new(ProcessWatcherCollector::new()),
        Arc::new(FileIntegrityCollector::new()),
        Arc::new(ShortTermEdrCollector::new()),
        Arc::new(EmailCollector::new()),
        Arc::new(DnsCollector::new()),
        Arc::new(LsassCollector::new()),
        Arc::new(WmiActivityCollector::new()),
        Arc::new(MemoryScannerCollector::new()),
        Arc::new(DataMovementCollector::new()),
        Arc::new(PrintMonitorCollector::new()),
        Arc::new(SensorHealthCollector::new()),
    ];

    let state_cache = Arc::new(AsyncMutex::new(TelemetryStateCache::new(
        config.snapshot_interval_secs,
    )));
    let (sender_tx, sender_rx) = mpsc::channel::<SenderCommand>(4);
    let window = Arc::new(Mutex::new(ServiceWindow {
        open: open_window,
        accounted_until_ms: chrono::Utc::now().timestamp_millis(),
        phase_offset_secs,
        spooler: spooler.clone(),
        sender: sender_tx.clone(),
    }));
    health::signals().start(
        chrono::Utc::now().timestamp_millis(),
        config.collection_interval_secs,
    );
    let status_provider = HostStatusProvider {
        local_ip,
        config_version: active_policy_version,
    };
    let mut cpu_tracker = CpuTracker::new();
    let sender_handle = if once_mode {
        drop(sender_rx);
        None
    } else {
        Some(tokio::spawn(run_unified_sender_loop(
            Arc::new(config.clone()),
            spooler.clone(),
            transport.clone(),
            state_cache.clone(),
            status_provider.clone(),
            None,
            sender_rx,
            move || (cpu_tracker.get_cpu_percent(), get_process_memory_mb()),
        )))
    };

    SERVICE_READY.store(true, AtomicOrdering::SeqCst);
    if scm_managed {
        update_scm_status(SERVICE_RUNNING, 0, 0, true);
    }
    let supervise_brokers = !once_mode && insiedr_core::core::session::is_session_zero();
    let broker_exe = supervise_brokers
        .then(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("insiedr-broker.exe")))
        })
        .flatten();
    if let Some(ref exe) = broker_exe {
        spawn_broker_supervision_check(exe, broker_check_in_flight(), &shutdown_rx);
    }

    let cycle_ctx = Arc::new(CycleContext {
        collectors,
        supervisor: TaskSupervisor::default(),
        window: window.clone(),
        spooler: spooler.clone(),
        engine: autonomous_engine.clone(),
        stop: shutdown_rx.clone(),
        config: config.clone(),
        sender: sender_tx.clone(),
        once_mode,
        outbox: Mutex::default(),
    });
    let mut cycles = tokio::task::JoinSet::new();
    let sample_secs = config.collection_interval_secs.max(1);
    let mut sample = tokio::time::interval(Duration::from_secs(sample_secs));
    sample.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut checkpoint =
        tokio::time::interval(Duration::from_secs(config.checkpoint_interval_secs.max(1)));
    checkpoint.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut broker_supervisor_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(10),
        Duration::from_secs(10),
    );
    broker_supervisor_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let inv_mem_interval_ms = (sample_secs.max(60) as i64) * 1_000;
    let mut last_inv_mem_ms: i64 = 0;
    let mut last_cycle_done_ms: i64 = 0;
    let mut cycle_failures: u32 = 0;
    let mut seal_failures: u32 = 0;
    // Set when the runtime cannot continue. The normal shutdown path still saves the open window.
    let mut fatal: Option<String> = None;
    while !*shutdown_rx.borrow() {
        if sender_handle.as_ref().is_some_and(|h| h.is_finished()) {
            fatal = Some("telemetry sender stopped unexpectedly".to_string());
            break;
        }
        if cycle_failures >= MAX_CONSECUTIVE_FAILURES {
            fatal = Some(format!(
                "{cycle_failures} consecutive collection cycles failed"
            ));
            break;
        }
        let bounds = lock_window(&window).active_mut().bounds;
        let now_ms = chrono::Utc::now().timestamp_millis();
        if now_ms >= bounds.end_unix_ms {
            if !cycles.is_empty() {
                if !wait_for_cycles(&mut cycles, &mut shutdown_rx, &mut cycle_failures, &window)
                    .await
                {
                    break;
                }
                last_cycle_done_ms = chrono::Utc::now().timestamp_millis();
            }
            let now_after_join = chrono::Utc::now().timestamp_millis();
            let missed_boundary = now_after_join - bounds.end_unix_ms > 5_000;
            if !once_mode
                && !missed_boundary
                && now_after_join.saturating_sub(last_cycle_done_ms) >= 500
            {
                let inv_mem_due = now_after_join.saturating_sub(last_inv_mem_ms) >= 15_000;
                if inv_mem_due {
                    last_inv_mem_ms = now_after_join;
                }
                let ctx = cycle_ctx.clone();
                cycles.spawn_blocking(move || collect_cycle(&ctx, inv_mem_due));
                if !wait_for_cycles(&mut cycles, &mut shutdown_rx, &mut cycle_failures, &window)
                    .await
                {
                    break;
                }
                last_cycle_done_ms = chrono::Utc::now().timestamp_millis();
            }
            let seal_now = chrono::Utc::now().timestamp_millis();
            let sealed = lock_window(&window).seal_open_window(seal_now);
            if let Err(e) = sealed {
                // The seal is one transaction, so the open window is intact and can be retried.
                seal_failures += 1;
                health::signals().seal_failures(seal_failures);
                eprintln!("[Window] Seal failed ({seal_failures}/{MAX_CONSECUTIVE_FAILURES}): {e}");
                if once_mode || seal_failures >= MAX_CONSECUTIVE_FAILURES {
                    fatal = Some(format!("window seal failed: {e}"));
                    break;
                }
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(SEAL_RETRY_DELAY) => continue,
                }
            }
            seal_failures = 0;
            health::signals().seal_failures(0);
            if missed_boundary {
                sample.reset_immediately();
            } else {
                sample.reset();
            }
            continue;
        }
        let wait_ms = bounds.end_unix_ms.saturating_sub(now_ms).max(0);
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            _ = tokio::time::sleep(Duration::from_millis(wait_ms as u64)) => continue,
            _ = checkpoint.tick() => {
                store_ioa_alerts(&cycle_ctx);
                let mut guard = lock_window(&window);
                if let Err(e) = spooler.save_open_window_checkpoint(guard.active_mut()) {
                    eprintln!("[Window] Checkpoint write warning: {e}");
                }
            }
            _ = broker_supervisor_tick.tick(), if broker_exe.is_some() => {
                if let Some(ref exe) = broker_exe {
                    spawn_broker_supervision_check(exe, broker_check_in_flight(), &shutdown_rx);
                }
            }
            Some(done) = cycles.join_next(), if !cycles.is_empty() => {
                cycle_failures = settle_cycle(done, cycle_failures, &window);
                last_cycle_done_ms = chrono::Utc::now().timestamp_millis();
                if once_mode {
                    if cycle_failures > 0 {
                        fatal = Some("collection cycle failed".to_string());
                    }
                    break;
                }
            }
            _ = sample.tick(), if cycles.is_empty() => {
                let now_tick = chrono::Utc::now().timestamp_millis();
                let inv_mem_due = now_tick.saturating_sub(last_inv_mem_ms) >= inv_mem_interval_ms;
                if inv_mem_due {
                    last_inv_mem_ms = now_tick;
                }
                let ctx = cycle_ctx.clone();
                cycles.spawn_blocking(move || collect_cycle(&ctx, inv_mem_due));
            }
        }
    }
    // Save first: Windows may end the process during a shutdown before collection finishes.
    if !once_mode {
        let mut guard = lock_window(&window);
        if let Err(e) = spooler.save_open_window_checkpoint(guard.active_mut()) {
            eprintln!("[Window] Checkpoint write warning: {e}");
        }
    }
    let drained = tokio::time::timeout(STOP_COLLECTION_WAIT, async {
        while let Some(done) = cycles.join_next().await {
            cycle_failures = settle_cycle(done, cycle_failures, &window);
        }
    })
    .await;
    if drained.is_err() {
        eprintln!("[Collector] Collection still running at shutdown; saving the window without it");
        lock_window(&window)
            .open
            .add_gap_reason("shutdown_during_collection");
    }
    store_ioa_alerts(&cycle_ctx);
    flush_events(&cycle_ctx);

    SERVICE_READY.store(false, AtomicOrdering::SeqCst);
    let saved = {
        let mut guard = lock_window(&window);
        if once_mode {
            guard.seal_open_window(chrono::Utc::now().timestamp_millis())
        } else {
            spooler.save_open_window_checkpoint(guard.active_mut())
        }
    };
    if let Err(e) = saved {
        eprintln!("[Window] Failed saving the open window at shutdown: {e}");
        fatal.get_or_insert_with(|| format!("saving the open window failed: {e}"));
    }
    if let Some(handle) = sender_handle {
        // The channel is small, so the send itself can block on a busy sender.
        let _ = tokio::time::timeout(STOP_SENDER_WAIT, async {
            let _ = sender_tx.send(SenderCommand::Shutdown).await;
            let _ = handle.await;
        })
        .await;
    } else {
        let mut cpu = CpuTracker::new();
        execute_scheduled_slot(
            &config,
            &spooler,
            &transport,
            &state_cache,
            &mut SenderRuntimeState::new(),
            &status_provider,
            || (cpu.get_cpu_percent(), get_process_memory_mb()),
        )
        .await;
    }
    if once_mode {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let coverage = insiedr_core::core::session::inspect_broker_coverage();
        let active_interactive_sessions: Vec<u32> = coverage
            .active_sessions
            .iter()
            .map(|s| s.session_id)
            .collect();
        let connected_broker_sessions = insiedr_core::core::session::BrokerSessionStore::global()
            .lock()
            .map(|store| store.connected_session_ids(now_ms, BROKER_STALE_AFTER_MS))
            .unwrap_or_default();
        println!(
            "[Once] broker-ipc: pipe_active={} active_interactive_sessions={:?} running_broker_sessions={:?} connected_broker_sessions={:?}",
            initial_pipe_active,
            active_interactive_sessions,
            coverage.running_broker_sessions,
            connected_broker_sessions
        );
    }
    if let Some(reason) = fatal {
        return Err(reason.into());
    }
    if once_mode {
        println!("[Execution] One-shot cycle complete (--once). Exiting.");
    } else {
        println!("[SCM] Service shutdown complete.");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_query_response_preserves_legacy_keys_and_adds_broker_fields() {
        let resp = build_status_query_response(true);
        // Existing keys
        assert_eq!(resp["ok"], serde_json::json!(true));
        assert!(resp.get("ready").and_then(|v| v.as_bool()).is_some());
        assert_eq!(resp["service"], serde_json::json!(SERVICE_NAME));
        assert_eq!(resp["version"], serde_json::json!(AGENT_VERSION));
        assert!(resp.get("pid").and_then(|v| v.as_u64()).is_some());
        assert!(resp.get("scm_managed").and_then(|v| v.as_bool()).is_some());
        assert!(resp.get("health").and_then(|v| v.as_str()).is_some());
        assert!(resp.get("etw_active").and_then(|v| v.as_bool()).is_some());
        assert_eq!(
            resp["keystroke_biometrics_enabled"],
            serde_json::json!(true)
        );

        // Additive broker supervision keys
        assert!(resp
            .get("service_session_id")
            .and_then(|v| v.as_u64())
            .is_some());
        assert!(resp
            .get("active_interactive_sessions")
            .and_then(|v| v.as_array())
            .is_some());
        assert!(resp
            .get("running_broker_sessions")
            .and_then(|v| v.as_array())
            .is_some());
        assert!(resp
            .get("connected_broker_sessions")
            .and_then(|v| v.as_array())
            .is_some());
        assert!(resp
            .get("session_zero_broker_pids")
            .and_then(|v| v.as_array())
            .is_some());
        assert!(resp
            .get("supervisor_privilege_unavailable")
            .and_then(|v| v.as_bool())
            .is_some());
        assert!(resp.get("broker_supervisor_error").is_some());
    }

    #[test]
    fn broker_check_guard_resets_in_flight_on_drop_and_panic() {
        let flag = Arc::new(AtomicBool::new(true));
        {
            let _guard = BrokerCheckGuard(flag.clone());
            assert!(flag.load(AtomicOrdering::SeqCst));
        }
        assert!(!flag.load(AtomicOrdering::SeqCst));

        flag.store(true, AtomicOrdering::SeqCst);
        let flag_clone = flag.clone();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = BrokerCheckGuard(flag_clone);
            panic!("simulated panic inside broker check");
        }));
        assert!(res.is_err());
        assert!(!flag.load(AtomicOrdering::SeqCst));
    }

    #[test]
    fn format_once_collector_summary_formats_success() {
        let result = CollectorResult::success(
            "wmi-activity",
            "2026-12-09T18:00:00.000Z",
            serde_json::json!({ "coverage_status": "active" }),
            QualityFlags {
                exact: true,
                partial: false,
                elevated: true,
                heuristic: false,
            },
        );
        let summary = format_once_collector_summary(&result);
        assert_eq!(
            summary,
            "wmi-activity: status=success success=true exact=true partial=false elevated=true coverage=active detail=-"
        );
    }

    #[test]
    fn format_once_collector_summary_formats_unsupported_with_reason() {
        let result = CollectorResult::unsupported(
            "print-monitor",
            "2026-12-09T18:00:00.000Z",
            serde_json::json!({
                "coverage_status": "unsupported",
                "reason": "PrintService/Operational channel disabled"
            }),
            "PrintService/Operational channel disabled",
            QualityFlags {
                exact: false,
                partial: false,
                elevated: false,
                heuristic: false,
            },
        );
        let summary = format_once_collector_summary(&result);
        assert!(summary.starts_with("print-monitor: status=unsupported success=false exact=false partial=false elevated=false coverage=unsupported"));
        assert!(summary.contains("reason=PrintService/Operational channel disabled"));
        assert!(
            summary.contains("error=UnsupportedSource:PrintService/Operational channel disabled")
        );
    }

    #[test]
    fn format_once_collector_summary_surfaces_logon_security_log_diagnostics() {
        let mut result = CollectorResult::success(
            "logon",
            "2026-12-09T18:00:00.000Z",
            serde_json::json!({
                "security_log_status": "unavailable",
                "security_log_error": "ERROR_ACCESS_DENIED (5)"
            }),
            QualityFlags {
                exact: false,
                partial: true,
                elevated: false,
                heuristic: false,
            },
        );
        result.error = Some("Security event log unavailable".into());
        let summary = format_once_collector_summary(&result);
        assert!(summary.contains("logon: status=success success=true exact=false partial=true elevated=false coverage=unavailable"));
        assert!(summary.contains("security_log_error=ERROR_ACCESS_DENIED (5)"));
        assert!(summary.contains("error=CollectorError:Security event log unavailable"));
    }

    #[test]
    fn format_once_collector_summary_surfaces_print_monitor_fields() {
        let result = CollectorResult::success(
            "print-monitor",
            "2026-12-09T18:00:00.000Z",
            serde_json::json!({
                "print_jobs_status": "unavailable",
                "availability_reason": "Microsoft-Windows-PrintService/Operational disabled"
            }),
            QualityFlags {
                exact: false,
                partial: true,
                elevated: false,
                heuristic: false,
            },
        );
        let summary = format_once_collector_summary(&result);
        assert!(summary.contains("print-monitor: status=success success=true exact=false partial=true elevated=false coverage=unavailable"));
        assert!(summary
            .contains("availability_reason=Microsoft-Windows-PrintService/Operational disabled"));
    }

    #[test]
    fn format_once_collector_summary_surfaces_usn_volumes_and_errors() {
        let result = CollectorResult::success(
            "usn-monitor",
            "2026-12-09T18:00:00.000Z",
            serde_json::json!({
                "coverage_status": "partial",
                "volumes_read": 1,
                "errors": ["D:\\: access denied"]
            }),
            QualityFlags {
                exact: false,
                partial: true,
                elevated: true,
                heuristic: false,
            },
        );
        let summary = format_once_collector_summary(&result);
        assert!(summary.contains("usn-monitor: status=success success=true exact=false partial=true elevated=true coverage=partial"));
        assert!(summary.contains("volumes_read=1"));
        assert!(summary.contains("errors=[\"D:\\\\: access denied\"]"));
    }
}
