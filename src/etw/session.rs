use log::{debug, info, warn};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use tokio::sync::broadcast;
use windows::core::{GUID, PCWSTR};
use windows::Win32::Foundation::ERROR_ALREADY_EXISTS;
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, ENABLE_TRACE_PARAMETERS, ENABLE_TRACE_PARAMETERS_VERSION_2,
    EVENT_FILTER_DESCRIPTOR, EVENT_FILTER_TYPE_EVENT_ID, EVENT_RECORD, EVENT_TRACE_CONTROL_QUERY,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_FLAG_PROCESS, EVENT_TRACE_LOGFILEW,
    EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EVENT_TRACE_SYSTEM_LOGGER_MODE,
    PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    WNODE_FLAG_TRACED_GUID,
};

use crate::etw::parser::{
    parse_event_record, DNS_CLIENT_GUID, KERNEL_AUDIT_API_CALLS_GUID, KERNEL_FILE_GUID,
    KERNEL_NETWORK_GUID, KERNEL_PROCESS_GUID,
};
use crate::etw::types::EtwEvent;

const SESSION_NAME_W: PCWSTR = windows::core::w!("InsiEDR-Kernel-Trace");
/// Only a system logger reports the command line and the account of every new program.
const PROCESS_SESSION_NAME_W: PCWSTR = windows::core::w!("InsiEDR-Process-Trace");
/// Files are opened by the thousand. In a session of their own they cannot push out other events.
const FILE_SESSION_NAME_W: PCWSTR = windows::core::w!("InsiEDR-File-Trace");

/// Settings of a real-time session, followed by room for its name.
fn trace_properties(system_logger: bool) -> Vec<u8> {
    let size =
        std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + 2 * (260 * std::mem::size_of::<u16>());
    let mut buffer = vec![0u8; size];
    let props = buffer.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    unsafe {
        (*props).Wnode.BufferSize = size as u32;
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        // Time stamps from the PC's own clock. The default counter would miss every later correction of it.
        (*props).Wnode.ClientContext = 2;
        (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        if system_logger {
            (*props).Wnode.Guid = GUID::from_u128(0x5b0c6f0e_3a52_4f0b_9d3e_6a1f2c7d8e94);
            (*props).LogFileMode |= EVENT_TRACE_SYSTEM_LOGGER_MODE;
            (*props).EnableFlags = EVENT_TRACE_FLAG_PROCESS;
        }
        // Larger buffers so bursts of file events do not make ETW discard events (DNS included)
        // before the callback catches up. Sizes in KB: 64 KB x 32..256 buffers.
        (*props).BufferSize = 64;
        (*props).MinimumBuffers = 32;
        (*props).MaximumBuffers = 256;
        (*props).FlushTimer = 1; // seconds; the shortest delay ETW offers
        (*props).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    }
    buffer
}

fn stop_trace(session: CONTROLTRACE_HANDLE, name: PCWSTR) {
    let mut props = trace_properties(false);
    unsafe {
        let _ = ControlTraceW(
            session,
            name,
            props.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

/// Events that Windows discarded since the last call because they were read too slowly, by session.
pub fn newly_discarded_events() -> Vec<(String, u64)> {
    static SEEN: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    [SESSION_NAME_W, PROCESS_SESSION_NAME_W, FILE_SESSION_NAME_W]
        .into_iter()
        .zip(&SEEN)
        .filter_map(|(name, seen)| {
            let mut props = trace_properties(false);
            let props = props.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
            let session = CONTROLTRACE_HANDLE::default();
            let discarded = unsafe {
                if ControlTraceW(session, name, props, EVENT_TRACE_CONTROL_QUERY).0 != 0 {
                    return None;
                }
                // A lost buffer held many events. Counted as one, it still shows the gap.
                u64::from((*props).EventsLost) + u64::from((*props).RealTimeBuffersLost)
            };
            let new = discarded.saturating_sub(seen.swap(discarded, Ordering::Relaxed));
            let name = unsafe { name.to_string() }.unwrap_or_default();
            (new > 0).then_some((name, new))
        })
        .collect()
}

/// Starts a session. One left behind by a crash is stopped first.
fn start_trace(name: PCWSTR, system_logger: bool) -> Result<CONTROLTRACE_HANDLE, String> {
    let mut session = CONTROLTRACE_HANDLE::default();
    let mut start = || {
        let mut props = trace_properties(system_logger);
        let props = props.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        unsafe { StartTraceW(&mut session, name, props) }
    };
    let mut status = start();
    if status == ERROR_ALREADY_EXISTS {
        info!("Existing ETW trace session found; stopping prior session...");
        stop_trace(CONTROLTRACE_HANDLE::default(), name);
        status = start();
    }
    if status.0 != 0 {
        return Err(format!(
            "StartTraceW failed with Win32 error code: {status:?}"
        ));
    }
    Ok(session)
}

/// Reads a session on a thread of its own until the session is stopped.
fn read_trace(
    name: PCWSTR,
    tx: &broadcast::Sender<EtwEvent>,
    is_running: Arc<AtomicBool>,
) -> Result<(PROCESSTRACE_HANDLE, JoinHandle<()>), String> {
    let tx_raw = Box::into_raw(Box::new(tx.clone()));
    let mut logfile = EVENT_TRACE_LOGFILEW::default();
    logfile.LoggerName = windows::core::PWSTR(name.as_ptr() as *mut u16);
    logfile.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(etw_event_callback);
    logfile.Context = tx_raw as *mut core::ffi::c_void;

    let trace_handle = unsafe { OpenTraceW(&mut logfile) };
    if trace_handle.Value == 0 || trace_handle.Value == !0 {
        drop(unsafe { Box::from_raw(tx_raw) });
        return Err("OpenTraceW returned invalid trace handle".to_string());
    }

    let tx_raw_addr = tx_raw as usize;
    let thread = std::thread::Builder::new()
        .name("insiedr-etw-pump".to_string())
        .spawn(move || {
            debug!("ETW ProcessTrace pump thread started");
            let mut handles = [trace_handle];
            let p_res = unsafe { ProcessTrace(&mut handles, None, None) };
            debug!("ETW ProcessTrace pump thread terminated with status: {p_res:?}");
            is_running.store(false, Ordering::SeqCst);
            // Free the boxed sender when the trace loop exits
            drop(unsafe { Box::from_raw(tx_raw_addr as *mut broadcast::Sender<EtwEvent>) });
        })
        .map_err(|e| format!("Failed to spawn ETW pump thread: {e}"))?;
    Ok((trace_handle, thread))
}

/// A session beside the main one.
struct SideTrace {
    name: PCWSTR,
    session: CONTROLTRACE_HANDLE,
    reader: PROCESSTRACE_HANDLE,
    thread: JoinHandle<()>,
}

impl SideTrace {
    /// Reads file events, or else the process records of a system logger.
    fn start(
        name: PCWSTR,
        file_events: bool,
        tx: &broadcast::Sender<EtwEvent>,
    ) -> Result<Self, String> {
        let session = start_trace(name, !file_events)?;
        if file_events {
            // Only events with a path (Create | DeletePath | RenamePath | CreateNewFile)
            let status =
                unsafe { EnableTraceEx2(session, &KERNEL_FILE_GUID, 1, 4, 0x1C80, 0, 0, None) };
            if status.0 != 0 {
                stop_trace(session, name);
                return Err(format!("EnableTraceEx2 returned {status:?}"));
            }
        }
        let (reader, thread) =
            read_trace(name, tx, Arc::default()).inspect_err(|_| stop_trace(session, name))?;
        Ok(Self {
            name,
            session,
            reader,
            thread,
        })
    }

    fn stop(self) {
        stop_trace(self.session, self.name);
        let _ = unsafe { CloseTrace(self.reader) };
        let _ = self.thread.join();
    }
}

pub struct EtwSession {
    session_handle: CONTROLTRACE_HANDLE,
    trace_handle: PROCESSTRACE_HANDLE,
    is_running: Arc<AtomicBool>,
    kernel_process_active: Arc<AtomicBool>,
    dns_client_active: Arc<AtomicBool>,
    kernel_file_active: Arc<AtomicBool>,
    kernel_audit_api_active: Arc<AtomicBool>,
    kernel_network_active: bool,
    worker_handle: Option<JoinHandle<()>>,
    process_log: Option<SideTrace>,
    file_trace: Option<SideTrace>,
    event_tx: broadcast::Sender<EtwEvent>,
}

unsafe impl Send for EtwSession {}
unsafe impl Sync for EtwSession {}

impl EtwSession {
    pub fn start() -> Result<Self, String> {
        // File activity comes in bursts; a small channel would lose process starts with it.
        let (tx, _) = broadcast::channel(16_384);

        let session_handle = start_trace(SESSION_NAME_W, false)?;
        info!(
            "ETW Kernel Session started successfully (Handle: {:?})",
            session_handle
        );

        // Enable Providers: Kernel-Process (PROCESS | IMAGE = 0x50), DNS-Client, Kernel-Audit-API-Calls,
        // Kernel-Network
        let (k_proc_ok, dns_ok, k_audit_ok, k_net_ok) = unsafe {
            // Kernel-Process Provider (WINEVENT_KEYWORD_PROCESS=0x10 | WINEVENT_KEYWORD_IMAGE=0x40)
            let k_res = EnableTraceEx2(
                session_handle,
                &KERNEL_PROCESS_GUID,
                1,    // EVENT_CONTROL_CODE_ENABLE_PROVIDER
                4,    // TRACE_LEVEL_INFORMATION
                0x50, // Process | Image; everything else would only cost CPU
                0,    // MatchAllKeyword
                0,
                None,
            );
            if k_res.0 != 0 {
                warn!("EnableTraceEx2 for Kernel-Process returned: {:?}", k_res);
            } else {
                info!("Enabled Microsoft-Windows-Kernel-Process ETW provider");
            }

            // DNS-Client Provider (match all operational DNS query keywords)
            let d_res =
                EnableTraceEx2(session_handle, &DNS_CLIENT_GUID, 1, 4, u64::MAX, 0, 0, None);
            if d_res.0 != 0 {
                warn!("EnableTraceEx2 for DNS-Client returned: {:?}", d_res);
            } else {
                info!("Enabled Microsoft-Windows-DNS-Client ETW provider");
            }

            // Kernel-Audit-API-Calls Provider: zero-SACL OpenProcess monitoring for LSASS protection
            let a_res = EnableTraceEx2(
                session_handle,
                &KERNEL_AUDIT_API_CALLS_GUID,
                1,
                4,
                u64::MAX,
                0,
                0,
                None,
            );
            if a_res.0 != 0 {
                warn!(
                    "EnableTraceEx2 for Kernel-Audit-API-Calls returned: {:?}",
                    a_res
                );
            } else {
                info!("Enabled Microsoft-Windows-Kernel-Audit-API-Calls ETW provider");
            }

            // Kernel-Network Provider (IPV4=0x10 | IPV6=0x20). It also reports every packet, so only
            // connects, accepts and closes are let through. Laid out as EVENT_FILTER_EVENT_ID:
            // FilterIn, number of events, events.
            let ids: [u16; 8] = [1, 6, 12, 13, 15, 28, 29, 31];
            let mut filter = EVENT_FILTER_DESCRIPTOR {
                Ptr: ids.as_ptr() as u64,
                Size: std::mem::size_of_val(&ids) as u32,
                Type: EVENT_FILTER_TYPE_EVENT_ID,
            };
            let params = ENABLE_TRACE_PARAMETERS {
                Version: ENABLE_TRACE_PARAMETERS_VERSION_2,
                EnableFilterDesc: &mut filter,
                FilterDescCount: 1,
                ..Default::default()
            };
            let params: *const ENABLE_TRACE_PARAMETERS = &params;
            let n_res = EnableTraceEx2(
                session_handle,
                &KERNEL_NETWORK_GUID,
                1,
                4,
                0x30,
                0,
                0,
                Some(params),
            );
            if n_res.0 != 0 {
                warn!("EnableTraceEx2 for Kernel-Network returned: {:?}", n_res);
            } else {
                info!("Enabled Microsoft-Windows-Kernel-Network ETW provider");
            }
            (k_res.0 == 0, d_res.0 == 0, a_res.0 == 0, n_res.0 == 0)
        };

        if !k_proc_ok && !dns_ok && !k_audit_ok {
            stop_trace(session_handle, SESSION_NAME_W);
            return Err(
                "No ETW providers could be enabled (elevation or Performance Log Users required)"
                    .to_string(),
            );
        }

        let is_running = Arc::new(AtomicBool::new(true));
        let (trace_handle, worker_handle) = read_trace(SESSION_NAME_W, &tx, is_running.clone())
            .inspect_err(|_| stop_trace(session_handle, SESSION_NAME_W))?;

        let process_log = SideTrace::start(PROCESS_SESSION_NAME_W, false, &tx)
            .inspect_err(|e| warn!("Programs that end at once will have no command line: {e}"))
            .ok();
        let file_trace = SideTrace::start(FILE_SESSION_NAME_W, true, &tx)
            .inspect_err(|e| warn!("File activity will not be seen: {e}"))
            .ok();

        Ok(Self {
            session_handle,
            trace_handle,
            is_running,
            kernel_process_active: Arc::new(AtomicBool::new(k_proc_ok)),
            dns_client_active: Arc::new(AtomicBool::new(dns_ok)),
            kernel_file_active: Arc::new(AtomicBool::new(file_trace.is_some())),
            kernel_audit_api_active: Arc::new(AtomicBool::new(k_audit_ok)),
            kernel_network_active: k_net_ok,
            worker_handle: Some(worker_handle),
            process_log,
            file_trace,
            event_tx: tx,
        })
    }

    pub fn provider_flags(&self) -> (bool, bool, bool) {
        (
            self.kernel_process_active.load(Ordering::SeqCst),
            self.dns_client_active.load(Ordering::SeqCst),
            self.kernel_file_active.load(Ordering::SeqCst),
        )
    }

    pub fn is_kernel_audit_api_active(&self) -> bool {
        self.kernel_audit_api_active.load(Ordering::SeqCst)
    }

    pub fn is_kernel_network_active(&self) -> bool {
        self.kernel_network_active
    }

    /// Whether command lines and accounts of new programs come from the kernel itself.
    pub fn is_process_log_active(&self) -> bool {
        self.process_log.is_some()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<EtwEvent> {
        self.event_tx.subscribe()
    }

    pub fn is_active(&self) -> bool {
        self.is_running.load(Ordering::SeqCst)
    }

    pub fn stop(&mut self) {
        if !self.is_running.swap(false, Ordering::SeqCst) {
            return;
        }

        stop_trace(self.session_handle, SESSION_NAME_W);
        let _ = unsafe { CloseTrace(self.trace_handle) };
        if let Some(handle) = self.worker_handle.take() {
            let _ = handle.join();
        }
        for side in [self.process_log.take(), self.file_trace.take()]
            .into_iter()
            .flatten()
        {
            side.stop();
        }

        info!("ETW Kernel Session stopped cleanly");
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        self.stop();
    }
}

unsafe extern "system" fn etw_event_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let rec = &*record;
    if rec.UserContext.is_null() {
        return;
    }

    let tx = &*(rec.UserContext as *const broadcast::Sender<EtwEvent>);

    if let Some(mut event) = parse_event_record(record) {
        // Kernel-Process start events carry no command line, which the IOA rules need.
        if let EtwEvent::ProcessStart(start) = &mut event {
            if start.command_line.is_empty() {
                start.command_line =
                    crate::core::session::query_process_command_line(start.pid).unwrap_or_default();
            }
        }
        // Files are opened by the hundred thousand and only the hub reads those events. On the shared
        // channel they pushed out process starts, so they go straight into the hub buffer. Nobody else
        // reads the connections and process details either.
        if matches!(
            event,
            EtwEvent::FileIo(_) | EtwEvent::NetworkEvent(_) | EtwEvent::ProcessDetails(_)
        ) {
            crate::etw::hub::EtwCollectorHub::global().push_event(event);
            return;
        }
        // DNS lookups and LSASS OpenProcess events are rare. Through the shared broadcast channel they
        // could be dropped whenever the consumer lagged, so they go straight into the hub buffer too.
        // They are still broadcast for the IOA engine; the hub consumer skips them.
        if matches!(event, EtwEvent::DnsQuery(_) | EtwEvent::LsassOpenProcess(_)) {
            crate::etw::hub::EtwCollectorHub::global().push_event(event.clone());
        }
        let _ = tx.send(event);
    }
}
