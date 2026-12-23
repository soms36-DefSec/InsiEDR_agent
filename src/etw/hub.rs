use chrono::{DateTime, Utc};
use log::{debug, info, warn};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

use crate::collectors::data_movement::{
    classify_non_usb_destination_with, filename_lower, resolve_mapped_drive_unc,
};
use crate::collectors::usb_devices::UsbDeviceMonitor;
use crate::core::session::ProcessRegistry;
use crate::etw::session::{newly_discarded_events, EtwSession};
use crate::etw::types::{
    EtwDnsQuery, EtwEvent, EtwFileIo, EtwFileOp, EtwLsassOpenProcess, EtwNetworkEvent,
    EtwProcessStart, EtwProcessStop,
};

pub const MAX_ETW_BUFFER_LEN: usize = 20_000;

#[derive(Default)]
pub struct EtwBuffers {
    pub process_starts: Vec<EtwProcessStart>,
    pub process_stops: Vec<EtwProcessStop>,
    pub dns_queries: Vec<EtwDnsQuery>,
    pub network_events: Vec<EtwNetworkEvent>,
    pub file_ios: Vec<EtwFileIo>,
    /// (pid, path) of the opens in `file_ios`.
    pub opened_files: HashSet<(u32, String)>,
    /// Making room again would not help before the next reading.
    pub files_full: bool,
    pub lsass_open_processes: Vec<EtwLsassOpenProcess>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EtwHealthSnapshot {
    pub etw_active: bool,
    pub kernel_process_etw_active: bool,
    pub dns_client_etw_active: bool,
    pub kernel_file_etw_active: bool,
    pub hub_lagged_events: u64,
    pub ioa_lagged_events: u64,
    pub dropped_process_starts: u64,
    pub dropped_process_stops: u64,
    pub dropped_dns_queries: u64,
    pub dropped_file_ios: u64,
    pub total_dropped_events: u64,
    pub last_event_at: Option<String>,
    pub coverage_gap: bool,
    pub last_gap_reason: Option<String>,
}

pub struct EtwCollectorHub {
    buffers: Arc<Mutex<EtwBuffers>>,
    active: Arc<AtomicBool>,
    kernel_process_active: Arc<AtomicBool>,
    dns_client_active: Arc<AtomicBool>,
    kernel_file_active: Arc<AtomicBool>,
    kernel_audit_api_active: Arc<AtomicBool>,
    kernel_network_active: Arc<AtomicBool>,
    process_log_active: Arc<AtomicBool>,
    hub_lagged_events: Arc<AtomicU64>,
    ioa_lagged_events: Arc<AtomicU64>,
    dropped_process_starts: Arc<AtomicU64>,
    dropped_process_stops: Arc<AtomicU64>,
    dropped_dns_queries: Arc<AtomicU64>,
    dropped_file_ios: Arc<AtomicU64>,
    last_event_unix_ms: Arc<AtomicI64>,
    last_gap_reason: Arc<Mutex<Option<String>>>,
}

impl Clone for EtwCollectorHub {
    fn clone(&self) -> Self {
        Self {
            buffers: self.buffers.clone(),
            active: self.active.clone(),
            kernel_process_active: self.kernel_process_active.clone(),
            dns_client_active: self.dns_client_active.clone(),
            kernel_file_active: self.kernel_file_active.clone(),
            kernel_audit_api_active: self.kernel_audit_api_active.clone(),
            kernel_network_active: self.kernel_network_active.clone(),
            process_log_active: self.process_log_active.clone(),
            hub_lagged_events: self.hub_lagged_events.clone(),
            ioa_lagged_events: self.ioa_lagged_events.clone(),
            dropped_process_starts: self.dropped_process_starts.clone(),
            dropped_process_stops: self.dropped_process_stops.clone(),
            dropped_dns_queries: self.dropped_dns_queries.clone(),
            dropped_file_ios: self.dropped_file_ios.clone(),
            last_event_unix_ms: self.last_event_unix_ms.clone(),
            last_gap_reason: self.last_gap_reason.clone(),
        }
    }
}

/// A build or an unpack makes more files than fit. Only files that leave the PC are reported, each with the
/// file of the same name it was copied from. Of all others, only the newest quarter stays.
fn drop_files_that_stay(buf: &mut EtwBuffers) {
    let mut outside = HashMap::new(); // by drive, because asking Windows takes time
    let mut leaves_pc = |path: &str| match path.get(..2).filter(|drive| drive.ends_with(':')) {
        Some(drive) => {
            // shortcut: files received over Bluetooth go too, ask for the process name if a flood hides them
            classify_non_usb_destination_with(path, None, |_| None).is_some()
                || *outside.entry(drive.to_string()).or_insert_with(|| {
                    let usb = UsbDeviceMonitor::global().resolve_path_to_usb(path, None);
                    usb.is_some() || resolve_mapped_drive_unc(drive).is_some()
                })
        }
        None => true, // a network share, or a volume without a letter
    };
    let names: HashSet<String> = buf
        .file_ios
        .iter()
        .filter(|f| f.op != EtwFileOp::Read && leaves_pc(&f.file_path))
        .map(|f| filename_lower(&f.file_path))
        .collect();
    let mut older = buf.file_ios.len() / 4 * 3;
    buf.file_ios.retain(|f| {
        older = older.saturating_sub(1);
        older == 0 || names.contains(&filename_lower(&f.file_path))
    });
    buf.opened_files = buf
        .file_ios
        .iter()
        .filter(|f| f.op == EtwFileOp::Read)
        .map(|f| (f.pid, f.file_path.clone()))
        .collect();
}

static GLOBAL_HUB: std::sync::OnceLock<EtwCollectorHub> = std::sync::OnceLock::new();

impl EtwCollectorHub {
    pub fn new() -> Self {
        Self {
            buffers: Arc::new(Mutex::new(EtwBuffers::default())),
            active: Arc::new(AtomicBool::new(false)),
            kernel_process_active: Arc::new(AtomicBool::new(false)),
            dns_client_active: Arc::new(AtomicBool::new(false)),
            kernel_file_active: Arc::new(AtomicBool::new(false)),
            kernel_audit_api_active: Arc::new(AtomicBool::new(false)),
            kernel_network_active: Arc::new(AtomicBool::new(false)),
            process_log_active: Arc::new(AtomicBool::new(false)),
            hub_lagged_events: Arc::new(AtomicU64::new(0)),
            ioa_lagged_events: Arc::new(AtomicU64::new(0)),
            dropped_process_starts: Arc::new(AtomicU64::new(0)),
            dropped_process_stops: Arc::new(AtomicU64::new(0)),
            dropped_dns_queries: Arc::new(AtomicU64::new(0)),
            dropped_file_ios: Arc::new(AtomicU64::new(0)),
            last_event_unix_ms: Arc::new(AtomicI64::new(0)),
            last_gap_reason: Arc::new(Mutex::new(None)),
        }
    }

    pub fn global() -> &'static EtwCollectorHub {
        GLOBAL_HUB.get_or_init(EtwCollectorHub::new)
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    pub fn is_kernel_process_active(&self) -> bool {
        self.is_active() && self.kernel_process_active.load(Ordering::SeqCst)
    }

    pub fn is_dns_client_active(&self) -> bool {
        self.is_active() && self.dns_client_active.load(Ordering::SeqCst)
    }

    pub fn is_kernel_file_active(&self) -> bool {
        self.is_active() && self.kernel_file_active.load(Ordering::SeqCst)
    }

    pub fn is_kernel_audit_api_active(&self) -> bool {
        self.is_active() && self.kernel_audit_api_active.load(Ordering::SeqCst)
    }

    pub fn set_provider_status(&self, kernel_process: bool, dns_client: bool, kernel_file: bool) {
        self.kernel_process_active
            .store(kernel_process, Ordering::SeqCst);
        self.dns_client_active.store(dns_client, Ordering::SeqCst);
        self.kernel_file_active.store(kernel_file, Ordering::SeqCst);
    }

    pub fn set_kernel_audit_api_active(&self, active: bool) {
        self.kernel_audit_api_active.store(active, Ordering::SeqCst);
    }

    /// `process_log`: command lines and accounts of new programs arrive as events of their own.
    pub fn set_connection_and_process_log_status(&self, network: bool, process_log: bool) {
        self.kernel_network_active.store(network, Ordering::SeqCst);
        self.process_log_active.store(process_log, Ordering::SeqCst);
    }

    fn set_gap_reason(&self, reason: String) {
        if let Ok(mut guard) = self.last_gap_reason.lock() {
            *guard = Some(reason);
        }
    }

    pub fn push_event(&self, event: EtwEvent) {
        self.last_event_unix_ms
            .store(Utc::now().timestamp_millis(), Ordering::Relaxed);
        match &event {
            EtwEvent::ProcessStart(ps) => {
                if let Ok(mut reg) = ProcessRegistry::global().lock() {
                    reg.ingest_etw_start(ps);
                }
            }
            EtwEvent::ProcessStop(ps) => {
                if let Ok(mut reg) = ProcessRegistry::global().lock() {
                    reg.record_stop(ps.pid, ps.timestamp.timestamp_millis());
                }
            }
            EtwEvent::ProcessDetails(details) => {
                if let Ok(mut reg) = ProcessRegistry::global().lock() {
                    reg.add_details(details);
                }
            }
            _ => {}
        }
        if let Ok(mut buf) = self.buffers.lock() {
            match event {
                EtwEvent::ProcessStart(ps) => {
                    if buf.process_starts.len() < MAX_ETW_BUFFER_LEN {
                        buf.process_starts.push(ps);
                    } else {
                        self.dropped_process_starts.fetch_add(1, Ordering::Relaxed);
                        self.set_gap_reason("process_starts buffer capacity exceeded".to_string());
                    }
                }
                EtwEvent::ProcessStop(ps) => {
                    if buf.process_stops.len() < MAX_ETW_BUFFER_LEN {
                        buf.process_stops.push(ps);
                    } else {
                        self.dropped_process_stops.fetch_add(1, Ordering::Relaxed);
                        self.set_gap_reason("process_stops buffer capacity exceeded".to_string());
                    }
                }
                EtwEvent::DnsQuery(dq) => {
                    if buf.dns_queries.len() < MAX_ETW_BUFFER_LEN {
                        buf.dns_queries.push(dq);
                    } else {
                        self.dropped_dns_queries.fetch_add(1, Ordering::Relaxed);
                        self.set_gap_reason("dns_queries buffer capacity exceeded".to_string());
                    }
                }
                EtwEvent::NetworkEvent(ne) => {
                    if buf.network_events.len() < MAX_ETW_BUFFER_LEN {
                        buf.network_events.push(ne);
                    } else {
                        self.set_gap_reason("network_events buffer capacity exceeded".to_string());
                    }
                }
                EtwEvent::ProcessDetails(_) => {}
                EtwEvent::FileIo(fio) => {
                    // Programs open the same files over and over. One open per process and file is enough to
                    // find the source of a copy.
                    let open =
                        (fio.op == EtwFileOp::Read).then(|| (fio.pid, fio.file_path.clone()));
                    if open.as_ref().is_some_and(|o| buf.opened_files.contains(o)) {
                        return;
                    }
                    if buf.file_ios.len() >= MAX_ETW_BUFFER_LEN && !buf.files_full {
                        drop_files_that_stay(&mut buf);
                        buf.files_full = buf.file_ios.len() > MAX_ETW_BUFFER_LEN / 2;
                    }
                    if buf.file_ios.len() < MAX_ETW_BUFFER_LEN {
                        buf.opened_files.extend(open);
                        buf.file_ios.push(fio);
                    } else {
                        self.dropped_file_ios.fetch_add(1, Ordering::Relaxed);
                        self.set_gap_reason("file_ios buffer capacity exceeded".to_string());
                    }
                }
                EtwEvent::LsassOpenProcess(lsass_ev) => {
                    if buf.lsass_open_processes.len() < MAX_ETW_BUFFER_LEN {
                        buf.lsass_open_processes.push(lsass_ev);
                    } else {
                        self.set_gap_reason(
                            "lsass_open_processes buffer capacity exceeded".to_string(),
                        );
                    }
                }
            }
        }
    }

    /// Handles a broadcast receive result without terminating on `RecvError::Lagged`.
    /// Returns `true` to keep consuming and `false` only when the channel is closed.
    pub fn process_recv_outcome(
        &self,
        outcome: Result<EtwEvent, broadcast::error::RecvError>,
    ) -> bool {
        match outcome {
            Ok(EtwEvent::DnsQuery(_) | EtwEvent::LsassOpenProcess(_)) => true, // already pushed directly by the ETW callback
            Ok(event) => {
                self.push_event(event);
                true
            }
            Err(broadcast::error::RecvError::Lagged(missed)) => {
                self.hub_lagged_events.fetch_add(missed, Ordering::Relaxed);
                self.set_gap_reason(format!("ETW Hub consumer lagged by {missed} events"));
                warn!("ETW Hub consumer lagged by {} events", missed);
                true
            }
            Err(broadcast::error::RecvError::Closed) => {
                self.set_gap_reason("ETW Hub broadcast channel closed".to_string());
                debug!("ETW Hub broadcast channel closed");
                false
            }
        }
    }

    pub fn record_ioa_lag(&self, missed: u64) {
        self.ioa_lagged_events.fetch_add(missed, Ordering::Relaxed);
        self.set_gap_reason(format!("IOA ETW receiver lagged by {missed} events"));
    }

    pub fn record_ioa_closed(&self) {
        self.set_gap_reason("IOA ETW broadcast channel closed".to_string());
    }

    fn format_last_event_at(&self) -> Option<String> {
        let ms = self.last_event_unix_ms.load(Ordering::Relaxed);
        if ms <= 0 {
            None
        } else {
            DateTime::<Utc>::from_timestamp_millis(ms)
                .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        }
    }

    pub fn peek_health_snapshot(&self) -> EtwHealthSnapshot {
        let hub_lag = self.hub_lagged_events.load(Ordering::Relaxed);
        let ioa_lag = self.ioa_lagged_events.load(Ordering::Relaxed);
        let dp_start = self.dropped_process_starts.load(Ordering::Relaxed);
        let dp_stop = self.dropped_process_stops.load(Ordering::Relaxed);
        let dp_dns = self.dropped_dns_queries.load(Ordering::Relaxed);
        let dp_file = self.dropped_file_ios.load(Ordering::Relaxed);
        let total_dropped = hub_lag
            .saturating_add(ioa_lag)
            .saturating_add(dp_start)
            .saturating_add(dp_stop)
            .saturating_add(dp_dns)
            .saturating_add(dp_file);
        let last_gap_reason = self.last_gap_reason.lock().ok().and_then(|g| g.clone());
        EtwHealthSnapshot {
            etw_active: self.is_active(),
            kernel_process_etw_active: self.is_kernel_process_active(),
            dns_client_etw_active: self.is_dns_client_active(),
            kernel_file_etw_active: self.is_kernel_file_active(),
            hub_lagged_events: hub_lag,
            ioa_lagged_events: ioa_lag,
            dropped_process_starts: dp_start,
            dropped_process_stops: dp_stop,
            dropped_dns_queries: dp_dns,
            dropped_file_ios: dp_file,
            total_dropped_events: total_dropped,
            last_event_at: self.format_last_event_at(),
            coverage_gap: total_dropped > 0,
            last_gap_reason,
        }
    }

    pub fn drain_health_snapshot(&self) -> EtwHealthSnapshot {
        if self.is_active() {
            for (session, lost) in newly_discarded_events() {
                self.hub_lagged_events.fetch_add(lost, Ordering::Relaxed);
                self.set_gap_reason(format!("Windows discarded {lost} events of {session}"));
            }
        }
        let hub_lag = self.hub_lagged_events.swap(0, Ordering::Relaxed);
        let ioa_lag = self.ioa_lagged_events.swap(0, Ordering::Relaxed);
        let dp_start = self.dropped_process_starts.swap(0, Ordering::Relaxed);
        let dp_stop = self.dropped_process_stops.swap(0, Ordering::Relaxed);
        let dp_dns = self.dropped_dns_queries.swap(0, Ordering::Relaxed);
        let dp_file = self.dropped_file_ios.swap(0, Ordering::Relaxed);
        let total_dropped = hub_lag
            .saturating_add(ioa_lag)
            .saturating_add(dp_start)
            .saturating_add(dp_stop)
            .saturating_add(dp_dns)
            .saturating_add(dp_file);
        let last_gap_reason = if total_dropped > 0 {
            self.last_gap_reason.lock().ok().and_then(|mut g| g.take())
        } else {
            None
        };
        EtwHealthSnapshot {
            etw_active: self.is_active(),
            kernel_process_etw_active: self.is_kernel_process_active(),
            dns_client_etw_active: self.is_dns_client_active(),
            kernel_file_etw_active: self.is_kernel_file_active(),
            hub_lagged_events: hub_lag,
            ioa_lagged_events: ioa_lag,
            dropped_process_starts: dp_start,
            dropped_process_stops: dp_stop,
            dropped_dns_queries: dp_dns,
            dropped_file_ios: dp_file,
            total_dropped_events: total_dropped,
            last_event_at: self.format_last_event_at(),
            coverage_gap: total_dropped > 0,
            last_gap_reason,
        }
    }

    pub fn start_consumer(&self, mut rx: broadcast::Receiver<EtwEvent>) {
        self.active.store(true, Ordering::SeqCst);
        self.kernel_process_active.store(true, Ordering::SeqCst);
        self.dns_client_active.store(true, Ordering::SeqCst);
        self.kernel_file_active.store(true, Ordering::SeqCst);
        let hub_clone = self.clone();

        std::thread::Builder::new()
            .name("insiedr-etw-hub".to_string())
            .spawn(move || {
                debug!("ETW Hub consumer thread active");
                while hub_clone.active.load(Ordering::SeqCst) {
                    if !hub_clone.process_recv_outcome(rx.blocking_recv()) {
                        break;
                    }
                }
                hub_clone.active.store(false, Ordering::SeqCst);
            })
            .expect("Failed to spawn ETW Hub thread");
    }

    pub fn drain_process_events(&self) -> (Vec<EtwProcessStart>, Vec<EtwProcessStop>) {
        if let Ok(mut buf) = self.buffers.lock() {
            // The command line of a program that ended at once comes in a second event, a little later. The
            // newest starts without one wait for the next call.
            let wait_ms = i64::from(self.process_log_active.load(Ordering::SeqCst)) * 15_000;
            let now = Utc::now();
            let (newest, starts) = std::mem::take(&mut buf.process_starts)
                .into_iter()
                .partition(|start| {
                    let age_ms = (now - start.timestamp).num_milliseconds();
                    start.command_line.is_empty() && (0..wait_ms).contains(&age_ms)
                });
            buf.process_starts = newest;
            let stops = std::mem::take(&mut buf.process_stops);
            (starts, stops)
        } else {
            (Vec::new(), Vec::new())
        }
    }

    pub fn drain_dns_queries(&self) -> Vec<EtwDnsQuery> {
        if let Ok(mut buf) = self.buffers.lock() {
            std::mem::take(&mut buf.dns_queries)
        } else {
            Vec::new()
        }
    }

    pub fn is_network_etw_active(&self) -> bool {
        self.is_active() && self.kernel_network_active.load(Ordering::SeqCst)
    }

    pub fn drain_network_events(&self) -> Vec<EtwNetworkEvent> {
        if let Ok(mut buf) = self.buffers.lock() {
            std::mem::take(&mut buf.network_events)
        } else {
            Vec::new()
        }
    }

    pub fn drain_file_events(&self) -> Vec<EtwFileIo> {
        if let Ok(mut buf) = self.buffers.lock() {
            buf.opened_files.clear();
            buf.files_full = false;
            std::mem::take(&mut buf.file_ios)
        } else {
            Vec::new()
        }
    }

    pub fn drain_lsass_events(&self) -> Vec<EtwLsassOpenProcess> {
        if let Ok(mut buf) = self.buffers.lock() {
            std::mem::take(&mut buf.lsass_open_processes)
        } else {
            Vec::new()
        }
    }
}

pub fn initialize_etw() -> Option<EtwSession> {
    match EtwSession::start() {
        Ok(session) => {
            let rx = session.subscribe();
            let (k_proc, dns, k_file) = session.provider_flags();
            let k_audit = session.is_kernel_audit_api_active();
            let hub = EtwCollectorHub::global();
            hub.start_consumer(rx);
            hub.set_provider_status(k_proc, dns, k_file);
            hub.set_kernel_audit_api_active(k_audit);
            let network = session.is_kernel_network_active();
            let process_log = session.is_process_log_active();
            hub.set_connection_and_process_log_status(network, process_log);
            info!(
                "ETW real-time streaming attached to Collector Hub (kernel_process={}, dns_client={}, kernel_file={}, kernel_audit_api={}, kernel_network={}, process_log={})",
                k_proc, dns, k_file, k_audit, network, process_log
            );
            Some(session)
        }
        Err(err) => {
            warn!(
                "ETW kernel streaming not started ({}); operating in user-mode snapshot fallback",
                err
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_process_start(pid: u32) -> EtwEvent {
        EtwEvent::ProcessStart(EtwProcessStart {
            pid,
            parent_pid: 1,
            image_name: "cmd.exe".to_string(),
            command_line: "cmd.exe /c whoami".to_string(),
            user_sid: None,
            session_id: None,
            timestamp: Utc::now(),
        })
    }

    #[test]
    fn hub_records_lag_and_buffer_drops_without_stopping() {
        let hub = EtwCollectorHub::new();
        assert!(hub.process_recv_outcome(Err(broadcast::error::RecvError::Lagged(7))));
        for pid in 0..(MAX_ETW_BUFFER_LEN as u32 + 3) {
            assert!(hub.process_recv_outcome(Ok(sample_process_start(pid))));
        }

        let snap = hub.drain_health_snapshot();
        assert_eq!(snap.hub_lagged_events, 7);
        assert_eq!(snap.dropped_process_starts, 3);
        assert_eq!(snap.total_dropped_events, 10);
        assert!(snap.coverage_gap);
        assert!(snap.last_event_at.is_some());

        let (starts, _) = hub.drain_process_events();
        assert_eq!(starts.len(), MAX_ETW_BUFFER_LEN);

        // Draining resets interval drop counters cleanly.
        let clean = hub.drain_health_snapshot();
        assert_eq!(clean.total_dropped_events, 0);
        assert!(!clean.coverage_gap);
        assert!(!hub.process_recv_outcome(Err(broadcast::error::RecvError::Closed)));
    }

    fn file_event(op: EtwFileOp, file_path: String) -> EtwEvent {
        EtwEvent::FileIo(EtwFileIo {
            pid: 7,
            op,
            file_path,
            file_key: 0,
            file_object: 0,
            io_size: 0,
            timestamp: Utc::now(),
        })
    }

    #[test]
    fn a_flood_of_local_files_hides_no_copy() {
        let hub = EtwCollectorHub::new();
        let push = |op, path: String| hub.push_event(file_event(op, path));
        let c = std::env::var("SystemDrive").unwrap();
        let flood = |from: usize| {
            for n in from..from + MAX_ETW_BUFFER_LEN {
                push(EtwFileOp::Read, format!(r"{c}\src\{n}.c"));
                push(EtwFileOp::Create, format!(r"{c}\src\{n}.obj"));
            }
        };
        let copy = [
            (EtwFileOp::Read, format!(r"{c}\work\Plan.docx")),
            (
                EtwFileOp::Create,
                format!(r"{c}\Users\alice\OneDrive\plan.docx"),
            ),
            (EtwFileOp::Create, r"\\srv\share\list.xlsx".to_string()),
        ];
        flood(0);
        for (op, path) in &copy {
            push(*op, path.clone());
        }
        push(EtwFileOp::Read, copy[0].1.clone()); // the same file again costs nothing
        flood(MAX_ETW_BUFFER_LEN);
        let kept: Vec<_> = hub
            .drain_file_events()
            .into_iter()
            .map(|f| (f.op, f.file_path))
            .filter(|(_, path)| !path.contains(r"\src\"))
            .collect();
        assert_eq!(kept, copy);
        assert_eq!(hub.drain_health_snapshot().dropped_file_ios, 0);

        // More files that leave the PC than fit are at least counted.
        for n in 0..MAX_ETW_BUFFER_LEN + 5 {
            push(EtwFileOp::Create, format!(r"\\srv\share\{n}.txt"));
        }
        assert_eq!(hub.drain_file_events().len(), MAX_ETW_BUFFER_LEN);
        assert_eq!(hub.drain_health_snapshot().dropped_file_ios, 5);
    }
}
