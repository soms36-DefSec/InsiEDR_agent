use super::{Collector, CollectorId};
use crate::collectors::usb_devices::UsbDeviceMonitor;
use crate::core::session::{ProcessInstance, ProcessRegistry};
use crate::protocol::payload::{CollectorResult, QualityFlags};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use uuid::Uuid;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadDirectoryChangesW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED,
    FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_FILE_NAME,
    FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE, FILE_NOTIFY_INFORMATION,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};

const PROGRESS_CONTINUE: u32 = 0;
const PROGRESS_CANCEL: u32 = 1;
const CALLBACK_CHUNK_FINISHED: u32 = 0x0000_0000;
const CALLBACK_STREAM_SWITCH: u32 = 0x0000_0001;
const MAX_SOURCE_READ_HISTORY: usize = 4096;
const SOURCE_CORRELATION_WINDOW_MS: i64 = 300_000;
/// One reporting window.
const TRANSFER_IDLE_MS: i64 = 180_000;
const MAX_HASH_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[link(name = "kernel32")]
extern "system" {
    fn CopyFileExW(
        lp_existing_file_name: *const u16,
        lp_new_file_name: *const u16,
        lp_progress_routine: Option<
            unsafe extern "system" fn(
                total_file_size: i64,
                total_bytes_transferred: i64,
                stream_size: i64,
                stream_bytes_transferred: i64,
                dw_stream_number: u32,
                dw_callback_reason: u32,
                h_source_file: isize,
                h_destination_file: isize,
                lp_data: *mut c_void,
            ) -> u32,
        >,
        lp_data: *mut c_void,
        pb_cancel: *mut i32,
        dw_copy_flags: u32,
    ) -> i32;
    fn GetLastError() -> u32;
    fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> isize;
    fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
}

const DRIVE_REMOTE: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileEventChannel {
    EtwKernelFile,
    RemovableDirectoryWatcher,
    UsnJournal,
    CopyFileEx,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataMovementOp {
    SourceRead,
    LocalRename,
    DestinationCreate,
    DestinationWrite,
    DestinationRename,
    DestinationDelete,
    DestinationClose,
    ExplicitCopyStart,
    ExplicitCopyProgress,
    ExplicitCopyComplete,
    ExplicitCopyCancel,
    ExplicitCopyError,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservedFileEvent {
    pub event_id: String,
    pub timestamp_ms: i64,
    pub source_channel: FileEventChannel,
    pub op: DataMovementOp,
    pub path: String,
    pub new_path: Option<String>,
    pub file_key: Option<u64>,
    pub pid: Option<u32>,
    pub process_name_hint: Option<String>,
    pub bytes_delta: u64,
    pub total_bytes: Option<u64>,
    pub sha256: Option<String>,
    pub sensitivity_tag: Option<String>,
    pub transfer_id: Option<String>,
    pub error_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataMovementEvent {
    pub event_id: String,
    pub transfer_id: String,
    pub event_time: String,
    pub event_action: String,
    pub user_name: Option<String>,
    pub actor_sid: Option<String>,
    pub session_id: Option<u32>,
    pub session_type: String,
    pub attribution_confidence: String,
    pub process_guid: Option<String>,
    pub process_name: Option<String>,
    pub process_id: Option<u32>,
    pub source_path: Option<String>,
    pub source_sha256: Option<String>,
    pub candidate_sources: Vec<String>,
    pub sensitivity_provenance: String,
    pub destination_path: String,
    pub destination_volume: String,
    pub device_id: String,
    pub mount_generation: u64,
    pub destination_trust: String,
    #[serde(default)]
    pub destination_channel: String,
    #[serde(default)]
    pub staged_for_sync: bool,
    #[serde(default)]
    pub archive_staged: bool,
    pub observed_bytes: u64,
    pub bytes_delta_window: u64,
    pub operation_outcome: String,
    pub relationship_basis: String,
    pub correlation_id: String,
    pub window_id: String,
}

#[derive(Debug, Clone)]
struct SourceReadRecord {
    path: String,
    filename_lower: String,
    total_bytes: Option<u64>,
    sha256: Option<String>,
    pid: Option<u32>,
    process_guid: Option<String>,
    sensitivity_provenance: String,
    timestamp_ms: i64,
}

#[derive(Debug, Clone)]
struct SourceProvenance {
    original_path: String,
    sha256: Option<String>,
    total_bytes: Option<u64>,
    sensitivity_provenance: String,
}

#[derive(Debug, Clone)]
struct ActiveTransfer {
    transfer_id: String,
    destination_path: String,
    destination_volume: String,
    physical_device_id: String,
    mount_generation: u64,
    destination_trust: String,
    destination_channel: String,
    staged_for_sync: bool,
    archive_staged: bool,
    correlation_id: String,
    _file_key: Option<u64>,
    _start_ms: i64,
    last_update_ms: i64,
    pid: Option<u32>,
    process: Option<ProcessInstance>,
    explicit_source_path: Option<String>,
    source_path: Option<String>,
    source_sha256: Option<String>,
    candidate_sources: Vec<String>,
    sensitivity_provenance: String,
    relationship_basis: String,
    observed_bytes: u64,
    expected_total_bytes: Option<u64>,
    dest_sha256: Option<String>,
    bytes_delta_in_window: u64,
    outcome: String,
    terminal_emitted: bool,
    attempt_counted_in_window: bool,
    /// Content was written, as opposed to only renaming or deleting an existing file.
    attempted: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WindowDataMovementMetrics {
    pub files_created: u64,
    pub files_renamed: u64,
    pub files_deleted: u64,
    pub attempted_transfers: u64,
    pub completed_transfers: u64,
    pub canceled_transfers: u64,
    pub failed_transfers: u64,
    #[serde(default)]
    pub unknown_transfers: u64,
    pub observed_bytes_delta: u64,
    #[serde(default)]
    pub smb_transfers: u64,
    #[serde(default)]
    pub cloud_sync_staged: u64,
    #[serde(default)]
    pub archive_staged: u64,
    #[serde(default)]
    pub rdp_channel_transfers: u64,
    #[serde(default)]
    pub bluetooth_transfers: u64,
}

fn format_ts_ms(ts_ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ts_ms)
        .unwrap_or_else(Utc::now)
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

pub(crate) fn filename_lower(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase()
}

pub fn infer_sensitivity_provenance(path: &str, explicit_tag: Option<&str>) -> String {
    if let Some(tag) = explicit_tag.map(str::trim).filter(|t| !t.is_empty()) {
        let up = tag.to_ascii_uppercase();
        if up.contains("RESTRICTED") {
            return "labeled_restricted".to_string();
        }
        if up.contains("CONFIDENTIAL") || up.contains("SECRET") {
            return "labeled_confidential".to_string();
        }
        if up.contains("INTERNAL") {
            return "labeled_internal".to_string();
        }
        return format!("labeled_{}", tag.to_ascii_lowercase());
    }
    let low = path.to_ascii_lowercase();
    if low.contains("restricted") || low.contains("top_secret") {
        "labeled_restricted".to_string()
    } else if low.contains("confidential") || low.contains("secret") || low.contains("pii") {
        "labeled_confidential".to_string()
    } else if low.contains("internal") || low.contains("finance") || low.contains("hr_") {
        "labeled_internal".to_string()
    } else {
        "unclassified".to_string()
    }
}

pub fn sha256_file_bounded(path: &Path) -> Option<(u64, String)> {
    let meta = std::fs::metadata(path).ok()?;
    let size = meta.len();
    if !meta.is_file() || size > MAX_HASH_FILE_BYTES {
        return Some((size, String::new())).filter(|_| false);
    }
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some((size, format!("{:x}", hasher.finalize())))
}

#[derive(Debug, Clone)]
pub struct NonUsbDestination {
    pub destination_channel: String,
    pub destination_volume: String,
    pub device_id: String,
    pub destination_trust: String,
    pub staged_for_sync: bool,
    pub archive_staged: bool,
}

pub fn is_archive_extension(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    [".zip", ".7z", ".rar", ".tar", ".tgz", ".tar.gz", ".gz"]
        .iter()
        .any(|ext| low.ends_with(ext))
}

fn is_transient_ignored_write(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    low.ends_with(".tmp")
        || low.contains(r"\~$")
        || low.contains(r"\.git\")
        || low.contains(r"\node_modules\")
        || low.contains(r"\target\debug\")
}

/// Resolves a local drive letter (`"Z:"`) to its UNC remote path if `GetDriveTypeW` == `DRIVE_REMOTE`.
pub fn resolve_mapped_drive_unc(drive_prefix: &str) -> Option<String> {
    if drive_prefix.len() != 2 || !drive_prefix.ends_with(':') {
        return None;
    }
    let root_w: Vec<u16> = format!(r"{drive_prefix}\")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let drive_type = unsafe { GetDriveTypeW(root_w.as_ptr()) };
    if drive_type != DRIVE_REMOTE {
        return None;
    }

    type WNetGetConnectionWFn = unsafe extern "system" fn(*const u16, *mut u16, *mut u32) -> u32;
    static WNET_FN_ADDR: OnceLock<Option<usize>> = OnceLock::new();
    let fn_addr = *WNET_FN_ADDR.get_or_init(|| {
        let mpr_w: Vec<u16> = "mpr.dll\0".encode_utf16().collect();
        unsafe {
            let h_mpr = LoadLibraryW(mpr_w.as_ptr());
            if h_mpr == 0 {
                return None;
            }
            let p_fn = GetProcAddress(h_mpr, b"WNetGetConnectionW\0".as_ptr());
            if p_fn.is_null() {
                None
            } else {
                Some(p_fn as usize)
            }
        }
    });
    let Some(addr) = fn_addr else {
        return None;
    };
    let local_w: Vec<u16> = drive_prefix.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let wnet_conn: WNetGetConnectionWFn = std::mem::transmute(addr);
        let mut buf = vec![0u16; 512];
        let mut len = buf.len() as u32;
        if wnet_conn(local_w.as_ptr(), buf.as_mut_ptr(), &mut len) == 0 {
            let s = String::from_utf16_lossy(&buf)
                .trim_end_matches('\0')
                .to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    Some(format!("remote:{drive_prefix}"))
}

fn unc_root_and_server(unc: &str) -> (String, String) {
    let trimmed = unc.trim_start_matches('\\');
    let mut parts = trimmed.split(['\\', '/']).filter(|s| !s.is_empty());
    let server = parts.next().unwrap_or("unknown_server").to_string();
    let share = parts.next().unwrap_or("ipc$");
    (format!(r"\\{server}\{share}"), server)
}

pub fn classify_non_usb_destination_with<F>(
    dest_path: &str,
    process_name: Option<&str>,
    mut mapped_unc_resolver: F,
) -> Option<NonUsbDestination>
where
    F: FnMut(&str) -> Option<String>,
{
    if is_transient_ignored_write(dest_path) {
        return None;
    }
    let normalized = dest_path.replace('/', r"\");
    let low = normalized.to_ascii_lowercase();

    // 1. RDP redirected drive (`\\tsclient\<drive>\...`)
    if low.starts_with(r"\\tsclient\") {
        let (vol, _) = unc_root_and_server(&normalized);
        return Some(NonUsbDestination {
            destination_channel: "rdp_drive".to_string(),
            destination_volume: vol,
            device_id: "rdp-tsclient".to_string(),
            destination_trust: "untrusted_external".to_string(),
            staged_for_sync: false,
            archive_staged: is_archive_extension(&low),
        });
    }

    // 2. Direct UNC SMB path (`\\server\share\...`, ignoring device/NT namespace prefixes)
    if low.starts_with(r"\\") && !low.starts_with(r"\\?\") && !low.starts_with(r"\\.\") {
        let (share_root, server) = unc_root_and_server(&normalized);
        return Some(NonUsbDestination {
            destination_channel: "smb_share".to_string(),
            destination_volume: share_root,
            device_id: format!("smb:{server}"),
            destination_trust: "smb_network_share".to_string(),
            staged_for_sync: false,
            archive_staged: is_archive_extension(&low),
        });
    }

    // 3. Mapped remote drive letter (`Z:\...` backed by `DRIVE_REMOTE`)
    if normalized.len() >= 2 && normalized.as_bytes()[1] == b':' {
        let drive = &normalized[..2];
        if let Some(remote_unc) = mapped_unc_resolver(drive) {
            let (share_root, server) = unc_root_and_server(&remote_unc);
            return Some(NonUsbDestination {
                destination_channel: "smb_share".to_string(),
                destination_volume: drive.to_ascii_uppercase(),
                device_id: format!("smb:{server}:{share_root}"),
                destination_trust: "smb_network_share".to_string(),
                staged_for_sync: false,
                archive_staged: is_archive_extension(&low),
            });
        }
    }

    // 4. Bluetooth OBEX file transfer wizard (`fsquirt.exe`)
    if process_name.is_some_and(|p| p.to_ascii_lowercase().contains("fsquirt.exe")) {
        let vol = normalized.get(..2).unwrap_or("unknown").to_string();
        return Some(NonUsbDestination {
            destination_channel: "bluetooth_obex".to_string(),
            destination_volume: vol,
            device_id: "bluetooth-fsquirt".to_string(),
            destination_trust: "untrusted_external".to_string(),
            staged_for_sync: false,
            archive_staged: is_archive_extension(&low),
        });
    }

    // 5. Local cloud sync folder staging (`OneDrive`, `Dropbox`, `Google Drive`, `Box`, `iCloudDrive`)
    for (needle, provider) in [
        (r"\onedrive - ", "onedrive_business"),
        (r"\onedrive\", "onedrive"),
        (r"\dropbox\", "dropbox"),
        (r"\google drive\", "google_drive"),
        (r"\my drive\", "google_drive"),
        (r"\box\", "box"),
        (r"\iclouddrive\", "icloud_drive"),
    ] {
        if let Some(pos) = low.find(needle) {
            let root = normalized[..pos + needle.len()]
                .trim_end_matches('\\')
                .to_string();
            return Some(NonUsbDestination {
                destination_channel: "cloud_sync_staging".to_string(),
                destination_volume: provider.to_string(),
                device_id: root,
                destination_trust: "cloud_sync_staged".to_string(),
                staged_for_sync: true,
                archive_staged: is_archive_extension(&low),
            });
        }
    }

    // 6. Archive container creation/staging (`.zip`, `.7z`, `.rar`, `.tar`, `.gz`)
    if is_archive_extension(&low) {
        let vol = normalized.get(..2).unwrap_or("local").to_string();
        return Some(NonUsbDestination {
            destination_channel: "archive_staging".to_string(),
            destination_volume: vol,
            device_id: "local-archive".to_string(),
            destination_trust: "staging_archive".to_string(),
            staged_for_sync: false,
            archive_staged: true,
        });
    }

    None
}

pub fn discover_cloud_sync_roots() -> Vec<String> {
    let mut roots = Vec::new();
    let Ok(entries) = std::fs::read_dir(r"C:\Users") else {
        return roots;
    };
    for user_entry in entries.flatten() {
        let u_path = user_entry.path();
        if !u_path.is_dir() {
            continue;
        }
        if let Ok(subs) = std::fs::read_dir(&u_path) {
            for sub in subs.flatten() {
                let p = sub.path();
                if !p.is_dir() {
                    continue;
                }
                let name = sub.file_name().to_string_lossy().to_ascii_lowercase();
                if name == "onedrive"
                    || name.starts_with("onedrive - ")
                    || name == "dropbox"
                    || name == "google drive"
                    || name == "box"
                    || name == "iclouddrive"
                {
                    roots.push(p.to_string_lossy().into_owned());
                }
            }
        }
    }
    roots
}

struct EngineState {
    recent_sources: Vec<SourceReadRecord>,
    local_renames: HashMap<String, SourceProvenance>,
    active_by_id: HashMap<String, ActiveTransfer>,
    stream_to_transfer: HashMap<String, String>,
    rename_to_transfer: HashMap<String, String>,
    pending_events: Vec<DataMovementEvent>,
    window_metrics: WindowDataMovementMetrics,
    coverage_gaps: Vec<String>,
}

impl Default for EngineState {
    fn default() -> Self {
        Self {
            recent_sources: Vec::new(),
            local_renames: HashMap::new(),
            active_by_id: HashMap::new(),
            stream_to_transfer: HashMap::new(),
            rename_to_transfer: HashMap::new(),
            pending_events: Vec::new(),
            window_metrics: WindowDataMovementMetrics::default(),
            coverage_gaps: Vec::new(),
        }
    }
}

impl EngineState {
    fn forget(&mut self, transfer_id: &str) {
        self.active_by_id.remove(transfer_id);
        self.stream_to_transfer.retain(|_, v| v != transfer_id);
        self.rename_to_transfer.retain(|_, v| v != transfer_id);
    }
}

pub struct DataMovementEngine {
    usb_monitor: UsbDeviceMonitor,
    process_registry: Arc<Mutex<ProcessRegistry>>,
    state: Mutex<EngineState>,
}

static GLOBAL_DATA_MOVEMENT: OnceLock<DataMovementEngine> = OnceLock::new();

impl DataMovementEngine {
    pub fn with_dependencies(
        usb_monitor: UsbDeviceMonitor,
        process_registry: Arc<Mutex<ProcessRegistry>>,
    ) -> Self {
        Self {
            usb_monitor,
            process_registry,
            state: Mutex::new(EngineState::default()),
        }
    }

    pub fn global() -> &'static Self {
        GLOBAL_DATA_MOVEMENT.get_or_init(|| {
            static SEED_ONCE: std::sync::Once = std::sync::Once::new();
            let reg = ProcessRegistry::global().clone();
            SEED_ONCE.call_once(|| {
                if let Ok(mut g) = reg.lock() {
                    g.seed_from_os();
                }
            });
            Self::with_dependencies(UsbDeviceMonitor::global().clone(), reg)
        })
    }

    pub fn record_coverage_gap(&self, reason: impl Into<String>) {
        if let Ok(mut guard) = self.state.lock() {
            let r = reason.into();
            if !guard.coverage_gaps.contains(&r) {
                guard.coverage_gaps.push(r);
            }
        }
    }

    /// Processes a single normalized file/transfer event without inventing unverified links.
    pub fn ingest(&self, ev: ObservedFileEvent, current_window_id: &str) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };

        let proc_inst = ev.pid.and_then(|pid| {
            let reg = self.process_registry.lock().ok()?;
            reg.resolve_at(pid, ev.timestamp_ms)
        });
        let proc_guid = proc_inst.as_ref().map(|p| p.process_guid.clone());

        match ev.op {
            DataMovementOp::SourceRead => {
                let path_low = ev.path.to_ascii_lowercase();
                let (provenance_path, sha, sens) = if let Some(prov) =
                    st.local_renames.get(&path_low)
                {
                    (
                        prov.original_path.clone(),
                        ev.sha256.clone().or_else(|| prov.sha256.clone()),
                        if prov.sensitivity_provenance != "unclassified" {
                            prov.sensitivity_provenance.clone()
                        } else {
                            infer_sensitivity_provenance(&ev.path, ev.sensitivity_tag.as_deref())
                        },
                    )
                } else {
                    (
                        ev.path.clone(),
                        ev.sha256.clone(),
                        infer_sensitivity_provenance(&ev.path, ev.sensitivity_tag.as_deref()),
                    )
                };

                st.recent_sources.push(SourceReadRecord {
                    path: provenance_path,
                    filename_lower: filename_lower(&ev.path),
                    total_bytes: ev.total_bytes,
                    sha256: sha,
                    pid: ev.pid,
                    process_guid: proc_guid,
                    sensitivity_provenance: sens,
                    timestamp_ms: ev.timestamp_ms,
                });
                let cutoff = ev.timestamp_ms - SOURCE_CORRELATION_WINDOW_MS;
                st.recent_sources.retain(|s| s.timestamp_ms >= cutoff);
                if st.recent_sources.len() > MAX_SOURCE_READ_HISTORY {
                    let excess = st.recent_sources.len() - MAX_SOURCE_READ_HISTORY;
                    st.recent_sources.drain(0..excess);
                }
                return;
            }
            DataMovementOp::LocalRename => {
                let old_low = ev.path.to_ascii_lowercase();
                let new_path = ev.new_path.clone().unwrap_or_else(|| ev.path.clone());
                let new_low = new_path.to_ascii_lowercase();
                let prev = st.local_renames.remove(&old_low);
                let orig_path = prev
                    .as_ref()
                    .map(|p| p.original_path.clone())
                    .unwrap_or_else(|| ev.path.clone());
                let sens = prev
                    .as_ref()
                    .map(|p| p.sensitivity_provenance.clone())
                    .filter(|s| s != "unclassified")
                    .unwrap_or_else(|| {
                        infer_sensitivity_provenance(&orig_path, ev.sensitivity_tag.as_deref())
                    });
                st.local_renames.insert(
                    new_low,
                    SourceProvenance {
                        original_path: orig_path,
                        sha256: ev
                            .sha256
                            .or_else(|| prev.as_ref().and_then(|p| p.sha256.clone())),
                        total_bytes: ev
                            .total_bytes
                            .or_else(|| prev.as_ref().and_then(|p| p.total_bytes)),
                        sensitivity_provenance: sens,
                    },
                );
                if st.local_renames.len() > MAX_SOURCE_READ_HISTORY {
                    st.local_renames.clear();
                }
                st.window_metrics.files_renamed += 1;
                return;
            }
            _ => {}
        }

        // Handle explicit `CopyFileEx` lifecycle or removable-volume I/O
        let ts_rfc = format_ts_ms(ev.timestamp_ms);
        let dest_path = match ev.op {
            DataMovementOp::DestinationRename => {
                ev.new_path.clone().unwrap_or_else(|| ev.path.clone())
            }
            _ => ev.path.clone(),
        };
        let proc_name_for_cls = proc_inst
            .as_ref()
            .map(|p| p.process_name.as_str())
            .or(ev.process_name_hint.as_deref());
        let resolved_usb = self
            .usb_monitor
            .resolve_path_to_usb(&dest_path, Some(&ts_rfc));
        let resolved_non_usb = if resolved_usb.is_none() {
            classify_non_usb_destination_with(
                &dest_path,
                proc_name_for_cls,
                resolve_mapped_drive_unc,
            )
        } else {
            None
        };

        // Ignore ordinary local fixed-disk I/O unless destination is USB, SMB/UNC/mapped share,
        // RDP \\tsclient\, cloud sync folder, archive, Bluetooth OBEX, or explicit CopyFileEx.
        let is_explicit = matches!(
            ev.op,
            DataMovementOp::ExplicitCopyStart
                | DataMovementOp::ExplicitCopyProgress
                | DataMovementOp::ExplicitCopyComplete
                | DataMovementOp::ExplicitCopyCancel
                | DataMovementOp::ExplicitCopyError
        );
        if resolved_usb.is_none() && resolved_non_usb.is_none() && !is_explicit {
            match ev.op {
                DataMovementOp::DestinationCreate => st.window_metrics.files_created += 1,
                DataMovementOp::DestinationRename => st.window_metrics.files_renamed += 1,
                DataMovementOp::DestinationDelete => st.window_metrics.files_deleted += 1,
                _ => {}
            }
            return;
        }

        let (
            dest_vol,
            phys_dev_id,
            mount_gen,
            trust_str,
            usb_corr_id,
            dest_channel,
            is_sync_staged,
            is_archive_staged,
        ) = match resolved_usb {
            Some(r) => (
                r.drive_letter,
                r.physical_device_id,
                r.mount_generation,
                r.trust_state.as_str().to_string(),
                r.correlation_id,
                "usb".to_string(),
                false,
                is_archive_extension(&dest_path),
            ),
            None => match resolved_non_usb {
                Some(nu) => (
                    nu.destination_volume,
                    nu.device_id,
                    0,
                    nu.destination_trust,
                    ev.transfer_id
                        .clone()
                        .unwrap_or_else(|| Uuid::new_v4().to_string()),
                    nu.destination_channel,
                    nu.staged_for_sync,
                    nu.archive_staged,
                ),
                None => (
                    "unknown".to_string(),
                    "unknown".to_string(),
                    0,
                    "unknown".to_string(),
                    ev.transfer_id
                        .clone()
                        .unwrap_or_else(|| Uuid::new_v4().to_string()),
                    "explicit_local".to_string(),
                    false,
                    is_archive_extension(&dest_path),
                ),
            },
        };

        let old_lookup_key = format!(
            "{}::{}::{}",
            dest_vol,
            mount_gen,
            ev.path.to_ascii_lowercase()
        );
        let dest_lookup_key = format!(
            "{}::{}::{}",
            dest_vol,
            mount_gen,
            dest_path.to_ascii_lowercase()
        );
        let stream_key = if let Some(tid) = ev.transfer_id.as_ref() {
            format!("explicit:{tid}")
        } else if let Some(existing_tid) = st.rename_to_transfer.get(&old_lookup_key) {
            existing_tid.clone()
        } else {
            format!(
                "stream:{}:{}:{}:{}",
                proc_guid.as_deref().unwrap_or("unknown"),
                dest_vol,
                mount_gen,
                ev.file_key
                    .map(|k| k.to_string())
                    .unwrap_or_else(|| dest_path.to_ascii_lowercase())
            )
        };

        let transfer_id = if let Some(tid) = ev.transfer_id.clone() {
            st.stream_to_transfer
                .insert(stream_key.clone(), tid.clone());
            tid
        } else if let Some(existing) = st.stream_to_transfer.get(&stream_key).cloned() {
            existing
        } else if let Some(existing) = st.rename_to_transfer.get(&old_lookup_key).cloned() {
            st.stream_to_transfer
                .insert(stream_key.clone(), existing.clone());
            existing
        } else {
            let tid = Uuid::new_v4().to_string();
            st.stream_to_transfer
                .insert(stream_key.clone(), tid.clone());
            st.rename_to_transfer
                .insert(dest_lookup_key.clone(), tid.clone());
            tid
        };

        // Ensure ActiveTransfer exists
        if !st.active_by_id.contains_key(&transfer_id) {
            let explicit_src = if is_explicit {
                ev.new_path.clone()
            } else {
                None
            };
            st.active_by_id.insert(
                transfer_id.clone(),
                ActiveTransfer {
                    transfer_id: transfer_id.clone(),
                    destination_path: dest_path.clone(),
                    destination_volume: dest_vol.clone(),
                    physical_device_id: phys_dev_id.clone(),
                    mount_generation: mount_gen,
                    destination_trust: trust_str.clone(),
                    destination_channel: dest_channel.clone(),
                    staged_for_sync: is_sync_staged,
                    archive_staged: is_archive_staged,
                    correlation_id: usb_corr_id.clone(),
                    _file_key: ev.file_key,
                    _start_ms: ev.timestamp_ms,
                    last_update_ms: ev.timestamp_ms,
                    pid: ev.pid,
                    process: proc_inst.clone(),
                    explicit_source_path: explicit_src.clone(),
                    source_path: explicit_src,
                    source_sha256: ev.sha256.clone(),
                    candidate_sources: Vec::new(),
                    sensitivity_provenance: infer_sensitivity_provenance(
                        &dest_path,
                        ev.sensitivity_tag.as_deref(),
                    ),
                    relationship_basis: if is_explicit {
                        "observed".to_string()
                    } else {
                        "unknown".to_string()
                    },
                    observed_bytes: 0,
                    expected_total_bytes: ev.total_bytes,
                    dest_sha256: ev.sha256.clone(),
                    bytes_delta_in_window: 0,
                    outcome: "in_progress".to_string(),
                    terminal_emitted: false,
                    attempt_counted_in_window: false,
                    attempted: false,
                },
            );
        }

        // Update ActiveTransfer state cleanly inside scope before source resolution
        let (should_emit_action, count_attempt) = {
            let tr = st
                .active_by_id
                .get_mut(&transfer_id)
                .expect("transfer inserted");
            tr.last_update_ms = ev.timestamp_ms;
            if tr.process.is_none() && proc_inst.is_some() {
                // Keep actor bound to initiating process unless unknown initially
                tr.process = proc_inst;
            }
            if ev.bytes_delta > 0 {
                tr.observed_bytes = tr.observed_bytes.saturating_add(ev.bytes_delta);
                tr.bytes_delta_in_window = tr.bytes_delta_in_window.saturating_add(ev.bytes_delta);
            }
            if let Some(tot) = ev.total_bytes {
                if tot > tr.observed_bytes
                    && is_explicit
                    && ev.op == DataMovementOp::ExplicitCopyComplete
                {
                    tr.observed_bytes = tot;
                }
                if tr.expected_total_bytes.is_none() {
                    tr.expected_total_bytes = Some(tot);
                }
            }
            if let Some(ref s) = ev.sha256 {
                tr.dest_sha256 = Some(s.clone());
            }
            if let Some(ref tag) = ev.sensitivity_tag {
                let p = infer_sensitivity_provenance(&dest_path, Some(tag));
                if p != "unclassified" {
                    tr.sensitivity_provenance = p;
                }
            }

            let mut count_attempt_now = false;
            // A second report of the same creation is no second attempt.
            let repeated = tr.attempted && ev.op == DataMovementOp::DestinationCreate;
            if !tr.attempt_counted_in_window
                && !repeated
                && matches!(
                    ev.op,
                    DataMovementOp::DestinationCreate
                        | DataMovementOp::DestinationWrite
                        | DataMovementOp::ExplicitCopyStart
                )
            {
                tr.attempt_counted_in_window = true;
                tr.attempted = true;
                count_attempt_now = true;
            }

            let action_opt = match ev.op {
                DataMovementOp::DestinationCreate => Some(("transfer_attempted", "in_progress")),
                DataMovementOp::ExplicitCopyStart => {
                    if let Some(ref es) = ev.new_path {
                        tr.explicit_source_path = Some(es.clone());
                        tr.source_path = Some(es.clone());
                        tr.relationship_basis = "observed".to_string();
                    }
                    Some(("transfer_attempted", "in_progress"))
                }
                DataMovementOp::DestinationWrite | DataMovementOp::ExplicitCopyProgress => {
                    None // Coalesce chunks cleanly without emitting duplicate copy events!
                }
                DataMovementOp::DestinationRename => {
                    tr.destination_path = dest_path.clone();
                    None
                }
                DataMovementOp::ExplicitCopyComplete => {
                    if !tr.terminal_emitted {
                        tr.terminal_emitted = true;
                        tr.outcome = "completed".to_string();
                        Some(("transfer_completed", "completed"))
                    } else {
                        None
                    }
                }
                DataMovementOp::ExplicitCopyCancel => {
                    if !tr.terminal_emitted {
                        tr.terminal_emitted = true;
                        tr.outcome = "canceled".to_string();
                        Some(("transfer_canceled", "canceled"))
                    } else {
                        None
                    }
                }
                DataMovementOp::ExplicitCopyError => {
                    if !tr.terminal_emitted {
                        tr.terminal_emitted = true;
                        tr.outcome = "failed".to_string();
                        Some(("transfer_failed", "failed"))
                    } else {
                        None
                    }
                }
                DataMovementOp::DestinationDelete => {
                    if !tr.terminal_emitted && tr.observed_bytes > 0 {
                        tr.terminal_emitted = true;
                        tr.outcome = "unknown".to_string();
                        Some(("destination_deleted", "unknown"))
                    } else {
                        None
                    }
                }
                DataMovementOp::DestinationClose => {
                    if !tr.terminal_emitted {
                        tr.terminal_emitted = true;
                        if tr.staged_for_sync {
                            tr.outcome = "staged_for_sync".to_string();
                            Some(("staged_for_sync", "staged_for_sync"))
                        } else {
                            tr.outcome = "unknown".to_string();
                            Some(("destination_closed", "unknown"))
                        }
                    } else {
                        None
                    }
                }
                DataMovementOp::SourceRead | DataMovementOp::LocalRename => None,
            };
            (action_opt, count_attempt_now)
        };

        if count_attempt {
            st.window_metrics.attempted_transfers += 1;
        }
        if ev.bytes_delta > 0 {
            st.window_metrics.observed_bytes_delta += ev.bytes_delta;
        }
        match ev.op {
            DataMovementOp::DestinationCreate => st.window_metrics.files_created += 1,
            DataMovementOp::DestinationRename => {
                st.window_metrics.files_renamed += 1;
                st.rename_to_transfer
                    .insert(dest_lookup_key.clone(), transfer_id.clone());
            }
            DataMovementOp::DestinationDelete => {
                st.window_metrics.files_deleted += 1;
                if should_emit_action.is_none() {
                    st.forget(&transfer_id); // nothing was copied and the file is gone
                }
            }
            _ => {}
        }

        if let Some((event_action, outcome)) = should_emit_action {
            match outcome {
                "completed" => st.window_metrics.completed_transfers += 1,
                "canceled" => st.window_metrics.canceled_transfers += 1,
                "failed" => st.window_metrics.failed_transfers += 1,
                "unknown" => st.window_metrics.unknown_transfers += 1,
                _ => {}
            }
            let tr_ch_info = st.active_by_id.get(&transfer_id).map(|t| {
                (
                    t.destination_channel.clone(),
                    t.staged_for_sync,
                    t.archive_staged,
                )
            });
            if let Some((ref ch, staged, arch)) = tr_ch_info {
                let channel_terminal_or_closed = outcome == "completed"
                    || outcome == "staged_for_sync"
                    || event_action == "destination_closed";
                if channel_terminal_or_closed {
                    if ch == "smb_share" {
                        st.window_metrics.smb_transfers += 1;
                    } else if ch == "rdp_drive" {
                        st.window_metrics.rdp_channel_transfers += 1;
                    } else if ch == "bluetooth_obex" {
                        st.window_metrics.bluetooth_transfers += 1;
                    }
                    if staged {
                        st.window_metrics.cloud_sync_staged += 1;
                    }
                    if arch {
                        st.window_metrics.archive_staged += 1;
                    }
                }
            }

            // Correlate source provenance honestly WITHOUT guessing on identical name/hash collisions
            let tr_snapshot = st
                .active_by_id
                .get(&transfer_id)
                .expect("transfer present")
                .clone();
            let resolved_source = Self::resolve_source_locked(&st, &tr_snapshot);

            let found = resolved_source.source_path.is_some()
                || !resolved_source.candidate_sources.is_empty();
            if let Some(tr_mut) = st.active_by_id.get_mut(&transfer_id) {
                // The source found at the start may have left the history by the end; keep it then.
                if found || (tr_mut.source_path.is_none() && tr_mut.candidate_sources.is_empty()) {
                    tr_mut.source_path = resolved_source.source_path.clone();
                    tr_mut.source_sha256 = resolved_source.source_sha256.clone();
                    tr_mut.candidate_sources = resolved_source.candidate_sources.clone();
                    tr_mut.relationship_basis = resolved_source.relationship_basis.clone();
                }
                if resolved_source.sensitivity_provenance != "unclassified" {
                    tr_mut.sensitivity_provenance = resolved_source.sensitivity_provenance.clone();
                }
            }

            let tr_final = st
                .active_by_id
                .get(&transfer_id)
                .expect("transfer present")
                .clone();
            let (actor_user, actor_sid, session_id, session_type, conf, p_guid, p_name, pid) =
                match tr_final.process {
                    Some(ref p) => (
                        p.user_name.clone(),
                        p.user_sid.clone(),
                        p.session_id,
                        p.session_type.as_str().to_string(),
                        p.attribution_confidence.clone(),
                        Some(p.process_guid.clone()),
                        Some(p.process_name.clone()),
                        Some(p.pid),
                    ),
                    None => (
                        None,
                        None,
                        None,
                        "unknown".to_string(),
                        "unknown".to_string(),
                        None,
                        ev.process_name_hint.clone(),
                        tr_final.pid,
                    ),
                };

            let (emitted_action, emitted_outcome) =
                if tr_final.staged_for_sync && outcome == "completed" {
                    ("staged_for_sync".to_string(), "staged_for_sync".to_string())
                } else if event_action == "transfer_completed"
                    && tr_final.source_path.is_none()
                    && tr_final.candidate_sources.is_empty()
                    && tr_final.relationship_basis == "observed"
                {
                    ("destination_write".to_string(), outcome.to_string())
                } else {
                    (event_action.to_string(), outcome.to_string())
                };

            // The folder watcher reports a file without its process, and the kernel then reports the same
            // file with one. Keep the complete record.
            if p_guid.is_some() {
                st.pending_events.retain(|e| {
                    e.process_guid.is_some()
                        || e.transfer_id != transfer_id
                        || e.event_action != emitted_action
                });
            }
            st.pending_events.push(DataMovementEvent {
                event_id: Uuid::new_v4().to_string(),
                transfer_id: tr_final.transfer_id.clone(),
                event_time: ts_rfc,
                event_action: emitted_action,
                user_name: actor_user,
                actor_sid,
                session_id,
                session_type,
                attribution_confidence: conf,
                process_guid: p_guid,
                process_name: p_name,
                process_id: pid,
                source_path: tr_final.source_path.clone(),
                source_sha256: tr_final.source_sha256.clone(),
                candidate_sources: tr_final.candidate_sources.clone(),
                sensitivity_provenance: tr_final.sensitivity_provenance.clone(),
                destination_path: tr_final.destination_path.clone(),
                destination_volume: tr_final.destination_volume.clone(),
                device_id: tr_final.physical_device_id.clone(),
                mount_generation: tr_final.mount_generation,
                destination_trust: tr_final.destination_trust.clone(),
                destination_channel: tr_final.destination_channel.clone(),
                staged_for_sync: tr_final.staged_for_sync,
                archive_staged: tr_final.archive_staged,
                observed_bytes: tr_final.observed_bytes,
                bytes_delta_window: tr_final.bytes_delta_in_window,
                operation_outcome: emitted_outcome,
                relationship_basis: tr_final.relationship_basis.clone(),
                correlation_id: tr_final.correlation_id.clone(),
                window_id: current_window_id.to_string(),
            });

            if tr_final.terminal_emitted {
                st.forget(&transfer_id);
            }
        }
    }

    /// Ends transfers whose file has been quiet for `TRANSFER_IDLE_MS`. The kernel's close events carry
    /// no path and are not collected, so without this no transfer ended and its outcome was never counted.
    pub fn close_idle_transfers(&self, now_ms: i64, current_window_id: &str) {
        let idle: Vec<ActiveTransfer> = match self.state.lock() {
            Ok(st) => st
                .active_by_id
                .values()
                .filter(|t| now_ms - t.last_update_ms >= TRANSFER_IDLE_MS)
                .cloned()
                .collect(),
            Err(_) => return,
        };
        for t in idle {
            if t.attempted {
                self.ingest(
                    ObservedFileEvent {
                        event_id: Uuid::new_v4().to_string(),
                        timestamp_ms: t.last_update_ms,
                        source_channel: FileEventChannel::EtwKernelFile,
                        op: DataMovementOp::DestinationClose,
                        path: t.destination_path,
                        new_path: None,
                        file_key: None,
                        pid: t.pid,
                        process_name_hint: None,
                        bytes_delta: 0,
                        total_bytes: None,
                        sha256: None,
                        sensitivity_tag: None,
                        transfer_id: Some(t.transfer_id.clone()),
                        error_reason: None,
                    },
                    current_window_id,
                );
            }
            if let Ok(mut st) = self.state.lock() {
                st.forget(&t.transfer_id);
            }
        }
    }

    fn resolve_source_locked(st: &EngineState, tr: &ActiveTransfer) -> ResolvedSourceMatch {
        if let Some(ref exp) = tr.explicit_source_path {
            let low = exp.to_ascii_lowercase();
            let (orig_path, sha, sens) = if let Some(prov) = st.local_renames.get(&low) {
                (
                    prov.original_path.clone(),
                    tr.dest_sha256.clone().or_else(|| prov.sha256.clone()),
                    prov.sensitivity_provenance.clone(),
                )
            } else {
                (
                    exp.clone(),
                    tr.dest_sha256.clone(),
                    if tr.sensitivity_provenance != "unclassified" {
                        tr.sensitivity_provenance.clone()
                    } else {
                        infer_sensitivity_provenance(exp, None)
                    },
                )
            };
            return ResolvedSourceMatch {
                source_path: Some(orig_path),
                source_sha256: sha,
                candidate_sources: Vec::new(),
                sensitivity_provenance: sens,
                relationship_basis: "observed".to_string(),
            };
        }

        let dst_name = filename_lower(&tr.destination_path);
        let tr_guid = tr.process.as_ref().map(|p| p.process_guid.clone());

        // 1. Same process_guid exact proof (Process P read source S shortly before writing destination D)
        if tr_guid.is_some() || tr.pid.is_some() {
            let same_proc_candidates: Vec<&SourceReadRecord> = st
                .recent_sources
                .iter()
                .filter(|s| {
                    let proc_match = match (&tr_guid, &s.process_guid) {
                        (Some(g1), Some(g2)) => g1 == g2,
                        _ => s.pid.is_some() && s.pid == tr.pid,
                    };
                    if !proc_match || s.timestamp_ms > tr.last_update_ms {
                        return false;
                    }
                    if let (Some(ds), Some(ss)) = (tr.dest_sha256.as_ref(), s.sha256.as_ref()) {
                        ds == ss
                    } else {
                        s.filename_lower == dst_name
                            || (tr.expected_total_bytes.is_some_and(|b| b > 0)
                                && tr.expected_total_bytes == s.total_bytes)
                    }
                })
                .collect();

            let mut unique_paths: Vec<String> = Vec::new();
            for c in &same_proc_candidates {
                if !unique_paths.contains(&c.path) {
                    unique_paths.push(c.path.clone());
                }
            }
            if unique_paths.len() == 1 {
                let winner = same_proc_candidates[0];
                return ResolvedSourceMatch {
                    source_path: Some(winner.path.clone()),
                    source_sha256: winner.sha256.clone().or_else(|| tr.dest_sha256.clone()),
                    candidate_sources: Vec::new(),
                    sensitivity_provenance: winner.sensitivity_provenance.clone(),
                    relationship_basis: "observed".to_string(),
                };
            } else if unique_paths.len() > 1 {
                return ResolvedSourceMatch {
                    source_path: None,
                    source_sha256: None,
                    candidate_sources: unique_paths,
                    sensitivity_provenance: tr.sensitivity_provenance.clone(),
                    relationship_basis: "ambiguous".to_string(),
                };
            }
        }

        // 2. Bounded cross-source correlation (e.g., removable watcher write paired with recent read)
        let corr_candidates: Vec<&SourceReadRecord> = st
            .recent_sources
            .iter()
            .filter(|s| {
                if s.timestamp_ms > tr.last_update_ms || tr.last_update_ms - s.timestamp_ms > 30_000
                {
                    return false;
                }
                if let (Some(ds), Some(ss)) = (tr.dest_sha256.as_ref(), s.sha256.as_ref()) {
                    ds == ss
                } else {
                    s.filename_lower == dst_name
                        && (tr.expected_total_bytes.is_none()
                            || (tr.expected_total_bytes.is_some_and(|b| b > 0)
                                && tr.expected_total_bytes == s.total_bytes)
                            || (tr.observed_bytes > 0 && s.total_bytes == Some(tr.observed_bytes)))
                }
            })
            .collect();

        let mut unique_corr_paths: Vec<String> = Vec::new();
        for c in &corr_candidates {
            if !unique_corr_paths.contains(&c.path) {
                unique_corr_paths.push(c.path.clone());
            }
        }
        if unique_corr_paths.len() == 1 {
            let winner = corr_candidates[0];
            return ResolvedSourceMatch {
                source_path: Some(winner.path.clone()),
                source_sha256: winner.sha256.clone().or_else(|| tr.dest_sha256.clone()),
                candidate_sources: Vec::new(),
                sensitivity_provenance: winner.sensitivity_provenance.clone(),
                relationship_basis: "correlated".to_string(),
            };
        } else if unique_corr_paths.len() > 1 {
            return ResolvedSourceMatch {
                source_path: None,
                source_sha256: None,
                candidate_sources: unique_corr_paths,
                sensitivity_provenance: tr.sensitivity_provenance.clone(),
                relationship_basis: "ambiguous".to_string(),
            };
        }

        // 3. Direct USB write (0 source reads) vs unknown (if coverage gap)
        let basis = if st.coverage_gaps.is_empty() {
            "observed".to_string()
        } else {
            "unknown".to_string()
        };
        ResolvedSourceMatch {
            source_path: None,
            source_sha256: None,
            candidate_sources: Vec::new(),
            sensitivity_provenance: tr.sensitivity_provenance.clone(),
            relationship_basis: basis,
        }
    }

    pub fn drain_events(
        &self,
    ) -> (
        Vec<DataMovementEvent>,
        WindowDataMovementMetrics,
        Vec<String>,
    ) {
        if let Ok(mut st) = self.state.lock() {
            // The folder watcher is faster than the kernel, but only the kernel knows the process. An event
            // without one waits for the kernel's report of the same file, at most until the next cycle.
            let kernel = crate::etw::EtwCollectorHub::global().is_kernel_file_active();
            let wait = chrono::Duration::seconds(if kernel { 90 } else { 0 });
            let ready = (Utc::now() - wait).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let (events, waiting) = std::mem::take(&mut st.pending_events)
                .into_iter()
                .partition(|e| e.process_guid.is_some() || e.event_time <= ready);
            st.pending_events = waiting;
            let metrics = std::mem::take(&mut st.window_metrics);
            let gaps = std::mem::take(&mut st.coverage_gaps);
            for tr in st.active_by_id.values_mut() {
                tr.bytes_delta_in_window = 0;
                tr.attempt_counted_in_window = false;
            }
            (events, metrics, gaps)
        } else {
            (Vec::new(), WindowDataMovementMetrics::default(), Vec::new())
        }
    }

    pub fn active_transfer_count(&self) -> usize {
        self.state.lock().map(|s| s.active_by_id.len()).unwrap_or(0)
    }
}

struct ResolvedSourceMatch {
    source_path: Option<String>,
    source_sha256: Option<String>,
    candidate_sources: Vec<String>,
    sensitivity_provenance: String,
    relationship_basis: String,
}

struct CopyProgressContext<'a> {
    engine: &'a DataMovementEngine,
    transfer_id: &'a str,
    src_path: &'a str,
    dst_path: &'a str,
    pid: u32,
    sha256: Option<&'a str>,
    sensitivity_tag: Option<&'a str>,
    window_id: &'a str,
    cancel_flag: Option<&'a AtomicBool>,
    last_reported: i64,
    total_bytes: u64,
    was_canceled: bool,
}

unsafe extern "system" fn copy_progress_callback(
    total_file_size: i64,
    total_bytes_transferred: i64,
    _stream_size: i64,
    _stream_bytes_transferred: i64,
    _dw_stream_number: u32,
    dw_callback_reason: u32,
    _h_source_file: isize,
    _h_destination_file: isize,
    lp_data: *mut c_void,
) -> u32 {
    if lp_data.is_null() {
        return PROGRESS_CONTINUE;
    }
    let ctx = &mut *(lp_data as *mut CopyProgressContext<'_>);
    let now_ms = Utc::now().timestamp_millis();
    ctx.total_bytes = total_file_size.max(0) as u64;
    let delta = total_bytes_transferred
        .saturating_sub(ctx.last_reported)
        .max(0) as u64;
    ctx.last_reported = total_bytes_transferred;

    if dw_callback_reason == CALLBACK_STREAM_SWITCH {
        ctx.engine.ingest(
            ObservedFileEvent {
                event_id: Uuid::new_v4().to_string(),
                timestamp_ms: now_ms,
                source_channel: FileEventChannel::CopyFileEx,
                op: DataMovementOp::ExplicitCopyStart,
                path: ctx.dst_path.to_string(),
                new_path: Some(ctx.src_path.to_string()),
                file_key: None,
                pid: Some(ctx.pid),
                process_name_hint: None,
                bytes_delta: delta,
                total_bytes: Some(ctx.total_bytes),
                sha256: ctx.sha256.map(|s| s.to_string()),
                sensitivity_tag: ctx.sensitivity_tag.map(|s| s.to_string()),
                transfer_id: Some(ctx.transfer_id.to_string()),
                error_reason: None,
            },
            ctx.window_id,
        );
    } else if dw_callback_reason == CALLBACK_CHUNK_FINISHED && delta > 0 {
        ctx.engine.ingest(
            ObservedFileEvent {
                event_id: Uuid::new_v4().to_string(),
                timestamp_ms: now_ms,
                source_channel: FileEventChannel::CopyFileEx,
                op: DataMovementOp::ExplicitCopyProgress,
                path: ctx.dst_path.to_string(),
                new_path: Some(ctx.src_path.to_string()),
                file_key: None,
                pid: Some(ctx.pid),
                process_name_hint: None,
                bytes_delta: delta,
                total_bytes: Some(ctx.total_bytes),
                sha256: None,
                sensitivity_tag: None,
                transfer_id: Some(ctx.transfer_id.to_string()),
                error_reason: None,
            },
            ctx.window_id,
        );
    }

    if let Some(flag) = ctx.cancel_flag {
        if flag.load(Ordering::SeqCst) {
            ctx.was_canceled = true;
            return PROGRESS_CANCEL;
        }
    }
    PROGRESS_CONTINUE
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrackedCopyOutcome {
    Completed {
        transfer_id: String,
        bytes: u64,
    },
    Canceled {
        transfer_id: String,
        bytes_before_cancel: u64,
    },
    Blocked {
        transfer_id: String,
        policy_version: String,
        rule_id: Option<String>,
        reason: String,
    },
}

/// Executes a genuine Windows `CopyFileExW` transfer instrumented with chunk progress,
/// cross-window continuity, source hashing, policy evaluation, and cancellation tracking.
pub fn copy_file_ex_tracked(
    src: &Path,
    dst: &Path,
    engine: &DataMovementEngine,
    pid: u32,
    sensitivity_tag: Option<&str>,
    window_id: &str,
    cancel_flag: Option<&AtomicBool>,
) -> Result<TrackedCopyOutcome, String> {
    let active_policy = crate::engine::policy_matrix::get_active_policy_matrix();
    copy_file_ex_tracked_with_policy(
        src,
        dst,
        engine,
        pid,
        sensitivity_tag,
        window_id,
        cancel_flag,
        &active_policy,
        false,
        None,
    )
}

/// Evaluates the versioned Purview-style `PolicyMatrix` at the pre-action `CopyFileExW` boundary
/// before invoking the Windows file copy API.
pub fn copy_file_ex_tracked_with_policy(
    src: &Path,
    dst: &Path,
    engine: &DataMovementEngine,
    pid: u32,
    sensitivity_tag: Option<&str>,
    window_id: &str,
    cancel_flag: Option<&AtomicBool>,
    policy_matrix: &crate::engine::policy_matrix::PolicyMatrix,
    is_offline: bool,
    warn_response: Option<crate::engine::policy_matrix::WarnResponse>,
) -> Result<TrackedCopyOutcome, String> {
    let transfer_id = Uuid::new_v4().to_string();
    let src_str = src.to_string_lossy().to_string();
    let dst_str = dst.to_string_lossy().to_string();
    let now_ms = Utc::now().timestamp_millis();
    let now_rfc = format_ts_ms(now_ms);
    let sensitivity_prov = infer_sensitivity_provenance(&src_str, sensitivity_tag);
    let user_name = engine
        .process_registry
        .lock()
        .ok()
        .and_then(|reg| reg.resolve_at(pid, now_ms))
        .and_then(|p| p.user_name);

    let (eval_channel, eval_trust) = if let Some(usb_res) = engine
        .usb_monitor
        .resolve_path_to_usb(&dst_str, Some(&now_rfc))
    {
        ("usb".to_string(), usb_res.trust_state.as_str().to_string())
    } else if let Some(nu) =
        classify_non_usb_destination_with(&dst_str, None, resolve_mapped_drive_unc)
    {
        (nu.destination_channel, nu.destination_trust)
    } else {
        ("explicit_local".to_string(), "unknown".to_string())
    };

    let policy_eval = policy_matrix.evaluate(
        &crate::engine::policy_matrix::PolicyEvalContext {
            sensitivity_provenance: sensitivity_prov.clone(),
            channel: eval_channel,
            destination_trust: eval_trust,
            user_name,
        },
        is_offline,
        warn_response,
    );

    if policy_eval.decision == crate::engine::policy_matrix::PolicyDecisionKind::Block
        && policy_eval.pre_action_enforced
    {
        engine.ingest(
            ObservedFileEvent {
                event_id: Uuid::new_v4().to_string(),
                timestamp_ms: now_ms,
                source_channel: FileEventChannel::CopyFileEx,
                op: DataMovementOp::ExplicitCopyError,
                path: dst_str,
                new_path: Some(src_str),
                file_key: None,
                pid: Some(pid),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: None,
                sha256: None,
                sensitivity_tag: sensitivity_tag.map(|s| s.to_string()),
                transfer_id: Some(transfer_id.clone()),
                error_reason: Some(format!("policy_blocked: {}", policy_eval.reason)),
            },
            window_id,
        );
        return Ok(TrackedCopyOutcome::Blocked {
            transfer_id,
            policy_version: policy_eval.policy_version,
            rule_id: policy_eval.matched_rule_id,
            reason: policy_eval.reason,
        });
    }

    let (src_size, src_hash) = sha256_file_bounded(src)
        .map(|(sz, h)| (Some(sz), Some(h)))
        .unwrap_or((None, None));

    // Record the source read into the engine before initiating CopyFileExW
    engine.ingest(
        ObservedFileEvent {
            event_id: Uuid::new_v4().to_string(),
            timestamp_ms: Utc::now().timestamp_millis(),
            source_channel: FileEventChannel::CopyFileEx,
            op: DataMovementOp::SourceRead,
            path: src_str.clone(),
            new_path: None,
            file_key: None,
            pid: Some(pid),
            process_name_hint: None,
            bytes_delta: 0,
            total_bytes: src_size,
            sha256: src_hash.clone(),
            sensitivity_tag: sensitivity_tag.map(|s| s.to_string()),
            transfer_id: None,
            error_reason: None,
        },
        window_id,
    );

    let mut ctx = CopyProgressContext {
        engine,
        transfer_id: &transfer_id,
        src_path: &src_str,
        dst_path: &dst_str,
        pid,
        sha256: src_hash.as_deref(),
        sensitivity_tag,
        window_id,
        cancel_flag,
        last_reported: 0,
        total_bytes: src_size.unwrap_or(0),
        was_canceled: false,
    };

    let src_w: Vec<u16> = src_str.encode_utf16().chain(Some(0)).collect();
    let dst_w: Vec<u16> = dst_str.encode_utf16().chain(Some(0)).collect();
    let ok = unsafe {
        CopyFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            Some(copy_progress_callback),
            &mut ctx as *mut _ as *mut c_void,
            ptr::null_mut(),
            0,
        )
    };
    let total_bytes = ctx.total_bytes;
    let was_canceled = ctx.was_canceled;
    let last_reported = ctx.last_reported.max(0) as u64;

    let finish_ms = Utc::now().timestamp_millis();
    if ok != 0 {
        engine.ingest(
            ObservedFileEvent {
                event_id: Uuid::new_v4().to_string(),
                timestamp_ms: finish_ms,
                source_channel: FileEventChannel::CopyFileEx,
                op: DataMovementOp::ExplicitCopyComplete,
                path: dst_str,
                new_path: Some(src_str),
                file_key: None,
                pid: Some(pid),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: Some(total_bytes),
                sha256: src_hash,
                sensitivity_tag: sensitivity_tag.map(|s| s.to_string()),
                transfer_id: Some(transfer_id.clone()),
                error_reason: None,
            },
            window_id,
        );
        Ok(TrackedCopyOutcome::Completed {
            transfer_id,
            bytes: total_bytes,
        })
    } else {
        let err = unsafe { GetLastError() };
        if was_canceled || err == 1235 {
            engine.ingest(
                ObservedFileEvent {
                    event_id: Uuid::new_v4().to_string(),
                    timestamp_ms: finish_ms,
                    source_channel: FileEventChannel::CopyFileEx,
                    op: DataMovementOp::ExplicitCopyCancel,
                    path: dst_str,
                    new_path: Some(src_str),
                    file_key: None,
                    pid: Some(pid),
                    process_name_hint: None,
                    bytes_delta: 0,
                    total_bytes: Some(total_bytes),
                    sha256: None,
                    sensitivity_tag: sensitivity_tag.map(|s| s.to_string()),
                    transfer_id: Some(transfer_id.clone()),
                    error_reason: Some("CopyFileEx canceled".to_string()),
                },
                window_id,
            );
            Ok(TrackedCopyOutcome::Canceled {
                transfer_id,
                bytes_before_cancel: last_reported,
            })
        } else {
            let reason = format!("CopyFileExW failed with Win32 error {err}");
            engine.ingest(
                ObservedFileEvent {
                    event_id: Uuid::new_v4().to_string(),
                    timestamp_ms: finish_ms,
                    source_channel: FileEventChannel::CopyFileEx,
                    op: DataMovementOp::ExplicitCopyError,
                    path: dst_str,
                    new_path: Some(src_str),
                    file_key: None,
                    pid: Some(pid),
                    process_name_hint: None,
                    bytes_delta: 0,
                    total_bytes: Some(total_bytes),
                    sha256: None,
                    sensitivity_tag: sensitivity_tag.map(|s| s.to_string()),
                    transfer_id: Some(transfer_id.clone()),
                    error_reason: Some(reason.clone()),
                },
                window_id,
            );
            Err(reason)
        }
    }
}

/// Manages `ReadDirectoryChangesW` watchers across currently mounted removable USB volumes
/// (covering exFAT/FAT32 where USN journals do not exist).
pub struct RemovableVolumeWatcherManager {
    stop_flags: Mutex<HashMap<String, Arc<AtomicBool>>>,
    current_window_id: Arc<std::sync::RwLock<String>>,
}

static GLOBAL_WATCHER_MGR: OnceLock<RemovableVolumeWatcherManager> = OnceLock::new();

impl RemovableVolumeWatcherManager {
    pub fn new() -> Self {
        Self {
            stop_flags: Mutex::new(HashMap::new()),
            current_window_id: Arc::new(std::sync::RwLock::new(String::new())),
        }
    }

    pub fn global() -> &'static Self {
        GLOBAL_WATCHER_MGR.get_or_init(Self::new)
    }

    pub fn set_window_id(&self, window_id: &str) {
        if let Ok(mut w) = self.current_window_id.write() {
            *w = window_id.to_string();
        }
    }

    pub fn sync_watchers(&self, volumes: &[(String, String, Option<String>)], window_id: &str) {
        self.set_window_id(window_id);
        let Ok(mut guard) = self.stop_flags.lock() else {
            return;
        };
        let mut active_roots: Vec<String> = volumes.iter().map(|(r, _, _)| r.clone()).collect();
        for cloud_root in discover_cloud_sync_roots() {
            if !active_roots.contains(&cloud_root) {
                active_roots.push(cloud_root);
            }
        }
        let to_stop: Vec<String> = guard
            .keys()
            .filter(|k| !active_roots.contains(*k))
            .cloned()
            .collect();
        for root in to_stop {
            if let Some(flag) = guard.remove(&root) {
                flag.store(true, Ordering::SeqCst);
            }
        }
        for root in &active_roots {
            if !guard.contains_key(root) {
                let stop = Arc::new(AtomicBool::new(false));
                guard.insert(root.clone(), stop.clone());
                let root_clone = root.clone();
                let win_id_ref = self.current_window_id.clone();
                let _ = std::thread::Builder::new()
                    .name(format!(
                        "insiedr-rdc-{}",
                        root.chars()
                            .filter(|c| c.is_ascii_alphanumeric())
                            .take(8)
                            .collect::<String>()
                    ))
                    .spawn(move || watch_volume_loop(&root_clone, stop, win_id_ref));
            }
        }
    }

    pub fn active_watcher_count(&self) -> usize {
        self.stop_flags.lock().map(|g| g.len()).unwrap_or(0)
    }
}

fn resolve_cached_file_hash(
    cache: &mut HashMap<String, (u64, u128, String)>,
    path: &str,
) -> (Option<u64>, Option<String>) {
    let meta = match std::fs::metadata(path) {
        Ok(m) if m.is_file() => m,
        _ => return (None, None),
    };
    let len = meta.len();
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    if let Some((c_len, c_mtime, c_sha)) = cache.get(path) {
        if *c_len == len && *c_mtime == mtime_ns {
            return (Some(len), Some(c_sha.clone()));
        }
    }

    let (sz, sha) = sha256_file_bounded(Path::new(path))
        .map(|(s, h)| (Some(s), Some(h)))
        .unwrap_or((Some(len), None));
    if let Some(ref digest) = sha {
        if cache.len() >= 1024 {
            cache.clear();
        }
        cache.insert(path.to_string(), (len, mtime_ns, digest.clone()));
    }
    (sz, sha)
}

fn watch_volume_loop(
    drive_root: &str,
    stop: Arc<AtomicBool>,
    window_id_ref: Arc<std::sync::RwLock<String>>,
) {
    let dir_path = if drive_root.ends_with('\\') {
        drive_root.to_string()
    } else {
        format!(r"{drive_root}\")
    };
    let wide: Vec<u16> = dir_path.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let handle = match CreateFileW(
            PCWSTR::from_raw(wide.as_ptr()),
            FILE_LIST_DIRECTORY.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            HANDLE(ptr::null_mut()),
        ) {
            Ok(h) if h != INVALID_HANDLE_VALUE => h,
            _ => {
                DataMovementEngine::global().record_coverage_gap(format!(
                    "ReadDirectoryChangesW unable to open removable volume {dir_path}"
                ));
                return;
            }
        };

        let mut buf = vec![0u8; 65536];
        let mut prev_rename_old: Option<String> = None;
        let mut hash_cache: HashMap<String, (u64, u128, String)> = HashMap::new();
        while !stop.load(Ordering::Relaxed) {
            let mut returned = 0u32;
            let ok = ReadDirectoryChangesW(
                handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                true,
                FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_SIZE
                    | FILE_NOTIFY_CHANGE_LAST_WRITE,
                Some(&mut returned),
                None,
                None,
            );
            if ok.is_err() || stop.load(Ordering::Relaxed) {
                break;
            }
            if returned == 0 {
                DataMovementEngine::global().record_coverage_gap(format!(
                    "ReadDirectoryChangesW buffer overflow on {dir_path}; some file events may be dropped"
                ));
                continue;
            }
            let mut offset = 0usize;
            loop {
                if offset + std::mem::size_of::<FILE_NOTIFY_INFORMATION>() > returned as usize {
                    break;
                }
                let info = &*(buf.as_ptr().add(offset) as *const FILE_NOTIFY_INFORMATION);
                let name_bytes = info.FileNameLength as usize;
                let name_ptr = info.FileName.as_ptr();
                let name_offset = name_ptr as usize - buf.as_ptr() as usize;
                if name_offset.saturating_add(name_bytes) > returned as usize {
                    DataMovementEngine::global().record_coverage_gap(format!(
                        "ReadDirectoryChangesW truncated entry on {dir_path}"
                    ));
                    break;
                }
                let name_words = name_bytes / 2;
                let rel_name =
                    String::from_utf16_lossy(std::slice::from_raw_parts(name_ptr, name_words));
                let root_trimmed = drive_root.trim_end_matches('\\');
                let rel_trimmed = rel_name.trim_start_matches('\\');
                let full_path = format!(r"{root_trimmed}\{rel_trimmed}");
                let now_ms = Utc::now().timestamp_millis();
                let current_window_id = window_id_ref.read().map(|w| w.clone()).unwrap_or_default();
                let window_id = current_window_id.as_str();
                match info.Action {
                    FILE_ACTION_ADDED | FILE_ACTION_MODIFIED => {
                        let is_added = info.Action == FILE_ACTION_ADDED;
                        let (sz, sha) = resolve_cached_file_hash(&mut hash_cache, &full_path);
                        DataMovementEngine::global().ingest(
                            ObservedFileEvent {
                                event_id: Uuid::new_v4().to_string(),
                                timestamp_ms: now_ms,
                                source_channel: FileEventChannel::RemovableDirectoryWatcher,
                                op: if is_added {
                                    DataMovementOp::DestinationCreate
                                } else {
                                    DataMovementOp::DestinationWrite
                                },
                                path: full_path,
                                new_path: None,
                                file_key: None,
                                pid: None,
                                process_name_hint: None,
                                bytes_delta: if is_added { sz.unwrap_or(0) } else { 0 },
                                total_bytes: sz,
                                sha256: sha,
                                sensitivity_tag: None,
                                transfer_id: None,
                                error_reason: None,
                            },
                            window_id,
                        );
                    }
                    FILE_ACTION_REMOVED => {
                        DataMovementEngine::global().ingest(
                            ObservedFileEvent {
                                event_id: Uuid::new_v4().to_string(),
                                timestamp_ms: now_ms,
                                source_channel: FileEventChannel::RemovableDirectoryWatcher,
                                op: DataMovementOp::DestinationDelete,
                                path: full_path,
                                new_path: None,
                                file_key: None,
                                pid: None,
                                process_name_hint: None,
                                bytes_delta: 0,
                                total_bytes: None,
                                sha256: None,
                                sensitivity_tag: None,
                                transfer_id: None,
                                error_reason: None,
                            },
                            window_id,
                        );
                    }
                    FILE_ACTION_RENAMED_OLD_NAME => {
                        prev_rename_old = Some(full_path);
                    }
                    FILE_ACTION_RENAMED_NEW_NAME => {
                        let old = prev_rename_old.take().unwrap_or_else(|| full_path.clone());
                        DataMovementEngine::global().ingest(
                            ObservedFileEvent {
                                event_id: Uuid::new_v4().to_string(),
                                timestamp_ms: now_ms,
                                source_channel: FileEventChannel::RemovableDirectoryWatcher,
                                op: DataMovementOp::DestinationRename,
                                path: old,
                                new_path: Some(full_path),
                                file_key: None,
                                pid: None,
                                process_name_hint: None,
                                bytes_delta: 0,
                                total_bytes: None,
                                sha256: None,
                                sensitivity_tag: None,
                                transfer_id: None,
                                error_reason: None,
                            },
                            window_id,
                        );
                    }
                    _ => {}
                }
                if info.NextEntryOffset == 0 {
                    break;
                }
                let next_offset = offset.saturating_add(info.NextEntryOffset as usize);
                if next_offset <= offset || next_offset >= returned as usize {
                    break;
                }
                offset = next_offset;
            }
        }
        let _ = CloseHandle(handle);
    }
}

pub struct DataMovementCollector;

impl DataMovementCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for DataMovementCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for DataMovementCollector {
    fn id(&self) -> CollectorId {
        CollectorId::DataMovement
    }

    fn collect(&self) -> CollectorResult {
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let (events, metrics, gaps) = DataMovementEngine::global().drain_events();
        let has_gap = !gaps.is_empty();
        CollectorResult::success(
            self.name(),
            now,
            json!({
                "files_created": metrics.files_created,
                "files_renamed": metrics.files_renamed,
                "files_deleted": metrics.files_deleted,
                "attempted_transfers": metrics.attempted_transfers,
                "completed_transfers": metrics.completed_transfers,
                "canceled_transfers": metrics.canceled_transfers,
                "failed_transfers": metrics.failed_transfers,
                "unknown_transfers": metrics.unknown_transfers,
                "observed_bytes": metrics.observed_bytes_delta,
                "smb_transfers": metrics.smb_transfers,
                "cloud_sync_staged": metrics.cloud_sync_staged,
                "archive_staged": metrics.archive_staged,
                "rdp_channel_transfers": metrics.rdp_channel_transfers,
                "bluetooth_transfers": metrics.bluetooth_transfers,
                "active_transfers_in_flight": DataMovementEngine::global().active_transfer_count(),
                "directory_watchers_active": RemovableVolumeWatcherManager::global().active_watcher_count(),
                "events_count": events.len(),
                "events": events,
                "coverage_gaps": gaps,
            }),
            QualityFlags {
                exact: !has_gap,
                partial: has_gap,
                elevated: true,
                heuristic: false,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::usb_devices::VolumeDiskObservation;
    use crate::core::session::SessionType;

    fn sample_vol(drive: &str, dev_num: u32, serial: &str, fs: &str) -> VolumeDiskObservation {
        VolumeDiskObservation {
            drive_letter: drive.to_string(),
            volume_guid_path: None,
            nt_device_path: Some(format!(r"\Device\HarddiskVolume{dev_num}")),
            filesystem: Some(fs.to_string()),
            device_number: Some(dev_num),
            partition_number: Some(1),
            bus_type: 7,
            is_removable_drive_type: true,
            vid: Some("0781".to_string()),
            pid: Some("5583".to_string()),
            serial_number: Some(serial.to_string()),
            vendor: Some("SanDisk".to_string()),
            product: Some("Ultra".to_string()),
            pnp_instance_id: None,
        }
    }

    #[test]
    fn stage5_smb_rdp_cloud_sync_archive_and_bluetooth_classification() {
        // 1. Mapped remote SMB drive + direct UNC + RDP \\tsclient\ + Bluetooth fsquirt + Cloud Sync + Archive
        let mapped = classify_non_usb_destination_with(
            r"Z:\Finance\Q4_Secret.xlsx",
            Some("explorer.exe"),
            |drv| {
                if drv.eq_ignore_ascii_case("Z:") {
                    Some(r"\\fileserver01\corp_share".to_string())
                } else {
                    None
                }
            },
        )
        .expect("mapped SMB resolves");
        assert_eq!(mapped.destination_channel, "smb_share");
        assert_eq!(mapped.destination_volume, "Z:");
        assert!(mapped.device_id.contains("fileserver01"));

        let unc = classify_non_usb_destination_with(
            r"\\ext-nas\drop\export.7z",
            Some("robocopy.exe"),
            |_| None,
        )
        .expect("UNC resolves");
        assert_eq!(unc.destination_channel, "smb_share");
        assert!(unc.archive_staged);

        let rdp = classify_non_usb_destination_with(
            r"\\tsclient\C\Users\alice\Desktop\leak.pdf",
            Some("explorer.exe"),
            |_| None,
        )
        .expect("RDP tsclient resolves");
        assert_eq!(rdp.destination_channel, "rdp_drive");
        assert_eq!(rdp.destination_trust, "untrusted_external");

        let bt = classify_non_usb_destination_with(
            r"C:\Users\alice\AppData\Local\Temp\payload.docx",
            Some("fsquirt.exe"),
            |_| None,
        )
        .expect("Bluetooth fsquirt resolves");
        assert_eq!(bt.destination_channel, "bluetooth_obex");

        let cloud = classify_non_usb_destination_with(
            r"C:\Users\alice\OneDrive - AcmeCorp\BoardDeck.pptx",
            Some("explorer.exe"),
            |_| None,
        )
        .expect("OneDrive folder resolves");
        assert_eq!(cloud.destination_channel, "cloud_sync_staging");
        assert!(cloud.staged_for_sync);

        // 2. Engine ingestion: Cloud sync folder produces staged_for_sync (NOT confirmed_uploaded),
        //    and Archive .zip creation correlates same-process source reads honestly.
        let usb = UsbDeviceMonitor::new();
        let proc_reg = Arc::new(Mutex::new(ProcessRegistry::new("boot-stage5")));
        {
            let mut g = proc_reg.lock().unwrap();
            g.record_start(
                8881,
                10,
                "7z.exe".into(),
                r"C:\Program Files\7-Zip\7z.exe".into(),
                1000,
                Some("S-1-5-21-999".into()),
                Some(r"CORP\alice".into()),
                Some(1),
                SessionType::Console,
                "high",
            );
            g.record_start(
                8882,
                11,
                "explorer.exe".into(),
                r"C:\Windows\explorer.exe".into(),
                1000,
                Some("S-1-5-21-999".into()),
                Some(r"CORP\alice".into()),
                Some(1),
                SessionType::Console,
                "high",
            );
        }
        let engine = DataMovementEngine::with_dependencies(usb, proc_reg);

        engine.ingest(
            ObservedFileEvent {
                event_id: "src-1".into(),
                timestamp_ms: 2000,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::SourceRead,
                path: r"C:\Work\Confidential_Salaries.csv".into(),
                new_path: None,
                file_key: None,
                pid: Some(8881),
                process_name_hint: Some("7z.exe".into()),
                bytes_delta: 4096,
                total_bytes: Some(4096),
                sha256: Some("abc123".into()),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "w1",
        );
        engine.ingest(
            ObservedFileEvent {
                event_id: "arc-1".into(),
                timestamp_ms: 2500,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::DestinationClose,
                path: r"C:\Work\Confidential_Salaries.csv.zip".into(),
                new_path: None,
                file_key: Some(77),
                pid: Some(8881),
                process_name_hint: Some("7z.exe".into()),
                bytes_delta: 2048,
                total_bytes: Some(2048),
                sha256: None,
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "w1",
        );
        engine.ingest(
            ObservedFileEvent {
                event_id: "cld-1".into(),
                timestamp_ms: 3000,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::DestinationClose,
                path: r"C:\Users\alice\OneDrive\Confidential_Plan.docx".into(),
                new_path: None,
                file_key: Some(78),
                pid: Some(8882),
                process_name_hint: Some("explorer.exe".into()),
                bytes_delta: 5000,
                total_bytes: Some(5000),
                sha256: None,
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "w1",
        );

        let (events, metrics, _) = engine.drain_events();
        assert_eq!(metrics.archive_staged, 1);
        assert_eq!(metrics.cloud_sync_staged, 1);
        let cloud_ev = events
            .iter()
            .find(|e| e.destination_channel == "cloud_sync_staging")
            .unwrap();
        assert_eq!(cloud_ev.event_action, "staged_for_sync");
        assert_eq!(cloud_ev.operation_outcome, "staged_for_sync");
        assert!(cloud_ev.staged_for_sync);
        let arc_ev = events
            .iter()
            .find(|e| e.destination_channel == "archive_staging")
            .unwrap();
        assert!(arc_ev.archive_staged);
    }

    #[test]
    fn watched_cloud_copy_gets_its_process_and_ends_when_quiet() {
        let reg = Arc::new(Mutex::new(ProcessRegistry::new("boot-cloud")));
        reg.lock().unwrap().record_start(
            8881,
            10,
            r"C:\Windows\explorer.exe".into(),
            String::new(),
            1_000,
            Some("S-1-5-21-999".into()),
            Some(r"CORP\alice".into()),
            Some(1),
            SessionType::Console,
            "token_exact",
        );
        let engine = DataMovementEngine::with_dependencies(UsbDeviceMonitor::new(), reg);
        let ingest = |op, path: &str, pid: Option<u32>, at: i64| {
            engine.ingest(
                ObservedFileEvent {
                    event_id: "e".into(),
                    timestamp_ms: at,
                    source_channel: FileEventChannel::EtwKernelFile,
                    op,
                    path: path.into(),
                    new_path: None,
                    file_key: None,
                    pid,
                    process_name_hint: None,
                    bytes_delta: 0,
                    total_bytes: None,
                    sha256: None,
                    sensitivity_tag: None,
                    transfer_id: None,
                    error_reason: None,
                },
                "w1",
            )
        };
        let copy = r"C:\Users\alice\OneDrive\plan.docx";
        ingest(
            DataMovementOp::SourceRead,
            r"C:\Work\plan.docx",
            Some(8881),
            2_000,
        );
        // The folder watcher knows no process; the kernel event of the same file does.
        ingest(DataMovementOp::DestinationCreate, copy, None, 2_100);
        ingest(DataMovementOp::DestinationCreate, copy, Some(8881), 2_100);
        // Deleting an old cloud file is not a transfer.
        let old = r"C:\Users\alice\OneDrive\old.txt";
        ingest(DataMovementOp::DestinationDelete, old, Some(8881), 2_200);
        let (started, metrics, _) = engine.drain_events();
        assert_eq!(started.len(), 1);
        assert_eq!(started[0].user_name.as_deref(), Some(r"CORP\alice"));
        assert_eq!(
            started[0].source_path.as_deref(),
            Some(r"C:\Work\plan.docx")
        );
        assert_eq!(metrics.attempted_transfers, 1);

        engine.close_idle_transfers(2_100 + TRANSFER_IDLE_MS - 1, "w2");
        assert_eq!(engine.active_transfer_count(), 1);

        // By the end of the transfer its source has left the read history.
        let later = 2_100 + SOURCE_CORRELATION_WINDOW_MS + 1;
        ingest(
            DataMovementOp::SourceRead,
            r"C:\Work\other.txt",
            Some(8881),
            later,
        );
        engine.close_idle_transfers(later, "w2");
        let (ended, metrics, _) = engine.drain_events();
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].event_action, "staged_for_sync");
        assert_eq!(ended[0].transfer_id, started[0].transfer_id);
        assert_eq!(ended[0].user_name, started[0].user_name);
        assert_eq!(ended[0].source_path, started[0].source_path);
        assert_eq!(metrics.cloud_sync_staged, 1);
        assert_eq!(engine.active_transfer_count(), 0);
    }

    #[test]
    fn real_copyfile_ex_tracked_supports_completion_and_cancel() {
        let temp_dir = std::env::temp_dir().join(format!("insiedr_dm_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let src = temp_dir.join("Confidential_Report.dat");
        let dst_ok = temp_dir.join("usb_dest_ok.dat");
        let dst_cancel = temp_dir.join("usb_dest_cancel.dat");
        std::fs::write(&src, vec![0xABu8; 256 * 1024]).unwrap();

        let usb = UsbDeviceMonitor::new();
        let proc_reg = Arc::new(Mutex::new(ProcessRegistry::new("boot-test")));
        {
            let mut g = proc_reg.lock().unwrap();
            g.record_start(
                std::process::id(),
                1,
                "test-runner.exe".into(),
                "test-runner.exe".into(),
                1000,
                Some("S-1-5-21-999".into()),
                Some("CORP\\alice".into()),
                Some(1),
                SessionType::Console,
                "token_exact",
            );
        }
        let engine = DataMovementEngine::with_dependencies(usb, proc_reg);

        let res_ok = copy_file_ex_tracked(
            &src,
            &dst_ok,
            &engine,
            std::process::id(),
            Some("CONFIDENTIAL"),
            "win-1",
            None,
        )
        .unwrap();
        assert!(matches!(
            res_ok,
            TrackedCopyOutcome::Completed { bytes: 262144, .. }
        ));

        let cancel = AtomicBool::new(true);
        let res_cancel = copy_file_ex_tracked(
            &src,
            &dst_cancel,
            &engine,
            std::process::id(),
            Some("CONFIDENTIAL"),
            "win-1",
            Some(&cancel),
        )
        .unwrap();
        assert!(matches!(res_cancel, TrackedCopyOutcome::Canceled { .. }));

        let (events, metrics, _) = engine.drain_events();
        assert_eq!(metrics.attempted_transfers, 2);
        assert_eq!(metrics.completed_transfers, 1);
        assert_eq!(metrics.canceled_transfers, 1);
        assert!(events.iter().any(|e| e.operation_outcome == "completed"
            && e.observed_bytes == 262144
            && e.user_name.as_deref() == Some("CORP\\alice")));
        assert!(events.iter().any(|e| e.operation_outcome == "canceled"));
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn ambiguous_same_hash_and_direct_create_never_fabricate_sources() {
        let usb = UsbDeviceMonitor::new();
        usb.establish_baseline(
            vec![sample_vol("E:", 4, "USB-1", "exFAT")],
            "2026-11-26T10:00:00Z",
        );
        let proc_reg = Arc::new(Mutex::new(ProcessRegistry::new("boot-test")));
        {
            let mut g = proc_reg.lock().unwrap();
            g.record_start(
                5000,
                1,
                "explorer.exe".into(),
                "explorer.exe".into(),
                100,
                Some("S-1-5-21-10".into()),
                Some("CORP\\alice".into()),
                Some(1),
                SessionType::Console,
                "token_exact",
            );
        }
        let engine = DataMovementEngine::with_dependencies(usb, proc_reg);

        // Two distinct source paths with identical hash and identical name
        for p in [r"C:\FolderA\dup.pdf", r"C:\FolderB\dup.pdf"] {
            engine.ingest(
                ObservedFileEvent {
                    event_id: Uuid::new_v4().to_string(),
                    timestamp_ms: 10_000,
                    source_channel: FileEventChannel::EtwKernelFile,
                    op: DataMovementOp::SourceRead,
                    path: p.into(),
                    new_path: None,
                    file_key: None,
                    pid: Some(5000),
                    process_name_hint: None,
                    bytes_delta: 0,
                    total_bytes: Some(4096),
                    sha256: Some("deadbeef".into()),
                    sensitivity_tag: None,
                    transfer_id: None,
                    error_reason: None,
                },
                "win-a",
            );
        }

        // Write E:\dup.pdf -> MUST report ambiguous with candidate_sources, NOT guess FolderA vs FolderB!
        engine.ingest(
            ObservedFileEvent {
                event_id: Uuid::new_v4().to_string(),
                timestamp_ms: 11_000,
                source_channel: FileEventChannel::RemovableDirectoryWatcher,
                op: DataMovementOp::DestinationCreate,
                path: r"E:\dup.pdf".into(),
                new_path: None,
                file_key: Some(77),
                pid: Some(5000),
                process_name_hint: None,
                bytes_delta: 4096,
                total_bytes: Some(4096),
                sha256: Some("deadbeef".into()),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-a",
        );
        engine.ingest(
            ObservedFileEvent {
                event_id: Uuid::new_v4().to_string(),
                timestamp_ms: 11_100,
                source_channel: FileEventChannel::RemovableDirectoryWatcher,
                op: DataMovementOp::DestinationClose,
                path: r"E:\dup.pdf".into(),
                new_path: None,
                file_key: Some(77),
                pid: Some(5000),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: Some(4096),
                sha256: Some("deadbeef".into()),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-a",
        );

        // Direct create on USB with no matching local source
        engine.ingest(
            ObservedFileEvent {
                event_id: Uuid::new_v4().to_string(),
                timestamp_ms: 12_000,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::DestinationCreate,
                path: r"E:\brand_new_note.txt".into(),
                new_path: None,
                file_key: Some(88),
                pid: Some(5000),
                process_name_hint: None,
                bytes_delta: 128,
                total_bytes: Some(128),
                sha256: Some("cafe1234".into()),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-a",
        );
        engine.ingest(
            ObservedFileEvent {
                event_id: Uuid::new_v4().to_string(),
                timestamp_ms: 12_050,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::DestinationClose,
                path: r"E:\brand_new_note.txt".into(),
                new_path: None,
                file_key: Some(88),
                pid: Some(5000),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: Some(128),
                sha256: Some("cafe1234".into()),
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-a",
        );

        let (events, metrics, _) = engine.drain_events();
        assert_eq!(metrics.attempted_transfers, 2);
        assert_eq!(metrics.unknown_transfers, 2);
        assert_eq!(metrics.completed_transfers, 0);
        assert_eq!(metrics.canceled_transfers, 0);

        let dup_done = events
            .iter()
            .find(|e| e.destination_path == r"E:\dup.pdf" && e.operation_outcome == "unknown")
            .unwrap();
        assert_eq!(dup_done.relationship_basis, "ambiguous");
        assert!(dup_done.source_path.is_none());
        assert_eq!(dup_done.candidate_sources.len(), 2);

        let direct_done = events
            .iter()
            .find(|e| {
                e.destination_path == r"E:\brand_new_note.txt" && e.operation_outcome == "unknown"
            })
            .unwrap();
        assert!(direct_done.source_path.is_none());
        assert_eq!(direct_done.event_action, "destination_closed");
        assert_eq!(direct_done.relationship_basis, "observed");

        // Passive DestinationDelete must also report unknown rather than synthesizing canceled
        engine.ingest(
            ObservedFileEvent {
                event_id: Uuid::new_v4().to_string(),
                timestamp_ms: 13_000,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::DestinationCreate,
                path: r"E:\deleted_temp.bin".into(),
                new_path: None,
                file_key: Some(89),
                pid: Some(5000),
                process_name_hint: None,
                bytes_delta: 256,
                total_bytes: Some(256),
                sha256: None,
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-a",
        );
        engine.ingest(
            ObservedFileEvent {
                event_id: Uuid::new_v4().to_string(),
                timestamp_ms: 13_050,
                source_channel: FileEventChannel::EtwKernelFile,
                op: DataMovementOp::DestinationDelete,
                path: r"E:\deleted_temp.bin".into(),
                new_path: None,
                file_key: Some(89),
                pid: Some(5000),
                process_name_hint: None,
                bytes_delta: 0,
                total_bytes: None,
                sha256: None,
                sensitivity_tag: None,
                transfer_id: None,
                error_reason: None,
            },
            "win-a",
        );
        let (del_events, del_metrics, _) = engine.drain_events();
        assert_eq!(del_metrics.canceled_transfers, 0);
        assert_eq!(del_metrics.unknown_transfers, 1);
        let del_ev = del_events
            .iter()
            .find(|e| {
                e.destination_path == r"E:\deleted_temp.bin"
                    && e.event_action == "destination_deleted"
            })
            .unwrap();
        assert_eq!(del_ev.operation_outcome, "unknown");
    }
}
