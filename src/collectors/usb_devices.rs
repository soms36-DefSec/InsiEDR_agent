use super::{Collector, CollectorId};
use crate::core::window::UsbTransition;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::c_void;
use std::ptr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use uuid::Uuid;

use windows::core::{GUID, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetDriveTypeW, GetLogicalDriveStringsW, GetVolumeInformationW,
    GetVolumeNameForVolumeMountPointW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
};
use windows::Win32::System::IO::DeviceIoControl;

const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002D_1080;
const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const BUS_TYPE_USB: u32 = 7;

const GUID_DEVINTERFACE_DISK: GUID = GUID::from_u128(0x53f56307_b6bf_11d0_94f2_00a0c91efb8b);
const GUID_DEVINTERFACE_VOLUME: GUID = GUID::from_u128(0x53f5630d_b6bf_11d0_94f2_00a0c91efb8b);

const CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE: u32 = 0;
const CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL: u32 = 0;
const CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL: u32 = 1;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> isize;
    fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
    fn QueryDosDeviceW(lp_device_name: *const u16, lp_target_path: *mut u16, ucch_max: u32) -> u32;
}

#[repr(C)]
struct StoragePropertyQuery {
    property_id: u32,
    query_type: u32,
    additional_parameters: [u8; 1],
}

#[repr(C)]
#[derive(Default)]
struct StorageDeviceNumber {
    device_type: u32,
    device_number: u32,
    partition_number: u32,
}

#[repr(C)]
#[derive(Default)]
struct StorageDeviceDescriptorHeader {
    version: u32,
    size: u32,
    device_type: u8,
    device_type_modifier: u8,
    removable_media: u8,
    command_queueing: u8,
    vendor_id_offset: u32,
    product_id_offset: u32,
    product_revision_offset: u32,
    serial_number_offset: u32,
    bus_type: u32,
    raw_properties_length: u32,
}

#[repr(C)]
struct CmNotifyFilterDeviceInterface {
    cb_size: u32,
    flags: u32,
    filter_type: u32,
    reserved: u32,
    class_guid: GUID,
}

type CmRegisterNotificationFn = unsafe extern "system" fn(
    p_filter: *const CmNotifyFilterDeviceInterface,
    p_context: *mut c_void,
    p_callback: unsafe extern "system" fn(
        h_notify: isize,
        context: *mut c_void,
        action: u32,
        event_data: *const c_void,
        event_data_size: u32,
    ) -> u32,
    p_notify_context: *mut isize,
) -> u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinationTrust {
    Approved,
    Unapproved,
    Unknown,
}

impl DestinationTrust {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Unapproved => "unapproved",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VolumeDiskObservation {
    pub drive_letter: String,
    pub volume_guid_path: Option<String>,
    pub nt_device_path: Option<String>,
    pub filesystem: Option<String>,
    pub device_number: Option<u32>,
    pub partition_number: Option<u32>,
    pub bus_type: u32,
    pub is_removable_drive_type: bool,
    pub vid: Option<String>,
    pub pid: Option<String>,
    pub serial_number: Option<String>,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub pnp_instance_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VolumeBinding {
    pub drive_letter: String,
    pub volume_guid_path: Option<String>,
    pub nt_device_path: Option<String>,
    pub filesystem: Option<String>,
    pub partition_number: Option<u32>,
    pub mount_generation: u64,
    pub mounted_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MountHistoryEntry {
    pub physical_device_id: String,
    pub drive_letter: String,
    pub nt_device_path: Option<String>,
    pub filesystem: Option<String>,
    pub mount_generation: u64,
    pub correlation_id: String,
    pub trust: DestinationTrust,
    pub mounted_at: String,
    pub unmounted_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PhysicalUsbDevice {
    pub physical_device_id: String,
    pub device_number: Option<u32>,
    pub vid: Option<String>,
    pub pid: Option<String>,
    pub serial_number: Option<String>,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub pnp_instance_id: Option<String>,
    pub volumes: Vec<VolumeBinding>,
    pub trust: DestinationTrust,
    pub approved: bool,
    pub present: bool,
    pub mount_generation: u64,
    pub correlation_id: String,
    pub first_seen_at: String,
    pub last_seen_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbEventAction {
    StartupPresent,
    Arrival,
    VolumeMount,
    Removal,
    SourceUnavailable,
}

impl UsbEventAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::StartupPresent => "startup_present",
            Self::Arrival => "arrival",
            Self::VolumeMount => "volume_mount",
            Self::Removal => "removal",
            Self::SourceUnavailable => "source_unavailable",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsbPnpEvent {
    pub event_id: String,
    pub event_time: String,
    pub action: UsbEventAction,
    pub physical_device_id: String,
    pub vid: Option<String>,
    pub pid: Option<String>,
    pub serial_number: Option<String>,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub volumes: Vec<String>,
    pub filesystems: BTreeMap<String, String>,
    pub mount_generation: u64,
    pub approved: bool,
    pub trust_state: String,
    pub correlation_id: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolvedUsbDestination {
    pub physical_device_id: String,
    pub drive_letter: String,
    pub filesystem: Option<String>,
    pub mount_generation: u64,
    pub correlation_id: String,
    pub approved: bool,
    pub trust_state: DestinationTrust,
}

#[derive(Debug, Clone, Default)]
pub struct ApprovedUsbPolicy {
    pub approved_patterns: Vec<String>,
}

impl ApprovedUsbPolicy {
    pub fn new(patterns: Vec<String>) -> Self {
        Self {
            approved_patterns: patterns
                .into_iter()
                .map(|p| p.trim().to_ascii_uppercase())
                .filter(|p| !p.is_empty())
                .collect(),
        }
    }

    pub fn evaluate(
        &self,
        device_id: &str,
        vid: Option<&str>,
        pid: Option<&str>,
        serial: Option<&str>,
    ) -> DestinationTrust {
        if self.approved_patterns.is_empty() {
            return DestinationTrust::Unapproved;
        }
        let dev_up = device_id.to_ascii_uppercase();
        let ser_up = serial.unwrap_or("").to_ascii_uppercase();
        let vid_pid = match (vid, pid) {
            (Some(v), Some(p)) => format!(
                "VID_{}&PID_{}",
                v.to_ascii_uppercase(),
                p.to_ascii_uppercase()
            ),
            _ => String::new(),
        };
        for pat in &self.approved_patterns {
            if pat == "*"
                || dev_up.contains(pat)
                || (!ser_up.is_empty() && ser_up == *pat)
                || (!vid_pid.is_empty() && vid_pid.contains(pat))
            {
                return DestinationTrust::Approved;
            }
        }
        DestinationTrust::Unapproved
    }
}

/// Computes a deterministic physical storage device identity so composite USB interfaces
/// and multi-partition drives resolve to a single `physical_device_id`.
pub fn canonical_physical_device_id(obs: &VolumeDiskObservation) -> String {
    let serial = obs
        .serial_number
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0000");
    if let (Some(v), Some(p), Some(s)) = (obs.vid.as_deref(), obs.pid.as_deref(), serial) {
        return format!(
            "USB:VID_{}&PID_{}:{}",
            v.trim().to_ascii_uppercase(),
            p.trim().to_ascii_uppercase(),
            s.to_ascii_uppercase()
        );
    }
    if let Some(s) = serial {
        let vendor = obs
            .vendor
            .as_deref()
            .unwrap_or("USB")
            .trim()
            .to_ascii_uppercase();
        let product = obs
            .product
            .as_deref()
            .unwrap_or("STORAGE")
            .trim()
            .to_ascii_uppercase();
        return format!("USB:{vendor}:{product}:{s}");
    }
    if let Some(inst) = obs
        .pnp_instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return format!("PNP:{}", inst.to_ascii_uppercase());
    }
    if let Some(num) = obs.device_number {
        return format!("DISK:PHYSICAL_{num}");
    }
    format!("VOL:{}", normalize_drive_root(&obs.drive_letter))
}

pub fn normalize_drive_root(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('\\');
    if trimmed.len() == 2 && trimmed.ends_with(':') {
        trimmed.to_ascii_uppercase()
    } else if let Some(prefix) = trimmed.get(0..2) {
        if prefix.as_bytes()[1] == b':' {
            return prefix.to_ascii_uppercase();
        }
        trimmed.to_ascii_uppercase()
    } else {
        trimmed.to_ascii_uppercase()
    }
}

#[derive(Debug)]
struct MonitorInner {
    initialized: bool,
    coverage_healthy: bool,
    last_error: Option<String>,
    pnp_notifications_active: bool,
    next_mount_generation: u64,
    policy: ApprovedUsbPolicy,
    devices: BTreeMap<String, PhysicalUsbDevice>,
    drive_to_device: HashMap<String, String>,
    nt_to_drive: HashMap<String, String>,
    mount_history: Vec<MountHistoryEntry>,
    pending_transitions: Vec<UsbTransition>,
    pending_events: Vec<UsbPnpEvent>,
    _pnp_handles: Vec<isize>,
}

impl Default for MonitorInner {
    fn default() -> Self {
        Self {
            initialized: false,
            coverage_healthy: true,
            last_error: None,
            pnp_notifications_active: false,
            next_mount_generation: 0,
            policy: ApprovedUsbPolicy::default(),
            devices: BTreeMap::new(),
            drive_to_device: HashMap::new(),
            nt_to_drive: HashMap::new(),
            mount_history: Vec::new(),
            pending_transitions: Vec::new(),
            pending_events: Vec::new(),
            _pnp_handles: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct UsbDeviceMonitor {
    inner: Arc<Mutex<MonitorInner>>,
}

static GLOBAL_USB_MONITOR: OnceLock<UsbDeviceMonitor> = OnceLock::new();

impl UsbDeviceMonitor {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(MonitorInner::default())),
        }
    }

    pub fn global() -> &'static Self {
        GLOBAL_USB_MONITOR.get_or_init(Self::new)
    }

    pub fn set_policy(&self, patterns: Vec<String>) {
        if let Ok(mut guard) = self.inner.lock() {
            let policy = ApprovedUsbPolicy::new(patterns);
            guard.policy = policy.clone();
            for dev in guard.devices.values_mut() {
                dev.trust = policy.evaluate(
                    &dev.physical_device_id,
                    dev.vid.as_deref(),
                    dev.pid.as_deref(),
                    dev.serial_number.as_deref(),
                );
                dev.approved = dev.trust == DestinationTrust::Approved;
            }
        }
    }

    /// Initializes the monitor from an explicit baseline snapshot (pre-attached drives = 0 insertions)
    /// and subsequent calls reconcile arrivals/removals cleanly. Also usable directly in deterministic tests.
    pub fn establish_baseline(&self, observed: Vec<VolumeDiskObservation>, now_rfc3339: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.initialized = true;
            guard.coverage_healthy = true;
            guard.last_error = None;
            Self::reconcile_locked(&mut guard, observed, now_rfc3339, true);
        }
    }

    /// Reconciles live USB volume/disk observations into `UsbTransition`s & `UsbPnpEvent`s.
    /// First call acts as startup baseline (`0` insertions); subsequent calls count genuine arrivals/removals.
    pub fn reconcile_observed(&self, observed: Vec<VolumeDiskObservation>, now_rfc3339: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            let is_baseline = !guard.initialized;
            guard.initialized = true;
            guard.coverage_healthy = true;
            guard.last_error = None;
            Self::reconcile_locked(&mut guard, observed, now_rfc3339, is_baseline);
        }
    }

    pub fn mark_source_unavailable(&self, reason: impl Into<String>, now_rfc3339: &str) {
        let reason_str = reason.into();
        if let Ok(mut guard) = self.inner.lock() {
            guard.coverage_healthy = false;
            guard.last_error = Some(reason_str.clone());
            guard
                .pending_transitions
                .push(UsbTransition::SourceUnavailable {
                    reason: reason_str.clone(),
                });
            guard.pending_events.push(UsbPnpEvent {
                event_id: Uuid::new_v4().to_string(),
                event_time: now_rfc3339.to_string(),
                action: UsbEventAction::SourceUnavailable,
                physical_device_id: "unknown".to_string(),
                vid: None,
                pid: None,
                serial_number: None,
                vendor: None,
                product: None,
                volumes: Vec::new(),
                filesystems: BTreeMap::new(),
                mount_generation: 0,
                approved: false,
                trust_state: DestinationTrust::Unknown.as_str().to_string(),
                correlation_id: "source-unavailable".to_string(),
                reason: Some(reason_str),
            });
        }
    }

    fn reconcile_locked(
        guard: &mut MonitorInner,
        observed: Vec<VolumeDiskObservation>,
        now_rfc3339: &str,
        is_baseline: bool,
    ) {
        // Group observed partitions/volumes by canonical physical device ID so a dual-partition
        // USB stick or composite interface produces ONE PhysicalUsbDevice.
        let mut grouped: BTreeMap<String, Vec<VolumeDiskObservation>> = BTreeMap::new();
        for obs in observed {
            let phys_id = canonical_physical_device_id(&obs);
            grouped.entry(phys_id).or_default().push(obs);
        }

        let observed_ids: HashSet<String> = grouped.keys().cloned().collect();

        // 1. Detect removals (devices previously present that are no longer observed)
        let removed_ids: Vec<String> = guard
            .devices
            .iter()
            .filter(|(id, dev)| dev.present && !observed_ids.contains(*id))
            .map(|(id, _)| id.clone())
            .collect();

        for dev_id in removed_ids {
            if let Some(dev) = guard.devices.get_mut(&dev_id) {
                let removed_vols: Vec<String> =
                    dev.volumes.iter().map(|v| v.drive_letter.clone()).collect();
                for vol in &removed_vols {
                    guard.drive_to_device.remove(vol);
                }
                for entry in guard.mount_history.iter_mut().rev() {
                    if entry.physical_device_id == dev_id
                        && entry.mount_generation == dev.mount_generation
                        && entry.unmounted_at.is_none()
                    {
                        entry.unmounted_at = Some(now_rfc3339.to_string());
                    }
                }
                let mut fs_map = BTreeMap::new();
                for v in &dev.volumes {
                    if let Some(ref fs) = v.filesystem {
                        fs_map.insert(v.drive_letter.clone(), fs.clone());
                    }
                }
                dev.present = false;
                dev.last_seen_at = now_rfc3339.to_string();
                let ev = UsbPnpEvent {
                    event_id: Uuid::new_v4().to_string(),
                    event_time: now_rfc3339.to_string(),
                    action: UsbEventAction::Removal,
                    physical_device_id: dev_id.clone(),
                    vid: dev.vid.clone(),
                    pid: dev.pid.clone(),
                    serial_number: dev.serial_number.clone(),
                    vendor: dev.vendor.clone(),
                    product: dev.product.clone(),
                    volumes: removed_vols,
                    filesystems: fs_map,
                    mount_generation: dev.mount_generation,
                    approved: dev.approved,
                    trust_state: dev.trust.as_str().to_string(),
                    correlation_id: dev.correlation_id.clone(),
                    reason: None,
                };
                guard
                    .pending_transitions
                    .push(UsbTransition::Removal { device_id: dev_id });
                guard.pending_events.push(ev);
            }
        }

        // 2. Process currently attached physical devices (startup baseline, arrival, or extra volume mount)
        for (phys_id, obs_list) in grouped {
            let primary = &obs_list[0];
            let trust = guard.policy.evaluate(
                &phys_id,
                primary.vid.as_deref(),
                primary.pid.as_deref(),
                primary.serial_number.as_deref(),
            );
            let approved = trust == DestinationTrust::Approved;

            let was_present = guard.devices.get(&phys_id).is_some_and(|d| d.present);
            let mut new_volumes_for_mount = Vec::new();
            let mut all_volumes = Vec::new();
            let mut fs_map = BTreeMap::new();

            if !was_present {
                let mount_gen = if is_baseline {
                    0
                } else {
                    guard.next_mount_generation += 1;
                    guard.next_mount_generation
                };
                let correlation_id = Uuid::new_v4().to_string();
                let mut bindings = Vec::new();
                for obs in &obs_list {
                    let dl = normalize_drive_root(&obs.drive_letter);
                    all_volumes.push(dl.clone());
                    if let Some(ref fs) = obs.filesystem {
                        fs_map.insert(dl.clone(), fs.clone());
                    }
                    if let Some(ref nt) = obs.nt_device_path {
                        guard
                            .nt_to_drive
                            .insert(nt.trim_end_matches('\\').to_ascii_lowercase(), dl.clone());
                    }
                    guard.drive_to_device.insert(dl.clone(), phys_id.clone());
                    bindings.push(VolumeBinding {
                        drive_letter: dl.clone(),
                        volume_guid_path: obs.volume_guid_path.clone(),
                        nt_device_path: obs.nt_device_path.clone(),
                        filesystem: obs.filesystem.clone(),
                        partition_number: obs.partition_number,
                        mount_generation: mount_gen,
                        mounted_at: now_rfc3339.to_string(),
                    });
                    guard.mount_history.push(MountHistoryEntry {
                        physical_device_id: phys_id.clone(),
                        drive_letter: dl,
                        nt_device_path: obs.nt_device_path.clone(),
                        filesystem: obs.filesystem.clone(),
                        mount_generation: mount_gen,
                        correlation_id: correlation_id.clone(),
                        trust,
                        mounted_at: now_rfc3339.to_string(),
                        unmounted_at: None,
                    });
                }
                if guard.mount_history.len() > 256 {
                    let excess = guard.mount_history.len() - 256;
                    guard.mount_history.drain(0..excess);
                }

                let first_seen = guard
                    .devices
                    .get(&phys_id)
                    .map(|d| d.first_seen_at.clone())
                    .unwrap_or_else(|| now_rfc3339.to_string());

                guard.devices.insert(
                    phys_id.clone(),
                    PhysicalUsbDevice {
                        physical_device_id: phys_id.clone(),
                        device_number: primary.device_number,
                        vid: primary.vid.clone(),
                        pid: primary.pid.clone(),
                        serial_number: primary.serial_number.clone(),
                        vendor: primary.vendor.clone(),
                        product: primary.product.clone(),
                        pnp_instance_id: primary.pnp_instance_id.clone(),
                        volumes: bindings,
                        trust,
                        approved,
                        present: true,
                        mount_generation: mount_gen,
                        correlation_id: correlation_id.clone(),
                        first_seen_at: first_seen,
                        last_seen_at: now_rfc3339.to_string(),
                    },
                );

                let transition = if is_baseline {
                    UsbTransition::StartupPresent {
                        device_id: phys_id.clone(),
                        physical_serial: primary.serial_number.clone(),
                        volumes: all_volumes.clone(),
                        approved: Some(approved),
                    }
                } else {
                    UsbTransition::Arrival {
                        device_id: phys_id.clone(),
                        physical_serial: primary.serial_number.clone(),
                        volumes: all_volumes.clone(),
                        approved: Some(approved),
                        mount_generation: mount_gen,
                    }
                };
                guard.pending_transitions.push(transition);
                guard.pending_events.push(UsbPnpEvent {
                    event_id: Uuid::new_v4().to_string(),
                    event_time: now_rfc3339.to_string(),
                    action: if is_baseline {
                        UsbEventAction::StartupPresent
                    } else {
                        UsbEventAction::Arrival
                    },
                    physical_device_id: phys_id,
                    vid: primary.vid.clone(),
                    pid: primary.pid.clone(),
                    serial_number: primary.serial_number.clone(),
                    vendor: primary.vendor.clone(),
                    product: primary.product.clone(),
                    volumes: all_volumes,
                    filesystems: fs_map,
                    mount_generation: mount_gen,
                    approved,
                    trust_state: trust.as_str().to_string(),
                    correlation_id,
                    reason: None,
                });
            } else if let Some(existing) = guard.devices.get_mut(&phys_id) {
                // Already present in the same mount generation: attach any newly mounted partition
                // with the SAME mount_generation so partition mounts add 0 extra insertions.
                existing.last_seen_at = now_rfc3339.to_string();
                let current_mount_gen = existing.mount_generation;
                let current_corr = existing.correlation_id.clone();

                for obs in &obs_list {
                    let dl = normalize_drive_root(&obs.drive_letter);
                    if let Some(ref nt) = obs.nt_device_path {
                        guard
                            .nt_to_drive
                            .insert(nt.trim_end_matches('\\').to_ascii_lowercase(), dl.clone());
                    }
                    guard.drive_to_device.insert(dl.clone(), phys_id.clone());
                    if !existing.volumes.iter().any(|v| v.drive_letter == dl) {
                        new_volumes_for_mount.push(dl.clone());
                        if let Some(ref fs) = obs.filesystem {
                            fs_map.insert(dl.clone(), fs.clone());
                        }
                        existing.volumes.push(VolumeBinding {
                            drive_letter: dl.clone(),
                            volume_guid_path: obs.volume_guid_path.clone(),
                            nt_device_path: obs.nt_device_path.clone(),
                            filesystem: obs.filesystem.clone(),
                            partition_number: obs.partition_number,
                            mount_generation: current_mount_gen,
                            mounted_at: now_rfc3339.to_string(),
                        });
                        guard.mount_history.push(MountHistoryEntry {
                            physical_device_id: phys_id.clone(),
                            drive_letter: dl,
                            nt_device_path: obs.nt_device_path.clone(),
                            filesystem: obs.filesystem.clone(),
                            mount_generation: current_mount_gen,
                            correlation_id: current_corr.clone(),
                            trust,
                            mounted_at: now_rfc3339.to_string(),
                            unmounted_at: None,
                        });
                    }
                }

                if !new_volumes_for_mount.is_empty() {
                    guard.pending_transitions.push(UsbTransition::Arrival {
                        device_id: phys_id.clone(),
                        physical_serial: existing.serial_number.clone(),
                        volumes: new_volumes_for_mount.clone(),
                        approved: Some(existing.approved),
                        mount_generation: current_mount_gen,
                    });
                    guard.pending_events.push(UsbPnpEvent {
                        event_id: Uuid::new_v4().to_string(),
                        event_time: now_rfc3339.to_string(),
                        action: UsbEventAction::VolumeMount,
                        physical_device_id: phys_id,
                        vid: existing.vid.clone(),
                        pid: existing.pid.clone(),
                        serial_number: existing.serial_number.clone(),
                        vendor: existing.vendor.clone(),
                        product: existing.product.clone(),
                        volumes: new_volumes_for_mount,
                        filesystems: fs_map,
                        mount_generation: current_mount_gen,
                        approved: existing.approved,
                        trust_state: existing.trust.as_str().to_string(),
                        correlation_id: current_corr,
                        reason: None,
                    });
                }
            }
        }
    }

    pub fn reconcile_from_os(&self) -> Result<(), String> {
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        match enumerate_os_usb_volumes() {
            Ok(observed) => {
                self.reconcile_observed(observed, &now);
                Ok(())
            }
            Err(e) => {
                self.mark_source_unavailable(&e, &now);
                Err(e)
            }
        }
    }

    pub fn start_monitoring(&self) {
        let _ = self.reconcile_from_os();
        self.register_pnp_notifications();
    }

    fn register_pnp_notifications(&self) {
        let already = self
            .inner
            .lock()
            .map(|g| g.pnp_notifications_active)
            .unwrap_or(true);
        if already {
            return;
        }
        unsafe {
            let dll: Vec<u16> = "cfgmgr32.dll\0".encode_utf16().collect();
            let hmod = LoadLibraryW(dll.as_ptr());
            if hmod == 0 {
                self.mark_source_unavailable(
                    "cfgmgr32.dll unavailable for PnP notifications",
                    &Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                );
                return;
            }
            let proc = GetProcAddress(hmod, b"CM_Register_Notification\0".as_ptr());
            if proc.is_null() {
                self.mark_source_unavailable(
                    "CM_Register_Notification unavailable",
                    &Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                );
                return;
            }
            let register_fn: CmRegisterNotificationFn = std::mem::transmute(proc);
            let mut handles = Vec::new();
            for guid in [GUID_DEVINTERFACE_DISK, GUID_DEVINTERFACE_VOLUME] {
                let filter = CmNotifyFilterDeviceInterface {
                    cb_size: std::mem::size_of::<CmNotifyFilterDeviceInterface>() as u32,
                    flags: 0,
                    filter_type: CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE,
                    reserved: 0,
                    class_guid: guid,
                };
                let mut h_notify: isize = 0;
                let rc = register_fn(
                    &filter,
                    self as *const Self as *mut c_void,
                    pnp_notify_callback,
                    &mut h_notify,
                );
                if rc == 0 && h_notify != 0 {
                    handles.push(h_notify);
                }
            }
            if let Ok(mut guard) = self.inner.lock() {
                if handles.is_empty() {
                    guard.pnp_notifications_active = false;
                } else {
                    guard.pnp_notifications_active = true;
                    guard._pnp_handles = handles;
                }
            }
        }
    }

    pub fn drain_transitions(&self) -> (Vec<UsbTransition>, Vec<UsbPnpEvent>) {
        if let Ok(mut guard) = self.inner.lock() {
            let transitions = std::mem::take(&mut guard.pending_transitions);
            let events = std::mem::take(&mut guard.pending_events);
            (transitions, events)
        } else {
            (Vec::new(), Vec::new())
        }
    }

    pub fn present_devices(&self) -> Vec<PhysicalUsbDevice> {
        self.inner
            .lock()
            .map(|g| g.devices.values().filter(|d| d.present).cloned().collect())
            .unwrap_or_default()
    }

    pub fn mounted_usb_volumes(&self) -> Vec<(String, String, Option<String>)> {
        self.inner
            .lock()
            .map(|g| {
                let mut out = Vec::new();
                for dev in g.devices.values().filter(|d| d.present) {
                    for vol in &dev.volumes {
                        out.push((
                            vol.drive_letter.clone(),
                            dev.physical_device_id.clone(),
                            vol.filesystem.clone(),
                        ));
                    }
                }
                out
            })
            .unwrap_or_default()
    }

    /// Resolves a destination path (DOS `E:\foo.pdf` or NT `\Device\HarddiskVolumeX\foo.pdf`)
    /// to its physical USB storage device, checking currently mounted volumes first and bounded
    /// mount history second (so post-unplug events still resolve cleanly).
    pub fn resolve_path_to_usb(
        &self,
        path: &str,
        at_rfc3339: Option<&str>,
    ) -> Option<ResolvedUsbDestination> {
        let guard = self.inner.lock().ok()?;
        let normalized_drive = if let Some(prefix) = path.get(0..2) {
            if prefix.as_bytes()[1] == b':' {
                Some(prefix.to_ascii_uppercase())
            } else {
                None
            }
        } else {
            None
        };

        let drive_letter = if let Some(dl) = normalized_drive {
            dl
        } else {
            let lower = path.to_ascii_lowercase();
            guard
                .nt_to_drive
                .iter()
                .find(|(nt, _)| lower.starts_with(nt.as_str()))
                .map(|(_, dl)| dl.clone())?
        };

        if let Some(dev_id) = guard.drive_to_device.get(&drive_letter) {
            if let Some(dev) = guard.devices.get(dev_id) {
                let fs = dev
                    .volumes
                    .iter()
                    .find(|v| v.drive_letter == drive_letter)
                    .and_then(|v| v.filesystem.clone());
                return Some(ResolvedUsbDestination {
                    physical_device_id: dev.physical_device_id.clone(),
                    drive_letter,
                    filesystem: fs,
                    mount_generation: dev.mount_generation,
                    correlation_id: dev.correlation_id.clone(),
                    approved: dev.approved,
                    trust_state: dev.trust,
                });
            }
        }

        // Fall back to historical mount interval if drive just unmounted
        for entry in guard.mount_history.iter().rev() {
            if entry.drive_letter != drive_letter {
                continue;
            }
            if let Some(ts) = at_rfc3339 {
                let after_mount = ts >= entry.mounted_at.as_str();
                let before_unmount = entry
                    .unmounted_at
                    .as_deref()
                    .map(|u| ts <= u)
                    .unwrap_or(true);
                if !(after_mount && before_unmount) {
                    continue;
                }
            }
            return Some(ResolvedUsbDestination {
                physical_device_id: entry.physical_device_id.clone(),
                drive_letter,
                filesystem: entry.filesystem.clone(),
                mount_generation: entry.mount_generation,
                correlation_id: entry.correlation_id.clone(),
                approved: entry.trust == DestinationTrust::Approved,
                trust_state: entry.trust,
            });
        }
        None
    }

    pub fn is_healthy(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.coverage_healthy)
            .unwrap_or(false)
    }

    pub fn last_error(&self) -> Option<String> {
        self.inner.lock().ok().and_then(|g| g.last_error.clone())
    }
}

unsafe extern "system" fn pnp_notify_callback(
    _h_notify: isize,
    context: *mut c_void,
    action: u32,
    _event_data: *const c_void,
    _event_data_size: u32,
) -> u32 {
    if context.is_null() {
        return 0;
    }
    if action == CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL
        || action == CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL
    {
        invalidate_usb_vid_pid_cache();
        let monitor = &*(context as *const UsbDeviceMonitor);
        let _ = monitor.reconcile_from_os();
    }
    0
}

fn read_c_string_at(buf: &[u8], offset: u32) -> Option<String> {
    let off = offset as usize;
    if off == 0 || off >= buf.len() {
        return None;
    }
    let slice = &buf[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let s = String::from_utf8_lossy(&slice[..end]).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn enumerate_usbstor_registry() -> Vec<String> {
    let mut devices = Vec::new();
    let subkey: Vec<u16> = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    unsafe {
        let mut h_key = HKEY(ptr::null_mut());
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR::from_raw(subkey.as_ptr()),
            0,
            KEY_READ,
            &mut h_key,
        )
        .is_err()
            || h_key.0.is_null()
        {
            return devices;
        }
        let mut index = 0u32;
        let mut name_buf = [0u16; 256];
        loop {
            let mut name_len = name_buf.len() as u32;
            if RegEnumKeyExW(
                h_key,
                index,
                windows::core::PWSTR::from_raw(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                windows::core::PWSTR::null(),
                None,
                None,
            )
            .is_err()
            {
                break;
            }
            devices.push(String::from_utf16_lossy(&name_buf[..name_len as usize]));
            index += 1;
        }
        let _ = RegCloseKey(h_key);
    }
    devices
}

type VidPidMap = HashMap<String, (Option<String>, Option<String>, Option<String>)>;

struct VidPidCacheEntry {
    drive_signature: String,
    refreshed_at: Instant,
    map: VidPidMap,
}

static USB_VID_PID_CACHE: OnceLock<Mutex<Option<VidPidCacheEntry>>> = OnceLock::new();

fn invalidate_usb_vid_pid_cache() {
    if let Some(cell) = USB_VID_PID_CACHE.get() {
        if let Ok(mut guard) = cell.lock() {
            *guard = None;
        }
    }
}

fn cached_usb_vid_pid_map(drive_signature: &str) -> VidPidMap {
    let cell = USB_VID_PID_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cell.lock() {
        if let Some(ref entry) = *guard {
            if entry.drive_signature == drive_signature
                && entry.refreshed_at.elapsed() < Duration::from_secs(60)
            {
                return entry.map.clone();
            }
        }
    }
    let fresh = lookup_usb_vid_pid_map();
    if let Ok(mut guard) = cell.lock() {
        *guard = Some(VidPidCacheEntry {
            drive_signature: drive_signature.to_string(),
            refreshed_at: Instant::now(),
            map: fresh.clone(),
        });
    }
    fresh
}

fn lookup_usb_vid_pid_map() -> VidPidMap {
    let mut map = HashMap::new();
    let subkey: Vec<u16> = "SYSTEM\\CurrentControlSet\\Enum\\USB\0"
        .encode_utf16()
        .collect();
    unsafe {
        let mut h_root = HKEY(ptr::null_mut());
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR::from_raw(subkey.as_ptr()),
            0,
            KEY_READ,
            &mut h_root,
        )
        .is_err()
            || h_root.0.is_null()
        {
            return map;
        }
        let mut dev_idx = 0u32;
        let mut dev_buf = [0u16; 256];
        loop {
            let mut dev_len = dev_buf.len() as u32;
            if RegEnumKeyExW(
                h_root,
                dev_idx,
                windows::core::PWSTR::from_raw(dev_buf.as_mut_ptr()),
                &mut dev_len,
                None,
                windows::core::PWSTR::null(),
                None,
                None,
            )
            .is_err()
            {
                break;
            }
            dev_idx += 1;
            let dev_name = String::from_utf16_lossy(&dev_buf[..dev_len as usize]);
            let up = dev_name.to_ascii_uppercase();
            if !up.contains("VID_") {
                continue;
            }
            let vid = up
                .split("VID_")
                .nth(1)
                .map(|s| s.chars().take(4).collect::<String>())
                .filter(|s| !s.is_empty());
            let pid = up
                .split("PID_")
                .nth(1)
                .map(|s| s.chars().take(4).collect::<String>())
                .filter(|s| !s.is_empty());

            let dev_sub_w: Vec<u16> = dev_name.encode_utf16().chain(Some(0)).collect();
            let mut h_dev = HKEY(ptr::null_mut());
            if RegOpenKeyExW(
                h_root,
                PCWSTR::from_raw(dev_sub_w.as_ptr()),
                0,
                KEY_READ,
                &mut h_dev,
            )
            .is_ok()
                && !h_dev.0.is_null()
            {
                let mut inst_idx = 0u32;
                let mut inst_buf = [0u16; 256];
                loop {
                    let mut inst_len = inst_buf.len() as u32;
                    if RegEnumKeyExW(
                        h_dev,
                        inst_idx,
                        windows::core::PWSTR::from_raw(inst_buf.as_mut_ptr()),
                        &mut inst_len,
                        None,
                        windows::core::PWSTR::null(),
                        None,
                        None,
                    )
                    .is_err()
                    {
                        break;
                    }
                    inst_idx += 1;
                    let inst = String::from_utf16_lossy(&inst_buf[..inst_len as usize]);
                    let inst_key = inst.trim().to_ascii_uppercase();
                    if !inst_key.is_empty() {
                        map.insert(
                            inst_key,
                            (
                                vid.clone(),
                                pid.clone(),
                                Some(format!(r"USB\{dev_name}\{inst}")),
                            ),
                        );
                    }
                }
                let _ = RegCloseKey(h_dev);
            }
        }
        let _ = RegCloseKey(h_root);
    }
    map
}

/// Enumerates currently mounted USB storage volumes via Win32 Drive + Storage IOCTL APIs
/// (`GetLogicalDriveStringsW`, `IOCTL_STORAGE_GET_DEVICE_NUMBER`, `IOCTL_STORAGE_QUERY_PROPERTY`,
/// `GetVolumeInformationW`, `GetVolumeNameForVolumeMountPointW`, and `QueryDosDeviceW`).
pub fn enumerate_os_usb_volumes() -> Result<Vec<VolumeDiskObservation>, String> {
    unsafe {
        let needed = GetLogicalDriveStringsW(None) as usize;
        if needed == 0 {
            return Err("GetLogicalDriveStringsW returned 0".to_string());
        }
        let mut buffer = vec![0u16; needed + 1];
        if GetLogicalDriveStringsW(Some(&mut buffer)) == 0 {
            return Err("GetLogicalDriveStringsW read failed".to_string());
        }

        let drive_signature: String = buffer
            .split(|c| *c == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf16_lossy(s))
            .collect::<Vec<_>>()
            .join("|");
        let mut results = Vec::new();
        let mut vid_pid_map: Option<VidPidMap> = None;
        for drive_w in buffer.split(|c| *c == 0).filter(|s| !s.is_empty()) {
            let drive_type = GetDriveTypeW(PCWSTR::from_raw(drive_w.as_ptr()));
            if drive_type != DRIVE_REMOVABLE && drive_type != DRIVE_FIXED {
                continue;
            }

            let drive_str = String::from_utf16_lossy(drive_w);
            let drive_letter = normalize_drive_root(&drive_str);

            // Resolve volume handle (`\\.\E:`) with metadata-only access (no read lock needed)
            let vol_path_w: Vec<u16> = format!(r"\\.\{drive_letter}")
                .encode_utf16()
                .chain(Some(0))
                .collect();
            let handle = match CreateFileW(
                PCWSTR::from_raw(vol_path_w.as_ptr()),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                windows::Win32::Foundation::HANDLE(ptr::null_mut()),
            ) {
                Ok(h) if h != INVALID_HANDLE_VALUE => h,
                _ => {
                    // Accessible removable drive without device IOCTL permission still counts when DRIVE_REMOVABLE
                    if drive_type == DRIVE_REMOVABLE {
                        results.push(VolumeDiskObservation {
                            drive_letter,
                            volume_guid_path: None,
                            nt_device_path: None,
                            filesystem: None,
                            device_number: None,
                            partition_number: None,
                            bus_type: BUS_TYPE_USB,
                            is_removable_drive_type: true,
                            vid: None,
                            pid: None,
                            serial_number: None,
                            vendor: None,
                            product: None,
                            pnp_instance_id: None,
                        });
                    }
                    continue;
                }
            };

            let mut dev_num = StorageDeviceNumber::default();
            let mut returned = 0u32;
            let got_num = DeviceIoControl(
                handle,
                IOCTL_STORAGE_GET_DEVICE_NUMBER,
                None,
                0,
                Some(&mut dev_num as *mut _ as *mut c_void),
                std::mem::size_of::<StorageDeviceNumber>() as u32,
                Some(&mut returned),
                None,
            )
            .is_ok();

            let query = StoragePropertyQuery {
                property_id: 0, // StorageDeviceProperty
                query_type: 0,  // PropertyStandardQuery
                additional_parameters: [0],
            };
            let mut prop_buf = [0u8; 1024];
            let mut prop_ret = 0u32;
            let got_prop = DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                Some(&query as *const _ as *const c_void),
                std::mem::size_of::<StoragePropertyQuery>() as u32,
                Some(prop_buf.as_mut_ptr() as *mut c_void),
                prop_buf.len() as u32,
                Some(&mut prop_ret),
                None,
            )
            .is_ok();
            let _ = CloseHandle(handle);

            let (bus_type, vendor, product, serial_number) = if got_prop
                && (prop_ret as usize) >= std::mem::size_of::<StorageDeviceDescriptorHeader>()
            {
                let hdr = &*(prop_buf.as_ptr() as *const StorageDeviceDescriptorHeader);
                let len = (prop_ret as usize).min(prop_buf.len());
                (
                    hdr.bus_type,
                    read_c_string_at(&prop_buf[..len], hdr.vendor_id_offset),
                    read_c_string_at(&prop_buf[..len], hdr.product_id_offset),
                    read_c_string_at(&prop_buf[..len], hdr.serial_number_offset),
                )
            } else {
                (0, None, None, None)
            };

            // Filter out fixed internal drives unless their storage bus is USB
            if bus_type != BUS_TYPE_USB && drive_type != DRIVE_REMOVABLE {
                continue;
            }

            let mut fs_buf = [0u16; 32];
            let filesystem = if GetVolumeInformationW(
                PCWSTR::from_raw(drive_w.as_ptr()),
                None,
                None,
                None,
                None,
                Some(&mut fs_buf),
            )
            .is_ok()
            {
                let len = fs_buf.iter().position(|c| *c == 0).unwrap_or(fs_buf.len());
                let s = String::from_utf16_lossy(&fs_buf[..len]);
                (!s.is_empty()).then_some(s)
            } else {
                None
            };

            let mut guid_buf = [0u16; 128];
            let volume_guid_path = if GetVolumeNameForVolumeMountPointW(
                PCWSTR::from_raw(drive_w.as_ptr()),
                &mut guid_buf,
            )
            .is_ok()
            {
                let len = guid_buf
                    .iter()
                    .position(|c| *c == 0)
                    .unwrap_or(guid_buf.len());
                let s = String::from_utf16_lossy(&guid_buf[..len]);
                (!s.is_empty()).then_some(s)
            } else {
                None
            };

            let dos_w: Vec<u16> = drive_letter.encode_utf16().chain(Some(0)).collect();
            let mut nt_buf = [0u16; 260];
            let nt_len = QueryDosDeviceW(dos_w.as_ptr(), nt_buf.as_mut_ptr(), nt_buf.len() as u32);
            let nt_device_path = if nt_len > 0 {
                let len = nt_buf.iter().position(|c| *c == 0).unwrap_or(nt_buf.len());
                Some(String::from_utf16_lossy(&nt_buf[..len]))
            } else {
                None
            };

            let (vid, pid, pnp_instance_id) = serial_number
                .as_deref()
                .map(|s| s.trim().to_ascii_uppercase())
                .and_then(|s_up| {
                    let map =
                        vid_pid_map.get_or_insert_with(|| cached_usb_vid_pid_map(&drive_signature));
                    map.get(&s_up).cloned().or_else(|| {
                        map.iter()
                            .find(|(k, _)| k.starts_with(&s_up) || s_up.starts_with(k.as_str()))
                            .map(|(_, v)| v.clone())
                    })
                })
                .unwrap_or((None, None, None));

            results.push(VolumeDiskObservation {
                drive_letter,
                volume_guid_path,
                nt_device_path,
                filesystem,
                device_number: got_num.then_some(dev_num.device_number),
                partition_number: got_num.then_some(dev_num.partition_number),
                bus_type,
                is_removable_drive_type: drive_type == DRIVE_REMOVABLE,
                vid,
                pid,
                serial_number,
                vendor,
                product,
                pnp_instance_id,
            });
        }
        Ok(results)
    }
}

pub struct UsbDeviceCollector {
    monitor: &'static UsbDeviceMonitor,
}

impl UsbDeviceCollector {
    pub fn new() -> Self {
        Self::with_monitor(UsbDeviceMonitor::global())
    }

    pub fn with_monitor(monitor: &'static UsbDeviceMonitor) -> Self {
        Self { monitor }
    }

    pub fn collect_from_events(&self, events: Vec<UsbPnpEvent>) -> CollectorResult {
        self.collect_observations(events, true)
    }

    pub fn collect_observations(
        &self,
        events: Vec<UsbPnpEvent>,
        inventory: bool,
    ) -> CollectorResult {
        use chrono::Timelike;
        self.monitor.start_monitoring();
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let present = self.monitor.present_devices();
        let healthy = self.monitor.is_healthy();
        let err_msg = self.monitor.last_error();

        let arrivals = events
            .iter()
            .filter(|e| e.action == UsbEventAction::Arrival)
            .count();
        let removals = events
            .iter()
            .filter(|e| e.action == UsbEventAction::Removal)
            .count();
        let unauthorized = present.iter().any(|d| !d.approved)
            || events
                .iter()
                .any(|e| e.action != UsbEventAction::SourceUnavailable && !e.approved);
        let registry_count = inventory.then(|| enumerate_usbstor_registry().len());

        let mut after_hours_usage = 0usize;
        let mut first_usage_hour: Option<u32> = None;
        for ev in &events {
            if matches!(
                ev.action,
                UsbEventAction::Arrival | UsbEventAction::VolumeMount
            ) {
                if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&ev.event_time) {
                    let h = dt.with_timezone(&chrono::Local).hour();
                    if !(7..19).contains(&h) {
                        after_hours_usage += 1;
                    }
                    first_usage_hour = Some(first_usage_hour.map_or(h, |m| m.min(h)));
                }
            }
        }

        let mut feature_quality = BTreeMap::new();
        if !healthy {
            feature_quality.insert("ending_connected".to_string(), "unknown".to_string());
        } else {
            feature_quality.insert("ending_connected".to_string(), "exact".to_string());
        }

        let ending_connected = if healthy {
            json!(present.len())
        } else {
            serde_json::Value::Null
        };

        CollectorResult::success(
            self.name(),
            now,
            json!({
                "usb_devices_count": present.len(),
                "distinct_usb_devices": present.len(),
                "usb_connect_count": arrivals as f64,
                "usb_disconnect_count": removals as f64,
                "ending_connected": ending_connected,
                "ending_state_known": healthy,
                "after_hours_usb_usage": after_hours_usage as f64,
                "daily_device_connect_count": arrivals as f64,
                "daily_device_usage_flag": if !present.is_empty() || arrivals > 0 { 1.0 } else { 0.0 },
                "first_usb_usage_time": first_usage_hour,
                "usb_device_names": present.iter().map(|d| d.physical_device_id.clone()).collect::<Vec<_>>(),
                "present_devices": present,
                "events": events,
                "transitions_count": arrivals + removals,
                "unauthorized_usb_detected": unauthorized,
                "usbstor_registry_count": registry_count,
                "coverage_error": err_msg,
            }),
            QualityFlags {
                exact: healthy,
                partial: !healthy,
                elevated: true,
                heuristic: false,
            },
        )
        .with_feature_quality(feature_quality)
    }
}

impl Default for UsbDeviceCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for UsbDeviceCollector {
    fn id(&self) -> CollectorId {
        CollectorId::Devices
    }

    fn collect(&self) -> CollectorResult {
        self.monitor.start_monitoring();
        let (_transitions, events) = self.monitor.drain_transitions();
        self.collect_from_events(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::window::{WindowBounds, WindowReducerState};

    fn sample_usb(
        drive: &str,
        dev_num: u32,
        serial: &str,
        part: u32,
        fs: &str,
    ) -> VolumeDiskObservation {
        VolumeDiskObservation {
            drive_letter: drive.to_string(),
            volume_guid_path: Some(format!(r"\\?\Volume{{{serial}-{part}}}\")),
            nt_device_path: Some(format!(r"\Device\HarddiskVolume{dev_num}{part}")),
            filesystem: Some(fs.to_string()),
            device_number: Some(dev_num),
            partition_number: Some(part),
            bus_type: BUS_TYPE_USB,
            is_removable_drive_type: true,
            vid: Some("0951".to_string()),
            pid: Some("1666".to_string()),
            serial_number: Some(serial.to_string()),
            vendor: Some("Kingston".to_string()),
            product: Some("DataTraveler".to_string()),
            pnp_instance_id: Some(format!(r"USB\VID_0951&PID_1666\{serial}")),
        }
    }

    #[test]
    fn test_usb_device_collector_runs() {
        let collector = UsbDeviceCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "devices");
        assert!(res.success);
    }

    #[test]
    fn pre_attached_multi_partition_and_reconnect_follow_physical_contract() {
        let mon = UsbDeviceMonitor::new();
        mon.set_policy(vec!["APPROVED-SER".to_string()]);

        // Startup baseline: pre-attached USB drive adds 0 insertions
        mon.establish_baseline(
            vec![sample_usb("D:\\", 2, "APPROVED-SER", 1, "NTFS")],
            "2026-11-26T10:00:00Z",
        );
        let (t0, e0) = mon.drain_transitions();
        assert_eq!(e0.len(), 1);
        assert_eq!(e0[0].action, UsbEventAction::StartupPresent);
        assert!(e0[0].approved);

        let bounds = WindowBounds::for_timestamp_ms(1_700_000_000_000, 0);
        let mut win = WindowReducerState::new("ep-usb", bounds, 1, "v1", 0);
        for tr in t0 {
            win.apply_usb_transition(tr, "2026-11-26T10:00:00Z");
        }
        assert_eq!(win.counters.get("usb_insertions").copied().unwrap_or(0), 0);
        assert_eq!(win.present_usb_devices.len(), 1);

        // Plug in USB-A (unapproved) with partition E:\, then second partition F:\ on same physical disk
        mon.reconcile_observed(
            vec![
                sample_usb("D:", 2, "APPROVED-SER", 1, "NTFS"),
                sample_usb("E:", 3, "ROGUE-99", 1, "exFAT"),
            ],
            "2026-11-26T10:00:10Z",
        );
        mon.reconcile_observed(
            vec![
                sample_usb("D:", 2, "APPROVED-SER", 1, "NTFS"),
                sample_usb("E:", 3, "ROGUE-99", 1, "exFAT"),
                sample_usb("F:", 3, "ROGUE-99", 2, "FAT32"),
            ],
            "2026-11-26T10:00:12Z",
        );
        // Remove USB-A, then reconnect USB-A
        mon.reconcile_observed(
            vec![sample_usb("D:", 2, "APPROVED-SER", 1, "NTFS")],
            "2026-11-26T10:00:30Z",
        );
        mon.reconcile_observed(
            vec![
                sample_usb("D:", 2, "APPROVED-SER", 1, "NTFS"),
                sample_usb("E:", 3, "ROGUE-99", 1, "exFAT"),
            ],
            "2026-11-26T10:01:00Z",
        );

        let (t1, e1) = mon.drain_transitions();
        for tr in t1 {
            win.apply_usb_transition(tr, "2026-11-26T10:01:00Z");
        }

        // Total: 2 physical insertions of USB-A (extra F: partition added 0), 1 removal, 2 ending connected
        let sealed = win.into_sealed_record(bounds.end_unix_ms);
        assert_eq!(sealed.summary_payload["usb"]["insertions"], 2);
        assert_eq!(sealed.summary_payload["usb"]["removals"], 1);
        assert_eq!(sealed.summary_payload["usb"]["distinct_devices"], 2);
        assert_eq!(sealed.summary_payload["usb"]["peak_connected"], 2);
        assert_eq!(sealed.summary_payload["usb"]["ending_connected"], 2);

        // Both DOS and NT device paths resolve cleanly, and F:\ maps to the same physical device as E:\
        let res_e = mon
            .resolve_path_to_usb(r"E:\secret\doc.pdf", Some("2026-11-26T10:01:05Z"))
            .unwrap();
        assert_eq!(res_e.mount_generation, 2);
        assert!(!res_e.approved);
        let res_f_hist = mon
            .resolve_path_to_usb(
                r"\Device\HarddiskVolume32\part2.bin",
                Some("2026-11-26T10:00:20Z"),
            )
            .unwrap();
        assert_eq!(res_f_hist.physical_device_id, res_e.physical_device_id);
        assert_eq!(res_f_hist.mount_generation, 1);
        assert!(e1.iter().any(|ev| ev.action == UsbEventAction::VolumeMount));
    }
}
