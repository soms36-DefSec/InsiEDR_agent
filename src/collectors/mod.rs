pub mod activity;
pub mod browser_history;
pub mod clipboard;
pub mod data_movement;
pub mod decoy;
pub mod dns;
pub mod driver_monitor;
pub mod email;
pub mod event_view;
pub mod file_integrity;
pub mod keystroke_biometrics;
pub mod logon;
pub mod lsass;
pub mod memory_scanner;
pub mod named_pipe;
pub mod network;
pub mod persistence;
pub mod printer;
pub mod process_watcher;
pub mod semantics;
pub mod sensor_health;
pub mod short_term_edr;
pub mod usb_devices;
pub mod usn;
pub mod wmi_activity;

use crate::protocol::payload::CollectorResult;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CollectorId {
    Logon,
    Network,
    Devices,
    Http,
    KeystrokeCollector,
    ActivityMonitor,
    ClipboardMonitor,
    NamedPipeMonitor,
    DriverMonitor,
    PersistenceMonitor,
    DecoyMonitor,
    UsnMonitor,
    ProcessWatcher,
    FileIntegrityMonitor,
    ShortTermEdrFeature,
    EmailMonitor,
    DnsMonitor,
    LsassMonitor,
    WmiActivity,
    MemoryScanner,
    IoaAlerts,
    SensorHealth,
    WindowSummary,
    DataMovement,
    PrintMonitor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectionTier {
    Routine,
    Inventory,
    Memory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputMode {
    Subscription,
    Poll,
    Replay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityState {
    Supported,
    Partial,
    Unavailable,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceDeclaration {
    pub collector_id: CollectorId,
    pub canonical_name: &'static str,
    pub tier: CollectionTier,
    pub cadence_secs: u64,
    pub input_mode: InputMode,
    pub capability: CapabilityState,
    pub required_privileges: &'static [&'static str],
    pub supported_platforms: &'static [&'static str],
    pub units_and_scope: &'static str,
    pub dedup_owner: &'static str,
    pub reducer: &'static str,
    pub freshness_threshold_secs: u64,
    pub expected_gaps: &'static str,
    pub privacy_class: &'static str,
    pub cpu_io_budget: &'static str,
    pub schema_version: u16,
}

impl CollectorId {
    pub const ALL: &'static [CollectorId] = &[
        Self::Logon,
        Self::Network,
        Self::Devices,
        Self::Http,
        Self::KeystrokeCollector,
        Self::ActivityMonitor,
        Self::ClipboardMonitor,
        Self::NamedPipeMonitor,
        Self::DriverMonitor,
        Self::PersistenceMonitor,
        Self::DecoyMonitor,
        Self::UsnMonitor,
        Self::ProcessWatcher,
        Self::FileIntegrityMonitor,
        Self::ShortTermEdrFeature,
        Self::EmailMonitor,
        Self::DnsMonitor,
        Self::LsassMonitor,
        Self::WmiActivity,
        Self::MemoryScanner,
        Self::IoaAlerts,
        Self::SensorHealth,
        Self::WindowSummary,
        Self::DataMovement,
        Self::PrintMonitor,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Logon => "logon",
            Self::Network => "network",
            Self::Devices => "devices",
            Self::Http => "http",
            Self::KeystrokeCollector => "keystroke-biometrics",
            Self::ActivityMonitor => "activity-monitor",
            Self::ClipboardMonitor => "clipboard-monitor",
            Self::NamedPipeMonitor => "named-pipe-monitor",
            Self::DriverMonitor => "driver-monitor",
            Self::PersistenceMonitor => "persistence-monitor",
            Self::DecoyMonitor => "decoy-monitor",
            Self::UsnMonitor => "usn-monitor",
            Self::ProcessWatcher => "process-watcher",
            Self::FileIntegrityMonitor => "file-integrity-monitor",
            Self::ShortTermEdrFeature => "short-Term_EDR_Feature",
            Self::EmailMonitor => "email-monitor",
            Self::DnsMonitor => "dns-monitor",
            Self::LsassMonitor => "lsass-monitor",
            Self::WmiActivity => "wmi-activity",
            Self::MemoryScanner => "memory-scanner",
            Self::IoaAlerts => "ioa-alerts",
            Self::SensorHealth => "sensor-health",
            Self::WindowSummary => "window-summary",
            Self::DataMovement => "data-movement",
            Self::PrintMonitor => "print-monitor",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "logon" => Some(Self::Logon),
            "network" => Some(Self::Network),
            "devices" => Some(Self::Devices),
            "http" => Some(Self::Http),
            "keystroke-biometrics" | "keystroke-collector" => Some(Self::KeystrokeCollector),
            "activity-monitor" => Some(Self::ActivityMonitor),
            "clipboard-monitor" => Some(Self::ClipboardMonitor),
            "named-pipe-monitor" => Some(Self::NamedPipeMonitor),
            "driver-monitor" => Some(Self::DriverMonitor),
            "persistence-monitor" => Some(Self::PersistenceMonitor),
            "decoy-monitor" => Some(Self::DecoyMonitor),
            "usn-monitor" => Some(Self::UsnMonitor),
            "process-watcher" => Some(Self::ProcessWatcher),
            "file-integrity-monitor" => Some(Self::FileIntegrityMonitor),
            "short-Term_EDR_Feature" => Some(Self::ShortTermEdrFeature),
            "email-monitor" => Some(Self::EmailMonitor),
            "dns-monitor" => Some(Self::DnsMonitor),
            "lsass-monitor" => Some(Self::LsassMonitor),
            "wmi-activity" => Some(Self::WmiActivity),
            "memory-scanner" => Some(Self::MemoryScanner),
            "ioa-alerts" => Some(Self::IoaAlerts),
            "sensor-health" => Some(Self::SensorHealth),
            "window-summary" => Some(Self::WindowSummary),
            "data-movement" => Some(Self::DataMovement),
            "print-monitor" => Some(Self::PrintMonitor),
            _ => None,
        }
    }

    pub const fn tier(self) -> CollectionTier {
        match self {
            Self::Devices | Self::Http | Self::PersistenceMonitor => CollectionTier::Inventory,
            Self::MemoryScanner => CollectionTier::Memory,
            _ => CollectionTier::Routine,
        }
    }

    pub const fn cadence_secs(self) -> u64 {
        crate::core::window::WINDOW_DURATION_SECS as u64
    }

    pub const fn declaration(self) -> SourceDeclaration {
        let (input_mode, capability, units_and_scope, privs, expected_gaps, privacy_class, budget): (
            InputMode,
            CapabilityState,
            &'static str,
            &'static [&'static str],
            &'static str,
            &'static str,
            &'static str,
        ) = match self {
            Self::Logon => (
                InputMode::Replay,
                CapabilityState::Partial,
                "Bookmarked Windows Security EventLog (4624/4625/4634/4647/4778/4779 by LogonType) plus live WTS Console/RDP sessions and log-gap detection",
                &["SeSecurityPrivilege"],
                "Security EventLog reports unavailable cleanly without Read privilege; WTS session deltas remain available",
                "identity_metadata",
                "Incremental forward EventLog read + WTSEnumerateSessionsW",
            ),
            Self::Network => (
                InputMode::Poll,
                CapabilityState::Partial,
                "IPv4+IPv6 TCP socket table flow-diff (opens/closes/ending active) + non-loopback interface RX/TX byte deltas",
                &[],
                "Poll-diff misses ephemeral flows that both open and close between intervals",
                "network_metadata",
                "GetExtendedTcpTable(AF_INET+AF_INET6) + GetIfTable2 (64-bit, physical adapters)",
            ),
            Self::Devices => (
                InputMode::Subscription,
                CapabilityState::Supported,
                "Live USB PnP arrival/removal transitions mapped to physical device identity and mounted volumes",
                &[],
                "Marks ending_connected unknown on Win32 PnP or storage IOCTL failure",
                "device_metadata",
                "CM_Register_Notification + IOCTL_STORAGE_QUERY_PROPERTY",
            ),
            Self::Http => (
                InputMode::Poll,
                CapabilityState::Partial,
                "Multi-user Chrome/Edge/Brave/Firefox visit cursor + managed browser-extension upload/paste IPC with corporate vs personal tenant classification",
                &[],
                "Upload/paste telemetry reports unavailable when managed browser extension is not connected; misses incognito history",
                "url_and_upload_metadata",
                "profile SQLite cursors + extension pipe",
            ),
            Self::KeystrokeCollector => (
                InputMode::Subscription,
                CapabilityState::Supported,
                "Per-session keystroke dwell/flight ms timings from insiedr-broker",
                &["InteractiveUserBroker"],
                "Empty when broker is not running in interactive session",
                "biometric_timing_restricted",
                "2000 pairs buffer cap/session",
            ),
            Self::ActivityMonitor => (
                InputMode::Subscription,
                CapabilityState::Supported,
                "Per-session GetLastInputInfo idle/active deltas via verified Console/RDP interactive brokers",
                &["InteractiveUserBroker"],
                "Unavailable in Session 0 if no interactive user broker is connected",
                "activity_metadata",
                "2s broker IPC deltas",
            ),
            Self::ClipboardMonitor => (
                InputMode::Subscription,
                CapabilityState::Supported,
                "Per-session clipboard sequence deltas and foreground app name (includes clears; never reads content)",
                &["InteractiveUserBroker"],
                "Unavailable in Session 0 without active user broker; sequence bumps also occur when emptied",
                "session_metadata_no_content",
                "2s broker IPC deltas",
            ),
            Self::NamedPipeMonitor => (
                InputMode::Poll,
                CapabilityState::Supported,
                "Current active named pipe count and up to 50 pipe names",
                &[],
                "Misses short-lived pipes created and closed between polls",
                "ipc_metadata",
                "FindFirstFileW pipe enum",
            ),
            Self::DriverMonitor => (
                InputMode::Poll,
                CapabilityState::Supported,
                "Loaded kernel driver count and up to 50 driver base names",
                &[],
                "Misses transient drivers unloaded between polls",
                "system_metadata",
                "EnumDeviceDrivers <= 1024",
            ),
            Self::PersistenceMonitor => (
                InputMode::Poll,
                CapabilityState::Supported,
                "HKLM/HKCU Run & RunOnce registry entries and change flag",
                &[],
                "HKCU reflects service account in Session 0; covers Run/RunOnce keys only",
                "registry_metadata",
                "4 registry keys/inventory",
            ),
            Self::DecoyMonitor => (
                InputMode::Poll,
                CapabilityState::Supported,
                "Canary decoy file integrity check (hash/size/lock)",
                &[],
                "Polled state; no actor PID without file audit/ETW",
                "security_alert",
                "1 file <= 64 KiB",
            ),
            Self::UsnMonitor => (
                InputMode::Replay,
                CapabilityState::Partial,
                "Fixed NTFS volume USN journal delete counts per UTC day + gap flag",
                &["Administrator", "SeBackupPrivilege"],
                "Excludes removable/non-NTFS drives and non-delete operations",
                "filesystem_metadata",
                "max 256 x 64 KiB reads/volume",
            ),
            Self::ProcessWatcher => (
                InputMode::Subscription,
                CapabilityState::Supported,
                "ETW Kernel-Process starts/stops/image-loads + ToolHelp fallback with session/user attribution, secret CLI redaction, and cached Authenticode verification",
                &["Administrator", "TraceLogUsers"],
                "Snapshot fallback misses short-lived processes if ETW inactive or lagged",
                "process_metadata",
                "20000 event cap + 1024-entry signer cache",
            ),
            Self::FileIntegrityMonitor => (
                InputMode::Poll,
                CapabilityState::Partial,
                "Sampled SHA-256 hashes of hosts and up to 20 user Documents files",
                &[],
                "Bounded sample of 20 files; misses unmodified deletions between polls",
                "file_metadata",
                "max 21 files x 1 MiB read",
            ),
            Self::ShortTermEdrFeature => (
                InputMode::Replay,
                CapabilityState::Partial,
                "Bookmarked 300s/3600s Security 4624/4625 authentication rate metrics (reports unavailable cleanly without Security Log access)",
                &["SeSecurityPrivilege"],
                "Unavailable without Security Event Log read access",
                "identity_metadata",
                "Incremental forward EventLog cursor + 3600s sliding ring",
            ),
            Self::EmailMonitor => (
                InputMode::Poll,
                CapabilityState::Partial,
                "Multi-user email client inventory plus optional local mail connector audit stream (outbound unavailable without connector)",
                &[],
                "Outbound mail attachment and recipient telemetry report unavailable without approved connector log",
                "application_inventory",
                "C:\\Users profile check + optional JSONL cursor",
            ),
            Self::DnsMonitor => (
                InputMode::Subscription,
                CapabilityState::Supported,
                "ETW DNS-Client queries, DNS status failures, process/user attribution, and tunnel matches",
                &["Administrator", "TraceLogUsers"],
                "Reports unavailable cleanly when ETW session is inactive or lagged",
                "dns_metadata",
                "20000 event cap/buffer",
            ),
            Self::LsassMonitor => (
                InputMode::Replay,
                CapabilityState::Supported,
                "ETW Kernel-Audit-API-Calls OpenProcess + bookmarked Security 4656/4663 LSASS handle-access detection",
                &["SeSecurityPrivilege"],
                "Unavailable when both ETW Kernel-Audit-API-Calls and Security 4656/4663 auditing are inaccessible",
                "security_alert",
                "ETW OpenProcess + Security 4656/4663 cursor",
            ),
            Self::WmiActivity => (
                InputMode::Replay,
                CapabilityState::Partial,
                "Bookmarked Microsoft-Windows-WMI-Activity/Operational (5857-5861) lateral movement & permanent consumer monitor",
                &[],
                "Unavailable when WMI-Activity/Operational channel is disabled or inaccessible",
                "execution_metadata",
                "wevtapi EventRecordID cursor",
            ),
            Self::MemoryScanner => (
                InputMode::Poll,
                CapabilityState::Supported,
                "Targeted high-risk process VirtualQueryEx unbacked/RWX/hollowed regions",
                &["SeDebugPrivilege"],
                "Capped at 25 processes and 2000 regions/process; protected PPL processes skipped",
                "memory_security",
                "25 procs x 2000 regions / window",
            ),
            Self::IoaAlerts => (
                InputMode::Subscription,
                CapabilityState::Supported,
                "Real-time AutonomousEngine IOA alerts from ETW/memory/decoy rules",
                &["Administrator"],
                "Subject to ETW receiver lag; lag events reported via sensor-health",
                "security_incident",
                "100 alert memory ring",
            ),
            Self::SensorHealth => (
                InputMode::Poll,
                CapabilityState::Supported,
                "ETW lag/drops, spool depth/bytes, and source capability coverage",
                &[],
                "None",
                "operational_health",
                "atomic counters",
            ),
            Self::WindowSummary => (
                InputMode::Poll,
                CapabilityState::Supported,
                "Immutable 180-second half-open window summary, gauges, peaks, and gaps",
                &[],
                "Marks partial and unknown boundary state on downtime/crash across boundary",
                "window_summary",
                "1 summary per 180s window",
            ),
            Self::DataMovement => (
                InputMode::Subscription,
                CapabilityState::Supported,
                "Cross-window file transfers across USB, SMB/UNC/mapped shares, RDP \\\\tsclient\\\\, cloud-sync staging, archive staging, and Bluetooth linked to process/session",
                &["Administrator", "TraceLogUsers"],
                "Reports unknown/ambiguous without fabricating links; local sync folder writes establish staging only",
                "file_transfer_metadata",
                "Coalesced transfer lifecycle events + ReadDirectoryChangesW per USB/sync root",
            ),
            Self::PrintMonitor => (
                InputMode::Replay,
                CapabilityState::Partial,
                "Print spooler queue inventory plus bookmarked Microsoft-Windows-PrintService/Operational job outcomes",
                &[],
                "Job events report unavailable when PrintService/Operational channel is disabled",
                "print_metadata",
                "EnumPrintersW + wevtapi cursor",
            ),
        };
        SourceDeclaration {
            collector_id: self,
            canonical_name: self.as_str(),
            tier: self.tier(),
            cadence_secs: self.cadence_secs(),
            input_mode,
            capability,
            required_privileges: privs,
            supported_platforms: &["Windows"],
            units_and_scope,
            dedup_owner: self.as_str(),
            reducer: "window_summary_and_evidence",
            freshness_threshold_secs: self.cadence_secs() * 2,
            expected_gaps,
            privacy_class,
            cpu_io_budget: budget,
            schema_version: 1,
        }
    }
}

/// Trait implemented by all InsiEDR telemetry collectors
pub trait Collector: Send + Sync {
    fn id(&self) -> CollectorId;

    fn name(&self) -> &'static str {
        self.id().as_str()
    }

    fn declaration(&self) -> SourceDeclaration {
        self.id().declaration()
    }

    fn collect(&self) -> CollectorResult;

    fn collect_with_spool(
        &self,
        _spooler: Option<&crate::spool::sqlite_spool::SqliteSpooler>,
        _window_id: &str,
    ) -> CollectorResult {
        self.collect()
    }

    /// Unclassified collectors remain unsuppressible until their semantics are reviewed.
    fn is_security_event_collector(&self) -> bool {
        semantics::is_security_event_collector_id(Some(self.id()))
    }

    /// Mixed collectors can contain newly drained events even when their metrics repeat.
    fn has_security_events(&self, result: &CollectorResult) -> bool {
        semantics::has_security_events_id(Some(self.id()), result)
    }

    fn has_active_threat(&self, result: &CollectorResult) -> bool {
        semantics::has_active_threat_id(Some(self.id()), result)
    }
}

/// Change of an ever-growing counter (lifetime or daily total) since the previous collection, so a
/// per-interval window count can be sent next to the unchanged cumulative field. None for the first
/// sample after the agent starts (no baseline yet); a counter that went backwards (restart or new
/// day) counts from zero.
pub fn interval_delta(key: &str, cumulative: u64) -> Option<u64> {
    static LAST: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, u64>>> =
        std::sync::OnceLock::new();
    let mut last = LAST
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    last.insert(key.to_string(), cumulative)
        .map(|prev| cumulative.checked_sub(prev).unwrap_or(cumulative))
}

/// Evaluates whether a collector should execute for the current collection tick
/// based on its typed `CollectionTier`, cadence flags, and spool pressure.
pub fn should_collect_for_cycle(
    id: CollectorId,
    run_inventory: bool,
    run_memory: bool,
    spool_critical: bool,
    is_security_event_collector: bool,
) -> bool {
    match id.tier() {
        CollectionTier::Inventory if !run_inventory => return false,
        CollectionTier::Memory if !run_memory => return false,
        _ => {}
    }
    if spool_critical && !is_security_event_collector {
        return false;
    }
    true
}

/// Extends scheduling with High-pressure background enrichment pausing (`Inventory`/`Memory`),
/// while reserving Critical capacity for security events and gap/loss markers.
pub fn should_collect_for_pressure(
    id: CollectorId,
    run_inventory: bool,
    run_memory: bool,
    pressure: crate::spool::sqlite_spool::SpoolPressure,
    is_security_event_collector: bool,
) -> bool {
    if pressure == crate::spool::sqlite_spool::SpoolPressure::High
        && matches!(
            id.tier(),
            CollectionTier::Inventory | CollectionTier::Memory
        )
        && !is_security_event_collector
    {
        return false;
    }
    should_collect_for_cycle(
        id,
        run_inventory,
        run_memory,
        pressure == crate::spool::sqlite_spool::SpoolPressure::Critical,
        is_security_event_collector,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn collector_id_roundtrip_and_declarations_are_complete() {
        let mut names = HashSet::new();
        for &id in CollectorId::ALL {
            let s = id.as_str();
            assert!(!s.is_empty());
            assert!(names.insert(s), "Duplicate canonical name: {s}");
            assert_eq!(CollectorId::parse(s), Some(id));
            let decl = id.declaration();
            assert_eq!(decl.collector_id, id);
            assert_eq!(decl.canonical_name, s);
            assert!(decl.cadence_secs > 0);
            assert!(decl.freshness_threshold_secs >= decl.cadence_secs);
            assert!(!decl.units_and_scope.is_empty());
        }
        assert_eq!(CollectorId::Devices.tier(), CollectionTier::Inventory);
        assert_eq!(CollectorId::Http.tier(), CollectionTier::Inventory);
        assert_eq!(
            CollectorId::PersistenceMonitor.tier(),
            CollectionTier::Inventory
        );
        assert_eq!(CollectorId::MemoryScanner.tier(), CollectionTier::Memory);
        assert_eq!(CollectorId::ProcessWatcher.tier(), CollectionTier::Routine);
    }

    #[test]
    fn typed_schedule_gates_inventory_and_memory_tiers_accurately() {
        // Inventory tier collectors (Devices, Http, PersistenceMonitor) wait for run_inventory
        for inv in [
            CollectorId::Devices,
            CollectorId::Http,
            CollectorId::PersistenceMonitor,
        ] {
            assert!(!should_collect_for_cycle(inv, false, false, false, false));
            assert!(should_collect_for_cycle(inv, true, false, false, false));
        }

        // Memory tier collector waits for run_memory
        assert!(!should_collect_for_cycle(
            CollectorId::MemoryScanner,
            true,
            false,
            false,
            false
        ));
        assert!(should_collect_for_cycle(
            CollectorId::MemoryScanner,
            false,
            true,
            false,
            false
        ));

        // Routine collectors run even when inventory/memory are false
        for routine in [
            CollectorId::ProcessWatcher,
            CollectorId::DnsMonitor,
            CollectorId::SensorHealth,
            CollectorId::Logon,
        ] {
            assert!(should_collect_for_cycle(
                routine, false, false, false, false
            ));
        }

        // Critical spool pressure skips non-security collectors while keeping security collectors
        assert!(!should_collect_for_cycle(
            CollectorId::ProcessWatcher,
            true,
            true,
            true,
            false
        ));
        assert!(should_collect_for_cycle(
            CollectorId::IoaAlerts,
            true,
            true,
            true,
            true
        ));
    }

    #[test]
    fn interval_delta_reports_change_since_last_sample() {
        assert_eq!(interval_delta("test.interval_delta", 10), None);
        assert_eq!(interval_delta("test.interval_delta", 15), Some(5));
        assert_eq!(interval_delta("test.interval_delta", 15), Some(0));
        // A restart or new day makes the total go backwards: count from zero.
        assert_eq!(interval_delta("test.interval_delta", 4), Some(4));
    }
}
