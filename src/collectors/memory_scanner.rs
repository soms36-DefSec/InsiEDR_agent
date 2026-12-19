use super::Collector;
use crate::core::session::ProcessRegistry;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE, PAGE_EXECUTE,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
};
use windows::Win32::System::ProcessStatus::GetMappedFileNameW;
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryThreat {
    pub pid: u32,
    pub process_name: String,
    pub base_address: String,
    pub region_size: usize,
    pub threat_type: String,
    pub details: String,
}

enum ScanProcessOutcome {
    Scanned(Vec<MemoryThreat>),
    AccessDenied,
}

const MAX_SCANNED_PROCESSES: usize = 25;
const MAX_REPORTED_THREATS: usize = 200;

pub struct MemoryScannerCollector;

impl MemoryScannerCollector {
    pub fn new() -> Self {
        Self
    }

    fn scan_process_memory_checked(&self, pid: u32, process_name: &str) -> ScanProcessOutcome {
        let mut threats = Vec::new();

        unsafe {
            let handle_res = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
            let Ok(handle) = handle_res else {
                return ScanProcessOutcome::AccessDenied;
            };

            let mut address: usize = 0x10000; // Start above null page
            let max_user_address: usize = if usize::BITS == 64 {
                0x7FFFFFFEFFFF // Top of 64-bit user address space
            } else {
                0x7FFEFFFF // Top of 32-bit/WOW64 user address space
            };

            let exec_flags =
                PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

            let mut scanned_regions = 0;
            // Cap scanning at 2000 regions per process to guarantee zero latency spike
            while address < max_user_address && scanned_regions < 2000 {
                let mut mbi = MEMORY_BASIC_INFORMATION::default();
                let bytes = VirtualQueryEx(
                    handle,
                    Some(address as *const c_void),
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                );

                if bytes == 0 {
                    break;
                }

                scanned_regions += 1;

                // Only inspect committed executable memory
                if mbi.State == MEM_COMMIT {
                    let is_exec = (mbi.Protect.0 & exec_flags.0) != 0;

                    if is_exec {
                        // 1. Check for Unbacked Private Executable Memory (Shellcode / Reflective DLLs)
                        if mbi.Type == MEM_PRIVATE {
                            let mut peek_buf = [0u8; 512];
                            let mut bytes_read = 0usize;
                            let _ = ReadProcessMemory(
                                handle,
                                mbi.BaseAddress,
                                peek_buf.as_mut_ptr() as *mut c_void,
                                peek_buf.len(),
                                Some(&mut bytes_read),
                            );

                            let has_mz =
                                bytes_read >= 2 && peek_buf[0] == 0x4D && peek_buf[1] == 0x5A; // "MZ"
                            let is_rwx = (mbi.Protect.0 & PAGE_EXECUTE_READWRITE.0) != 0;

                            // Suppress benign JIT compilation pages (e.g., .NET CLR in PowerShell, V8, Shell/Explorer)
                            let is_jit_host = [
                                "powershell",
                                "dotnet",
                                "w3wp",
                                "node",
                                "electron",
                                "teams",
                                "slack",
                                "chrome",
                                "msedge",
                                "explorer",
                            ]
                            .iter()
                            .any(|&j| process_name.contains(j));

                            // Suppress benign CLR/V8 JIT RX pages and small JIT RWX thunks (<= 128 KB) lacking MZ headers.
                            // Confirmed Reflective PE injections (has_mz) and large unbacked RWX (> 128 KB) are still flagged.
                            if is_jit_host && !has_mz && (!is_rwx || mbi.RegionSize <= 131_072) {
                                // Benign JIT method/thunk page - skip threat generation
                            } else {
                                let (threat_type, details) = if has_mz {
                                    (
                                        "Reflective PE Injection (Unbacked MZ Header)".to_string(),
                                        format!(
                                            "Private executable memory region contains portable executable MZ header at 0x{:X} (Size: {} KB)",
                                            mbi.BaseAddress as usize,
                                            mbi.RegionSize / 1024
                                        ),
                                    )
                                } else if is_rwx {
                                    (
                                        "Unbacked RWX Shellcode Allocation".to_string(),
                                        format!(
                                            "Private PAGE_EXECUTE_READWRITE memory allocated at 0x{:X} without disk image backing",
                                            mbi.BaseAddress as usize
                                        ),
                                    )
                                } else {
                                    (
                                        "Unbacked Executable Memory".to_string(),
                                        format!(
                                            "Private executable memory (0x{:X}) without disk image backing",
                                            mbi.BaseAddress as usize
                                        ),
                                    )
                                };

                                threats.push(MemoryThreat {
                                    pid,
                                    process_name: process_name.to_string(),
                                    base_address: format!("0x{:X}", mbi.BaseAddress as usize),
                                    region_size: mbi.RegionSize,
                                    threat_type,
                                    details,
                                });
                            }
                        } else if mbi.Type == MEM_IMAGE {
                            // 2. Check for Process Hollowing / Phantom DLL Mappings
                            let mut mapped_name = [0u16; 512];
                            let name_len =
                                GetMappedFileNameW(handle, mbi.BaseAddress, &mut mapped_name);

                            if name_len == 0 {
                                threats.push(MemoryThreat {
                                    pid,
                                    process_name: process_name.to_string(),
                                    base_address: format!("0x{:X}", mbi.BaseAddress as usize),
                                    region_size: mbi.RegionSize,
                                    threat_type: "Phantom Image Mapping (Possible Hollowing)".to_string(),
                                    details: format!(
                                        "MEM_IMAGE executable section at 0x{:X} has no valid mapped disk file",
                                        mbi.BaseAddress as usize
                                    ),
                                });
                            }
                        }
                    }
                }

                // Advance to next region with stall and overflow protection
                let next_addr = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
                if next_addr <= address {
                    address = address.saturating_add(4096);
                } else {
                    address = next_addr;
                }
            }

            let _ = CloseHandle(handle);
        }

        ScanProcessOutcome::Scanned(threats)
    }

    #[allow(dead_code)]
    fn scan_process_memory(&self, pid: u32, process_name: &str) -> Vec<MemoryThreat> {
        match self.scan_process_memory_checked(pid, process_name) {
            ScanProcessOutcome::Scanned(t) => t,
            ScanProcessOutcome::AccessDenied => Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct MemIncidentRecord {
    incident_id: String,
    first_seen_at: String,
    last_seen_at: String,
    occurrence_count: u64,
}

static MEM_INCIDENTS: OnceLock<Mutex<HashMap<String, MemIncidentRecord>>> = OnceLock::new();

fn mem_incidents() -> &'static Mutex<HashMap<String, MemIncidentRecord>> {
    MEM_INCIDENTS.get_or_init(|| Mutex::new(HashMap::new()))
}

impl Default for MemoryScannerCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for MemoryScannerCollector {
    fn id(&self) -> crate::collectors::CollectorId {
        crate::collectors::CollectorId::MemoryScanner
    }

    fn collect(&self) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

        let high_risk_targets = [
            "powershell",
            "cmd.exe",
            "wscript",
            "cscript",
            "mshta",
            "rundll32",
            "regsvr32",
            "explorer",
            "winword",
            "excel",
            "svchost",
            "spoolsv",
        ];

        let my_pid = std::process::id();
        // (tier: 0 = scripting/LOLBin/office, 1 = system daemon, pid, exe_name)
        let mut candidates: Vec<(u8, u32, String)> = Vec::new();

        unsafe {
            if let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
                let mut entry = PROCESSENTRY32W::default();
                entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

                if Process32FirstW(snapshot, &mut entry).is_ok() {
                    loop {
                        let len = entry
                            .szExeFile
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(entry.szExeFile.len());
                        let exe_name =
                            String::from_utf16_lossy(&entry.szExeFile[..len]).to_lowercase();

                        if entry.th32ProcessID > 4 && entry.th32ProcessID != my_pid {
                            if let Some(idx) =
                                high_risk_targets.iter().position(|&t| exe_name.contains(t))
                            {
                                let tier = if idx < 10 { 0u8 } else { 1u8 };
                                candidates.push((tier, entry.th32ProcessID, exe_name));
                            }
                        }

                        if Process32NextW(snapshot, &mut entry).is_err() {
                            break;
                        }
                    }
                }
                let _ = CloseHandle(snapshot);
            }
        }

        // Reverse Toolhelp32 order so newly spawned processes come before long-lived boot processes,
        // while still scanning high-risk scripting/LOLBin interpreters before svchost/spoolsv, so the
        // dozens of svchost processes cannot use up the limit.
        candidates.reverse();
        candidates.sort_by_key(|(tier, _, _)| *tier);

        let mut all_threats = Vec::new();
        let mut unbacked_count = 0;
        let mut reflective_pe_count = 0;
        let mut hollowing_count = 0;
        let mut scanned_processes = 0usize;
        let mut skipped_inaccessible = 0usize;
        let mut scan_capped = false;

        for (idx, (_, pid, name)) in candidates.iter().enumerate() {
            if scanned_processes >= MAX_SCANNED_PROCESSES {
                scan_capped = idx < candidates.len();
                break;
            }
            match self.scan_process_memory_checked(*pid, name) {
                ScanProcessOutcome::AccessDenied => {
                    skipped_inaccessible += 1;
                }
                ScanProcessOutcome::Scanned(proc_threats) => {
                    scanned_processes += 1;
                    for t in proc_threats {
                        if t.threat_type.contains("Reflective PE") {
                            reflective_pe_count += 1;
                        } else if t.threat_type.contains("Hollowing") {
                            hollowing_count += 1;
                        } else if t.threat_type.contains("Unbacked") {
                            unbacked_count += 1;
                        }
                        all_threats.push(t);
                    }
                }
            }
        }

        let threats_detected = !all_threats.is_empty();
        let now_ms = chrono::Utc::now().timestamp_millis();
        let proc_guard = ProcessRegistry::global().lock().ok();
        let mut active_keys = std::collections::HashSet::new();
        let mut open_incident_ids = Vec::new();
        let mut enriched_sample = Vec::new();

        if let Ok(mut inc_map) = mem_incidents().lock() {
            for t in &all_threats {
                let p_info = proc_guard
                    .as_deref()
                    .and_then(|r| r.resolve_at(t.pid, now_ms));
                let proc_key = p_info
                    .as_ref()
                    .map(|p| p.process_guid.clone())
                    .unwrap_or_else(|| format!("{}:{}", t.pid, t.process_name));
                let k = format!("{}:{}", proc_key, t.base_address);
                active_keys.insert(k.clone());
                let entry = inc_map.entry(k).or_insert_with(|| MemIncidentRecord {
                    incident_id: format!("mem-{}", Uuid::new_v4()),
                    first_seen_at: now.clone(),
                    last_seen_at: now.clone(),
                    occurrence_count: 0,
                });
                entry.last_seen_at = now.clone();
                entry.occurrence_count = entry.occurrence_count.saturating_add(1);
                if !open_incident_ids.contains(&entry.incident_id) {
                    open_incident_ids.push(entry.incident_id.clone());
                }
                if enriched_sample.len() < MAX_REPORTED_THREATS {
                    enriched_sample.push(json!({
                        "event_id": Uuid::new_v4().to_string(),
                        "incident_id": entry.incident_id,
                        "first_seen_at": entry.first_seen_at,
                        "last_seen_at": entry.last_seen_at,
                        "occurrence_count": entry.occurrence_count,
                        "pid": t.pid,
                        "process_guid": p_info.as_ref().map(|p| p.process_guid.clone()),
                        "process_name": t.process_name,
                        "user_name": p_info.as_ref().and_then(|p| p.user_name.clone()),
                        "session_id": p_info.as_ref().and_then(|p| p.session_id),
                        "base_address": t.base_address,
                        "region_size": t.region_size,
                        "threat_type": t.threat_type,
                        "details": t.details,
                    }));
                }
            }
            // Clear resolved/terminated processes cleanly
            inc_map.retain(|k, _| active_keys.contains(k));
        }

        let partial = scan_capped || skipped_inaccessible > 0;
        let mut res = CollectorResult::success(
            self.name(),
            now,
            json!({
                "target_processes_scanned": scanned_processes,
                "skipped_inaccessible_processes": skipped_inaccessible,
                "scan_capped": scan_capped,
                "threats_detected": threats_detected,
                "unbacked_executable_regions": unbacked_count,
                "reflective_pe_injections": reflective_pe_count,
                "phantom_hollowed_mappings": hollowing_count,
                "open_incident_ids": open_incident_ids,
                "sample_threats": enriched_sample,
            }),
            QualityFlags {
                exact: !partial,
                partial,
                elevated: true,
                heuristic: false,
            },
        );
        if threats_detected {
            res.status = "critical".to_string();
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_memory_threat_serialization() {
        let threat = MemoryThreat {
            pid: 1234,
            process_name: "test.exe".into(),
            base_address: "0x7FFE0000".into(),
            region_size: 4096,
            threat_type: "Reflective PE Injection (Unbacked MZ Header)".into(),
            details: "Sample detection".into(),
        };

        let serialized = serde_json::to_string(&threat).expect("Failed to serialize threat");
        assert!(serialized.contains("1234"));
        assert!(serialized.contains("Reflective PE"));
    }

    #[test]
    fn test_address_space_limits() {
        let max_user: usize = if usize::BITS == 64 {
            0x7FFFFFFEFFFF
        } else {
            0x7FFEFFFF
        };
        assert!(max_user > 0x10000);
    }

    #[test]
    fn test_memory_scanner_collector_runs() {
        let collector = MemoryScannerCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "memory-scanner");
        assert!(res.success);
    }
}
