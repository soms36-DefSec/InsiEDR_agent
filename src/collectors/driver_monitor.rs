use super::Collector;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::io::Read;
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::ProcessStatus::{
    EnumDeviceDrivers, GetDeviceDriverBaseNameW, GetDeviceDriverFileNameW,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

#[derive(Clone, Debug)]
struct DriverMetadata {
    path: Option<String>,
    sha256: Option<String>,
}

static PREV_DRIVERS: OnceLock<Mutex<Option<HashSet<String>>>> = OnceLock::new();
static DRIVER_CACHE: OnceLock<Mutex<HashMap<String, DriverMetadata>>> = OnceLock::new();

fn prev_drivers() -> &'static Mutex<Option<HashSet<String>>> {
    PREV_DRIVERS.get_or_init(|| Mutex::new(None))
}

fn driver_cache() -> &'static Mutex<HashMap<String, DriverMetadata>> {
    DRIVER_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn normalize_driver_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix(r"\SystemRoot\") {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        format!(r"{}\{}", sys_root.trim_end_matches('\\'), rest)
    } else if let Some(rest) = trimmed.strip_prefix(r"\??\") {
        rest.to_string()
    } else {
        trimmed.to_string()
    }
}

fn compute_sha256(path: &str) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(format!("{:x}", hasher.finalize()))
}

fn resolve_driver_metadata(name_lower: &str, ptr: *mut c_void) -> DriverMetadata {
    if let Ok(guard) = driver_cache().lock() {
        if let Some(cached) = guard.get(name_lower) {
            return cached.clone();
        }
    }

    let path = if !ptr.is_null() {
        let mut path_buf = [0u16; 512];
        let len = unsafe { GetDeviceDriverFileNameW(ptr, &mut path_buf) };
        if len > 0 {
            let raw = String::from_utf16_lossy(&path_buf[..len as usize]);
            Some(normalize_driver_path(&raw))
        } else {
            None
        }
    } else {
        None
    };

    let sha256 = path.as_deref().and_then(compute_sha256);
    let meta = DriverMetadata { path, sha256 };

    if let Ok(mut guard) = driver_cache().lock() {
        guard.insert(name_lower.to_string(), meta.clone());
    }
    meta
}

pub struct DriverMonitorCollector;

impl DriverMonitorCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for DriverMonitorCollector {
    fn default() -> Self {
        Self::new()
    }
}

fn is_process_elevated() -> bool {
    unsafe {
        let mut token = windows::Win32::Foundation::HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

const MAX_DRIVER_PTRS: usize = 16384;
const MAX_ENUM_RETRIES: usize = 5;
const MAX_EVENTS_PER_POLL: usize = 100;

const KNOWN_VULNERABLE_DRIVERS: &[&str] = &[
    "iqvw64e.sys",
    "rtcore64.sys",
    "dbutil_2_3.sys",
    "procexp152.sys",
    "gdrv.sys",
    "asrdrv106.sys",
    "ene.sys",
    "winring0x64.sys",
    "zemana.sys",
    "truesight.sys",
    "zam64.sys",
    "kprocesshacker.sys",
];

fn is_known_vulnerable_driver(name_lower: &str) -> bool {
    KNOWN_VULNERABLE_DRIVERS.contains(&name_lower)
}

impl Collector for DriverMonitorCollector {
    fn id(&self) -> crate::collectors::CollectorId {
        crate::collectors::CollectorId::DriverMonitor
    }

    fn collect(&self) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let elevated = is_process_elevated();
        let mut drivers = Vec::new();
        let mut driver_ptr_map: HashMap<String, *mut c_void> = HashMap::new();
        let mut cb_needed = 0u32;
        let mut driver_ptrs = vec![std::ptr::null_mut::<c_void>(); 1024];
        let mut buffer_truncated = false;

        unsafe {
            let mut enum_ok = false;
            for _ in 0..MAX_ENUM_RETRIES {
                let buf_bytes = (driver_ptrs.len() * std::mem::size_of::<*mut c_void>()) as u32;
                if EnumDeviceDrivers(driver_ptrs.as_mut_ptr(), buf_bytes, &mut cb_needed).is_err() {
                    break;
                }
                let needed_count = (cb_needed as usize) / std::mem::size_of::<*mut c_void>();
                if needed_count <= driver_ptrs.len() {
                    enum_ok = true;
                    break;
                }
                if driver_ptrs.len() >= MAX_DRIVER_PTRS {
                    enum_ok = true;
                    buffer_truncated = true;
                    break;
                }
                let next_cap = (needed_count + 128).min(MAX_DRIVER_PTRS);
                driver_ptrs.resize(next_cap, std::ptr::null_mut());
            }

            if enum_ok {
                let count = ((cb_needed as usize) / std::mem::size_of::<*mut c_void>())
                    .min(driver_ptrs.len());
                for &ptr in driver_ptrs.iter().take(count) {
                    if !ptr.is_null() {
                        let mut name_buf = [0u16; 256];
                        let len = GetDeviceDriverBaseNameW(ptr, &mut name_buf);
                        if len > 0 {
                            let name = String::from_utf16_lossy(&name_buf[..len as usize]);
                            driver_ptr_map.insert(name.to_ascii_lowercase(), ptr);
                            drivers.push(name);
                        }
                    }
                }
            }
        }

        // Every PC has drivers, so an empty list means the query failed. Without this check
        // all drivers would be reported as unloaded, so preserve PREV_DRIVERS unchanged.
        if drivers.is_empty() {
            return CollectorResult::failed(
                self.name(),
                now,
                "DriverEnumerationFailed",
                "EnumDeviceDrivers returned no driver names (access denied or API failure)",
                QualityFlags {
                    exact: false,
                    partial: true,
                    elevated,
                    heuristic: false,
                },
            );
        }

        let curr_set: HashSet<String> = drivers.iter().map(|s| s.to_ascii_lowercase()).collect();
        let mut events = Vec::new();
        let mut suspicious_drivers = Vec::new();
        let (mut loaded_cnt, mut unloaded_cnt) = (0usize, 0usize);
        if let Ok(mut guard) = prev_drivers().lock() {
            if let Some(ref prev) = *guard {
                for d in curr_set.difference(prev) {
                    loaded_cnt += 1;
                    let blocklist_match = is_known_vulnerable_driver(d);
                    if blocklist_match {
                        suspicious_drivers.push(d.clone());
                    }
                    if events.len() < MAX_EVENTS_PER_POLL {
                        let ptr = driver_ptr_map
                            .get(d)
                            .copied()
                            .unwrap_or(std::ptr::null_mut());
                        let meta = resolve_driver_metadata(d, ptr);
                        events.push(json!({
                            "event_id": Uuid::new_v4().to_string(),
                            "action": "driver_loaded",
                            "driver_name": d,
                            "driver_path": meta.path,
                            "sha256": meta.sha256,
                            "byovd_blocklist_match": blocklist_match,
                            "observed_at": now,
                        }));
                    }
                }
                for d in prev.difference(&curr_set) {
                    unloaded_cnt += 1;
                    if events.len() < MAX_EVENTS_PER_POLL {
                        events.push(json!({
                            "event_id": Uuid::new_v4().to_string(),
                            "action": "driver_unloaded",
                            "driver_name": d,
                            "observed_at": now,
                        }));
                    }
                }
            }
            *guard = Some(curr_set);
        }

        let total = drivers.len();
        let total_events = loaded_cnt + unloaded_cnt;
        let events_truncated = total_events > events.len();
        CollectorResult::success(
            self.name(),
            now,
            json!({
                "driver_count": total,
                "running_drivers": total,
                "drivers_loaded": loaded_cnt,
                "drivers_unloaded": unloaded_cnt,
                "blocklist_matches": suspicious_drivers.len(),
                "suspicious_drivers": suspicious_drivers,
                "total_events": total_events,
                "events_truncated": events_truncated,
                "events": events,
                "drivers_sample": drivers.iter().take(50).collect::<Vec<_>>(),
            }),
            QualityFlags {
                exact: !buffer_truncated,
                partial: buffer_truncated,
                elevated,
                heuristic: false,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_driver_monitor_collector_runs() {
        let collector = DriverMonitorCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "driver-monitor");
        if res.success {
            assert!(res.metrics.get("drivers_loaded").is_some());
            assert!(res.metrics.get("total_events").is_some());
            assert!(res.metrics.get("events_truncated").is_some());
            assert!(res.metrics.get("blocklist_matches").is_some());
            assert!(res.metrics.get("suspicious_drivers").is_some());
        } else {
            assert!(res.error.is_some());
        }
    }

    #[test]
    fn test_normalize_driver_path() {
        let p1 = normalize_driver_path(r"\SystemRoot\System32\drivers\winusb.sys");
        assert!(p1
            .to_ascii_lowercase()
            .ends_with(r"\system32\drivers\winusb.sys"));
        assert!(!p1.starts_with(r"\SystemRoot\"));

        let p2 = normalize_driver_path(r"\??\C:\Windows\Temp\test.sys");
        assert_eq!(p2, r"C:\Windows\Temp\test.sys");
    }

    #[test]
    fn test_known_vulnerable_driver_blocklist() {
        assert!(is_known_vulnerable_driver("iqvw64e.sys"));
        assert!(is_known_vulnerable_driver("rtcore64.sys"));
        assert!(!is_known_vulnerable_driver("winusb.sys"));
    }
}
