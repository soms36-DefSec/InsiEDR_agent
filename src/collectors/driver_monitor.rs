use super::Collector;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;
use std::collections::HashSet;
use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;
use windows::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverBaseNameW};

static PREV_DRIVERS: OnceLock<Mutex<Option<HashSet<String>>>> = OnceLock::new();

fn prev_drivers() -> &'static Mutex<Option<HashSet<String>>> {
    PREV_DRIVERS.get_or_init(|| Mutex::new(None))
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

impl Collector for DriverMonitorCollector {
    fn id(&self) -> crate::collectors::CollectorId {
        crate::collectors::CollectorId::DriverMonitor
    }

    fn collect(&self) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let mut drivers = Vec::new();
        let mut cb_needed = 0u32;
        let mut driver_ptrs = vec![std::ptr::null_mut::<c_void>(); 1024];

        unsafe {
            let success = EnumDeviceDrivers(
                driver_ptrs.as_mut_ptr(),
                (driver_ptrs.len() * std::mem::size_of::<*mut c_void>()) as u32,
                &mut cb_needed,
            );

            if success.is_ok() {
                let count = (cb_needed as usize) / std::mem::size_of::<*mut c_void>();
                for &ptr in driver_ptrs.iter().take(count) {
                    if !ptr.is_null() {
                        let mut name_buf = [0u16; 256];
                        let len = GetDeviceDriverBaseNameW(ptr, &mut name_buf);
                        if len > 0 {
                            let name = String::from_utf16_lossy(&name_buf[..len as usize]);
                            drivers.push(name);
                        }
                    }
                }
            }
        }

        // Every PC has drivers, so an empty list means the query failed. Without this check
        // all drivers would be reported as unloaded.
        if drivers.is_empty() {
            return CollectorResult::failed(
                self.name(),
                now,
                "DriverEnumerationFailed",
                "EnumDeviceDrivers returned no driver names (access denied or API failure)",
                QualityFlags { partial: true, ..QualityFlags::default() },
            );
        }

        let curr_set: HashSet<String> = drivers.iter().map(|s| s.to_ascii_lowercase()).collect();
        let mut events = Vec::new();
        let (mut loaded_cnt, mut unloaded_cnt) = (0usize, 0usize);
        if let Ok(mut guard) = prev_drivers().lock() {
            if let Some(ref prev) = *guard {
                for d in curr_set.difference(prev) {
                    loaded_cnt += 1;
                    if events.len() < 100 {
                        events.push(json!({
                            "event_id": Uuid::new_v4().to_string(),
                            "action": "driver_loaded",
                            "driver_name": d,
                            "observed_at": now,
                        }));
                    }
                }
                for d in prev.difference(&curr_set) {
                    unloaded_cnt += 1;
                    if events.len() < 100 {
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
        CollectorResult::success(
            self.name(),
            now,
            json!({
                "driver_count": total,
                "running_drivers": total,
                "drivers_loaded": loaded_cnt,
                "drivers_unloaded": unloaded_cnt,
                "events": events,
                "drivers_sample": drivers.iter().take(50).collect::<Vec<_>>(),
            }),
            QualityFlags {
                exact: true,
                partial: false,
                elevated: true,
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
        } else {
            assert!(res.error.is_some());
        }
    }
}
