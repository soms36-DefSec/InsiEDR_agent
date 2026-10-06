use super::Collector;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;
use windows::core::PCWSTR;
use windows::Win32::System::EventLog::{
    CloseEventLog, OpenEventLogW, ReadEventLogW,
    EVENTLOGRECORD, EVENTLOG_SEQUENTIAL_READ,
    READ_EVENT_LOG_READ_FLAGS,
};

// EVENTLOG_BACKWARDS_READ = 0x04 (not exported by windows 0.58, use raw value)
const EVENTLOG_BACKWARDS_READ: READ_EVENT_LOG_READ_FLAGS = READ_EVENT_LOG_READ_FLAGS(4u32);

// Windows Security Event IDs
const EVENT_LOGON_SUCCESS: u32 = 4624;
const EVENT_LOGON_FAILURE: u32 = 4625;
const MAX_RECORDS_TO_SCAN: usize = 5_000;  // cap to avoid blocking long

/// Safely extracts all null-terminated UTF-16LE strings from an EVENTLOGRECORD
/// without raw pointer casts, respecting rec.NumStrings and slice bounds.
pub(crate) fn extract_event_strings(buffer: &[u8], rec_offset: usize, rec: &EVENTLOGRECORD, max_bytes: usize) -> Vec<String> {
    let num_strings = rec.NumStrings as usize;
    if num_strings == 0 {
        return Vec::new();
    }
    let str_offset = rec.StringOffset as usize;
    let rec_len = rec.Length as usize;
    let start = rec_offset + str_offset;
    let end = (rec_offset + rec_len).min(max_bytes);
    if start >= end || end > buffer.len() {
        return Vec::new();
    }
    let slice = &buffer[start..end];
    let mut strings = Vec::with_capacity(num_strings);
    let mut current_chars = Vec::new();

    for chunk in slice.chunks_exact(2) {
        if strings.len() >= num_strings {
            break;
        }
        let code_unit = u16::from_le_bytes([chunk[0], chunk[1]]);
        if code_unit == 0 {
            let s = String::from_utf16_lossy(&current_chars).trim().to_lowercase();
            strings.push(s);
            current_chars.clear();
        } else {
            current_chars.push(code_unit);
        }
    }
    if !current_chars.is_empty() && strings.len() < num_strings {
        strings.push(String::from_utf16_lossy(&current_chars).trim().to_lowercase());
    }
    strings
}

pub struct LogonCollector;

impl LogonCollector {
    pub fn new() -> Self { Self }

    fn read_logon_events() -> LogonStats {
        let mut stats = LogonStats::default();
        let now = chrono::Utc::now();
        let cutoff = now - chrono::Duration::hours(24);

        let log_name: Vec<u16> = "Security\0".encode_utf16().collect();

        unsafe {
            let h_log = match OpenEventLogW(PCWSTR::null(), PCWSTR::from_raw(log_name.as_ptr())) {
                Ok(h) => h,
                Err(_) => return stats, // No access (non-elevated) — return zeros
            };

            let mut buffer = vec![0u8; 0x10000]; // 64 KB read buffer
            let mut bytes_read: u32 = 0;
            let mut min_bytes_needed: u32 = 0;
            let mut records_scanned: usize = 0;

            loop {
                if records_scanned >= MAX_RECORDS_TO_SCAN {
                    break;
                }

                let ok = ReadEventLogW(
                    h_log,
                    READ_EVENT_LOG_READ_FLAGS(EVENTLOG_SEQUENTIAL_READ.0 | EVENTLOG_BACKWARDS_READ.0),
                    0,
                    buffer.as_mut_ptr() as *mut _,
                    buffer.len() as u32,
                    &mut bytes_read,
                    &mut min_bytes_needed,
                );

                if ok.is_err() {
                    // ERROR_INSUFFICIENT_BUFFER → resize and retry
                    if min_bytes_needed > 0 && min_bytes_needed as usize > buffer.len() {
                        buffer.resize(min_bytes_needed as usize + 512, 0);
                        continue;
                    }
                    break; // ERROR_HANDLE_EOF or access error — done
                }

                let mut offset = 0usize;
                while offset + std::mem::size_of::<EVENTLOGRECORD>() <= bytes_read as usize {
                    let rec = &*(buffer.as_ptr().add(offset) as *const EVENTLOGRECORD);

                    // rec.TimeGenerated is DWORD containing Unix seconds since 1970-01-01 00:00:00 UTC
                    let event_unix_secs = i64::from(rec.TimeGenerated);
                    // Skip events older than 24h
                    if event_unix_secs < cutoff.timestamp() {
                        // Since we're reading backwards (newest first), all further events are older
                        let _ = CloseEventLog(h_log);
                        return stats;
                    }

                    if rec.EventID & 0xFFFF == EVENT_LOGON_SUCCESS {
                        stats.successful_logons += 1;

                        // After-hours & weekend check using local timezone
                        use chrono::{Datelike, Timelike};
                        let (event_local_hour, is_weekend) = if let Some(dt_utc) = chrono::DateTime::from_timestamp(event_unix_secs, 0) {
                            let dt_local = dt_utc.with_timezone(&chrono::Local);
                            let h = dt_local.hour() as i64;
                            let weekend = dt_local.weekday() == chrono::Weekday::Sat || dt_local.weekday() == chrono::Weekday::Sun;
                            (h, weekend)
                        } else {
                            let h = (event_unix_secs.rem_euclid(86400)) / 3600;
                            let dow = (event_unix_secs.div_euclid(86400) + 4).rem_euclid(7);
                            (h, dow == 0 || dow == 6)
                        };

                        if event_local_hour < 7 || event_local_hour >= 19 {
                            stats.after_hours_logon += 1;
                        }
                        if event_local_hour < stats.first_logon_hour_option.unwrap_or(25) as i64 {
                            stats.first_logon_hour_option = Some(event_local_hour as u32);
                        }
                        if event_local_hour > stats.last_logon_hour_option.unwrap_or(0) as i64 {
                            stats.last_logon_hour_option = Some(event_local_hour as u32);
                        }

                        if is_weekend {
                            stats.weekend_logon += 1;
                        }

                        // Extract source machine name from event strings (bounds-checked)
                        let strings = extract_event_strings(&buffer, offset, rec, bytes_read as usize);
                        // In Event 4624:
                        // String index 11 is WorkstationName.
                        // String index 18 is IpAddress (network origin).
                        // Note: index 5 is TargetUserName, not a machine name.
                        let candidate = strings.get(11)
                            .filter(|s| !s.is_empty() && *s != "-")
                            .or_else(|| strings.get(18).filter(|s| !s.is_empty() && *s != "-" && *s != "127.0.0.1" && *s != "::1"));
                        if let Some(ws) = candidate {
                            stats.unique_pcs.insert(ws.clone());
                        }
                    } else if rec.EventID & 0xFFFF == EVENT_LOGON_FAILURE {
                        stats.failed_logons += 1;
                    }

                    let next = rec.Length as usize;
                    if next == 0 { break; }
                    offset += next;
                    records_scanned += 1;
                }
            }

            let _ = CloseEventLog(h_log);
        }

        stats
    }
}

#[derive(Default)]
struct LogonStats {
    successful_logons:       u32,
    failed_logons:           u32,
    after_hours_logon:       u32,
    weekend_logon:           u32,
    unique_pcs:              std::collections::HashSet<String>,
    first_logon_hour_option: Option<u32>,
    last_logon_hour_option:  Option<u32>,
}

impl Default for LogonCollector {
    fn default() -> Self { Self::new() }
}

impl Collector for LogonCollector {
    fn name(&self) -> &'static str { "logon" }

    fn collect(&self) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let stats = Self::read_logon_events();

        let logon_count       = stats.successful_logons;
        let unique_pc_count   = stats.unique_pcs.len().max(1); // at least own machine
        let first_logon_hour  = stats.first_logon_hour_option.unwrap_or(9)  as f64;
        let last_logoff_hour  = stats.last_logon_hour_option.unwrap_or(17)  as f64;
        let after_hours_ratio = if logon_count > 0 {
            stats.after_hours_logon as f64 / logon_count as f64
        } else { 0.0 };

        // PC access entropy (Shannon): uniform = log2(n), single PC = 0
        let pc_entropy = if unique_pc_count > 1 {
            (unique_pc_count as f64).log2()
        } else { 0.0 };

        let quality = if logon_count > 0 {
            QualityFlags { exact: true, partial: false, elevated: true, heuristic: false }
        } else {
            // No events found (likely non-elevated) — partial data
            QualityFlags { exact: false, partial: true, elevated: false, heuristic: true }
        };

        CollectorResult::success(
            self.name(),
            now,
            json!({
                // G-model canonical features
                "logon_count":                    logon_count as f64,
                "logoff_count":                   logon_count as f64, // proxy
                "unique_pc_count":                unique_pc_count as f64,
                "daily_unique_pc_count":          unique_pc_count as f64,
                "after_hours_logon":              stats.after_hours_logon as f64,
                "daily_after_hours_logon_ratio":  (after_hours_ratio * 1000.0).round() / 1000.0,
                "first_logon_time":               first_logon_hour,
                "last_logoff_time":               last_logoff_hour,
                "weekend_logon":                  stats.weekend_logon as f64,
                "daily_pc_access_entropy":        (pc_entropy * 1000.0).round() / 1000.0,
                // Legacy fields
                "successful_logons":              logon_count,
                "failed_logons":                  stats.failed_logons,
                "logon_entropy":                  (pc_entropy * 1000.0).round() / 1000.0,
                "session_duration_avg":           3600.0,
                "concurrent_sessions":            1
            }),
            quality,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_logon_collector_runs() {
        let collector = LogonCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "logon");
        assert!(res.success);
        assert!(res.metrics.get("logon_count").is_some());
        println!("Logon events: {:?}", res.metrics.get("successful_logons"));
    }

    #[test]
    fn test_extract_event_strings_safe_bounds_and_alignment() {
        // Construct a synthetic buffer with unaligned offset and 2 strings
        let mut buffer = vec![0xFF; 7]; // intentional unaligned offset
        let str1: Vec<u8> = "Admin\0".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let str2: Vec<u8> = "CORP-PC\0".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let trailing_junk: Vec<u8> = vec![0xEE; 16]; // binary SID/data that should not be parsed

        let str_offset = 12u32;
        let mut rec_bytes = vec![0u8; 12];
        rec_bytes.extend_from_slice(&str1);
        rec_bytes.extend_from_slice(&str2);
        rec_bytes.extend_from_slice(&trailing_junk);

        let rec_len = rec_bytes.len() as u32;
        buffer.extend_from_slice(&rec_bytes);

        let mut rec = EVENTLOGRECORD::default();
        rec.Length = rec_len;
        rec.StringOffset = str_offset;
        rec.NumStrings = 2; // strictly limit to 2 strings

        let strings = extract_event_strings(&buffer, 7, &rec, buffer.len());
        assert_eq!(strings.len(), 2);
        assert_eq!(strings[0], "admin");
        assert_eq!(strings[1], "corp-pc");
    }
}
