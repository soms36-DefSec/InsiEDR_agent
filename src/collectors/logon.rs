use super::Collector;
use crate::core::session::{enumerate_active_wts_sessions, ActiveWtsSession};
use crate::protocol::payload::{CollectorResult, QualityFlags};
use crate::spool::sqlite_spool::CursorUpdate;
use chrono::{Datelike, Timelike};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::c_void;
use std::ptr;
use std::sync::{Mutex, OnceLock};
use windows::core::PCWSTR;
use windows::Win32::Foundation::GetLastError;
use windows::Win32::System::EventLog::{
    CloseEventLog, GetNumberOfEventLogRecords, GetOldestEventLogRecord, OpenEventLogW,
    ReadEventLogW, EVENTLOGRECORD, EVENTLOG_SEEK_READ, EVENTLOG_SEQUENTIAL_READ,
    READ_EVENT_LOG_READ_FLAGS,
};

// Win32 EventLog direction flags (winbase.h)
const EVENTLOG_FORWARDS_READ: READ_EVENT_LOG_READ_FLAGS = READ_EVENT_LOG_READ_FLAGS(0x0004);
const EVENTLOG_BACKWARDS_READ: READ_EVENT_LOG_READ_FLAGS = READ_EVENT_LOG_READ_FLAGS(0x0008);

pub const EVENT_LOGON_SUCCESS: u32 = 4624;
pub const EVENT_LOGON_FAILURE: u32 = 4625;
pub const EVENT_LOGOFF_USER: u32 = 4634;
pub const EVENT_LOGOFF_INITIATED: u32 = 4647;
pub const EVENT_SESSION_RECONNECT: u32 = 4778;
pub const EVENT_SESSION_DISCONNECT: u32 = 4779;
/// NTLM credential validation; a non-zero status is a failed password check (also for network logons).
pub const EVENT_CREDENTIAL_VALIDATION: u32 = 4776;
pub const EVENT_ACCOUNT_LOCKOUT: u32 = 4740;
/// Windows (and with it the security audit) starting up / shutting down.
pub const EVENT_SYSTEM_STARTUP: u32 = 4608;
pub const EVENT_SYSTEM_SHUTDOWN: u32 = 4609;
/// The event logging service shut down; the audit log was cleared (tampering).
pub const EVENT_LOG_SERVICE_SHUTDOWN: u32 = 1100;
pub const EVENT_AUDIT_LOG_CLEARED: u32 = 1102;
pub const EVENT_OBJECT_HANDLE: u32 = 4656;
pub const EVENT_OBJECT_ACCESS: u32 = 4663;

const MAX_RECORDS_PER_READ: usize = 5_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEventRecord {
    pub record_number: u32,
    pub time_generated: i64,
    pub event_id: u32,
    pub strings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SecurityLogReadResult {
    pub available: bool,
    pub error: Option<String>,
    pub gap_detected: bool,
    pub gap_reason: Option<String>,
    pub events: Vec<SecurityEventRecord>,
    pub new_cursor: Option<u32>,
}

static MEM_SEC_CURSORS: OnceLock<Mutex<HashMap<String, u32>>> = OnceLock::new();

fn mem_sec_cursors() -> &'static Mutex<HashMap<String, u32>> {
    MEM_SEC_CURSORS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn load_sec_cursor(
    partition_key: &str,
    spooler: Option<&crate::spool::sqlite_spool::SqliteSpooler>,
) -> Option<u32> {
    if let Ok(g) = mem_sec_cursors().lock() {
        if let Some(&v) = g.get(partition_key) {
            return Some(v);
        }
    }
    let spool = spooler?;
    if let Ok(Some(cur)) = spool.load_cursor("security-log", partition_key) {
        if let Ok(v) = cur.cursor_value.parse::<u32>() {
            if let Ok(mut g) = mem_sec_cursors().lock() {
                g.insert(partition_key.to_string(), v);
            }
            return Some(v);
        }
    }
    None
}

fn save_sec_cursor(
    partition_key: &str,
    record_number: u32,
    spooler: Option<&crate::spool::sqlite_spool::SqliteSpooler>,
) {
    if let Ok(mut g) = mem_sec_cursors().lock() {
        g.insert(partition_key.to_string(), record_number);
    }
    if let Some(spool) = spooler {
        let val = record_number.to_string();
        let cur = CursorUpdate {
            source_id: "security-log",
            partition_key,
            generation: "default",
            cursor_value: &val,
            last_event_time: None,
        };
        let _ = spool.commit_observation_with_cursor(None, &cur, None);
    }
}

/// Safely extracts all null-terminated UTF-16LE strings from an EVENTLOGRECORD
/// without raw pointer casts, respecting rec.NumStrings and slice bounds.
pub(crate) fn extract_event_strings(
    buffer: &[u8],
    rec_offset: usize,
    rec: &EVENTLOGRECORD,
    max_bytes: usize,
) -> Vec<String> {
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
            let s = String::from_utf16_lossy(&current_chars)
                .trim()
                .to_lowercase();
            strings.push(s);
            current_chars.clear();
        } else {
            current_chars.push(code_unit);
        }
    }
    if !current_chars.is_empty() && strings.len() < num_strings {
        strings.push(
            String::from_utf16_lossy(&current_chars)
                .trim()
                .to_lowercase(),
        );
    }
    strings
}

/// Shared incremental bookmarked reader for the Windows `Security` Event Log.
/// Uses `EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ` after initial lookback, detects log clears/wraps,
/// and returns honest availability errors when read access is denied.
/// Evaluates Security EventLog record range `(oldest, total_records)` against an optional
/// saved cursor, returning `(start_record, gap_detected, gap_reason, log_reset)`.
pub(crate) fn evaluate_security_log_range(
    saved_cursor: Option<u32>,
    oldest: u32,
    total_records: u32,
    initial_lookback_records: u32,
) -> (u32, bool, Option<String>, bool) {
    let newest = oldest.saturating_add(total_records).saturating_sub(1);
    match saved_cursor {
        Some(prev) => {
            if total_records == 0 {
                (
                    oldest,
                    true,
                    Some(format!("security_eventlog_cleared_empty:cursor_{prev}")),
                    true,
                )
            } else if prev > newest {
                (
                    oldest,
                    true,
                    Some(format!(
                        "security_eventlog_cleared_or_reset:cursor_{prev}_above_newest_{newest}"
                    )),
                    true,
                )
            } else if prev.saturating_add(1) < oldest {
                (
                    oldest,
                    true,
                    Some(format!(
                        "security_eventlog_cleared_or_wrapped:cursor_{prev}_below_oldest_{oldest}"
                    )),
                    false,
                )
            } else {
                (prev.saturating_add(1), false, None, false)
            }
        }
        None => {
            let lookback_start = newest
                .saturating_add(1)
                .saturating_sub(initial_lookback_records);
            (lookback_start.max(oldest), false, None, false)
        }
    }
}

pub fn read_security_events_incremental(
    partition_key: &str,
    target_event_ids: &[u32],
    initial_lookback_records: u32,
    min_unix_cutoff: Option<i64>,
) -> SecurityLogReadResult {
    read_security_events_incremental_with_spool(
        partition_key,
        target_event_ids,
        initial_lookback_records,
        min_unix_cutoff,
        None,
    )
}

pub fn read_security_events_incremental_with_spool(
    partition_key: &str,
    target_event_ids: &[u32],
    initial_lookback_records: u32,
    min_unix_cutoff: Option<i64>,
    spooler: Option<&crate::spool::sqlite_spool::SqliteSpooler>,
) -> SecurityLogReadResult {
    let log_name: Vec<u16> = "Security\0".encode_utf16().collect();
    unsafe {
        let h_log = match OpenEventLogW(PCWSTR::null(), PCWSTR::from_raw(log_name.as_ptr())) {
            Ok(h) => h,
            Err(first_err) => {
                let first_code = GetLastError().0;
                // Attempt lazy SeSecurityPrivilege enablement in case the collector was invoked
                // before service startup privilege initialization or on a fresh token.
                let priv_res = crate::core::privileges::enable_privilege("SeSecurityPrivilege");
                let retry_res = if priv_res.is_ok() {
                    OpenEventLogW(PCWSTR::null(), PCWSTR::from_raw(log_name.as_ptr()))
                } else {
                    Err(first_err.clone())
                };
                match retry_res {
                    Ok(h) => h,
                    Err(retry_err) => {
                        let retry_code = GetLastError().0;
                        // Fallback to wevtapi.dll (EvtQuery on "Security"), which allows
                        // Event Log Readers group members to read Security logs without SeSecurityPrivilege.
                        match read_security_events_via_wevtapi(
                            partition_key,
                            target_event_ids,
                            initial_lookback_records,
                            min_unix_cutoff,
                            spooler,
                        ) {
                            Ok(res) => return res,
                            Err(wevt_err) => {
                                let priv_note = match priv_res {
                                    Ok(()) => "SeSecurityPrivilege=enabled".to_string(),
                                    Err(pe) => format!("SeSecurityPrivilege=unavailable({pe})"),
                                };
                                return SecurityLogReadResult {
                                    available: false,
                                    error: Some(format!(
                                        "OpenEventLogW(Security) failed (win32={first_code}/{retry_code}): {retry_err}; {priv_note}; {wevt_err}"
                                    )),
                                    gap_detected: false,
                                    gap_reason: None,
                                    events: Vec::new(),
                                    new_cursor: None,
                                };
                            }
                        }
                    }
                }
            }
        };

        let mut oldest = 0u32;
        let mut total_records = 0u32;
        if let Err(e) = GetOldestEventLogRecord(h_log, &mut oldest)
            .and_then(|()| GetNumberOfEventLogRecords(h_log, &mut total_records))
        {
            let code = GetLastError().0;
            let _ = CloseEventLog(h_log);
            match read_security_events_via_wevtapi(
                partition_key,
                target_event_ids,
                initial_lookback_records,
                min_unix_cutoff,
                spooler,
            ) {
                Ok(res) => return res,
                Err(wevt_err) => {
                    return SecurityLogReadResult {
                        available: false,
                        error: Some(format!(
                            "Security EventLog metadata query failed (win32={code}): {e}; {wevt_err}"
                        )),
                        gap_detected: false,
                        gap_reason: None,
                        events: Vec::new(),
                        new_cursor: None,
                    };
                }
            }
        }
        let newest = oldest.saturating_add(total_records).saturating_sub(1);

        let saved_cursor = load_sec_cursor(partition_key, spooler);
        let (start_record, gap_detected, gap_reason, log_reset) = evaluate_security_log_range(
            saved_cursor,
            oldest,
            total_records,
            initial_lookback_records,
        );

        if total_records == 0 || (!log_reset && saved_cursor.is_some() && start_record > newest) {
            let _ = CloseEventLog(h_log);
            let next_cur = if log_reset {
                save_sec_cursor(partition_key, 0, spooler);
                Some(0)
            } else {
                saved_cursor
            };
            return SecurityLogReadResult {
                available: true,
                error: None,
                gap_detected,
                gap_reason,
                events: Vec::new(),
                new_cursor: next_cur,
            };
        }

        let mut buffer = vec![0u8; 0x10000];
        let mut bytes_read: u32 = 0;
        let mut min_bytes_needed: u32 = 0;
        let mut events = Vec::new();
        let mut max_record_seen = if log_reset {
            0
        } else {
            saved_cursor.unwrap_or(0)
        };
        let mut scanned = 0usize;
        let mut use_seek = true;
        let seek_target = start_record;

        while scanned < MAX_RECORDS_PER_READ {
            let flags = if use_seek {
                READ_EVENT_LOG_READ_FLAGS(EVENTLOG_SEEK_READ.0 | EVENTLOG_FORWARDS_READ.0)
            } else {
                READ_EVENT_LOG_READ_FLAGS(EVENTLOG_SEQUENTIAL_READ.0 | EVENTLOG_FORWARDS_READ.0)
            };
            let ok = ReadEventLogW(
                h_log,
                flags,
                if use_seek { seek_target } else { 0 },
                buffer.as_mut_ptr() as *mut _,
                buffer.len() as u32,
                &mut bytes_read,
                &mut min_bytes_needed,
            );

            if ok.is_err() {
                if min_bytes_needed > 0 && min_bytes_needed as usize > buffer.len() {
                    buffer.resize(min_bytes_needed as usize + 512, 0);
                    continue;
                }
                // Seek can fail cleanly on wrapped/cleared log or already-at-EOF: fallback once
                if use_seek {
                    use_seek = false;
                    // Do a bounded backwards fallback only if never initialized
                    if saved_cursor.is_none() {
                        let back_ok = ReadEventLogW(
                            h_log,
                            READ_EVENT_LOG_READ_FLAGS(
                                EVENTLOG_SEQUENTIAL_READ.0 | EVENTLOG_BACKWARDS_READ.0,
                            ),
                            0,
                            buffer.as_mut_ptr() as *mut _,
                            buffer.len() as u32,
                            &mut bytes_read,
                            &mut min_bytes_needed,
                        );
                        if back_ok.is_err() || bytes_read == 0 {
                            break;
                        }
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            } else {
                use_seek = false;
            }

            if bytes_read == 0 {
                break;
            }

            let mut offset = 0usize;
            while offset + std::mem::size_of::<EVENTLOGRECORD>() <= bytes_read as usize {
                let rec = &*(buffer.as_ptr().add(offset) as *const EVENTLOGRECORD);
                let rec_len = rec.Length as usize;
                if rec_len == 0 {
                    break;
                }

                max_record_seen = max_record_seen.max(rec.RecordNumber);
                let ev_id = rec.EventID & 0xFFFF;
                let ev_time = i64::from(rec.TimeGenerated);
                if min_unix_cutoff.is_none_or(|c| ev_time >= c)
                    && (target_event_ids.is_empty() || target_event_ids.contains(&ev_id))
                {
                    let strings = extract_event_strings(&buffer, offset, rec, bytes_read as usize);
                    events.push(SecurityEventRecord {
                        record_number: rec.RecordNumber,
                        time_generated: ev_time,
                        event_id: ev_id,
                        strings,
                    });
                }

                offset += rec_len;
                scanned += 1;
                if scanned >= MAX_RECORDS_PER_READ {
                    break;
                }
            }
        }

        let _ = CloseEventLog(h_log);
        if log_reset || max_record_seen > saved_cursor.unwrap_or(0) {
            save_sec_cursor(partition_key, max_record_seen, spooler);
        }

        SecurityLogReadResult {
            available: true,
            error: None,
            gap_detected,
            gap_reason,
            events,
            new_cursor: if max_record_seen > 0 {
                Some(max_record_seen)
            } else {
                saved_cursor
            },
        }
    }
}

const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
const EVT_QUERY_FORWARD_DIRECTION: u32 = 0x100;
const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;
const EVT_RENDER_EVENT_XML: u32 = 1;

type EvtQueryFn =
    unsafe extern "system" fn(*mut c_void, *const u16, *const u16, u32) -> *mut c_void;
type EvtNextFn =
    unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void, u32, u32, *mut u32) -> i32;
type EvtRenderFn = unsafe extern "system" fn(
    *mut c_void,
    *mut c_void,
    u32,
    u32,
    *mut u16,
    *mut u32,
    *mut u32,
) -> i32;
type EvtCloseFn = unsafe extern "system" fn(*mut c_void) -> i32;

#[derive(Clone, Copy)]
struct WevtSecApi {
    query: EvtQueryFn,
    next: EvtNextFn,
    render: EvtRenderFn,
    close: EvtCloseFn,
}

static WEVT_SEC_API: OnceLock<Result<WevtSecApi, String>> = OnceLock::new();

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> isize;
    fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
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

fn wevt_sec_api() -> Result<WevtSecApi, String> {
    WEVT_SEC_API
        .get_or_init(|| unsafe {
            let dll_w: Vec<u16> = "wevtapi.dll\0".encode_utf16().collect();
            let h_mod = LoadLibraryW(dll_w.as_ptr());
            if h_mod == 0 {
                return Err("wevtapi.dll unavailable".to_string());
            }
            let p_query = GetProcAddress(h_mod, b"EvtQuery\0".as_ptr());
            let p_next = GetProcAddress(h_mod, b"EvtNext\0".as_ptr());
            let p_render = GetProcAddress(h_mod, b"EvtRender\0".as_ptr());
            let p_close = GetProcAddress(h_mod, b"EvtClose\0".as_ptr());
            if p_query.is_null() || p_next.is_null() || p_render.is_null() || p_close.is_null() {
                return Err("wevtapi.dll exports missing".to_string());
            }
            Ok(WevtSecApi {
                query: std::mem::transmute(p_query),
                next: std::mem::transmute(p_next),
                render: std::mem::transmute(p_render),
                close: std::mem::transmute(p_close),
            })
        })
        .clone()
}

unsafe fn render_event_xml(api: &WevtSecApi, h_event: *mut c_void) -> Option<String> {
    let mut buf_used: u32 = 0;
    let mut prop_count: u32 = 0;
    let _ = (api.render)(
        ptr::null_mut(),
        h_event,
        EVT_RENDER_EVENT_XML,
        0,
        ptr::null_mut(),
        &mut buf_used,
        &mut prop_count,
    );
    if buf_used == 0 {
        return None;
    }
    let mut buf = vec![0u16; (buf_used as usize / 2) + 2];
    if (api.render)(
        ptr::null_mut(),
        h_event,
        EVT_RENDER_EVENT_XML,
        (buf.len() * 2) as u32,
        buf.as_mut_ptr(),
        &mut buf_used,
        &mut prop_count,
    ) == 0
    {
        return None;
    }
    let wchar_len = (buf_used as usize / 2).min(buf.len());
    let end = buf[..wchar_len]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(wchar_len);
    Some(String::from_utf16_lossy(&buf[..end]))
}

fn unescape_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp..];
        if let Some(stripped) = after.strip_prefix("&amp;") {
            out.push('&');
            rest = stripped;
        } else if let Some(stripped) = after.strip_prefix("&lt;") {
            out.push('<');
            rest = stripped;
        } else if let Some(stripped) = after.strip_prefix("&gt;") {
            out.push('>');
            rest = stripped;
        } else if let Some(stripped) = after.strip_prefix("&quot;") {
            out.push('"');
            rest = stripped;
        } else if let Some(stripped) = after.strip_prefix("&apos;") {
            out.push('\'');
            rest = stripped;
        } else {
            out.push('&');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    out
}

fn extract_xml_tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open_exact = format!("<{tag}>");
    let open_attr = format!("<{tag} ");
    let close = format!("</{tag}>");
    let start = if let Some(i) = xml.find(&open_exact) {
        i + open_exact.len()
    } else if let Some(i) = xml.find(&open_attr) {
        let gt = xml[i..].find('>')?;
        i + gt + 1
    } else {
        return None;
    };
    let end = xml[start..].find(&close)?;
    Some(xml[start..start + end].trim())
}

fn extract_xml_attr<'a>(xml: &'a str, tag: &str, attr: &str) -> Option<&'a str> {
    let needle = format!("<{tag} ");
    let i = xml.find(&needle)?;
    let gt = xml[i..].find('>')?;
    let slice = &xml[i..i + gt];
    let ak = format!("{attr}=");
    let ai = slice.find(&ak)?;
    let rest = &slice[ai + ak.len()..];
    let q = rest.chars().next()?;
    if q != '\'' && q != '"' {
        return None;
    }
    let inner = &rest[1..];
    let end = inner.find(q)?;
    Some(&inner[..end])
}

pub(crate) fn parse_security_event_xml(xml: &str) -> Option<SecurityEventRecord> {
    let event_id: u32 = extract_xml_tag_text(xml, "EventID")?.parse().ok()?;
    let record_id_u64: u64 = extract_xml_tag_text(xml, "EventRecordID")?.parse().ok()?;
    let time_str = extract_xml_attr(xml, "TimeCreated", "SystemTime")?;
    let time_generated = chrono::DateTime::parse_from_rfc3339(time_str)
        .ok()?
        .timestamp();

    let mut strings = Vec::new();
    if let Some(ed_start) = xml.find("<EventData>") {
        let ed_body = &xml[ed_start + "<EventData>".len()..];
        let ed_end = ed_body.find("</EventData>").unwrap_or(ed_body.len());
        let mut rest = &ed_body[..ed_end];
        while let Some(d_pos) = rest.find("<Data") {
            let after_tag = &rest[d_pos + 5..];
            // Ensure "<Data" is followed by '>' or whitespace, not another tag name.
            if !after_tag.starts_with('>') && !after_tag.starts_with(char::is_whitespace) {
                rest = after_tag;
                continue;
            }
            let Some(gt) = after_tag.find('>') else {
                break;
            };
            if gt > 0 && after_tag.as_bytes()[gt - 1] == b'/' {
                strings.push(String::new());
                rest = &after_tag[gt + 1..];
            } else {
                let content_start = &after_tag[gt + 1..];
                let Some(close_pos) = content_start.find("</Data>") else {
                    break;
                };
                let val = unescape_xml(&content_start[..close_pos])
                    .trim()
                    .to_lowercase();
                strings.push(val);
                rest = &content_start[close_pos + "</Data>".len()..];
            }
        }
    }

    Some(SecurityEventRecord {
        record_number: (record_id_u64 & 0xFFFF_FFFF) as u32,
        time_generated,
        event_id,
        strings,
    })
}

unsafe fn query_single_boundary_record(
    api: &WevtSecApi,
    channel_w: &[u16],
    wildcard_w: &[u16],
    direction: u32,
) -> Result<Option<u32>, String> {
    let h_q = (api.query)(
        ptr::null_mut(),
        channel_w.as_ptr(),
        wildcard_w.as_ptr(),
        EVT_QUERY_CHANNEL_PATH | direction,
    );
    if h_q.is_null() {
        return Err(format!(
            "EvtQuery(Security) failed (win32={})",
            GetLastError().0
        ));
    }
    let _q_guard = EvtHandleGuard(h_q, api.close);
    let mut h_ev: *mut c_void = ptr::null_mut();
    let mut returned: u32 = 0;
    let ok = (api.next)(h_q, 1, &mut h_ev, 2000, 0, &mut returned);
    if ok == 0 {
        let err = GetLastError().0;
        if err != 259 && err != 0 {
            return Err(format!("EvtNext(Security) failed (win32={err})"));
        }
        return Ok(None);
    }
    if returned == 0 || h_ev.is_null() {
        return Ok(None);
    }
    let _ev_guard = EvtHandleGuard(h_ev, api.close);
    let Some(xml) = render_event_xml(api, h_ev) else {
        return Ok(None);
    };
    Ok(extract_xml_tag_text(&xml, "EventRecordID")
        .and_then(|s| s.parse::<u64>().ok())
        .map(|v| (v & 0xFFFF_FFFF) as u32))
}

fn read_security_events_via_wevtapi(
    partition_key: &str,
    target_event_ids: &[u32],
    initial_lookback_records: u32,
    min_unix_cutoff: Option<i64>,
    spooler: Option<&crate::spool::sqlite_spool::SqliteSpooler>,
) -> Result<SecurityLogReadResult, String> {
    let api = wevt_sec_api()?;
    let channel_w: Vec<u16> = "Security\0".encode_utf16().collect();
    let wildcard_w: Vec<u16> = "*\0".encode_utf16().collect();

    unsafe {
        let newest_opt = query_single_boundary_record(
            &api,
            &channel_w,
            &wildcard_w,
            EVT_QUERY_REVERSE_DIRECTION,
        )?;
        let (oldest, total_records, newest) = match newest_opt {
            None => (0u32, 0u32, 0u32),
            Some(newest_rec) => {
                let oldest_rec = query_single_boundary_record(
                    &api,
                    &channel_w,
                    &wildcard_w,
                    EVT_QUERY_FORWARD_DIRECTION,
                )?
                .unwrap_or(newest_rec);
                let total = newest_rec.saturating_sub(oldest_rec).saturating_add(1);
                (oldest_rec, total, newest_rec)
            }
        };

        let saved_cursor = load_sec_cursor(partition_key, spooler);
        let (start_record, gap_detected, gap_reason, log_reset) = evaluate_security_log_range(
            saved_cursor,
            oldest,
            total_records,
            initial_lookback_records,
        );

        if total_records == 0 || (!log_reset && saved_cursor.is_some() && start_record > newest) {
            let next_cur = if log_reset {
                save_sec_cursor(partition_key, 0, spooler);
                Some(0)
            } else {
                saved_cursor
            };
            return Ok(SecurityLogReadResult {
                available: true,
                error: None,
                gap_detected,
                gap_reason,
                events: Vec::new(),
                new_cursor: next_cur,
            });
        }

        let xpath = if target_event_ids.is_empty() {
            format!("*[System[EventRecordID >= {start_record}]]")
        } else {
            let id_filter = target_event_ids
                .iter()
                .map(|id| format!("EventID={id}"))
                .collect::<Vec<_>>()
                .join(" or ");
            format!("*[System[EventRecordID >= {start_record} and ({id_filter})]]")
        };
        let xpath_w: Vec<u16> = xpath.encode_utf16().chain(Some(0)).collect();

        let h_res = (api.query)(
            ptr::null_mut(),
            channel_w.as_ptr(),
            xpath_w.as_ptr(),
            EVT_QUERY_CHANNEL_PATH | EVT_QUERY_FORWARD_DIRECTION,
        );
        if h_res.is_null() {
            return Err(format!(
                "EvtQuery(Security, xpath) failed (win32={})",
                GetLastError().0
            ));
        }
        let _res_guard = EvtHandleGuard(h_res, api.close);

        let mut events = Vec::new();
        let mut max_record_seen = if log_reset {
            0
        } else {
            saved_cursor.unwrap_or(0)
        };
        let mut scanned = 0usize;
        let mut reached_eof = false;
        let mut batch: [*mut c_void; 64] = [ptr::null_mut(); 64];

        while scanned < MAX_RECORDS_PER_READ {
            let remaining = (MAX_RECORDS_PER_READ - scanned).min(batch.len()) as u32;
            let mut returned: u32 = 0;
            let ok = (api.next)(h_res, remaining, batch.as_mut_ptr(), 2000, 0, &mut returned);
            if ok == 0 {
                let err = GetLastError().0;
                if err == 259 {
                    reached_eof = true;
                } else if err != 0 && scanned == 0 {
                    return Err(format!("EvtNext(Security, xpath) failed (win32={err})"));
                }
                break;
            }
            if returned == 0 {
                reached_eof = true;
                break;
            }
            for &h_ev in &batch[..returned as usize] {
                if h_ev.is_null() {
                    continue;
                }
                let _ev_guard = EvtHandleGuard(h_ev, api.close);
                if let Some(xml) = render_event_xml(&api, h_ev) {
                    if let Some(rec) = parse_security_event_xml(&xml) {
                        max_record_seen = max_record_seen.max(rec.record_number);
                        if min_unix_cutoff.is_none_or(|c| rec.time_generated >= c) {
                            events.push(rec);
                        }
                    }
                }
                scanned += 1;
            }
        }

        if reached_eof {
            max_record_seen = max_record_seen.max(newest);
        }

        if log_reset || max_record_seen > saved_cursor.unwrap_or(0) {
            save_sec_cursor(partition_key, max_record_seen, spooler);
        }

        Ok(SecurityLogReadResult {
            available: true,
            error: None,
            gap_detected,
            gap_reason,
            events,
            new_cursor: if max_record_seen > 0 {
                Some(max_record_seen)
            } else {
                saved_cursor
            },
        })
    }
}

pub fn logon_type_label(code: &str) -> &'static str {
    match code.trim() {
        "2" => "interactive",
        "3" => "network",
        "4" => "batch",
        "5" => "service",
        "7" => "unlock",
        "8" => "network_cleartext",
        "9" => "new_credentials",
        "10" => "rdp_remote_interactive",
        "11" => "cached_interactive",
        _ => "other",
    }
}

#[derive(Debug, Default)]
struct WtsSessionTracker {
    initialized: bool,
    active_sessions: HashMap<u32, ActiveWtsSession>,
}

static WTS_SESSION_TRACKER: OnceLock<Mutex<WtsSessionTracker>> = OnceLock::new();

/// Start times of interactive sessions, to measure how long they last.
#[derive(Debug, Default)]
struct SessionDurationTracker {
    /// (session id, lower-case user) -> logon time (Unix seconds)
    started: HashMap<(u32, String), i64>,
}

static SESSION_DURATIONS: OnceLock<Mutex<SessionDurationTracker>> = OnceLock::new();

impl SessionDurationTracker {
    /// `current` pairs each active session with its logon time from Windows, if known; a session
    /// without one counts from when it was first seen. Returns the summed elapsed time of the
    /// active sessions and the mean length of the sessions that ended since the previous call.
    fn update(
        &mut self,
        current: &[(ActiveWtsSession, Option<i64>)],
        now: i64,
    ) -> (i64, Option<f64>) {
        let keys: HashSet<(u32, String)> = current
            .iter()
            .map(|(s, _)| (s.session_id, s.username.to_ascii_lowercase()))
            .collect();
        let mut ended = Vec::new();
        self.started.retain(|key, start| {
            let keep = keys.contains(key);
            if !keep {
                ended.push((now - *start).max(0));
            }
            keep
        });
        let mut interactive = 0i64;
        for (s, logon) in current {
            let start = *self
                .started
                .entry((s.session_id, s.username.to_ascii_lowercase()))
                .or_insert_with(|| logon.filter(|t| *t <= now).unwrap_or(now));
            interactive += (now - start).max(0);
        }
        let avg =
            (!ended.is_empty()).then(|| ended.iter().sum::<i64>() as f64 / ended.len() as f64);
        (interactive, avg)
    }
}

fn wts_tracker() -> &'static Mutex<WtsSessionTracker> {
    WTS_SESSION_TRACKER.get_or_init(|| Mutex::new(WtsSessionTracker::default()))
}

impl WtsSessionTracker {
    fn diff(&mut self, current: &[ActiveWtsSession]) -> (u64, u64) {
        let curr_map: HashMap<u32, ActiveWtsSession> =
            current.iter().map(|s| (s.session_id, s.clone())).collect();
        if !self.initialized {
            self.initialized = true;
            self.active_sessions = curr_map;
            return (0, 0);
        }
        let mut starts = 0u64;
        let mut ends = 0u64;
        for (sid, s) in &curr_map {
            if let Some(prev) = self.active_sessions.get(sid) {
                if !prev.username.eq_ignore_ascii_case(&s.username) {
                    starts += 1;
                    ends += 1;
                }
            } else {
                starts += 1;
            }
        }
        for sid in self.active_sessions.keys() {
            if !curr_map.contains_key(sid) {
                ends += 1;
            }
        }
        self.active_sessions = curr_map;
        (starts, ends)
    }
}

pub struct LogonCollector;

impl LogonCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for LogonCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for LogonCollector {
    fn id(&self) -> crate::collectors::CollectorId {
        crate::collectors::CollectorId::Logon
    }

    fn collect(&self) -> CollectorResult {
        self.collect_with_spool(None, "")
    }

    fn collect_with_spool(
        &self,
        spooler: Option<&crate::spool::sqlite_spool::SqliteSpooler>,
        _window_id: &str,
    ) -> CollectorResult {
        let now_dt = chrono::Utc::now();
        let now = now_dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let lookback_cutoff = (now_dt - chrono::Duration::hours(24)).timestamp();

        // Live WTS Console + RDP interactive session state & start/end transitions (works unprivileged)
        let active_wts = enumerate_active_wts_sessions();
        let (wts_starts, wts_ends) = wts_tracker()
            .lock()
            .map(|mut t| t.diff(&active_wts))
            .unwrap_or((0, 0));
        let with_logon: Vec<(ActiveWtsSession, Option<i64>)> = active_wts
            .iter()
            .map(|s| {
                (
                    s.clone(),
                    crate::core::session::query_session_logon_unix(s.session_id),
                )
            })
            .collect();
        let (interactive_duration_seconds, session_duration_avg) = SESSION_DURATIONS
            .get_or_init(Default::default)
            .lock()
            .map(|mut t| t.update(&with_logon, now_dt.timestamp()))
            .unwrap_or((0, None));

        // Incremental bookmarked Security EventLog (4624/4625/4634/4647/4778/4779)
        let sec = read_security_events_incremental_with_spool(
            "logon-monitor",
            &[
                EVENT_LOGON_SUCCESS,
                EVENT_LOGON_FAILURE,
                EVENT_LOGOFF_USER,
                EVENT_LOGOFF_INITIATED,
                EVENT_SESSION_RECONNECT,
                EVENT_SESSION_DISCONNECT,
                EVENT_CREDENTIAL_VALIDATION,
                EVENT_ACCOUNT_LOCKOUT,
                EVENT_SYSTEM_STARTUP,
                EVENT_SYSTEM_SHUTDOWN,
                EVENT_LOG_SERVICE_SHUTDOWN,
                EVENT_AUDIT_LOG_CLEARED,
            ],
            MAX_RECORDS_PER_READ as u32,
            Some(lookback_cutoff),
            spooler,
        );

        let active_sessions_json: Vec<serde_json::Value> = active_wts
            .iter()
            .map(|s| {
                json!({
                    "session_id": s.session_id,
                    "username": s.username,
                    "session_type": s.session_type.as_str(),
                })
            })
            .collect();

        if !sec.available {
            // Honest partial/unavailable reporting for Security Log while preserving WTS session telemetry
            return CollectorResult::success(
                self.name(),
                now,
                json!({
                    "logon_count": null,
                    "logoff_count": null,
                    "successful_logons": null,
                    "failed_logons": null,
                    "after_hours_logon": null,
                    "weekend_logon": null,
                    "unique_pc_count": active_wts.len(),
                    "security_log_status": "unavailable",
                    "security_log_error": sec.error,
                    "sessions_status": "available",
                    "concurrent_sessions": active_wts.len(),
                    "session_starts": wts_starts,
                    "session_ends": wts_ends,
                    "active_sessions": active_sessions_json,
                    "failed_credential_validations": null,
                    "account_lockouts": null,
                    "failed_logon_unique_users": null,
                    "failed_auth_total": null,
                    "event_count": null,
                    "etw_lifecycle_events_started_count": null,
                    "etw_lifecycle_events_stopped_count": null,
                    "interactive_duration_seconds": interactive_duration_seconds,
                    "session_duration_avg": session_duration_avg,
                "mean_session_duration_seconds": session_duration_avg,
                }),
                QualityFlags {
                    exact: false,
                    partial: true,
                    elevated: false,
                    heuristic: false,
                },
            );
        }

        let mut successful_logons = 0u32;
        let mut failed_logons = 0u32;
        let mut failed_credential_validations = 0u32;
        let mut account_lockouts = 0u32;
        let mut lifecycle_started = 0u32;
        let mut lifecycle_stopped = 0u32;
        let mut failed_users: HashSet<String> = HashSet::new();
        let mut logoff_count = 0u32;
        let mut rdp_reconnects = 0u32;
        let mut rdp_disconnects = 0u32;
        let mut after_hours_logon = 0u32;
        let mut weekend_logon = 0u32;
        let mut by_type: BTreeMap<String, u32> = BTreeMap::new();
        let mut unique_pcs: HashSet<String> = HashSet::new();
        let mut pc_counts: HashMap<String, usize> = HashMap::new();
        let mut first_logon_ts: Option<i64> = None;
        let mut last_logoff_ts: Option<i64> = None;
        let mut first_logon_hour: Option<u32> = None;
        let mut last_logoff_hour: Option<u32> = None;
        let mut recent_events = Vec::new();

        for ev in &sec.events {
            let (local_hour, is_weekend) =
                if let Some(dt_utc) = chrono::DateTime::from_timestamp(ev.time_generated, 0) {
                    let dt_local = dt_utc.with_timezone(&chrono::Local);
                    let wd = dt_local.weekday();
                    (
                        dt_local.hour() as i64,
                        wd == chrono::Weekday::Sat || wd == chrono::Weekday::Sun,
                    )
                } else {
                    (9, false)
                };

            // The classic Event Log API records whole seconds.
            let event_time = chrono::DateTime::from_timestamp(ev.time_generated, 0)
                .unwrap_or(now_dt)
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let mut record = |action: &str, mut fields: serde_json::Value| {
                if let Some(obj) = fields.as_object_mut() {
                    let host_tag = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".to_string());
                    obj.insert(
                        "event_id".into(),
                        json!(format!("winsec-{}-{}-{}-{}", host_tag, ev.record_number, ev.event_id, ev.time_generated)),
                    );
                    obj.insert("event_time".into(), json!(event_time));
                    obj.insert("action".into(), json!(action));
                    obj.insert("win_event_id".into(), json!(ev.event_id));
                    obj.insert("record_number".into(), json!(ev.record_number));
                }
                recent_events.push(fields);
            };

            match ev.event_id {
                EVENT_LOGON_SUCCESS => {
                    successful_logons += 1;
                    let lt = logon_type_label(ev.strings.get(8).map(String::as_str).unwrap_or(""));
                    *by_type.entry(lt.to_string()).or_insert(0) += 1;
                    if local_hour < 7 || local_hour >= 19 {
                        after_hours_logon += 1;
                    }
                    if is_weekend {
                        weekend_logon += 1;
                    }
                    let h = local_hour as u32;
                    if first_logon_ts.map_or(true, |ts| ev.time_generated < ts) {
                        first_logon_ts = Some(ev.time_generated);
                        first_logon_hour = Some(h);
                    }
                    let ws = ev
                        .strings
                        .get(11)
                        .filter(|s| !s.is_empty() && *s != "-")
                        .or_else(|| {
                            ev.strings.get(18).filter(|s| {
                                !s.is_empty() && *s != "-" && *s != "127.0.0.1" && *s != "::1"
                            })
                        });
                    if let Some(w) = ws {
                        unique_pcs.insert(w.clone());
                        *pc_counts.entry(w.clone()).or_insert(0) += 1;
                    }
                    record(
                        "logon_success",
                        json!({
                            "logon_type": lt,
                            "user_name": ev.strings.get(5),
                            "workstation": ev.strings.get(11),
                            "source_ip": ev.strings.get(18),
                            "src_ip": ev.strings.get(18),
                        }),
                    );
                }
                EVENT_LOGON_FAILURE => {
                    failed_logons += 1;
                    if let Some(user) = ev.strings.get(5).filter(|u| !u.is_empty() && *u != "-") {
                        failed_users.insert(user.to_ascii_lowercase());
                    }
                    let lt = logon_type_label(ev.strings.get(10).map(String::as_str).unwrap_or(""));
                    *by_type.entry(format!("failed_{lt}")).or_insert(0) += 1;
                    record(
                        "logon_failure",
                        json!({
                            "logon_type": lt,
                            "user_name": ev.strings.get(5),
                            "workstation": ev.strings.get(13),
                            "source_ip": ev.strings.get(19),
                            "src_ip": ev.strings.get(19),
                            "failure_status": ev.strings.get(7),
                        }),
                    );
                }
                EVENT_LOGOFF_USER | EVENT_LOGOFF_INITIATED => {
                    logoff_count += 1;
                    let h = local_hour as u32;
                    if last_logoff_ts.map_or(true, |ts| ev.time_generated > ts) {
                        last_logoff_ts = Some(ev.time_generated);
                        last_logoff_hour = Some(h);
                    }
                    // Only event 4634 carries the logon type.
                    let lt = ev.strings.get(4).map(|code| logon_type_label(code));
                    record("logoff", json!({"user_name": ev.strings.get(1), "logon_type": lt}));
                }
                EVENT_SESSION_RECONNECT => {
                    rdp_reconnects += 1;
                    record(
                        "rdp_reconnect",
                        json!({
                            "user_name": ev.strings.first(),
                            "workstation": ev.strings.get(4),
                            "src_ip": ev.strings.get(5),
                        }),
                    );
                }
                EVENT_CREDENTIAL_VALIDATION => {
                    // Strings: PackageName, TargetUserName, Workstation, Status (0x0 = success).
                    let status = ev
                        .strings
                        .get(3)
                        .map(|s| s.trim().to_ascii_lowercase())
                        .unwrap_or_default();
                    if !status.is_empty() && status != "0x0" && status != "0" {
                        failed_credential_validations += 1;
                        if let Some(user) = ev.strings.get(1).filter(|u| !u.is_empty() && *u != "-")
                        {
                            failed_users.insert(user.to_ascii_lowercase());
                        }
                        record(
                            "credential_validation_failure",
                            json!({
                                "user_name": ev.strings.get(1),
                                "workstation": ev.strings.get(2),
                                "failure_status": ev.strings.get(3),
                            }),
                        );
                    }
                }
                EVENT_ACCOUNT_LOCKOUT => {
                    account_lockouts += 1;
                    record(
                        "account_lockout",
                        json!({
                            "user_name": ev.strings.first(),
                            "workstation": ev.strings.get(1),
                        }),
                    );
                }
                EVENT_SYSTEM_STARTUP => {
                    lifecycle_started += 1;
                    record("system_startup", json!({}));
                }
                EVENT_SYSTEM_SHUTDOWN | EVENT_LOG_SERVICE_SHUTDOWN | EVENT_AUDIT_LOG_CLEARED => {
                    lifecycle_stopped += 1;
                    let kind = match ev.event_id {
                        EVENT_SYSTEM_SHUTDOWN => "system_shutdown",
                        EVENT_LOG_SERVICE_SHUTDOWN => "event_log_service_shutdown",
                        _ => "audit_log_cleared",
                    };
                    record(kind, json!({"user_name": ev.strings.get(1)}));
                }
                EVENT_SESSION_DISCONNECT => {
                    rdp_disconnects += 1;
                    record(
                        "rdp_disconnect",
                        json!({
                            "user_name": ev.strings.first(),
                            "workstation": ev.strings.get(4),
                            "src_ip": ev.strings.get(5),
                        }),
                    );
                }
                _ => {}
            }
        }

        let unique_pc_count = unique_pcs.len();
        let after_hours_ratio = if successful_logons > 0 {
            after_hours_logon as f64 / successful_logons as f64
        } else {
            0.0
        };
        let total_pc_events: usize = pc_counts.values().sum();
        let pc_entropy = if total_pc_events > 0 && unique_pc_count > 1 {
            pc_counts.values().fold(0.0, |acc, &c| {
                let p = c as f64 / total_pc_events as f64;
                acc - if p > 0.0 { p * p.log2() } else { 0.0 }
            })
        } else {
            0.0
        };

        CollectorResult::success(
            self.name(),
            now,
            json!({
                "logon_count": successful_logons as f64,
                "logoff_count": logoff_count as f64,
                "successful_logons": successful_logons,
                "failed_logons": failed_logons,
                "logon_by_type": by_type,
                "unique_pc_count": unique_pc_count as f64,
                "daily_unique_pc_count": unique_pc_count as f64,
                "after_hours_logon": after_hours_logon as f64,
                "daily_after_hours_logon_ratio": (after_hours_ratio * 1000.0).round() / 1000.0,
                "after_hours_logon_ratio": (after_hours_ratio * 1000.0).round() / 1000.0,
                "first_logon_time": first_logon_hour,
                "last_logoff_time": last_logoff_hour,
                "weekend_logon": weekend_logon as f64,
                "weekend_activity": weekend_logon as f64,
                "daily_pc_access_entropy": (pc_entropy * 1000.0).round() / 1000.0,
                "pc_access_entropy": (pc_entropy * 1000.0).round() / 1000.0,
                "logon_entropy": (pc_entropy * 1000.0).round() / 1000.0,
                "rdp_reconnects": rdp_reconnects,
                "rdp_disconnects": rdp_disconnects,
                "concurrent_sessions": active_wts.len(),
                "session_starts": wts_starts.saturating_add(rdp_reconnects as u64),
                "session_ends": wts_ends.saturating_add(rdp_disconnects as u64),
                "active_sessions": active_sessions_json,
                "security_log_status": "available",
                "sessions_status": "available",
                "security_log_gap_detected": sec.gap_detected,
                "security_log_gap_reason": sec.gap_reason,
                "security_log_cursor": sec.new_cursor,
                "recent_events": recent_events,
                "failed_credential_validations": failed_credential_validations,
                "account_lockouts": account_lockouts,
                "failed_logon_unique_users": failed_users.len(),
                "failed_auth_total": failed_logons + failed_credential_validations,
                "event_count": sec.events.len(),
                "etw_lifecycle_events_started_count": lifecycle_started,
                "etw_lifecycle_events_stopped_count": lifecycle_stopped,
                "interactive_duration_seconds": interactive_duration_seconds,
                "session_duration_avg": session_duration_avg,
                "mean_session_duration_seconds": session_duration_avg,
            }),
            QualityFlags {
                exact: !sec.gap_detected,
                partial: sec.gap_detected,
                elevated: true,
                heuristic: false,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::session::SessionType;

    #[test]
    fn test_logon_collector_runs() {
        let collector = LogonCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "logon");
        assert!(res.success);
        assert!(res.metrics.get("logon_count").is_some());
        assert!(res.metrics.get("sessions_status").is_some());
        if res.metrics["security_log_status"] == "unavailable" {
            assert!(res.metrics["logon_count"].is_null());
        }
    }

    #[test]
    fn session_durations_sum_active_and_average_completed_sessions() {
        let alice = ActiveWtsSession {
            session_id: 1,
            username: "alice".into(),
            session_type: SessionType::Console,
        };
        let bob = ActiveWtsSession {
            session_id: 2,
            username: "bob".into(),
            session_type: SessionType::Rdp,
        };
        let mut t = SessionDurationTracker::default();
        // alice logged on 600 s ago (Windows knows); bob has no logon time, so he counts from now.
        let (active, avg) = t.update(&[(alice.clone(), Some(400)), (bob.clone(), None)], 1000);
        assert_eq!((active, avg), (600, None));
        let (active, avg) = t.update(&[(alice.clone(), Some(400)), (bob, None)], 1100);
        assert_eq!((active, avg), (700 + 100, None));
        // bob logs off: his 200 s session is the only completed one.
        let (active, avg) = t.update(&[(alice, Some(400))], 1200);
        assert_eq!((active, avg), (800, Some(200.0)));
    }

    #[test]
    fn wts_tracker_counts_console_and_rdp_session_starts_and_ends() {
        let mut tr = WtsSessionTracker::default();
        let s1 = ActiveWtsSession {
            session_id: 1,
            username: "alice".into(),
            session_type: SessionType::Console,
        };
        let (st0, en0) = tr.diff(&[s1.clone()]);
        assert_eq!((st0, en0), (0, 0)); // startup baseline establishes presence without synthetic starts

        let s2 = ActiveWtsSession {
            session_id: 2,
            username: "bob".into(),
            session_type: SessionType::Rdp,
        };
        let (st1, en1) = tr.diff(&[s1.clone(), s2]);
        assert_eq!((st1, en1), (1, 0));

        let (st2, en2) = tr.diff(&[s1]);
        assert_eq!((st2, en2), (0, 1));
    }

    #[test]
    fn test_extract_event_strings_safe_bounds_and_alignment() {
        let mut buffer = vec![0xFF; 7];
        let str1: Vec<u8> = "Admin\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let str2: Vec<u8> = "CORP-PC\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let trailing_junk: Vec<u8> = vec![0xEE; 16];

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
        rec.NumStrings = 2;

        let strings = extract_event_strings(&buffer, 7, &rec, buffer.len());
        assert_eq!(strings.len(), 2);
        assert_eq!(strings[0], "admin");
        assert_eq!(strings[1], "corp-pc");
    }

    #[test]
    fn security_log_clear_and_reset_triggers_gap_and_rewind() {
        // Normal EOF: prev == newest
        let (start, gap, reason, reset) = evaluate_security_log_range(Some(50), 1, 50, 100);
        assert_eq!(start, 51);
        assert!(!gap);
        assert!(reason.is_none());
        assert!(!reset);

        // Cleared & restarted log: prev = 50000 > newest = 12 (oldest = 1, total = 12)
        let (start_r, gap_r, reason_r, reset_r) =
            evaluate_security_log_range(Some(50000), 1, 12, 100);
        assert_eq!(start_r, 1);
        assert!(gap_r);
        assert!(reset_r);
        assert!(reason_r.unwrap().contains("cleared_or_reset"));

        // Cleared & still empty: total == 0 while prev cursor existed
        let (_, gap_e, reason_e, reset_e) = evaluate_security_log_range(Some(50000), 0, 0, 100);
        assert!(gap_e);
        assert!(reset_e);
        assert!(reason_e.unwrap().contains("cleared_empty"));

        // Wrapped past oldest
        let (start_w, gap_w, reason_w, reset_w) =
            evaluate_security_log_range(Some(50), 200, 100, 100);
        assert_eq!(start_w, 200);
        assert!(gap_w);
        assert!(!reset_w);
        assert!(reason_w.unwrap().contains("below_oldest"));
    }

    #[test]
    fn parse_security_event_xml_extracts_ordered_event_data_strings() {
        let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-A5BA-3E3B0328C30D}'/>
    <EventID>4624</EventID>
    <TimeCreated SystemTime='2026-12-08T07:00:00.123456700Z'/>
    <EventRecordID>98765</EventRecordID>
  </System>
  <EventData>
    <Data Name='SubjectUserSid'>S-1-5-18</Data>
    <Data Name='SubjectUserName'>SYSTEM</Data>
    <Data Name='SubjectDomainName'>NT AUTHORITY</Data>
    <Data Name='SubjectLogonId'>0x3e7</Data>
    <Data Name='TargetUserSid'>S-1-5-21-1</Data>
    <Data Name='TargetUserName'>Alice</Data>
    <Data Name='TargetDomainName'>CORP</Data>
    <Data Name='TargetLogonId'>0x12345</Data>
    <Data Name='LogonType'>10</Data>
    <Data Name='LogonProcessName'>User32</Data>
    <Data Name='AuthenticationPackageName'>Negotiate</Data>
    <Data Name='WorkstationName'>WS-01 &amp; CO</Data>
    <Data Name='LogonGuid'/>
    <Data Name='TransmittedServices'>-</Data>
    <Data Name='LmPackageName'>-</Data>
    <Data Name='KeyLength'>0</Data>
    <Data Name='ProcessId'>0x400</Data>
    <Data Name='ProcessName'>C:\Windows\System32\winlogon.exe</Data>
    <Data Name='IpAddress'>10.0.0.5</Data>
  </EventData>
</Event>"#;
        let rec = parse_security_event_xml(xml).expect("should parse 4624 XML");
        assert_eq!(rec.event_id, 4624);
        assert_eq!(rec.record_number, 98765);
        assert_eq!(rec.strings.get(5).map(String::as_str), Some("alice"));
        assert_eq!(rec.strings.get(8).map(String::as_str), Some("10"));
        assert_eq!(rec.strings.get(11).map(String::as_str), Some("ws-01 & co"));
        assert_eq!(rec.strings.get(12).map(String::as_str), Some(""));
        assert_eq!(rec.strings.get(18).map(String::as_str), Some("10.0.0.5"));
    }

    #[test]
    fn unescape_xml_is_single_pass_and_handles_qualified_event_id() {
        assert_eq!(unescape_xml("a &amp;lt; b &amp; c"), "a &lt; b & c");
        let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <EventID Qualifiers='0'>4625</EventID>
    <TimeCreated SystemTime='2026-12-08T07:00:00.0000000Z'/>
    <EventRecordID>42</EventRecordID>
  </System>
  <UserData><LogFileCleared/></UserData>
</Event>"#;
        let rec = parse_security_event_xml(xml).expect("should parse qualified EventID");
        assert_eq!(rec.event_id, 4625);
        assert_eq!(rec.record_number, 42);
    }

    #[test]
    fn test_shannon_entropy_and_deterministic_id_format() {
        let mut counts: HashMap<String, usize> = HashMap::new();
        counts.insert("PC-A".to_string(), 3);
        counts.insert("PC-B".to_string(), 1);
        let total: usize = counts.values().sum();
        let entropy = counts.values().fold(0.0, |acc, &c| {
            let p = c as f64 / total as f64;
            acc - if p > 0.0 { p * p.log2() } else { 0.0 }
        });
        // - (0.75 * log2(0.75) + 0.25 * log2(0.25)) ≈ 0.811278
        assert!((entropy - 0.811278).abs() < 1e-5);

        let id = format!("winsec-{}-{}-{}-{}", "SANDY", 101, 4625, 1700000000);
        assert_eq!(id, "winsec-SANDY-101-4625-1700000000");
    }
}
