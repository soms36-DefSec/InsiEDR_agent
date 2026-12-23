use super::{Collector, CollectorId};
use crate::protocol::payload::{CollectorResult, QualityFlags};
use crate::spool::sqlite_spool::{CursorUpdate, SqliteSpooler};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;

const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
const EVT_QUERY_FORWARD_DIRECTION: u32 = 0x100;
const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;
const EVT_RENDER_EVENT_XML: u32 = 1;
const EVT_CHANNEL_CONFIG_ENABLED: u32 = 0;
const EVT_VAR_TYPE_BOOLEAN: u32 = 13;
const ERROR_ACCESS_DENIED: u32 = 5;

type EvtOpenChannelConfigFn =
    unsafe extern "system" fn(*mut c_void, *const u16, u32) -> *mut c_void;
type EvtGetChannelConfigPropertyFn =
    unsafe extern "system" fn(*mut c_void, u32, u32, u32, *mut EvtVariant, *mut u32) -> i32;
type EvtSetChannelConfigPropertyFn =
    unsafe extern "system" fn(*mut c_void, u32, u32, *const EvtVariant) -> i32;
type EvtSaveChannelConfigFn = unsafe extern "system" fn(*mut c_void, u32) -> i32;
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
struct WevtApi {
    open_cfg: EvtOpenChannelConfigFn,
    get_cfg: EvtGetChannelConfigPropertyFn,
    set_cfg: Option<EvtSetChannelConfigPropertyFn>,
    save_cfg: Option<EvtSaveChannelConfigFn>,
    query: EvtQueryFn,
    next: EvtNextFn,
    render: EvtRenderFn,
    close: EvtCloseFn,
}

static WEVT_API: OnceLock<Result<WevtApi, String>> = OnceLock::new();

fn wevt_api() -> Result<WevtApi, String> {
    WEVT_API
        .get_or_init(|| unsafe {
            let dll_w: Vec<u16> = "wevtapi.dll\0".encode_utf16().collect();
            let h_mod = LoadLibraryW(dll_w.as_ptr());
            if h_mod == 0 {
                return Err("wevtapi.dll unavailable".to_string());
            }
            let p_open = GetProcAddress(h_mod, b"EvtOpenChannelConfig\0".as_ptr());
            let p_get = GetProcAddress(h_mod, b"EvtGetChannelConfigProperty\0".as_ptr());
            let p_set = GetProcAddress(h_mod, b"EvtSetChannelConfigProperty\0".as_ptr());
            let p_save = GetProcAddress(h_mod, b"EvtSaveChannelConfig\0".as_ptr());
            let p_query = GetProcAddress(h_mod, b"EvtQuery\0".as_ptr());
            let p_next = GetProcAddress(h_mod, b"EvtNext\0".as_ptr());
            let p_render = GetProcAddress(h_mod, b"EvtRender\0".as_ptr());
            let p_close = GetProcAddress(h_mod, b"EvtClose\0".as_ptr());
            if p_open.is_null()
                || p_get.is_null()
                || p_query.is_null()
                || p_next.is_null()
                || p_render.is_null()
                || p_close.is_null()
            {
                return Err("wevtapi.dll exports missing".to_string());
            }
            Ok(WevtApi {
                open_cfg: std::mem::transmute(p_open),
                get_cfg: std::mem::transmute(p_get),
                set_cfg: (!p_set.is_null()).then(|| std::mem::transmute(p_set)),
                save_cfg: (!p_save.is_null()).then(|| std::mem::transmute(p_save)),
                query: std::mem::transmute(p_query),
                next: std::mem::transmute(p_next),
                render: std::mem::transmute(p_render),
                close: std::mem::transmute(p_close),
            })
        })
        .clone()
}

#[repr(C)]
struct EvtVariant {
    u_val: u64,
    count: u32,
    type_id: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> isize;
    fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
    fn GetLastError() -> u32;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WmiActivityEvent {
    pub event_id: String,
    pub incident_id: Option<String>,
    pub record_id: u64,
    pub win_event_id: u32,
    pub event_time: String,
    pub user_name: Option<String>,
    pub namespace: Option<String>,
    pub operation: Option<String>,
    /// What a permanent subscription (event 5861) runs.
    pub consumer: Option<String>,
    pub client_machine: Option<String>,
    pub suspicious_lateral: bool,
}

#[derive(Debug, Default)]
struct WmiState {
    last_record_id: u64,
    cursor_loaded: bool,
}

static WMI_STATE: OnceLock<Mutex<WmiState>> = OnceLock::new();
static WMI_ENABLE_ATTEMPTED: AtomicBool = AtomicBool::new(false);

fn wmi_state() -> &'static Mutex<WmiState> {
    WMI_STATE.get_or_init(|| Mutex::new(WmiState::default()))
}

/// Attempts once per process to enable the WMI-Activity/Operational channel config.
unsafe fn try_enable_wmi_channel(
    set_cfg: EvtSetChannelConfigPropertyFn,
    save_cfg: EvtSaveChannelConfigFn,
    h_cfg: *mut c_void,
) -> Result<(), (u32, &'static str)> {
    let enable_prop = EvtVariant {
        u_val: 1,
        count: 0,
        type_id: EVT_VAR_TYPE_BOOLEAN,
    };
    if set_cfg(h_cfg, EVT_CHANNEL_CONFIG_ENABLED, 0, &enable_prop) == 0 {
        return Err((GetLastError(), "EvtSetChannelConfigProperty"));
    }
    if save_cfg(h_cfg, 0) == 0 {
        return Err((GetLastError(), "EvtSaveChannelConfig"));
    }
    Ok(())
}

fn decode_xml_entities(raw: &str) -> String {
    raw.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn extract_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let open_attr = format!("<{tag} ");
    let close = format!("</{tag}>");
    let start = if let Some(i) = xml.find(&open) {
        i + open.len()
    } else if let Some(i) = xml.find(&open_attr) {
        let gt = xml[i..].find('>')?;
        i + gt + 1
    } else {
        return None;
    };
    let end_rel = xml[start..].find(&close)?;
    let v = decode_xml_entities(xml[start..start + end_rel].trim());
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

fn extract_attr(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let needle = format!("<{tag} ");
    let i = xml.find(&needle)?;
    let gt = xml[i..].find('>')?;
    let slice = &xml[i..i + gt];
    let ak = format!("{attr}=");
    let mut search_from = 0;
    let ai = loop {
        let pos = slice[search_from..].find(&ak)? + search_from;
        let prev = slice[..pos].chars().next_back();
        if prev.is_some_and(|c| c.is_ascii_whitespace()) {
            break pos;
        }
        search_from = pos + ak.len();
    };
    let rest = &slice[ai + ak.len()..];
    let q = rest.chars().next()?;
    let inner = &rest[1..];
    let end = inner.find(q)?;
    Some(decode_xml_entities(&inner[..end]))
}

pub fn parse_wmi_operational_event_xml(xml: &str) -> Option<WmiActivityEvent> {
    let win_event_id = extract_tag(xml, "EventID")?.parse::<u32>().ok()?;
    let record_id = extract_tag(xml, "EventRecordID")?.parse::<u64>().ok()?;
    let event_time = extract_attr(xml, "TimeCreated", "SystemTime")
        .unwrap_or_else(|| Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    let user_name = extract_tag(xml, "User").or_else(|| extract_tag(xml, "UserName"));
    let namespace = extract_tag(xml, "NamespaceName")
        .or_else(|| extract_tag(xml, "Namespace"));
    let operation = extract_tag(xml, "Operation")
        .or_else(|| extract_tag(xml, "Query"))
        .or_else(|| {
            extract_tag(xml, "ProviderName").map(|p| {
                match extract_tag(xml, "ProviderPath") {
                    Some(path) => format!("provider_start:{p} ({path})"),
                    None => format!("provider_start:{p}"),
                }
            })
        });
    let client_machine = extract_tag(xml, "ClientMachine")
        .or_else(|| extract_tag(xml, "MachineName"));
    // Windows writes this field of event 5861 in capitals.
    let consumer = extract_tag(xml, "CONSUMER")
        .or_else(|| extract_tag(xml, "Consumer"))
        .unwrap_or_default();
    let op_low = operation.as_deref().unwrap_or("").to_ascii_lowercase();
    let cons_low = consumer.to_ascii_lowercase();

    let local_host = std::env::var("COMPUTERNAME")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let remote_client = client_machine.as_deref().is_some_and(|m| {
        let ml = m.trim().to_ascii_lowercase();
        !ml.is_empty()
            && ml != "local"
            && ml != "localhost"
            && ml != "."
            && ml != "127.0.0.1"
            && ml != "::1"
            && (local_host.is_empty() || ml != local_host)
    });
    let suspicious_exec = op_low.contains("win32_process")
        && (op_low.contains("create") || op_low.contains("execmethod"));
    let permanent_consumer = cons_low.contains("commandlineeventconsumer")
        || cons_low.contains("activescripteventconsumer");

    let suspicious_lateral =
        permanent_consumer || suspicious_exec || (remote_client && win_event_id == 5858);

    Some(WmiActivityEvent {
        event_id: Uuid::new_v4().to_string(),
        incident_id: if suspicious_lateral {
            Some(format!("wmi-{win_event_id}-{record_id}"))
        } else {
            None
        },
        record_id,
        win_event_id,
        event_time,
        user_name,
        namespace,
        operation,
        consumer: (!consumer.is_empty()).then_some(consumer),
        client_machine,
        suspicious_lateral,
    })
}

fn load_wmi_cursor(st: &mut WmiState, spooler: Option<&SqliteSpooler>) {
    if st.cursor_loaded {
        return;
    }
    let Some(spool) = spooler else {
        // Do not latch cursor_loaded when invoked without a spooler so later spooled calls resume cleanly.
        return;
    };
    st.cursor_loaded = true;
    if let Ok(Some(cur)) = spool.load_cursor("wmi-activity", "WMI-Activity/Operational") {
        if let Ok(rid) = cur.cursor_value.parse::<u64>() {
            st.last_record_id = rid;
        }
    }
}

fn save_wmi_cursor(record_id: u64, spooler: Option<&SqliteSpooler>) {
    let Some(spool) = spooler else {
        return;
    };
    let rid = record_id.to_string();
    let cur = CursorUpdate {
        source_id: "wmi-activity",
        partition_key: "WMI-Activity/Operational",
        generation: "default",
        cursor_value: &rid,
        last_event_time: None,
    };
    let _ = spool.commit_observation_with_cursor(None, &cur, None);
}

unsafe fn query_wmi_events_for_xpath(
    api: WevtApi,
    chan_w: &[u16],
    xpath: &str,
) -> Result<Vec<WmiActivityEvent>, String> {
    let xpath_w: Vec<u16> = xpath.encode_utf16().collect();
    let h_res = (api.query)(
        ptr::null_mut(),
        chan_w.as_ptr(),
        xpath_w.as_ptr(),
        EVT_QUERY_CHANNEL_PATH | EVT_QUERY_FORWARD_DIRECTION,
    );
    if h_res.is_null() {
        return Err(format!(
            "EvtQuery WMI-Activity failed (Win32 {})",
            GetLastError()
        ));
    }
    let mut events = Vec::new();
    let mut handles = [ptr::null_mut::<c_void>(); 64];
    loop {
        let mut returned = 0u32;
        if (api.next)(h_res, 64, handles.as_mut_ptr(), 300, 0, &mut returned) == 0 || returned == 0
        {
            break;
        }
        for &h_ev in &handles[..returned as usize] {
            if !h_ev.is_null() {
                let mut req = 0u32;
                let mut pcnt = 0u32;
                let _ = (api.render)(
                    ptr::null_mut(),
                    h_ev,
                    EVT_RENDER_EVENT_XML,
                    0,
                    ptr::null_mut(),
                    &mut req,
                    &mut pcnt,
                );
                if req > 0 {
                    let wlen = (req as usize + 1) / 2;
                    let mut wbuf = vec![0u16; wlen];
                    if (api.render)(
                        ptr::null_mut(),
                        h_ev,
                        EVT_RENDER_EVENT_XML,
                        (wlen * 2) as u32,
                        wbuf.as_mut_ptr(),
                        &mut req,
                        &mut pcnt,
                    ) != 0
                    {
                        let xml = String::from_utf16_lossy(&wbuf)
                            .trim_end_matches('\0')
                            .to_string();
                        if let Some(ev) = parse_wmi_operational_event_xml(&xml) {
                            events.push(ev);
                        }
                    }
                }
                let _ = (api.close)(h_ev);
            }
        }
        if events.len() >= 500 {
            break;
        }
    }
    let _ = (api.close)(h_res);
    Ok(events)
}

unsafe fn query_latest_wmi_record_id(api: WevtApi, chan_w: &[u16]) -> Option<u64> {
    let xpath_w: Vec<u16> = "*\0".encode_utf16().collect();
    let h_res = (api.query)(
        ptr::null_mut(),
        chan_w.as_ptr(),
        xpath_w.as_ptr(),
        EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION,
    );
    if h_res.is_null() {
        return None;
    }
    let mut handle = ptr::null_mut::<c_void>();
    let mut returned = 0u32;
    let mut latest = None;
    if (api.next)(h_res, 1, &mut handle, 300, 0, &mut returned) != 0
        && returned == 1
        && !handle.is_null()
    {
        let mut req = 0u32;
        let mut pcnt = 0u32;
        let _ = (api.render)(
            ptr::null_mut(),
            handle,
            EVT_RENDER_EVENT_XML,
            0,
            ptr::null_mut(),
            &mut req,
            &mut pcnt,
        );
        if req > 0 {
            let wlen = (req as usize + 1) / 2;
            let mut wbuf = vec![0u16; wlen];
            if (api.render)(
                ptr::null_mut(),
                handle,
                EVT_RENDER_EVENT_XML,
                (wlen * 2) as u32,
                wbuf.as_mut_ptr(),
                &mut req,
                &mut pcnt,
            ) != 0
            {
                let xml = String::from_utf16_lossy(&wbuf)
                    .trim_end_matches('\0')
                    .to_string();
                latest = extract_tag(&xml, "EventRecordID").and_then(|s| s.parse::<u64>().ok());
            }
        }
        let _ = (api.close)(handle);
    } else {
        const ERROR_NO_MORE_ITEMS: u32 = 259;
        if GetLastError() == ERROR_NO_MORE_ITEMS {
            latest = Some(0);
        }
    }
    let _ = (api.close)(h_res);
    latest
}

fn read_wmi_operational_events_with_spool(
    spooler: Option<&SqliteSpooler>,
) -> Result<(Vec<WmiActivityEvent>, bool, Option<String>), String> {
    let api = wevt_api()?;
    let chan_w: Vec<u16> = "Microsoft-Windows-WMI-Activity/Operational\0"
        .encode_utf16()
        .collect();

    unsafe {
        let h_cfg = (api.open_cfg)(ptr::null_mut(), chan_w.as_ptr(), 0);
        if h_cfg.is_null() {
            return Err(format!(
                "WMI-Activity/Operational inaccessible (Win32 {})",
                GetLastError()
            ));
        }
        let mut prop = EvtVariant {
            u_val: 0,
            count: 0,
            type_id: 0,
        };
        let mut used = 0u32;
        let ok = (api.get_cfg)(
            h_cfg,
            EVT_CHANNEL_CONFIG_ENABLED,
            0,
            std::mem::size_of::<EvtVariant>() as u32,
            &mut prop,
            &mut used,
        );
        let mut enabled = ok != 0 && (prop.u_val & 0xFFFF_FFFF) != 0;
        if !enabled {
            if let (Some(set_cfg), Some(save_cfg)) = (api.set_cfg, api.save_cfg) {
                if !WMI_ENABLE_ATTEMPTED.swap(true, Ordering::SeqCst) {
                    match try_enable_wmi_channel(set_cfg, save_cfg, h_cfg) {
                        Ok(()) => {
                            enabled = true;
                        }
                        Err((win_err, step)) => {
                            if win_err == ERROR_ACCESS_DENIED {
                                eprintln!(
                                    "[wmi-activity] Insufficient privileges to enable Microsoft-Windows-WMI-Activity/Operational (Win32 {win_err} at {step}); continuing in unsupported mode"
                                );
                            } else {
                                eprintln!(
                                    "[wmi-activity] Failed to enable Microsoft-Windows-WMI-Activity/Operational (Win32 {win_err} at {step})"
                                );
                            }
                        }
                    }
                }
            }
        }
        let _ = (api.close)(h_cfg);
        if !enabled {
            return Err("Microsoft-Windows-WMI-Activity/Operational log is disabled".to_string());
        }

        let mut last_rid = {
            let Ok(mut st) = wmi_state().lock() else {
                return Err("wmi state lock poisoned".to_string());
            };
            load_wmi_cursor(&mut st, spooler);
            st.last_record_id
        };

        let mut gap_detected = false;
        let mut gap_reason = None;
        let mut log_reset = false;
        // On a cold start with no saved cursor, anchor near the tail of the log so startup
        // never replays thousands of ancient historical events as current-window bursts.
        if last_rid == 0 {
            if let Some(latest_any) = query_latest_wmi_record_id(api, &chan_w) {
                last_rid = latest_any.saturating_sub(25);
            }
        }

        let xpath = if last_rid > 0 {
            format!(
                "*[System[(EventID=5857 or EventID=5858 or EventID=5859 or EventID=5860 or EventID=5861) and EventRecordID>{last_rid}]]\0"
            )
        } else {
            "*[System[(EventID=5857 or EventID=5858 or EventID=5859 or EventID=5860 or EventID=5861)]]\0"
                .to_string()
        };
        let mut events = query_wmi_events_for_xpath(api, &chan_w, &xpath)?;

        if last_rid > 0 && events.is_empty() {
            if let Some(latest_any) = query_latest_wmi_record_id(api, &chan_w) {
                if latest_any < last_rid {
                    gap_detected = true;
                    gap_reason = Some(format!(
                        "wmi_operational_log_cleared_or_reset:cursor_{last_rid}_latest_{latest_any}"
                    ));
                    log_reset = true;
                    last_rid = 0;
                    if latest_any > 0 {
                        events = query_wmi_events_for_xpath(
                            api,
                            &chan_w,
                            "*[System[(EventID=5857 or EventID=5858 or EventID=5859 or EventID=5860 or EventID=5861)]]\0",
                        )?;
                    }
                }
            }
        }

        let max_rid = events.iter().map(|e| e.record_id).fold(last_rid, u64::max);
        if log_reset || max_rid > last_rid {
            if let Ok(mut st) = wmi_state().lock() {
                st.last_record_id = max_rid;
            }
            save_wmi_cursor(max_rid, spooler);
        }

        Ok((events, gap_detected, gap_reason))
    }
}

pub struct WmiActivityCollector;

impl WmiActivityCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for WmiActivityCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for WmiActivityCollector {
    fn id(&self) -> CollectorId {
        CollectorId::WmiActivity
    }

    fn collect(&self) -> CollectorResult {
        self.collect_with_spool(None, "")
    }

    fn collect_with_spool(
        &self,
        spooler: Option<&SqliteSpooler>,
        _window_id: &str,
    ) -> CollectorResult {
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        match read_wmi_operational_events_with_spool(spooler) {
            Ok((events, gap_detected, gap_reason)) => {
                let lateral = events.iter().any(|e| e.suspicious_lateral);
                let mut feature_quality = BTreeMap::new();
                feature_quality
                    .insert("total_queries_captured".to_string(), "observed".to_string());
                feature_quality.insert(
                    "lateral_movement_suspected".to_string(),
                    "observed".to_string(),
                );
                let mut res = CollectorResult::success(
                    self.name(),
                    now,
                    json!({
                        "channel": "Microsoft-Windows-WMI-Activity/Operational",
                        "coverage_status": "available",
                        "total_queries_captured": events.len(),
                        "events_truncated": events.len() >= 500,
                        "lateral_movement_suspected": lateral,
                        "severity": if lateral { 85 } else { 0 },
                        "gap_detected": gap_detected,
                        "gap_reason": gap_reason,
                        "events": events,
                    }),
                    QualityFlags {
                        exact: !gap_detected,
                        partial: gap_detected,
                        elevated: false,
                        heuristic: false,
                    },
                )
                .with_feature_quality(feature_quality);
                if lateral {
                    res.status = "critical".to_string();
                }
                res
            }
            Err(reason) => {
                let mut feature_quality = BTreeMap::new();
                feature_quality.insert(
                    "total_queries_captured".to_string(),
                    "unavailable".to_string(),
                );
                feature_quality.insert(
                    "lateral_movement_suspected".to_string(),
                    "unavailable".to_string(),
                );

                CollectorResult::unsupported(
                    self.name(),
                    now,
                    json!({
                        "channel": "Microsoft-Windows-WMI-Activity/Operational",
                        "coverage_status": "unavailable",
                        "reason": reason,
                    }),
                    "WMI-Activity Operational log unavailable or disabled",
                    QualityFlags {
                        exact: false,
                        partial: true,
                        elevated: false,
                        heuristic: false,
                    },
                )
                .with_feature_quality(feature_quality)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wmi_activity_collector_reports_unavailable_without_fake_zero() {
        let collector = WmiActivityCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "wmi-activity");
        if res.status == "unsupported" {
            assert!(!res.success);
            assert!(res.metrics.get("total_queries_captured").is_none());
            assert_eq!(res.metrics["coverage_status"], "unavailable");
        } else {
            assert!(res.success);
            assert_eq!(res.metrics["coverage_status"], "available");
        }

        // Second call must remain idempotent and never panic.
        let res2 = collector.collect();
        assert_eq!(res2.name, "wmi-activity");
        if res2.status == "unsupported" {
            assert!(!res2.success);
            assert_eq!(res2.metrics["coverage_status"], "unavailable");
        }
    }

    #[test]
    fn wevt_api_loads_channel_config_mutators() {
        let api = wevt_api().expect("wevtapi.dll should load on Windows");
        assert!(api.set_cfg.is_some());
        assert!(api.save_cfg.is_some());
    }

    #[test]
    fn parses_wmi_5861_permanent_consumer_lateral_event() {
        let xml = r#"
        <Event><System><EventID>5861</EventID><EventRecordID>102</EventRecordID>
        <TimeCreated SystemTime="2026-11-26T10:00:00Z"/></System>
        <UserData><Operation_ESStoConsumerBinding>
          <Namespace>root\subscription</Namespace>
          <CONSUMER>CommandLineEventConsumer="EvilTask"</CONSUMER>
        </Operation_ESStoConsumerBinding></UserData></Event>"#;
        let ev = parse_wmi_operational_event_xml(xml).expect("parses 5861");
        assert!(ev.suspicious_lateral);
        assert_eq!(ev.win_event_id, 5861);
        assert!(ev.incident_id.is_some());
    }

    #[test]
    fn parses_wmi_5858_remote_client_lateral_event() {
        let xml = r#"
        <Event><System><EventID>5858</EventID><EventRecordID>205</EventRecordID>
        <TimeCreated SystemTime="2026-11-26T10:05:00Z"/></System>
        <UserData><Operation_ClientFailure>
          <NamespaceName>root\cimv2</NamespaceName>
          <User>CORP\attacker</User>
          <ClientMachine>REMOTE-WS01</ClientMachine>
          <Operation>Start IWbemServices::ExecMethod - Win32_Process::Create</Operation>
        </Operation_ClientFailure></UserData></Event>"#;
        let ev = parse_wmi_operational_event_xml(xml).expect("parses 5858");
        assert!(ev.suspicious_lateral);
        assert_eq!(ev.win_event_id, 5858);
        assert_eq!(ev.record_id, 205);
        assert_eq!(ev.client_machine.as_deref(), Some("REMOTE-WS01"));
        assert_eq!(ev.incident_id.as_deref(), Some("wmi-5858-205"));
    }
}
