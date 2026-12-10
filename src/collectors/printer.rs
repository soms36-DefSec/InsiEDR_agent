use super::{Collector, CollectorId};
use crate::protocol::payload::{CollectorResult, QualityFlags};
use crate::spool::sqlite_spool::{CursorUpdate, SqliteSpooler};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;

const PRINTER_ENUM_LOCAL: u32 = 0x0000_0002;
const PRINTER_ENUM_CONNECTIONS: u32 = 0x0000_0004;
const PRINTER_ATTRIBUTE_NETWORK: u32 = 0x0000_0010;

const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
const EVT_QUERY_FORWARD_DIRECTION: u32 = 0x100;
const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;
const EVT_RENDER_EVENT_XML: u32 = 1;
const EVT_CHANNEL_CONFIG_ENABLED: u32 = 0;
const EVT_VAR_TYPE_BOOLEAN: u32 = 13;
const ERROR_ACCESS_DENIED: u32 = 5;

type EnumPrintersFn = unsafe extern "system" fn(
    flags: u32,
    name: *const u16,
    level: u32,
    p_printer_enum: *mut u8,
    cb_buf: u32,
    pcb_needed: *mut u32,
    pc_returned: *mut u32,
) -> i32;
type EvtOpenChannelConfigFn = unsafe extern "system" fn(*mut c_void, *const u16, u32) -> *mut c_void;
type EvtGetChannelConfigPropertyFn =
    unsafe extern "system" fn(*mut c_void, u32, u32, u32, *mut EvtVariant, *mut u32) -> i32;
type EvtSetChannelConfigPropertyFn =
    unsafe extern "system" fn(*mut c_void, u32, u32, *const EvtVariant) -> i32;
type EvtSaveChannelConfigFn = unsafe extern "system" fn(*mut c_void, u32) -> i32;
type EvtQueryFn =
    unsafe extern "system" fn(*mut c_void, *const u16, *const u16, u32) -> *mut c_void;
type EvtNextFn = unsafe extern "system" fn(
    result_set: *mut c_void,
    event_array_size: u32,
    event_array: *mut *mut c_void,
    timeout: u32,
    flags: u32,
    returned: *mut u32,
) -> i32;
type EvtRenderFn = unsafe extern "system" fn(
    context: *mut c_void,
    fragment: *mut c_void,
    flags: u32,
    buffer_size: u32,
    buffer: *mut u16,
    buffer_used: *mut u32,
    property_count: *mut u32,
) -> i32;
type EvtCloseFn = unsafe extern "system" fn(*mut c_void) -> i32;

#[derive(Clone, Copy)]
struct PrintWevtApi {
    open_cfg: EvtOpenChannelConfigFn,
    get_cfg: EvtGetChannelConfigPropertyFn,
    set_cfg: Option<EvtSetChannelConfigPropertyFn>,
    save_cfg: Option<EvtSaveChannelConfigFn>,
    query: EvtQueryFn,
    next: EvtNextFn,
    render: EvtRenderFn,
    close: EvtCloseFn,
}

static ENUM_PRINTERS_FN: OnceLock<Result<EnumPrintersFn, String>> = OnceLock::new();
static PRINT_WEVT_API: OnceLock<Result<PrintWevtApi, String>> = OnceLock::new();

fn enum_printers_fn() -> Result<EnumPrintersFn, String> {
    ENUM_PRINTERS_FN
        .get_or_init(|| unsafe {
            let dll_w: Vec<u16> = "winspool.drv\0".encode_utf16().collect();
            let h_mod = LoadLibraryW(dll_w.as_ptr());
            if h_mod == 0 {
                return Err("LoadLibraryW(winspool.drv) failed".to_string());
            }
            let proc = GetProcAddress(h_mod, b"EnumPrintersW\0".as_ptr());
            if proc.is_null() {
                return Err("GetProcAddress(EnumPrintersW) failed".to_string());
            }
            Ok(std::mem::transmute(proc))
        })
        .clone()
}

fn print_wevt_api() -> Result<PrintWevtApi, String> {
    PRINT_WEVT_API
        .get_or_init(|| unsafe {
            let dll_w: Vec<u16> = "wevtapi.dll\0".encode_utf16().collect();
            let h_mod = LoadLibraryW(dll_w.as_ptr());
            if h_mod == 0 {
                return Err("wevtapi.dll unavailable".to_string());
            }
            let p_open_cfg = GetProcAddress(h_mod, b"EvtOpenChannelConfig\0".as_ptr());
            let p_get_cfg = GetProcAddress(h_mod, b"EvtGetChannelConfigProperty\0".as_ptr());
            let p_set_cfg = GetProcAddress(h_mod, b"EvtSetChannelConfigProperty\0".as_ptr());
            let p_save_cfg = GetProcAddress(h_mod, b"EvtSaveChannelConfig\0".as_ptr());
            let p_query = GetProcAddress(h_mod, b"EvtQuery\0".as_ptr());
            let p_next = GetProcAddress(h_mod, b"EvtNext\0".as_ptr());
            let p_render = GetProcAddress(h_mod, b"EvtRender\0".as_ptr());
            let p_close = GetProcAddress(h_mod, b"EvtClose\0".as_ptr());
            if p_open_cfg.is_null()
                || p_get_cfg.is_null()
                || p_query.is_null()
                || p_next.is_null()
                || p_render.is_null()
                || p_close.is_null()
            {
                return Err("wevtapi.dll exports unavailable".to_string());
            }
            Ok(PrintWevtApi {
                open_cfg: std::mem::transmute(p_open_cfg),
                get_cfg: std::mem::transmute(p_get_cfg),
                set_cfg: (!p_set_cfg.is_null()).then(|| std::mem::transmute(p_set_cfg)),
                save_cfg: (!p_save_cfg.is_null()).then(|| std::mem::transmute(p_save_cfg)),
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

#[repr(C)]
#[allow(non_snake_case)]
struct PrinterInfo2W {
    pServerName: *const u16,
    pPrinterName: *const u16,
    pShareName: *const u16,
    pPortName: *const u16,
    pDriverName: *const u16,
    pComment: *const u16,
    pLocation: *const u16,
    pDevMode: *const c_void,
    pSepFile: *const u16,
    pPrintProcessor: *const u16,
    pDatatype: *const u16,
    pParameters: *const u16,
    pSecurityDescriptor: *const c_void,
    Attributes: u32,
    Priority: u32,
    DefaultPriority: u32,
    StartTime: u32,
    UntilTime: u32,
    Status: u32,
    cJobs: u32,
    AveragePPM: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> isize;
    fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
    fn GetLastError() -> u32;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrinterInventoryEntry {
    pub name: String,
    pub port_name: String,
    pub driver_name: String,
    pub kind: String,
    pub attributes: u32,
    pub queued_jobs: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrintJobEvent {
    pub event_id: String,
    pub record_id: u64,
    pub win_event_id: u32,
    pub event_time: String,
    pub outcome: String,
    pub document_name: Option<String>,
    pub user_name: Option<String>,
    pub printer_name: String,
    pub printer_kind: String,
    pub port_name: Option<String>,
    pub pages: Option<u64>,
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Default)]
struct PrintMonitorState {
    last_record_id: u64,
    cursor_loaded: bool,
}

static GLOBAL_PRINT_STATE: OnceLock<Mutex<PrintMonitorState>> = OnceLock::new();
static PRINT_ENABLE_ATTEMPTED: AtomicBool = AtomicBool::new(false);

fn print_state() -> &'static Mutex<PrintMonitorState> {
    GLOBAL_PRINT_STATE.get_or_init(|| Mutex::new(PrintMonitorState::default()))
}

/// Attempts once per process to enable `Microsoft-Windows-PrintService/Operational`.
unsafe fn try_enable_print_operational_channel(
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

pub fn classify_printer_kind(name: &str, port: &str, driver: &str, attributes: u32) -> &'static str {
    let n = name.to_ascii_lowercase();
    let p = port.to_ascii_lowercase();
    let d = driver.to_ascii_lowercase();
    if n.contains("(redirected") || p.starts_with("ts") {
        return "rdp_redirected";
    }
    if n.contains("pdf")
        || n.contains("xps")
        || n.contains("onenote")
        || n.contains("fax")
        || d.contains("microsoft print to pdf")
        || d.contains("microsoft xps")
        || p.starts_with("portprompt:")
        || p.starts_with("nul:")
        || p.starts_with("shrpub:")
    {
        return "virtual_pdf_xps";
    }
    if (attributes & PRINTER_ATTRIBUTE_NETWORK) != 0 || n.starts_with(r"\\") || p.starts_with(r"\\") {
        return "network_shared";
    }
    "physical"
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 && len < 4096 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

pub fn enumerate_installed_printers() -> Result<Vec<PrinterInventoryEntry>, String> {
    let enum_printers = enum_printers_fn()?;
    unsafe {
        let flags = PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS;
        let mut needed: u32 = 0;
        let mut returned: u32 = 0;
        let _ = enum_printers(flags, ptr::null(), 2, ptr::null_mut(), 0, &mut needed, &mut returned);
        if needed == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; needed as usize];
        if enum_printers(
            flags,
            ptr::null(),
            2,
            buf.as_mut_ptr(),
            needed,
            &mut needed,
            &mut returned,
        ) == 0
        {
            return Err(format!("EnumPrintersW failed with Win32 {}", GetLastError()));
        }
        let entries = std::slice::from_raw_parts(buf.as_ptr() as *const PrinterInfo2W, returned as usize);
        let mut out = Vec::with_capacity(returned as usize);
        for info in entries {
            let name = wide_ptr_to_string(info.pPrinterName);
            let port_name = wide_ptr_to_string(info.pPortName);
            let driver_name = wide_ptr_to_string(info.pDriverName);
            let kind = classify_printer_kind(&name, &port_name, &driver_name, info.Attributes).to_string();
            out.push(PrinterInventoryEntry {
                name,
                port_name,
                driver_name,
                kind,
                attributes: info.Attributes,
                queued_jobs: info.cJobs,
            });
        }
        Ok(out)
    }
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let open_attr = format!("<{tag} ");
    let close = format!("</{tag}>");
    let start_pos = if let Some(idx) = xml.find(&open) {
        idx + open.len()
    } else if let Some(idx) = xml.find(&open_attr) {
        let gt = xml[idx..].find('>')?;
        idx + gt + 1
    } else {
        return None;
    };
    let end_rel = xml[start_pos..].find(&close)?;
    let val = xml[start_pos..start_pos + end_rel].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn extract_xml_attr(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let needle = format!("<{tag} ");
    let idx = xml.find(&needle)?;
    let end_gt = xml[idx..].find('>')?;
    let slice = &xml[idx..idx + end_gt];
    let attr_key = format!("{attr}=");
    let a_idx = slice.find(&attr_key)?;
    let after = &slice[a_idx + attr_key.len()..];
    let quote = after.chars().next()?;
    if quote != '\'' && quote != '"' {
        return None;
    }
    let rest = &after[1..];
    let q_end = rest.find(quote)?;
    Some(rest[..q_end].to_string())
}

pub fn parse_print_operational_event_xml(
    xml: &str,
    printer_lookup: &HashMap<String, &PrinterInventoryEntry>,
) -> Option<PrintJobEvent> {
    let win_event_id = extract_xml_tag(xml, "EventID")?.parse::<u32>().ok()?;
    let record_id = extract_xml_tag(xml, "EventRecordID")?.parse::<u64>().ok()?;
    let event_time = extract_xml_attr(xml, "TimeCreated", "SystemTime")
        .unwrap_or_else(|| Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));

    let outcome = match win_event_id {
        307 => "completed",
        800 => "submitted",
        310 => "canceled",
        _ => return None,
    };

    // Windows PrintService Event 307 DocumentPrinted carries Param2=DocName, Param3=UserName,
    // Param4=Machine, Param5=PrinterName, Param6=PortName, Param7=SizeBytes, Param8=Pages.
    // Event 310 (deleted) has the printer in Param4. Event 800 (spooling) carries only a JobId.
    // 306 (printer settings changed) and 801 (printing) are not cancellations.
    let p2 = extract_xml_tag(xml, "Param2");
    let p3 = extract_xml_tag(xml, "Param3");
    let p5 = extract_xml_tag(xml, if win_event_id == 310 { "Param4" } else { "Param5" });
    let p6 = extract_xml_tag(xml, "Param6");
    let p7 = extract_xml_tag(xml, "Param7").and_then(|s| s.parse::<u64>().ok());
    let p8 = extract_xml_tag(xml, "Param8").and_then(|s| s.parse::<u64>().ok());

    let printer_name = p5.unwrap_or_else(|| "unknown".to_string());
    let inv = printer_lookup.get(&printer_name.to_ascii_lowercase());
    let port_name = p6.or_else(|| inv.map(|i| i.port_name.clone()));
    let printer_kind = inv
        .map(|i| i.kind.clone())
        .unwrap_or_else(|| classify_printer_kind(&printer_name, port_name.as_deref().unwrap_or(""), "", 0).to_string());

    Some(PrintJobEvent {
        event_id: Uuid::new_v4().to_string(),
        record_id,
        win_event_id,
        event_time,
        outcome: outcome.to_string(),
        document_name: p2,
        user_name: p3,
        printer_name,
        printer_kind,
        port_name,
        pages: p8,
        size_bytes: p7,
    })
}

fn load_cursor_if_needed(state: &mut PrintMonitorState, spooler: Option<&SqliteSpooler>) {
    if state.cursor_loaded {
        return;
    }
    state.cursor_loaded = true;
    let Some(spool) = spooler else {
        return;
    };
    if let Ok(Some(cur)) = spool.load_cursor("print-monitor", "PrintService/Operational") {
        if let Ok(rid) = cur.cursor_value.parse::<u64>() {
            state.last_record_id = rid;
        }
    }
}

fn save_cursor_best_effort(record_id: u64, spooler: Option<&SqliteSpooler>) {
    let Some(spool) = spooler else {
        return;
    };
    let rid = record_id.to_string();
    let cur = CursorUpdate {
        source_id: "print-monitor",
        partition_key: "PrintService/Operational",
        generation: "default",
        cursor_value: &rid,
        last_event_time: None,
    };
    let _ = spool.commit_observation_with_cursor(None, &cur, None);
}

unsafe fn query_print_events_for_xpath(
    api: PrintWevtApi,
    channel_w: &[u16],
    xpath: &str,
    lookup: &HashMap<String, &PrinterInventoryEntry>,
) -> Result<Vec<PrintJobEvent>, String> {
    let xpath_w: Vec<u16> = xpath.encode_utf16().collect();
    let h_res = (api.query)(
        ptr::null_mut(),
        channel_w.as_ptr(),
        xpath_w.as_ptr(),
        EVT_QUERY_CHANNEL_PATH | EVT_QUERY_FORWARD_DIRECTION,
    );
    if h_res.is_null() {
        return Err(format!(
            "EvtQuery PrintService/Operational failed (Win32 {})",
            GetLastError()
        ));
    }

    let mut out = Vec::new();
    let mut handles = [ptr::null_mut::<c_void>(); 64];
    loop {
        let mut returned = 0u32;
        let ok_next = (api.next)(h_res, 64, handles.as_mut_ptr(), 500, 0, &mut returned);
        if ok_next == 0 || returned == 0 {
            break;
        }
        for &h_ev in &handles[..returned as usize] {
            if !h_ev.is_null() {
                let mut used = 0u32;
                let mut prop_cnt = 0u32;
                let _ = (api.render)(
                    ptr::null_mut(),
                    h_ev,
                    EVT_RENDER_EVENT_XML,
                    0,
                    ptr::null_mut(),
                    &mut used,
                    &mut prop_cnt,
                );
                if used > 0 {
                    let wlen = (used as usize + 1) / 2;
                    let mut wbuf = vec![0u16; wlen];
                    if (api.render)(
                        ptr::null_mut(),
                        h_ev,
                        EVT_RENDER_EVENT_XML,
                        (wlen * 2) as u32,
                        wbuf.as_mut_ptr(),
                        &mut used,
                        &mut prop_cnt,
                    ) != 0
                    {
                        let xml = String::from_utf16_lossy(&wbuf)
                            .trim_end_matches('\0')
                            .to_string();
                        if let Some(ev) = parse_print_operational_event_xml(&xml, lookup) {
                            out.push(ev);
                        }
                    }
                }
                let _ = (api.close)(h_ev);
            }
        }
        if out.len() >= 500 {
            break;
        }
    }
    let _ = (api.close)(h_res);
    Ok(out)
}

unsafe fn query_latest_print_record_id(api: PrintWevtApi, channel_w: &[u16]) -> Option<u64> {
    let xpath_w: Vec<u16> = "*\0".encode_utf16().collect();
    let h_res = (api.query)(
        ptr::null_mut(),
        channel_w.as_ptr(),
        xpath_w.as_ptr(),
        EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION,
    );
    if h_res.is_null() {
        return None;
    }
    let mut handle = ptr::null_mut::<c_void>();
    let mut returned = 0u32;
    let mut latest = None;
    if (api.next)(h_res, 1, &mut handle, 300, 0, &mut returned) != 0 && returned == 1 && !handle.is_null() {
        let mut used = 0u32;
        let mut prop_cnt = 0u32;
        let _ = (api.render)(ptr::null_mut(), handle, EVT_RENDER_EVENT_XML, 0, ptr::null_mut(), &mut used, &mut prop_cnt);
        if used > 0 {
            let wlen = (used as usize + 1) / 2;
            let mut wbuf = vec![0u16; wlen];
            if (api.render)(ptr::null_mut(), handle, EVT_RENDER_EVENT_XML, (wlen * 2) as u32, wbuf.as_mut_ptr(), &mut used, &mut prop_cnt) != 0 {
                let xml = String::from_utf16_lossy(&wbuf).trim_end_matches('\0').to_string();
                latest = extract_xml_tag(&xml, "EventRecordID").and_then(|s| s.parse::<u64>().ok());
            }
        }
        let _ = (api.close)(handle);
    } else {
        latest = Some(0);
    }
    let _ = (api.close)(h_res);
    latest
}

fn read_print_operational_log_with_spool(
    inventory: &[PrinterInventoryEntry],
    spooler: Option<&SqliteSpooler>,
) -> Result<(Vec<PrintJobEvent>, bool, Option<String>), String> {
    let api = print_wevt_api()?;
    let channel_w: Vec<u16> = "Microsoft-Windows-PrintService/Operational\0"
        .encode_utf16()
        .collect();

    unsafe {
        let h_cfg = (api.open_cfg)(ptr::null_mut(), channel_w.as_ptr(), 0);
        if h_cfg.is_null() {
            return Err(format!(
                "PrintService/Operational channel inaccessible (Win32 {})",
                GetLastError()
            ));
        }
        let mut prop = EvtVariant {
            u_val: 0,
            count: 0,
            type_id: 0,
        };
        let mut prop_used = 0u32;
        let ok_prop = (api.get_cfg)(
            h_cfg,
            EVT_CHANNEL_CONFIG_ENABLED,
            0,
            std::mem::size_of::<EvtVariant>() as u32,
            &mut prop,
            &mut prop_used,
        );
        let mut enabled = ok_prop != 0 && (prop.u_val & 0xFFFF_FFFF) != 0;
        if !enabled {
            if let (Some(set_cfg), Some(save_cfg)) = (api.set_cfg, api.save_cfg) {
                if !PRINT_ENABLE_ATTEMPTED.swap(true, Ordering::SeqCst) {
                    match try_enable_print_operational_channel(set_cfg, save_cfg, h_cfg) {
                        Ok(()) => {
                            enabled = true;
                        }
                        Err((win_err, step)) => {
                            if win_err == ERROR_ACCESS_DENIED {
                                eprintln!(
                                    "[print-monitor] Insufficient privileges to enable Microsoft-Windows-PrintService/Operational (Win32 {win_err} at {step}); continuing with unprivileged fallback"
                                );
                            } else {
                                eprintln!(
                                    "[print-monitor] Failed to enable Microsoft-Windows-PrintService/Operational (Win32 {win_err} at {step})"
                                );
                            }
                        }
                    }
                }
            }
        }
        let _ = (api.close)(h_cfg);
        if !enabled {
            return Err("Microsoft-Windows-PrintService/Operational log is disabled".to_string());
        }

        let mut last_record_id = {
            let Ok(mut st) = print_state().lock() else {
                return Err("print state lock poisoned".to_string());
            };
            load_cursor_if_needed(&mut st, spooler);
            st.last_record_id
        };

        let mut lookup = HashMap::new();
        for p in inventory {
            lookup.insert(p.name.to_ascii_lowercase(), p);
        }

        let mut gap_detected = false;
        let mut gap_reason = None;
        let mut log_reset = false;

        let xpath = if last_record_id > 0 {
            format!(
                "*[System[(EventID=307 or EventID=800 or EventID=310) and EventRecordID>{last_record_id}]]\0"
            )
        } else {
            "*[System[(EventID=307 or EventID=800 or EventID=310)]]\0".to_string()
        };
        let mut out = query_print_events_for_xpath(api, &channel_w, &xpath, &lookup)?;

        if last_record_id > 0 && out.is_empty() {
            if let Some(latest_any) = query_latest_print_record_id(api, &channel_w) {
                if latest_any < last_record_id {
                    gap_detected = true;
                    gap_reason = Some(format!(
                        "print_operational_log_cleared_or_reset:cursor_{last_record_id}_latest_{latest_any}"
                    ));
                    log_reset = true;
                    last_record_id = 0;
                    if latest_any > 0 {
                        out = query_print_events_for_xpath(
                            api,
                            &channel_w,
                            "*[System[(EventID=307 or EventID=800 or EventID=310)]]\0",
                            &lookup,
                        )?;
                    }
                }
            }
        }

        let max_seen = out.iter().map(|e| e.record_id).fold(last_record_id, u64::max);
        if log_reset || max_seen > last_record_id {
            if let Ok(mut st) = print_state().lock() {
                st.last_record_id = max_seen;
            }
            save_cursor_best_effort(max_seen, spooler);
        }

        Ok((out, gap_detected, gap_reason))
    }
}

pub struct PrintMonitorCollector;

impl PrintMonitorCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for PrintMonitorCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for PrintMonitorCollector {
    fn id(&self) -> CollectorId {
        CollectorId::PrintMonitor
    }

    fn collect(&self) -> CollectorResult {
        self.collect_with_spool(None, "")
    }

    fn collect_with_spool(&self, spooler: Option<&SqliteSpooler>, _window_id: &str) -> CollectorResult {
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let inventory_res = enumerate_installed_printers();
        let inventory = inventory_res.as_ref().cloned().unwrap_or_default();
        let virtual_cnt = inventory.iter().filter(|p| p.kind == "virtual_pdf_xps").count();
        let rdp_cnt = inventory.iter().filter(|p| p.kind == "rdp_redirected").count();
        let net_cnt = inventory.iter().filter(|p| p.kind == "network_shared").count();
        let phys_cnt = inventory.iter().filter(|p| p.kind == "physical").count();

        match read_print_operational_log_with_spool(&inventory, spooler) {
            Ok((events, gap_detected, gap_reason)) => {
                let submitted = events.iter().filter(|e| e.outcome == "submitted").count() as u64;
                let completed = events.iter().filter(|e| e.outcome == "completed").count() as u64;
                let canceled = events.iter().filter(|e| e.outcome == "canceled").count() as u64;
                let pages_sum: u64 = events.iter().filter_map(|e| e.pages).sum();
                let partial = inventory_res.is_err() || gap_detected;
                CollectorResult::success(
                    self.name(),
                    now,
                    json!({
                        "printers_installed": inventory.len(),
                        "physical_printers_count": phys_cnt,
                        "virtual_printers_count": virtual_cnt,
                        "network_printers_count": net_cnt,
                        "rdp_redirected_printers_count": rdp_cnt,
                        "printer_inventory": inventory,
                        "print_operational_log_enabled": true,
                        "print_jobs_status": "available",
                        "print_jobs_submitted": submitted,
                        "print_jobs_completed": completed,
                        "print_jobs_canceled": canceled,
                        "print_pages_total": pages_sum,
                        "print_log_gap_detected": gap_detected,
                        "print_log_gap_reason": gap_reason,
                        "events": events,
                    }),
                    QualityFlags {
                        exact: !partial,
                        partial,
                        elevated: true,
                        heuristic: false,
                    },
                )
            }
            Err(reason) => {
                // Operational log disabled/unavailable: never fabricate zero print job counts!
                CollectorResult::success(
                    self.name(),
                    now,
                    json!({
                        "printers_installed": inventory.len(),
                        "physical_printers_count": phys_cnt,
                        "virtual_printers_count": virtual_cnt,
                        "network_printers_count": net_cnt,
                        "rdp_redirected_printers_count": rdp_cnt,
                        "printer_inventory": inventory,
                        "print_operational_log_enabled": false,
                        "print_jobs_status": "unavailable",
                        "print_jobs_submitted": null,
                        "print_jobs_completed": null,
                        "print_jobs_canceled": null,
                        "availability_reason": reason,
                        "events": [],
                    }),
                    QualityFlags {
                        exact: false,
                        partial: true,
                        elevated: false,
                        heuristic: false,
                    },
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_print_service_307_xml_and_classifies_printers() {
        let mut lookup_storage = vec![
            PrinterInventoryEntry {
                name: "Microsoft Print to PDF".into(),
                port_name: "PORTPROMPT:".into(),
                driver_name: "Microsoft Print To PDF".into(),
                kind: classify_printer_kind("Microsoft Print to PDF", "PORTPROMPT:", "Microsoft Print To PDF", 0).into(),
                attributes: 0,
                queued_jobs: 0,
            },
            PrinterInventoryEntry {
                name: "HP LaserJet (redirected 2)".into(),
                port_name: "TS002".into(),
                driver_name: "Remote Desktop Easy Print".into(),
                kind: classify_printer_kind("HP LaserJet (redirected 2)", "TS002", "Remote Desktop Easy Print", 0).into(),
                attributes: 0,
                queued_jobs: 0,
            },
        ];
        let mut map = HashMap::new();
        for p in &lookup_storage {
            map.insert(p.name.to_ascii_lowercase(), p);
        }
        assert_eq!(lookup_storage[0].kind, "virtual_pdf_xps");
        assert_eq!(lookup_storage[1].kind, "rdp_redirected");

        let xml_307 = r#"
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <EventID>307</EventID>
            <TimeCreated SystemTime="2026-11-26T10:15:30.123Z"/>
            <EventRecordID>4412</EventRecordID>
          </System>
          <UserData>
            <DocumentPrinted xmlns="http://manifests.microsoft.com/win/2005/08/windows/printing/spooler/core/events">
              <Param2>Q4_Confidential_Budget.pdf</Param2>
              <Param3>alice</Param3>
              <Param5>Microsoft Print to PDF</Param5>
              <Param6>PORTPROMPT:</Param6>
              <Param7>524288</Param7>
              <Param8>7</Param8>
            </DocumentPrinted>
          </UserData>
        </Event>"#;

        let parsed = parse_print_operational_event_xml(xml_307, &map).expect("Event 307 parses");
        assert_eq!(parsed.record_id, 4412);
        assert_eq!(parsed.outcome, "completed");
        assert_eq!(parsed.document_name.as_deref(), Some("Q4_Confidential_Budget.pdf"));
        assert_eq!(parsed.user_name.as_deref(), Some("alice"));
        assert_eq!(parsed.printer_kind, "virtual_pdf_xps");
        assert_eq!(parsed.pages, Some(7));
        assert_eq!(parsed.size_bytes, Some(524288));

        let xml_310 = r#"<Event><System><EventID>310</EventID><EventRecordID>4413</EventRecordID></System><UserData><DocumentDeleted><Param2>Plan.docx</Param2><Param3>alice</Param3><Param4>HP LaserJet (redirected 2)</Param4></DocumentDeleted></UserData></Event>"#;
        let canceled = parse_print_operational_event_xml(xml_310, &map).expect("Event 310 parses");
        assert_eq!(canceled.outcome, "canceled");
        assert_eq!(canceled.printer_kind, "rdp_redirected");
        for not_a_cancel in ["801", "306"] {
            assert!(parse_print_operational_event_xml(&xml_310.replace(">310<", &format!(">{not_a_cancel}<")), &map).is_none());
        }
        let _ = lookup_storage.pop();
    }

    #[test]
    fn print_collector_reports_honest_availability_or_events() {
        let collector = PrintMonitorCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "print-monitor");
        assert!(res.success);
        assert!(res.metrics.get("printers_installed").is_some());
        if res.metrics.get("print_operational_log_enabled").and_then(|v| v.as_bool()) == Some(false) {
            assert_eq!(
                res.metrics.get("print_jobs_status").and_then(|v| v.as_str()),
                Some("unavailable")
            );
            assert!(res.metrics.get("print_jobs_submitted").is_some_and(|v| v.is_null()));
            assert!(res.metrics.get("print_jobs_completed").is_some_and(|v| v.is_null()));
            assert!(res.metrics.get("print_jobs_canceled").is_some_and(|v| v.is_null()));
        } else {
            assert_eq!(
                res.metrics.get("print_operational_log_enabled").and_then(|v| v.as_bool()),
                Some(true)
            );
            assert_eq!(
                res.metrics.get("print_jobs_status").and_then(|v| v.as_str()),
                Some("available")
            );
            assert!(res.metrics.get("print_jobs_submitted").and_then(|v| v.as_u64()).is_some());
        }

        // Second call must remain idempotent and never panic.
        let res2 = collector.collect();
        assert_eq!(res2.name, "print-monitor");
        assert!(res2.success);
    }

    #[test]
    fn print_wevt_api_loads_channel_config_mutators() {
        let api = print_wevt_api().expect("wevtapi.dll should load on Windows");
        assert!(api.set_cfg.is_some());
        assert!(api.save_cfg.is_some());
    }
}
