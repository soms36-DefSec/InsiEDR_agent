use super::{Collector, CollectorId};
use crate::protocol::payload::{CollectorResult, QualityFlags};
use crate::spool::sqlite_spool::{CursorUpdate, ObservationInput, SqliteSpooler};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

const PRINTER_ENUM_LOCAL: u32 = 0x0000_0002;
const PRINTER_ENUM_CONNECTIONS: u32 = 0x0000_0004;
const PRINTER_ATTRIBUTE_NETWORK: u32 = 0x0000_0010;

const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
const EVT_QUERY_FORWARD_DIRECTION: u32 = 0x100;
const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;
const EVT_RENDER_EVENT_XML: u32 = 1;
const EVT_CHANNEL_CONFIG_ENABLED: u32 = 0;
const EVT_VAR_TYPE_BOOLEAN: u32 = 13;

const ERROR_SUCCESS: u32 = 0;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const ERROR_TIMEOUT: u32 = 1460;

const MAX_EVENTS_PER_CYCLE: usize = 500;
const MAX_WIDE_STRING_CHARS: usize = 4096;
const SOURCE_ID: &str = "print-monitor";
const PARTITION_KEY: &str = "PrintService/Operational";
const DEFAULT_GENERATION: &str = "gen-0";

type EnumPrintersFn = unsafe extern "system" fn(
    flags: u32,
    name: *const u16,
    level: u32,
    p_printer_enum: *mut u8,
    cb_buf: u32,
    pcb_needed: *mut u32,
    pc_returned: *mut u32,
) -> i32;
type EvtOpenChannelConfigFn =
    unsafe extern "system" fn(*mut c_void, *const u16, u32) -> *mut c_void;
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

/// RAII wrapper for Windows Event Log handles so handles are always closed on drop.
struct EvtHandle {
    raw: *mut c_void,
    close: EvtCloseFn,
}

impl EvtHandle {
    fn new(raw: *mut c_void, close: EvtCloseFn) -> Option<Self> {
        if raw.is_null() {
            None
        } else {
            Some(Self { raw, close })
        }
    }

    fn as_raw(&self) -> *mut c_void {
        self.raw
    }
}

impl Drop for EvtHandle {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                let _ = (self.close)(self.raw);
            }
            self.raw = ptr::null_mut();
        }
    }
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrinterInventoryEntry {
    pub name: String,
    pub port_name: String,
    pub driver_name: String,
    pub kind: String,
    pub attributes: u32,
    pub queued_jobs: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrintJobEvent {
    pub event_id: String,
    pub record_id: u64,
    pub win_event_id: u32,
    /// Original event timestamp preserved as RFC3339 (full precision), or `None` when missing/malformed.
    pub event_time: Option<String>,
    pub outcome: String,
    pub job_id: Option<String>,
    pub document_name: Option<String>,
    pub user_name: Option<String>,
    pub printer_name: String,
    pub printer_kind: String,
    pub port_name: Option<String>,
    pub pages: Option<u64>,
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorSnapshot {
    pub last_record_id: u64,
    pub generation: String,
}

impl Default for CursorSnapshot {
    fn default() -> Self {
        Self {
            last_record_id: 0,
            generation: DEFAULT_GENERATION.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrintSourceError {
    Disabled(String),
    AccessDenied(String),
    Timeout(String),
    ApiFailure(String),
}

impl PrintSourceError {
    pub fn as_reason(&self) -> &str {
        match self {
            Self::Disabled(s)
            | Self::AccessDenied(s)
            | Self::Timeout(s)
            | Self::ApiFailure(s) => s.as_str(),
        }
    }

    pub fn health_code(&self) -> &'static str {
        match self {
            Self::Disabled(_) => "channel_disabled",
            Self::AccessDenied(_) => "access_denied",
            Self::Timeout(_) => "query_timeout",
            Self::ApiFailure(_) => "api_failure",
        }
    }
}

#[derive(Debug, Default)]
pub struct PrintQueryBatch {
    pub events: Vec<PrintJobEvent>,
    pub render_errors: u64,
    pub parse_errors: u64,
    /// Lowest record ID that failed rendering or parsing in this batch, if identifiable.
    pub first_failed_record_id: Option<u64>,
    /// True when at least one render/parse failure could not be associated with a record ID.
    pub has_unidentified_failure: bool,
    pub truncated: bool,
}

/// Platform-independent abstraction for Windows PrintService event queries.
pub trait PrintEventSource {
    fn ensure_channel_ready(&self) -> Result<(), PrintSourceError>;
    fn query_events(
        &self,
        after_record_id: u64,
        generation: &str,
        inventory_lookup: &HashMap<String, &PrinterInventoryEntry>,
    ) -> Result<PrintQueryBatch, PrintSourceError>;
    fn query_latest_record_id(&self) -> Result<Option<u64>, PrintSourceError>;
}

/// Platform-independent abstraction for printer inventory enumeration.
pub trait PrinterInventorySource {
    fn enumerate(&self) -> Result<Vec<PrinterInventoryEntry>, String>;
}

/// Platform-independent abstraction for durable atomic cursor + event persistence.
pub trait PrintCursorStore {
    fn is_durable(&self) -> bool {
        true
    }
    fn load_cursor(&self) -> Result<Option<CursorSnapshot>, String>;
    fn commit_batch(
        &self,
        events: &[PrintJobEvent],
        next_cursor: &CursorSnapshot,
        window_id: &str,
        observed_at: &str,
        coverage_status: &str,
    ) -> Result<(), String>;
}

#[derive(Debug, Default)]
struct PrintMonitorState {
    last_record_id: u64,
    generation: String,
    cursor_loaded: bool,
}

static GLOBAL_PRINT_STATE: OnceLock<Mutex<PrintMonitorState>> = OnceLock::new();
static COLLECTION_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static PRINT_ENABLE_ATTEMPTED: AtomicBool = AtomicBool::new(false);

fn print_state() -> &'static Mutex<PrintMonitorState> {
    GLOBAL_PRINT_STATE.get_or_init(|| {
        Mutex::new(PrintMonitorState {
            last_record_id: 0,
            generation: DEFAULT_GENERATION.to_string(),
            cursor_loaded: false,
        })
    })
}

fn collection_lock() -> &'static Mutex<()> {
    COLLECTION_LOCK.get_or_init(|| Mutex::new(()))
}

/// Computes a deterministic, replay-stable event ID scoped to channel generation.
pub fn compute_deterministic_event_id(
    generation: &str,
    record_id: u64,
    win_event_id: u32,
    event_time: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SOURCE_ID.as_bytes());
    hasher.update(b"|");
    hasher.update(PARTITION_KEY.as_bytes());
    hasher.update(b"|");
    hasher.update(generation.as_bytes());
    hasher.update(b"|");
    hasher.update(record_id.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(win_event_id.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(event_time.unwrap_or("").as_bytes());
    let digest = hasher.finalize();
    format!(
        "print-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3],
        digest[4], digest[5], digest[6], digest[7],
        digest[8], digest[9], digest[10], digest[11],
        digest[12], digest[13], digest[14], digest[15]
    )
}

fn next_generation(current: &str) -> String {
    if let Some(num) = current.strip_prefix("gen-").and_then(|s| s.parse::<u64>().ok()) {
        format!("gen-{}", num.saturating_add(1))
    } else {
        "gen-1".to_string()
    }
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

pub fn classify_printer_kind(
    name: &str,
    port: &str,
    driver: &str,
    attributes: u32,
) -> &'static str {
    let n = name.trim().to_ascii_lowercase();
    let p = port.trim().to_ascii_lowercase();
    let d = driver.trim().to_ascii_lowercase();
    if n.is_empty() || n == "unknown" {
        if p.is_empty() && d.is_empty() && attributes == 0 {
            return "unknown";
        }
    }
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
    if (attributes & PRINTER_ATTRIBUTE_NETWORK) != 0 || n.starts_with(r"\\") || p.starts_with(r"\\")
    {
        return "network_shared";
    }
    if n.is_empty() || n == "unknown" {
        return "unknown";
    }
    "physical"
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < MAX_WIDE_STRING_CHARS && *ptr.add(len) != 0 {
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
        let ok_probe = enum_printers(
            flags,
            ptr::null(),
            2,
            ptr::null_mut(),
            0,
            &mut needed,
            &mut returned,
        );
        if ok_probe == 0 {
            let err = GetLastError();
            if err != ERROR_INSUFFICIENT_BUFFER && err != ERROR_SUCCESS {
                return Err(format!("EnumPrintersW probe failed with Win32 {err}"));
            }
        }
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
            return Err(format!(
                "EnumPrintersW failed with Win32 {}",
                GetLastError()
            ));
        }
        let entry_size = std::mem::size_of::<PrinterInfo2W>();
        let max_entries = buf.len() / entry_size;
        let count = (returned as usize).min(max_entries);
        if (returned as usize) > max_entries {
            return Err(format!(
                "EnumPrintersW returned {returned} entries exceeding buffer capacity {max_entries}"
            ));
        }
        let entries = std::slice::from_raw_parts(buf.as_ptr() as *const PrinterInfo2W, count);
        let mut out = Vec::with_capacity(count);
        for info in entries {
            let name = wide_ptr_to_string(info.pPrinterName);
            let port_name = wide_ptr_to_string(info.pPortName);
            let driver_name = wide_ptr_to_string(info.pDriverName);
            let kind =
                classify_printer_kind(&name, &port_name, &driver_name, info.Attributes).to_string();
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

/// Decodes standard XML character entities and numeric character references.
fn decode_xml_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.char_indices();
    while let Some((i, ch)) = chars.next() {
        if ch != '&' {
            out.push(ch);
            continue;
        }
        if let Some(semi_rel) = input[i..].find(';') {
            let entity = &input[i + 1..i + semi_rel];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => entity[1..]
                    .parse::<u32>()
                    .ok()
                    .and_then(char::from_u32),
                _ => None,
            };
            if let Some(c) = decoded {
                out.push(c);
                // Advance iterator past the ';'
                let end = i + semi_rel;
                while let Some((pos, _)) = chars.next() {
                    if pos >= end {
                        break;
                    }
                }
                continue;
            }
        }
        out.push('&');
    }
    out
}

fn is_valid_xml_envelope(xml: &str) -> bool {
    let trimmed = xml.trim();
    trimmed.starts_with('<') && trimmed.ends_with('>') && trimmed.contains("Event")
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let open_attr = format!("<{tag} ");
    let close = format!("</{tag}>");
    let start_pos = if let Some(idx) = xml.find(&open) {
        idx + open.len()
    } else if let Some(idx) = xml.find(&open_attr) {
        let gt = xml[idx..].find('>')?;
        if xml[idx..idx + gt].trim_end().ends_with('/') {
            return None; // self-closing empty element
        }
        idx + gt + 1
    } else {
        return None;
    };
    let end_rel = xml[start_pos..].find(&close)?;
    let raw = xml[start_pos..start_pos + end_rel].trim();
    if raw.is_empty() {
        return None;
    }
    let decoded = decode_xml_entities(raw);
    let trimmed = decoded.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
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
    let decoded = decode_xml_entities(&rest[..q_end]);
    let trimmed = decoded.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn parse_valid_rfc3339_timestamp(raw: Option<String>) -> Option<String> {
    let s = raw?;
    DateTime::parse_from_rfc3339(&s)
        .ok()
        .map(|dt| dt.with_timezone(&Utc).to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
}

pub fn parse_print_operational_event_xml_with_generation(
    xml: &str,
    generation: &str,
    printer_lookup: &HashMap<String, &PrinterInventoryEntry>,
) -> Option<PrintJobEvent> {
    if !is_valid_xml_envelope(xml) {
        return None;
    }
    let win_event_id = extract_xml_tag(xml, "EventID")?.parse::<u32>().ok()?;
    let record_id = extract_xml_tag(xml, "EventRecordID")?.parse::<u64>().ok()?;
    let event_time = parse_valid_rfc3339_timestamp(extract_xml_attr(xml, "TimeCreated", "SystemTime"));

    let outcome = match win_event_id {
        307 => "completed",
        800 => "submitted",
        310 => "canceled",
        _ => return None,
    };

    // Windows PrintService Event 307 DocumentPrinted carries Param1=JobId, Param2=DocName, Param3=UserName,
    // Param4=Machine, Param5=PrinterName, Param6=PortName, Param7=SizeBytes, Param8=Pages.
    // Event 310 (deleted) has the printer in Param4. Event 800 (spooling) carries JobId in Param1.
    let p1 = extract_xml_tag(xml, "Param1");
    let p2 = extract_xml_tag(xml, "Param2");
    let p3 = extract_xml_tag(xml, "Param3");
    let p5 = extract_xml_tag(
        xml,
        if win_event_id == 310 {
            "Param4"
        } else {
            "Param5"
        },
    );
    let p6 = extract_xml_tag(xml, "Param6");
    let p7 = extract_xml_tag(xml, "Param7").and_then(|s| s.parse::<u64>().ok());
    let p8 = extract_xml_tag(xml, "Param8").and_then(|s| s.parse::<u64>().ok());

    let printer_name = p5.unwrap_or_else(|| "unknown".to_string());
    let inv = printer_lookup.get(&printer_name.to_ascii_lowercase());
    let port_name = p6.or_else(|| inv.map(|i| i.port_name.clone()));
    let printer_kind = inv.map(|i| i.kind.clone()).unwrap_or_else(|| {
        classify_printer_kind(&printer_name, port_name.as_deref().unwrap_or(""), "", 0).to_string()
    });

    let event_id =
        compute_deterministic_event_id(generation, record_id, win_event_id, event_time.as_deref());

    Some(PrintJobEvent {
        event_id,
        record_id,
        win_event_id,
        event_time,
        outcome: outcome.to_string(),
        job_id: p1,
        document_name: p2,
        user_name: p3,
        printer_name,
        printer_kind,
        port_name,
        pages: p8,
        size_bytes: p7,
    })
}

pub fn parse_print_operational_event_xml(
    xml: &str,
    printer_lookup: &HashMap<String, &PrinterInventoryEntry>,
) -> Option<PrintJobEvent> {
    parse_print_operational_event_xml_with_generation(xml, DEFAULT_GENERATION, printer_lookup)
}

struct WindowsPrinterInventory;

impl PrinterInventorySource for WindowsPrinterInventory {
    fn enumerate(&self) -> Result<Vec<PrinterInventoryEntry>, String> {
        enumerate_installed_printers()
    }
}

struct WindowsPrintEventSource;

impl PrintEventSource for WindowsPrintEventSource {
    fn ensure_channel_ready(&self) -> Result<(), PrintSourceError> {
        let api = print_wevt_api().map_err(PrintSourceError::ApiFailure)?;
        let channel_w: Vec<u16> = "Microsoft-Windows-PrintService/Operational\0"
            .encode_utf16()
            .collect();
        unsafe {
            let h_cfg_raw = (api.open_cfg)(ptr::null_mut(), channel_w.as_ptr(), 0);
            let Some(h_cfg) = EvtHandle::new(h_cfg_raw, api.close) else {
                let err = GetLastError();
                return if err == ERROR_ACCESS_DENIED {
                    Err(PrintSourceError::AccessDenied(format!(
                        "PrintService/Operational access denied (Win32 {err})"
                    )))
                } else {
                    Err(PrintSourceError::ApiFailure(format!(
                        "PrintService/Operational channel inaccessible (Win32 {err})"
                    )))
                };
            };
            let mut prop = EvtVariant {
                u_val: 0,
                count: 0,
                type_id: 0,
            };
            let mut prop_used = 0u32;
            let ok_prop = (api.get_cfg)(
                h_cfg.as_raw(),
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
                        match try_enable_print_operational_channel(set_cfg, save_cfg, h_cfg.as_raw())
                        {
                            Ok(()) => enabled = true,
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
            if !enabled {
                return Err(PrintSourceError::Disabled(
                    "Microsoft-Windows-PrintService/Operational log is disabled".to_string(),
                ));
            }
        }
        Ok(())
    }

    fn query_events(
        &self,
        after_record_id: u64,
        generation: &str,
        lookup: &HashMap<String, &PrinterInventoryEntry>,
    ) -> Result<PrintQueryBatch, PrintSourceError> {
        let api = print_wevt_api().map_err(PrintSourceError::ApiFailure)?;
        let channel_w: Vec<u16> = "Microsoft-Windows-PrintService/Operational\0"
            .encode_utf16()
            .collect();
        let xpath = if after_record_id > 0 {
            format!(
                "*[System[(EventID=307 or EventID=800 or EventID=310) and EventRecordID>{after_record_id}]]\0"
            )
        } else {
            "*[System[(EventID=307 or EventID=800 or EventID=310)]]\0".to_string()
        };
        let xpath_w: Vec<u16> = xpath.encode_utf16().collect();

        unsafe {
            let h_res_raw = (api.query)(
                ptr::null_mut(),
                channel_w.as_ptr(),
                xpath_w.as_ptr(),
                EVT_QUERY_CHANNEL_PATH | EVT_QUERY_FORWARD_DIRECTION,
            );
            let Some(h_res) = EvtHandle::new(h_res_raw, api.close) else {
                let err = GetLastError();
                return if err == ERROR_ACCESS_DENIED {
                    Err(PrintSourceError::AccessDenied(format!(
                        "EvtQuery PrintService/Operational access denied (Win32 {err})"
                    )))
                } else {
                    Err(PrintSourceError::ApiFailure(format!(
                        "EvtQuery PrintService/Operational failed (Win32 {err})"
                    )))
                };
            };

            let mut batch = PrintQueryBatch::default();
            let mut handles = [ptr::null_mut::<c_void>(); 64];
            loop {
                let mut returned = 0u32;
                let ok_next = (api.next)(h_res.as_raw(), 64, handles.as_mut_ptr(), 500, 0, &mut returned);
                if ok_next == 0 {
                    let err = GetLastError();
                    match err {
                        ERROR_NO_MORE_ITEMS => break,
                        ERROR_TIMEOUT => {
                            return Err(PrintSourceError::Timeout(
                                "EvtNext timed out reading PrintService/Operational".to_string(),
                            ));
                        }
                        ERROR_ACCESS_DENIED => {
                            return Err(PrintSourceError::AccessDenied(format!(
                                "EvtNext access denied (Win32 {err})"
                            )));
                        }
                        _ => {
                            return Err(PrintSourceError::ApiFailure(format!(
                                "EvtNext failed (Win32 {err})"
                            )));
                        }
                    }
                }
                if returned == 0 {
                    break;
                }
                for (idx, &h_ev_raw) in handles[..returned as usize].iter().enumerate() {
                    if batch.events.len() >= MAX_EVENTS_PER_CYCLE {
                        batch.truncated = true;
                        for &rem in &handles[idx..returned as usize] {
                            let _ = EvtHandle::new(rem, api.close);
                        }
                        break;
                    }
                    let Some(h_ev) = EvtHandle::new(h_ev_raw, api.close) else {
                        continue;
                    };
                    let mut used = 0u32;
                    let mut prop_cnt = 0u32;
                    let _ = (api.render)(
                        ptr::null_mut(),
                        h_ev.as_raw(),
                        EVT_RENDER_EVENT_XML,
                        0,
                        ptr::null_mut(),
                        &mut used,
                        &mut prop_cnt,
                    );
                    if used == 0 {
                        batch.render_errors += 1;
                        batch.has_unidentified_failure = true;
                        continue;
                    }
                    let wlen = (used as usize + 1) / 2;
                    let mut wbuf = vec![0u16; wlen];
                    if (api.render)(
                        ptr::null_mut(),
                        h_ev.as_raw(),
                        EVT_RENDER_EVENT_XML,
                        (wlen * 2) as u32,
                        wbuf.as_mut_ptr(),
                        &mut used,
                        &mut prop_cnt,
                    ) == 0
                    {
                        batch.render_errors += 1;
                        batch.has_unidentified_failure = true;
                        continue;
                    }
                    let xml = String::from_utf16_lossy(&wbuf)
                        .trim_end_matches('\0')
                        .to_string();
                    if let Some(ev) =
                        parse_print_operational_event_xml_with_generation(&xml, generation, lookup)
                    {
                        batch.events.push(ev);
                    } else {
                        batch.parse_errors += 1;
                        if let Some(rid) = extract_xml_tag(&xml, "EventRecordID")
                            .and_then(|s| s.parse::<u64>().ok())
                        {
                            batch.first_failed_record_id = Some(
                                batch
                                    .first_failed_record_id
                                    .map_or(rid, |prev| prev.min(rid)),
                            );
                        } else {
                            batch.has_unidentified_failure = true;
                        }
                    }
                }
                if batch.truncated {
                    break;
                }
            }
            Ok(batch)
        }
    }

    fn query_latest_record_id(&self) -> Result<Option<u64>, PrintSourceError> {
        let api = print_wevt_api().map_err(PrintSourceError::ApiFailure)?;
        let channel_w: Vec<u16> = "Microsoft-Windows-PrintService/Operational\0"
            .encode_utf16()
            .collect();
        let xpath_w: Vec<u16> = "*\0".encode_utf16().collect();
        unsafe {
            let h_res_raw = (api.query)(
                ptr::null_mut(),
                channel_w.as_ptr(),
                xpath_w.as_ptr(),
                EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION,
            );
            let Some(h_res) = EvtHandle::new(h_res_raw, api.close) else {
                let err = GetLastError();
                return Err(PrintSourceError::ApiFailure(format!(
                    "EvtQuery latest record failed (Win32 {err})"
                )));
            };
            let mut handle_raw = ptr::null_mut::<c_void>();
            let mut returned = 0u32;
            let ok_next = (api.next)(h_res.as_raw(), 1, &mut handle_raw, 300, 0, &mut returned);
            if ok_next == 0 {
                let err = GetLastError();
                return match err {
                    ERROR_NO_MORE_ITEMS => Ok(Some(0)),
                    ERROR_TIMEOUT => Err(PrintSourceError::Timeout(
                        "EvtNext latest record timed out".to_string(),
                    )),
                    _ => Err(PrintSourceError::ApiFailure(format!(
                        "EvtNext latest record failed (Win32 {err})"
                    ))),
                };
            }
            if returned == 0 {
                return Ok(Some(0));
            }
            let Some(handle) = EvtHandle::new(handle_raw, api.close) else {
                return Ok(None);
            };
            let mut used = 0u32;
            let mut prop_cnt = 0u32;
            let _ = (api.render)(
                ptr::null_mut(),
                handle.as_raw(),
                EVT_RENDER_EVENT_XML,
                0,
                ptr::null_mut(),
                &mut used,
                &mut prop_cnt,
            );
            if used == 0 {
                return Ok(None);
            }
            let wlen = (used as usize + 1) / 2;
            let mut wbuf = vec![0u16; wlen];
            if (api.render)(
                ptr::null_mut(),
                handle.as_raw(),
                EVT_RENDER_EVENT_XML,
                (wlen * 2) as u32,
                wbuf.as_mut_ptr(),
                &mut used,
                &mut prop_cnt,
            ) == 0
            {
                return Err(PrintSourceError::ApiFailure(format!(
                    "EvtRender latest record failed (Win32 {})",
                    GetLastError()
                )));
            }
            let xml = String::from_utf16_lossy(&wbuf)
                .trim_end_matches('\0')
                .to_string();
            Ok(extract_xml_tag(&xml, "EventRecordID").and_then(|s| s.parse::<u64>().ok()))
        }
    }
}

struct SpoolCursorStore<'a> {
    spooler: Option<&'a SqliteSpooler>,
}

impl<'a> PrintCursorStore for SpoolCursorStore<'a> {
    fn is_durable(&self) -> bool {
        self.spooler.is_some()
    }

    fn load_cursor(&self) -> Result<Option<CursorSnapshot>, String> {
        let Some(spool) = self.spooler else {
            return Ok(None);
        };
        match spool.load_cursor(SOURCE_ID, PARTITION_KEY) {
            Ok(Some(cur)) => {
                let rid = cur
                    .cursor_value
                    .parse::<u64>()
                    .map_err(|e| format!("invalid persisted cursor '{}': {e}", cur.cursor_value))?;
                let generation = if cur.generation.is_empty() {
                    DEFAULT_GENERATION.to_string()
                } else {
                    cur.generation
                };
                Ok(Some(CursorSnapshot {
                    last_record_id: rid,
                    generation,
                }))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(format!("load_cursor failed: {e}")),
        }
    }

    fn commit_batch(
        &self,
        events: &[PrintJobEvent],
        next_cursor: &CursorSnapshot,
        window_id: &str,
        observed_at: &str,
        coverage_status: &str,
    ) -> Result<(), String> {
        let Some(spool) = self.spooler else {
            return Err("no durable spooler configured".to_string());
        };
        let rid = next_cursor.last_record_id.to_string();
        let last_event_time = events.last().and_then(|e| e.event_time.as_deref());
        let cur = CursorUpdate {
            source_id: SOURCE_ID,
            partition_key: PARTITION_KEY,
            generation: &next_cursor.generation,
            cursor_value: &rid,
            last_event_time,
        };
        if events.is_empty() {
            spool
                .commit_observation_with_cursor(None, &cur, None)
                .map(|_| ())
                .map_err(|e| format!("commit cursor failed: {e}"))
        } else {
            let payload_bytes = serde_json::to_vec(events)
                .map_err(|e| format!("serialize print batch failed: {e}"))?;
            let batch_record_id = format!(
                "{}:{}:{}",
                next_cursor.generation,
                events.first().map(|e| e.record_id).unwrap_or(0),
                next_cursor.last_record_id
            );
            let obs = ObservationInput {
                source_id: SOURCE_ID,
                partition_key: PARTITION_KEY,
                source_record_id: &batch_record_id,
                occurred_at: last_event_time.unwrap_or(observed_at),
                observed_at,
                window_id,
                coverage_status,
                payload_bytes: &payload_bytes,
            };
            spool
                .commit_observation_with_cursor(Some(&obs), &cur, None)
                .map(|_| ())
                .map_err(|e| format!("commit observation+cursor failed: {e}"))
        }
    }
}

fn deduplicate_events(events: Vec<PrintJobEvent>) -> Vec<PrintJobEvent> {
    let mut seen = HashSet::with_capacity(events.len());
    let mut out = Vec::with_capacity(events.len());
    for ev in events {
        if seen.insert(ev.event_id.clone()) {
            out.push(ev);
        }
    }
    out
}

/// Core platform-independent collection pipeline used by both runtime and unit tests.
fn collect_core(
    collector_name: &str,
    inventory_source: &dyn PrinterInventorySource,
    event_source: &dyn PrintEventSource,
    cursor_store: &dyn PrintCursorStore,
    state_mutex: &Mutex<PrintMonitorState>,
    window_id: &str,
    now: String,
) -> CollectorResult {
    let inventory_res = inventory_source.enumerate();
    let inventory_available = inventory_res.is_ok();
    let inventory_err = inventory_res.as_ref().err().cloned();
    let inventory = inventory_res.unwrap_or_default();

    let (printers_installed, phys_cnt, virtual_cnt, net_cnt, rdp_cnt, unknown_cnt) =
        if inventory_available {
            let v = inventory.iter().filter(|p| p.kind == "virtual_pdf_xps").count();
            let r = inventory.iter().filter(|p| p.kind == "rdp_redirected").count();
            let n = inventory.iter().filter(|p| p.kind == "network_shared").count();
            let ph = inventory.iter().filter(|p| p.kind == "physical").count();
            let u = inventory.iter().filter(|p| p.kind == "unknown").count();
            (
                json!(inventory.len()),
                json!(ph),
                json!(v),
                json!(n),
                json!(r),
                json!(u),
            )
        } else {
            (
                serde_json::Value::Null,
                serde_json::Value::Null,
                serde_json::Value::Null,
                serde_json::Value::Null,
                serde_json::Value::Null,
                serde_json::Value::Null,
            )
        };

    let inv_status = if inventory_available {
        "available"
    } else {
        "unavailable"
    };

    if let Err(err) = event_source.ensure_channel_ready() {
        return CollectorResult::success(
            collector_name,
            now,
            json!({
                "printers_installed": printers_installed,
                "physical_printers_count": phys_cnt,
                "virtual_printers_count": virtual_cnt,
                "network_printers_count": net_cnt,
                "rdp_redirected_printers_count": rdp_cnt,
                "unknown_printers_count": unknown_cnt,
                "printer_inventory_status": inv_status,
                "printer_inventory_error": inventory_err,
                "printer_inventory": if inventory_available { json!(inventory) } else { serde_json::Value::Null },
                "print_operational_log_enabled": !matches!(err, PrintSourceError::Disabled(_)),
                "print_jobs_status": "unavailable",
                "print_jobs_error_code": err.health_code(),
                "print_jobs_submitted": null,
                "print_jobs_completed": null,
                "print_jobs_canceled": null,
                "print_pages_total": null,
                "availability_reason": err.as_reason(),
                "events": [],
            }),
            QualityFlags {
                exact: false,
                partial: true,
                elevated: false,
                heuristic: false,
            },
        );
    }

    let (mut last_record_id, mut generation) = {
        let Ok(mut st) = state_mutex.lock() else {
            return CollectorResult::failed(
                collector_name,
                now,
                "lock_poisoned",
                "print state lock poisoned",
                QualityFlags {
                    exact: false,
                    partial: true,
                    elevated: false,
                    heuristic: false,
                },
            );
        };
        if !st.cursor_loaded {
            match cursor_store.load_cursor() {
                Ok(Some(cur)) => {
                    st.last_record_id = cur.last_record_id;
                    st.generation = cur.generation;
                    st.cursor_loaded = true;
                }
                Ok(None) => {
                    st.cursor_loaded = true;
                }
                Err(err) => {
                    return CollectorResult::success(
                        collector_name,
                        now,
                        json!({
                            "printers_installed": printers_installed,
                            "physical_printers_count": phys_cnt,
                            "virtual_printers_count": virtual_cnt,
                            "network_printers_count": net_cnt,
                            "rdp_redirected_printers_count": rdp_cnt,
                            "unknown_printers_count": unknown_cnt,
                            "printer_inventory_status": inv_status,
                            "printer_inventory_error": inventory_err,
                            "printer_inventory": if inventory_available { json!(inventory) } else { serde_json::Value::Null },
                            "print_operational_log_enabled": true,
                            "print_jobs_status": "unavailable",
                            "print_jobs_error_code": "cursor_load_failed",
                            "print_jobs_submitted": null,
                            "print_jobs_completed": null,
                            "print_jobs_canceled": null,
                            "print_pages_total": null,
                            "availability_reason": err,
                            "events": [],
                        }),
                        QualityFlags {
                            exact: false,
                            partial: true,
                            elevated: true,
                            heuristic: false,
                        },
                    );
                }
            }
        }
        (st.last_record_id, st.generation.clone())
    };

    let mut lookup = HashMap::new();
    for p in &inventory {
        lookup.insert(p.name.to_ascii_lowercase(), p);
    }

    let mut gap_detected = false;
    let mut gap_reason: Option<String> = None;
    let mut log_reset = false;

    let mut batch = match event_source.query_events(last_record_id, &generation, &lookup) {
        Ok(b) => b,
        Err(err) => {
            return CollectorResult::success(
                collector_name,
                now,
                json!({
                    "printers_installed": printers_installed,
                    "physical_printers_count": phys_cnt,
                    "virtual_printers_count": virtual_cnt,
                    "network_printers_count": net_cnt,
                    "rdp_redirected_printers_count": rdp_cnt,
                    "unknown_printers_count": unknown_cnt,
                    "printer_inventory_status": inv_status,
                    "printer_inventory_error": inventory_err,
                    "printer_inventory": if inventory_available { json!(inventory) } else { serde_json::Value::Null },
                    "print_operational_log_enabled": true,
                    "print_jobs_status": "unavailable",
                    "print_jobs_error_code": err.health_code(),
                    "print_jobs_submitted": null,
                    "print_jobs_completed": null,
                    "print_jobs_canceled": null,
                    "print_pages_total": null,
                    "availability_reason": err.as_reason(),
                    "events": [],
                }),
                QualityFlags {
                    exact: false,
                    partial: true,
                    elevated: true,
                    heuristic: false,
                },
            );
        }
    };

    if last_record_id > 0 && batch.events.is_empty() && batch.render_errors == 0 && batch.parse_errors == 0 {
        if let Ok(Some(latest_any)) = event_source.query_latest_record_id() {
            if latest_any < last_record_id {
                gap_detected = true;
                gap_reason = Some(format!(
                    "print_operational_log_cleared_or_reset:cursor_{last_record_id}_latest_{latest_any}"
                ));
                log_reset = true;
                generation = next_generation(&generation);
                last_record_id = 0;
                if latest_any > 0 {
                    if let Ok(reset_batch) = event_source.query_events(0, &generation, &lookup) {
                        batch = reset_batch;
                    }
                }
            }
        }
    }

    let events = deduplicate_events(batch.events);
    let has_parse_or_render_failures = batch.render_errors > 0 || batch.parse_errors > 0;
    let coverage_status = if has_parse_or_render_failures || batch.truncated {
        "partial"
    } else {
        "complete"
    };

    // Never advance the cursor past a failed/unparsed event.
    // If any failure has an unknown record ID, keep the cursor pinned at last_record_id.
    // Otherwise, advance only through the safe contiguous prefix (< first_failed_record_id).
    let safe_max_seen = if has_parse_or_render_failures {
        if batch.has_unidentified_failure {
            last_record_id
        } else {
            match batch.first_failed_record_id {
                Some(failed_rid) => events
                    .iter()
                    .map(|e| e.record_id)
                    .filter(|&rid| rid < failed_rid)
                    .fold(last_record_id, u64::max),
                None => last_record_id,
            }
        }
    } else {
        events
            .iter()
            .map(|e| e.record_id)
            .fold(last_record_id, u64::max)
    };

    let events_to_commit: Vec<PrintJobEvent> = events
        .iter()
        .filter(|e| e.record_id > last_record_id && e.record_id <= safe_max_seen)
        .cloned()
        .collect();

    let durable_persistence = cursor_store.is_durable();
    let mut cursor_persist_error: Option<String> = None;
    if durable_persistence && (log_reset || safe_max_seen > last_record_id) {
        let next_cur = CursorSnapshot {
            last_record_id: safe_max_seen,
            generation: generation.clone(),
        };
        match cursor_store.commit_batch(
            &events_to_commit,
            &next_cur,
            window_id,
            &now,
            coverage_status,
        ) {
            Ok(()) => {
                if let Ok(mut st) = state_mutex.lock() {
                    st.last_record_id = safe_max_seen;
                    st.generation = generation;
                }
            }
            Err(e) => {
                cursor_persist_error = Some(e);
            }
        }
    }

    // Summary metrics count only newly accepted, uncommitted-free events to avoid WindowSummary inflation.
    let summary_events = if durable_persistence && cursor_persist_error.is_none() {
        events_to_commit.as_slice()
    } else {
        &[]
    };
    let submitted = summary_events.iter().filter(|e| e.outcome == "submitted").count() as u64;
    let completed = summary_events.iter().filter(|e| e.outcome == "completed").count() as u64;
    let canceled = summary_events.iter().filter(|e| e.outcome == "canceled").count() as u64;

    let pages_known_count = summary_events.iter().filter(|e| e.pages.is_some()).count() as u64;
    let pages_missing_count = summary_events.len() as u64 - pages_known_count;
    let pages_total_json = if summary_events.is_empty() {
        json!(0u64)
    } else if pages_known_count == 0 {
        serde_json::Value::Null
    } else {
        json!(summary_events.iter().filter_map(|e| e.pages).sum::<u64>())
    };

    let has_missing_timestamps = events.iter().any(|e| e.event_time.is_none());
    let used_heuristic = !inventory.is_empty()
        || events.iter().any(|e| e.printer_kind != "unknown");

    let has_errors = has_parse_or_render_failures
        || cursor_persist_error.is_some()
        || batch.truncated;
    let partial = !inventory_available || gap_detected || has_errors || !durable_persistence;
    let exact = !partial && !has_missing_timestamps && !used_heuristic;

    let print_jobs_status = if cursor_persist_error.is_some() || !durable_persistence {
        "degraded"
    } else if has_parse_or_render_failures || batch.truncated {
        "partial"
    } else {
        "available"
    };

    CollectorResult::success(
        collector_name,
        now,
        json!({
            "printers_installed": printers_installed,
            "physical_printers_count": phys_cnt,
            "virtual_printers_count": virtual_cnt,
            "network_printers_count": net_cnt,
            "rdp_redirected_printers_count": rdp_cnt,
            "unknown_printers_count": unknown_cnt,
            "printer_inventory_status": inv_status,
            "printer_inventory_error": inventory_err,
            "printer_inventory": if inventory_available { json!(inventory) } else { serde_json::Value::Null },
            "print_operational_log_enabled": true,
            "print_jobs_status": print_jobs_status,
            "print_durable_persistence": durable_persistence,
            "print_jobs_submitted": submitted,
            "print_jobs_completed": completed,
            "print_jobs_canceled": canceled,
            "print_pages_total": pages_total_json,
            "print_pages_missing_count": pages_missing_count,
            "print_render_errors": batch.render_errors,
            "print_parse_errors": batch.parse_errors,
            "print_batch_truncated": batch.truncated,
            "print_cursor_persist_error": cursor_persist_error,
            "print_log_gap_detected": gap_detected,
            "print_log_gap_reason": gap_reason,
            "events": events,
        }),
        QualityFlags {
            exact,
            partial,
            elevated: true,
            heuristic: used_heuristic,
        },
    )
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

    fn collect_with_spool(
        &self,
        spooler: Option<&SqliteSpooler>,
        window_id: &str,
    ) -> CollectorResult {
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let _guard = match collection_lock().lock() {
            Ok(g) => g,
            Err(_) => {
                return CollectorResult::failed(
                    self.name(),
                    now,
                    "lock_poisoned",
                    "print collection lock poisoned",
                    QualityFlags {
                        exact: false,
                        partial: true,
                        elevated: false,
                        heuristic: false,
                    },
                );
            }
        };
        let inv_src = WindowsPrinterInventory;
        let ev_src = WindowsPrintEventSource;
        let cur_store = SpoolCursorStore { spooler };
        collect_core(
            self.name(),
            &inv_src,
            &ev_src,
            &cur_store,
            print_state(),
            window_id,
            now,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    struct MockInventory(Result<Vec<PrinterInventoryEntry>, String>);
    impl PrinterInventorySource for MockInventory {
        fn enumerate(&self) -> Result<Vec<PrinterInventoryEntry>, String> {
            self.0.clone()
        }
    }

    struct MockEventSource {
        ready: Result<(), PrintSourceError>,
        batches: Mutex<Vec<Result<PrintQueryBatch, PrintSourceError>>>,
        latest: Result<Option<u64>, PrintSourceError>,
    }
    impl PrintEventSource for MockEventSource {
        fn ensure_channel_ready(&self) -> Result<(), PrintSourceError> {
            self.ready.clone()
        }
        fn query_events(
            &self,
            _after_record_id: u64,
            _generation: &str,
            _lookup: &HashMap<String, &PrinterInventoryEntry>,
        ) -> Result<PrintQueryBatch, PrintSourceError> {
            let mut b = self.batches.lock().unwrap();
            if b.is_empty() {
                Ok(PrintQueryBatch::default())
            } else {
                b.remove(0)
            }
        }
        fn query_latest_record_id(&self) -> Result<Option<u64>, PrintSourceError> {
            self.latest.clone()
        }
    }

    struct MockCursorStore {
        durable: bool,
        load_err: Mutex<Option<String>>,
        initial: Option<CursorSnapshot>,
        fail_commit: bool,
        commits: Mutex<Vec<(usize, CursorSnapshot, String)>>,
    }
    impl PrintCursorStore for MockCursorStore {
        fn is_durable(&self) -> bool {
            self.durable
        }
        fn load_cursor(&self) -> Result<Option<CursorSnapshot>, String> {
            if let Some(err) = self.load_err.lock().unwrap().take() {
                return Err(err);
            }
            Ok(self.initial.clone())
        }
        fn commit_batch(
            &self,
            events: &[PrintJobEvent],
            next_cursor: &CursorSnapshot,
            _window_id: &str,
            _observed_at: &str,
            coverage_status: &str,
        ) -> Result<(), String> {
            if self.fail_commit {
                return Err("simulated disk full".to_string());
            }
            self.commits
                .lock()
                .unwrap()
                .push((events.len(), next_cursor.clone(), coverage_status.to_string()));
            Ok(())
        }
    }

    fn make_mock_store(initial: Option<CursorSnapshot>, fail_commit: bool) -> MockCursorStore {
        MockCursorStore {
            durable: true,
            load_err: Mutex::new(None),
            initial,
            fail_commit,
            commits: Mutex::new(vec![]),
        }
    }

    fn make_state() -> Mutex<PrintMonitorState> {
        Mutex::new(PrintMonitorState {
            last_record_id: 0,
            generation: DEFAULT_GENERATION.to_string(),
            cursor_loaded: false,
        })
    }

    fn make_event(record_id: u64, win_event_id: u32, outcome: &str, pages: Option<u64>, gen: &str) -> PrintJobEvent {
        let ts = Some("2026-11-26T10:15:30.123Z".to_string());
        PrintJobEvent {
            event_id: compute_deterministic_event_id(gen, record_id, win_event_id, ts.as_deref()),
            record_id,
            win_event_id,
            event_time: ts,
            outcome: outcome.to_string(),
            job_id: Some("42".into()),
            document_name: Some("Doc.pdf".into()),
            user_name: Some("alice".into()),
            printer_name: "HP".into(),
            printer_kind: "physical".into(),
            port_name: Some("USB001".into()),
            pages,
            size_bytes: Some(1024),
        }
    }

    #[test]
    fn parses_print_service_307_800_310_and_xml_entities() {
        let lookup_storage = vec![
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

        let xml_307 = r#"<Event><System><EventID>307</EventID><TimeCreated SystemTime="2026-11-26T10:15:30.123Z"/><EventRecordID>4412</EventRecordID></System><UserData><DocumentPrinted><Param2>Q4 &amp; Budget &lt;Final&gt;.pdf</Param2><Param3>alice</Param3><Param5>Microsoft Print to PDF</Param5><Param6>PORTPROMPT:</Param6><Param7>524288</Param7><Param8>7</Param8></DocumentPrinted></UserData></Event>"#;
        let p307 = parse_print_operational_event_xml(xml_307, &map).expect("307 parses");
        assert_eq!(p307.outcome, "completed");
        assert_eq!(p307.document_name.as_deref(), Some("Q4 & Budget <Final>.pdf"));
        assert_eq!(p307.printer_kind, "virtual_pdf_xps");
        assert_eq!(p307.pages, Some(7));
        assert_eq!(p307.event_time.as_deref(), Some("2026-11-26T10:15:30.123Z"));

        let xml_800 = r#"<Event><System><EventID>800</EventID><TimeCreated SystemTime="2026-11-26T10:16:00.000Z"/><EventRecordID>4413</EventRecordID></System><UserData><JobSpooling><Param1>12</Param1></JobSpooling></UserData></Event>"#;
        let p800 = parse_print_operational_event_xml(xml_800, &map).expect("800 parses");
        assert_eq!(p800.outcome, "submitted");
        assert_eq!(p800.pages, None);

        let xml_310 = r#"<Event><System><EventID>310</EventID><EventRecordID>4414</EventRecordID></System><UserData><DocumentDeleted><Param2>Plan.docx</Param2><Param3>alice</Param3><Param4>HP LaserJet (redirected 2)</Param4></DocumentDeleted></UserData></Event>"#;
        let p310 = parse_print_operational_event_xml(xml_310, &map).expect("310 parses");
        assert_eq!(p310.outcome, "canceled");
        assert_eq!(p310.printer_kind, "rdp_redirected");
        assert!(p310.event_time.is_none(), "missing timestamp must stay None");

        assert!(parse_print_operational_event_xml("not xml at all", &map).is_none());
        assert!(parse_print_operational_event_xml(&xml_310.replace(">310<", ">801<"), &map).is_none());
    }

    #[test]
    fn missing_or_malformed_timestamp_is_never_fabricated() {
        let map = HashMap::new();
        let bad_ts = r#"<Event><System><EventID>307</EventID><TimeCreated SystemTime="not-a-timestamp"/><EventRecordID>99</EventRecordID></System></Event>"#;
        let parsed = parse_print_operational_event_xml(bad_ts, &map).expect("event parses");
        assert!(parsed.event_time.is_none());
    }

    #[test]
    fn unknown_printer_is_not_classified_as_physical() {
        assert_eq!(classify_printer_kind("", "", "", 0), "unknown");
        assert_eq!(classify_printer_kind("unknown", "", "", 0), "unknown");
        assert_eq!(classify_printer_kind("HP LaserJet", "USB001", "HP", 0), "physical");
        assert_eq!(classify_printer_kind(r"\\srv\prn", "", "", 0), "network_shared");
        assert_eq!(classify_printer_kind("Office (redirected 1)", "TS001", "", 0), "rdp_redirected");
        assert_eq!(classify_printer_kind("Microsoft Print to PDF", "PORTPROMPT:", "", 0), "virtual_pdf_xps");
    }

    #[test]
    fn deterministic_event_id_is_stable_and_generation_scoped() {
        let id1 = compute_deterministic_event_id("gen-0", 100, 307, Some("2026-11-26T10:00:00.000Z"));
        let id2 = compute_deterministic_event_id("gen-0", 100, 307, Some("2026-11-26T10:00:00.000Z"));
        let id3 = compute_deterministic_event_id("gen-1", 100, 307, Some("2026-11-26T10:00:00.000Z"));
        assert_eq!(id1, id2);
        assert_ne!(id1, id3);
    }

    #[test]
    fn cursor_does_not_advance_when_persistence_fails() {
        let state = make_state();
        let inv = MockInventory(Ok(vec![]));
        let src = MockEventSource {
            ready: Ok(()),
            batches: Mutex::new(vec![Ok(PrintQueryBatch {
                events: vec![make_event(10, 307, "completed", Some(3), "gen-0")],
                ..Default::default()
            })]),
            latest: Ok(Some(10)),
        };
        let store = make_mock_store(
            Some(CursorSnapshot {
                last_record_id: 5,
                generation: "gen-0".into(),
            }),
            true,
        );
        let res = collect_core("print-monitor", &inv, &src, &store, &state, "w1", "2026-11-26T10:20:00.000Z".into());
        assert_eq!(res.metrics["print_jobs_status"], "degraded");
        assert!(res.metrics["print_cursor_persist_error"].is_string());
        assert!(res.quality.partial);
        assert_eq!(state.lock().unwrap().last_record_id, 5);
    }

    #[test]
    fn log_reset_rotates_generation_and_reports_gap() {
        let state = make_state();
        let inv = MockInventory(Ok(vec![]));
        let src = MockEventSource {
            ready: Ok(()),
            batches: Mutex::new(vec![
                Ok(PrintQueryBatch::default()),
                Ok(PrintQueryBatch {
                    events: vec![make_event(2, 307, "completed", Some(1), "gen-1")],
                    ..Default::default()
                }),
            ]),
            latest: Ok(Some(2)),
        };
        let store = make_mock_store(
            Some(CursorSnapshot {
                last_record_id: 500,
                generation: "gen-0".into(),
            }),
            false,
        );
        let res = collect_core("print-monitor", &inv, &src, &store, &state, "w1", "2026-11-26T10:20:00.000Z".into());
        assert_eq!(res.metrics["print_log_gap_detected"], true);
        assert_eq!(state.lock().unwrap().generation, "gen-1");
        assert_eq!(state.lock().unwrap().last_record_id, 2);
    }

    #[test]
    fn inventory_failure_reports_null_not_zero() {
        let state = make_state();
        let inv = MockInventory(Err("spooler busy".into()));
        let src = MockEventSource {
            ready: Ok(()),
            batches: Mutex::new(vec![Ok(PrintQueryBatch::default())]),
            latest: Ok(Some(0)),
        };
        let store = make_mock_store(None, false);
        let res = collect_core("print-monitor", &inv, &src, &store, &state, "w1", "2026-11-26T10:20:00.000Z".into());
        assert!(res.metrics["printers_installed"].is_null());
        assert_eq!(res.metrics["printer_inventory_status"], "unavailable");
        assert!(res.quality.partial);
    }

    #[test]
    fn missing_pages_across_events_reports_null_total() {
        let state = make_state();
        let inv = MockInventory(Ok(vec![]));
        let src = MockEventSource {
            ready: Ok(()),
            batches: Mutex::new(vec![Ok(PrintQueryBatch {
                events: vec![make_event(1, 800, "submitted", None, "gen-0")],
                ..Default::default()
            })]),
            latest: Ok(Some(1)),
        };
        let store = make_mock_store(None, false);
        let res = collect_core("print-monitor", &inv, &src, &store, &state, "w1", "2026-11-26T10:20:00.000Z".into());
        assert!(res.metrics["print_pages_total"].is_null());
        assert_eq!(res.metrics["print_pages_missing_count"], 1);
    }

    #[test]
    fn duplicates_are_removed_and_errors_are_surfaced() {
        let state = make_state();
        let inv = MockInventory(Ok(vec![]));
        let ev = make_event(7, 307, "completed", Some(4), "gen-0");
        let src = MockEventSource {
            ready: Ok(()),
            batches: Mutex::new(vec![Ok(PrintQueryBatch {
                events: vec![ev.clone(), ev],
                render_errors: 2,
                parse_errors: 1,
                first_failed_record_id: None,
                has_unidentified_failure: false,
                truncated: false,
            })]),
            latest: Ok(Some(7)),
        };
        let store = make_mock_store(None, false);
        let res = collect_core("print-monitor", &inv, &src, &store, &state, "w1", "2026-11-26T10:20:00.000Z".into());
        assert_eq!(res.metrics["print_jobs_completed"], 0);
        assert_eq!(res.metrics["print_render_errors"], 2);
        assert_eq!(res.metrics["print_parse_errors"], 1);
        assert_eq!(res.metrics["events"].as_array().unwrap().len(), 1);
        assert!(res.quality.partial);
    }

    #[test]
    fn access_denied_and_timeout_are_distinct_health_codes() {
        let state = make_state();
        let inv = MockInventory(Ok(vec![]));
        let store = make_mock_store(None, false);

        let denied = MockEventSource {
            ready: Err(PrintSourceError::AccessDenied("denied".into())),
            batches: Mutex::new(vec![]),
            latest: Ok(None),
        };
        let r1 = collect_core("print-monitor", &inv, &denied, &store, &state, "w1", "2026-11-26T10:20:00.000Z".into());
        assert_eq!(r1.metrics["print_jobs_error_code"], "access_denied");

        let timeout = MockEventSource {
            ready: Ok(()),
            batches: Mutex::new(vec![Err(PrintSourceError::Timeout("timed out".into()))]),
            latest: Ok(None),
        };
        let r2 = collect_core("print-monitor", &inv, &timeout, &store, &state, "w1", "2026-11-26T10:20:00.000Z".into());
        assert_eq!(r2.metrics["print_jobs_error_code"], "query_timeout");
    }

    #[test]
    fn high_volume_and_concurrent_calls_do_not_panic() {
        let count = Arc::new(AtomicUsize::new(0));
        let lock = Arc::new(Mutex::new(()));
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let c = count.clone();
                let l = lock.clone();
                std::thread::spawn(move || {
                    let _g = l.lock().unwrap();
                    let events: Vec<_> = (1..=150)
                        .map(|i| make_event(i, 307, "completed", Some(1), "gen-0"))
                        .collect();
                    let dedup = deduplicate_events(events);
                    assert_eq!(dedup.len(), 150);
                    c.fetch_add(dedup.len(), Ordering::SeqCst);
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(count.load(Ordering::SeqCst), 600);
    }

    #[test]
    fn print_collector_reports_honest_availability_or_events() {
        let collector = PrintMonitorCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "print-monitor");
        assert!(res.success);
        assert!(res.metrics.get("printer_inventory_status").is_some());
        if res
            .metrics
            .get("print_operational_log_enabled")
            .and_then(|v| v.as_bool())
            == Some(false)
        {
            assert_eq!(res.metrics.get("print_jobs_status").and_then(|v| v.as_str()), Some("unavailable"));
            assert!(res.metrics.get("print_jobs_submitted").is_some_and(|v| v.is_null()));
            assert!(res.metrics.get("print_jobs_completed").is_some_and(|v| v.is_null()));
            assert!(res.metrics.get("print_jobs_canceled").is_some_and(|v| v.is_null()));
        }
        let res2 = collector.collect();
        assert_eq!(res2.name, "print-monitor");
        assert!(res2.success);
    }

    #[test]
    fn cursor_load_failure_does_not_mark_loaded_and_retries() {
        let state = make_state();
        let inv = MockInventory(Ok(vec![]));
        let src = MockEventSource {
            ready: Ok(()),
            batches: Mutex::new(vec![Ok(PrintQueryBatch::default())]),
            latest: Ok(Some(55)),
        };
        let store = MockCursorStore {
            durable: true,
            load_err: Mutex::new(Some("sqlite locked".into())),
            initial: Some(CursorSnapshot {
                last_record_id: 55,
                generation: "gen-0".into(),
            }),
            fail_commit: false,
            commits: Mutex::new(vec![]),
        };

        let r1 = collect_core("print-monitor", &inv, &src, &store, &state, "w1", "2026-11-26T10:20:00.000Z".into());
        assert_eq!(r1.metrics["print_jobs_status"], "unavailable");
        assert_eq!(r1.metrics["print_jobs_error_code"], "cursor_load_failed");
        assert!(!state.lock().unwrap().cursor_loaded);

        let r2 = collect_core("print-monitor", &inv, &src, &store, &state, "w2", "2026-11-26T10:21:00.000Z".into());
        assert_eq!(r2.metrics["print_jobs_status"], "available");
        assert!(state.lock().unwrap().cursor_loaded);
        assert_eq!(state.lock().unwrap().last_record_id, 55);
    }

    #[test]
    fn parse_failure_prevents_cursor_advancing_past_failed_record() {
        let state = make_state();
        let inv = MockInventory(Ok(vec![]));
        let src = MockEventSource {
            ready: Ok(()),
            batches: Mutex::new(vec![Ok(PrintQueryBatch {
                events: vec![
                    make_event(101, 307, "completed", Some(2), "gen-0"),
                    make_event(103, 307, "completed", Some(1), "gen-0"),
                ],
                render_errors: 0,
                parse_errors: 1,
                first_failed_record_id: Some(102),
                has_unidentified_failure: false,
                truncated: false,
            })]),
            latest: Ok(Some(103)),
        };
        let store = make_mock_store(
            Some(CursorSnapshot {
                last_record_id: 100,
                generation: "gen-0".into(),
            }),
            false,
        );
        let res = collect_core("print-monitor", &inv, &src, &store, &state, "w1", "2026-11-26T10:20:00.000Z".into());
        assert_eq!(res.metrics["print_jobs_status"], "partial");
        assert!(res.quality.partial);
        assert!(!res.quality.exact);
        assert_eq!(state.lock().unwrap().last_record_id, 101);
        let commits = store.commits.lock().unwrap();
        assert_eq!(commits.len(), 1);
        assert_eq!(commits[0].1.last_record_id, 101);
        assert_eq!(commits[0].2, "partial");
    }

    #[test]
    fn non_durable_store_never_claims_durable_commit() {
        let state = make_state();
        let inv = MockInventory(Ok(vec![]));
        let src = MockEventSource {
            ready: Ok(()),
            batches: Mutex::new(vec![Ok(PrintQueryBatch {
                events: vec![make_event(10, 307, "completed", Some(2), "gen-0")],
                ..Default::default()
            })]),
            latest: Ok(Some(10)),
        };
        let store = MockCursorStore {
            durable: false,
            load_err: Mutex::new(None),
            initial: None,
            fail_commit: false,
            commits: Mutex::new(vec![]),
        };
        let res = collect_core("print-monitor", &inv, &src, &store, &state, "w1", "2026-11-26T10:20:00.000Z".into());
        assert_eq!(res.metrics["print_durable_persistence"], false);
        assert_eq!(res.metrics["print_jobs_status"], "degraded");
        assert!(res.quality.partial);
        assert_eq!(state.lock().unwrap().last_record_id, 0);
        assert!(store.commits.lock().unwrap().is_empty());
    }

    #[test]
    fn missing_timestamp_and_heuristic_classification_clear_exact_flag() {
        let state = make_state();
        let inv = MockInventory(Ok(vec![]));
        let mut ev = make_event(10, 307, "completed", Some(2), "gen-0");
        ev.event_time = None;
        let src = MockEventSource {
            ready: Ok(()),
            batches: Mutex::new(vec![Ok(PrintQueryBatch {
                events: vec![ev],
                ..Default::default()
            })]),
            latest: Ok(Some(10)),
        };
        let store = make_mock_store(None, false);
        let res = collect_core("print-monitor", &inv, &src, &store, &state, "w1", "2026-11-26T10:20:00.000Z".into());
        assert!(!res.quality.exact);
        assert!(res.quality.heuristic);
    }

    #[test]
    fn preserves_submillisecond_timestamp_precision_and_job_id() {
        let map = HashMap::new();
        let xml = r#"<Event><System><EventID>307</EventID><TimeCreated SystemTime="2026-11-26T10:15:30.1234567Z"/><EventRecordID>77</EventRecordID></System><UserData><DocumentPrinted><Param1>88</Param1><Param2>Plan.pdf</Param2></DocumentPrinted></UserData></Event>"#;
        let parsed = parse_print_operational_event_xml(xml, &map).expect("parses");
        assert_eq!(parsed.job_id.as_deref(), Some("88"));
        assert_eq!(parsed.event_time.as_deref(), Some("2026-11-26T10:15:30.123456700Z"));
    }

    #[test]
    fn mixed_known_and_unknown_failures_pin_cursor_and_metrics() {
        let state = make_state();
        let inv = MockInventory(Ok(vec![]));
        let src = MockEventSource {
            ready: Ok(()),
            batches: Mutex::new(vec![Ok(PrintQueryBatch {
                events: vec![make_event(101, 307, "completed", Some(2), "gen-0")],
                render_errors: 1,
                parse_errors: 1,
                first_failed_record_id: Some(102),
                has_unidentified_failure: true,
                truncated: false,
            })]),
            latest: Ok(Some(102)),
        };
        let store = make_mock_store(
            Some(CursorSnapshot {
                last_record_id: 100,
                generation: "gen-0".into(),
            }),
            false,
        );
        let res = collect_core("print-monitor", &inv, &src, &store, &state, "w1", "2026-11-26T10:20:00.000Z".into());
        assert_eq!(state.lock().unwrap().last_record_id, 100);
        assert!(store.commits.lock().unwrap().is_empty());
        assert_eq!(res.metrics["print_jobs_completed"], 0);
        assert_eq!(res.metrics["print_jobs_status"], "partial");
    }

    #[test]
    fn uncommitted_events_do_not_inflate_summary_metrics() {
        let state = make_state();
        let inv = MockInventory(Ok(vec![]));
        let src = MockEventSource {
            ready: Ok(()),
            batches: Mutex::new(vec![Ok(PrintQueryBatch {
                events: vec![make_event(101, 307, "completed", Some(5), "gen-0")],
                ..Default::default()
            })]),
            latest: Ok(Some(101)),
        };
        let store = make_mock_store(
            Some(CursorSnapshot {
                last_record_id: 100,
                generation: "gen-0".into(),
            }),
            true,
        );
        let res = collect_core("print-monitor", &inv, &src, &store, &state, "w1", "2026-11-26T10:20:00.000Z".into());
        assert_eq!(res.metrics["print_jobs_status"], "degraded");
        assert_eq!(res.metrics["print_jobs_completed"], 0);
        assert_eq!(res.metrics["print_pages_total"], 0);
        assert_eq!(state.lock().unwrap().last_record_id, 100);
    }

    #[test]
    fn print_wevt_api_loads_channel_config_mutators() {
        let api = print_wevt_api().expect("wevtapi.dll should load on Windows");
        assert!(api.set_cfg.is_some());
        assert!(api.save_cfg.is_some());
    }
}
