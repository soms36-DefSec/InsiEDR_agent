use super::Collector;
use crate::core::config::AgentConfig;
use crate::core::session::ProcessRegistry;
use crate::etw::EtwCollectorHub;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use windows::core::PWSTR;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

const MAX_SIGNER_CACHE: usize = 2048;
const SIGNER_CACHE_EVICT_BATCH: usize = 256;
const WTD_UI_NONE: u32 = 2;
const WTD_REVOKE_NONE: u32 = 0;
const WTD_CHOICE_FILE: u32 = 1;
const WTD_CHOICE_CATALOG: u32 = 2;
const WTD_STATEACTION_VERIFY: u32 = 1;
const WTD_STATEACTION_CLOSE: u32 = 2;
const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
#[allow(non_snake_case)]
struct WinTrustFileInfo {
    cbStruct: u32,
    pcwszFilePath: *const u16,
    hFile: isize,
    pgKnownSubject: *const c_void,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WinTrustCatalogInfo {
    cbStruct: u32,
    dwCatalogVersion: u32,
    pcwszCatalogFilePath: *const u16,
    pcwszMemberTag: *const u16,
    pcwszMemberFilePath: *const u16,
    hMemberFile: isize,
    pbCalculatedFileHash: *const u8,
    cbCalculatedFileHash: u32,
    pcCatalogContext: *const c_void,
    hCatAdmin: isize,
}

#[repr(C)]
#[allow(non_snake_case)]
struct CatalogInfo {
    cbStruct: u32,
    wszCatalogFile: [u16; 260],
}

#[repr(C)]
#[allow(non_snake_case)]
struct WinTrustData {
    cbStruct: u32,
    pPolicyCallbackData: *const c_void,
    pSIPClientData: *const c_void,
    dwUIChoice: u32,
    fdwRevocationChecks: u32,
    dwUnionChoice: u32,
    pFileOrCatalog: *const c_void,
    dwStateAction: u32,
    hWVTStateData: isize,
    pwszURLReference: *const u16,
    dwProvFlags: u32,
    dwUIContext: u32,
    pSignatureSettings: *const c_void,
}

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> isize;
    fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
}

struct BoundedSignerCache {
    map: HashMap<String, &'static str>,
    order: VecDeque<String>,
}

impl BoundedSignerCache {
    fn new() -> Self {
        Self {
            map: HashMap::with_capacity(MAX_SIGNER_CACHE),
            order: VecDeque::with_capacity(MAX_SIGNER_CACHE),
        }
    }

    fn insert(&mut self, key: String, status: &'static str) {
        if self.map.contains_key(&key) {
            self.map.insert(key, status);
            return;
        }
        if self.map.len() >= MAX_SIGNER_CACHE {
            for _ in 0..SIGNER_CACHE_EVICT_BATCH {
                if let Some(oldest) = self.order.pop_front() {
                    self.map.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, status);
    }
}

static SIGNER_CACHE: OnceLock<Mutex<BoundedSignerCache>> = OnceLock::new();

fn signer_cache() -> &'static Mutex<BoundedSignerCache> {
    SIGNER_CACHE.get_or_init(|| Mutex::new(BoundedSignerCache::new()))
}

pub(crate) fn query_process_full_image_path(pid: u32) -> Option<String> {
    if pid == 0 || pid == 4 {
        return None;
    }
    unsafe {
        let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return None;
        };
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        let res =
            QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut size);
        let _ = CloseHandle(h);
        if res.is_ok() && size > 0 {
            Some(String::from_utf16_lossy(&buf[..size as usize]))
        } else {
            None
        }
    }
}

/// Checks Windows Authenticode PE signature status without network CRL blocking, cached up to 1024 paths.
pub fn query_pe_signature_status(image_path: &str) -> &'static str {
    let trimmed = image_path.trim().trim_matches('"');
    if trimmed.is_empty() || (!trimmed.contains('\\') && !trimmed.contains('/')) {
        return "unknown";
    }
    let key = trimmed.to_ascii_lowercase();
    if let Ok(guard) = signer_cache().lock() {
        if let Some(&cached) = guard.map.get(&key) {
            return cached;
        }
    }
    if !std::path::Path::new(trimmed).exists() {
        return "unknown";
    }

    type WinVerifyTrustFn = unsafe extern "system" fn(
        hwnd: isize,
        pg_action_id: *const Guid,
        p_wvt_data: *mut WinTrustData,
    ) -> i32;
    type CryptCatAcquireCtxFn = unsafe extern "system" fn(*mut isize, *const Guid, u32) -> i32;
    type CryptCatCalcHashFn = unsafe extern "system" fn(isize, *mut u32, *mut u8, u32) -> i32;
    type CryptCatEnumCatFn =
        unsafe extern "system" fn(isize, *const u8, u32, u32, *mut isize) -> isize;
    type CryptCatInfoFromCtxFn = unsafe extern "system" fn(isize, *mut CatalogInfo, u32) -> i32;
    type CryptCatRelCatCtxFn = unsafe extern "system" fn(isize, isize, u32) -> i32;
    type CryptCatRelCtxFn = unsafe extern "system" fn(isize, u32) -> i32;

    let action_guid = Guid {
        data1: 0x00AA_C56B,
        data2: 0xCD44,
        data3: 0x11d0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };

    let mut status = "unknown";
    let dll_w: Vec<u16> = "wintrust.dll\0".encode_utf16().collect();
    let file_w: Vec<u16> = trimmed.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let h_mod = LoadLibraryW(dll_w.as_ptr());
        if h_mod != 0 {
            let p_fn = GetProcAddress(h_mod, b"WinVerifyTrust\0".as_ptr());
            if !p_fn.is_null() {
                let win_verify_trust: WinVerifyTrustFn = std::mem::transmute(p_fn);
                let file_info = WinTrustFileInfo {
                    cbStruct: std::mem::size_of::<WinTrustFileInfo>() as u32,
                    pcwszFilePath: file_w.as_ptr(),
                    hFile: 0,
                    pgKnownSubject: std::ptr::null(),
                };
                let mut wvt_data = WinTrustData {
                    cbStruct: std::mem::size_of::<WinTrustData>() as u32,
                    pPolicyCallbackData: std::ptr::null(),
                    pSIPClientData: std::ptr::null(),
                    dwUIChoice: WTD_UI_NONE,
                    fdwRevocationChecks: WTD_REVOKE_NONE,
                    dwUnionChoice: WTD_CHOICE_FILE,
                    pFileOrCatalog: (&file_info as *const WinTrustFileInfo) as *const c_void,
                    dwStateAction: WTD_STATEACTION_VERIFY,
                    hWVTStateData: 0,
                    pwszURLReference: std::ptr::null(),
                    dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
                    dwUIContext: 0,
                    pSignatureSettings: std::ptr::null(),
                };
                let hr = win_verify_trust(0, &action_guid, &mut wvt_data);
                wvt_data.dwStateAction = WTD_STATEACTION_CLOSE;
                let _ = win_verify_trust(0, &action_guid, &mut wvt_data);
                if hr == 0 {
                    status = "signed_valid";
                } else {
                    // Check Windows Security Catalog signature (inbox OS binaries like notepad.exe)
                    let mut cat_verified = false;
                    let p_acq = GetProcAddress(h_mod, b"CryptCATAdminAcquireContext\0".as_ptr());
                    let p_hash =
                        GetProcAddress(h_mod, b"CryptCATAdminCalcHashFromFileHandle\0".as_ptr());
                    let p_enum =
                        GetProcAddress(h_mod, b"CryptCATAdminEnumCatalogFromHash\0".as_ptr());
                    let p_info =
                        GetProcAddress(h_mod, b"CryptCATCatalogInfoFromContext\0".as_ptr());
                    let p_rel_cat =
                        GetProcAddress(h_mod, b"CryptCATAdminReleaseCatalogContext\0".as_ptr());
                    let p_rel_ctx =
                        GetProcAddress(h_mod, b"CryptCATAdminReleaseContext\0".as_ptr());
                    if !p_acq.is_null()
                        && !p_hash.is_null()
                        && !p_enum.is_null()
                        && !p_info.is_null()
                        && !p_rel_cat.is_null()
                        && !p_rel_ctx.is_null()
                    {
                        let acq: CryptCatAcquireCtxFn = std::mem::transmute(p_acq);
                        let calc_hash: CryptCatCalcHashFn = std::mem::transmute(p_hash);
                        let enum_cat: CryptCatEnumCatFn = std::mem::transmute(p_enum);
                        let cat_info_fn: CryptCatInfoFromCtxFn = std::mem::transmute(p_info);
                        let rel_cat: CryptCatRelCatCtxFn = std::mem::transmute(p_rel_cat);
                        let rel_ctx: CryptCatRelCtxFn = std::mem::transmute(p_rel_ctx);

                        let mut h_admin: isize = 0;
                        if acq(&mut h_admin, std::ptr::null(), 0) != 0 && h_admin != 0 {
                            use std::os::windows::io::AsRawHandle;
                            if let Ok(f) = std::fs::File::open(trimmed) {
                                let raw_h = f.as_raw_handle() as isize;
                                let mut hash_len = 0u32;
                                let _ = calc_hash(raw_h, &mut hash_len, std::ptr::null_mut(), 0);
                                if hash_len > 0 && hash_len <= 128 {
                                    let mut hash_buf = vec![0u8; hash_len as usize];
                                    if calc_hash(raw_h, &mut hash_len, hash_buf.as_mut_ptr(), 0)
                                        != 0
                                    {
                                        let h_cat = enum_cat(
                                            h_admin,
                                            hash_buf.as_ptr(),
                                            hash_len,
                                            0,
                                            std::ptr::null_mut(),
                                        );
                                        if h_cat != 0 {
                                            let mut cinfo = CatalogInfo {
                                                cbStruct: std::mem::size_of::<CatalogInfo>() as u32,
                                                wszCatalogFile: [0u16; 260],
                                            };
                                            if cat_info_fn(h_cat, &mut cinfo, 0) != 0 {
                                                let tag_w: Vec<u16> = hash_buf
                                                    .iter()
                                                    .map(|b| format!("{b:02X}"))
                                                    .collect::<String>()
                                                    .encode_utf16()
                                                    .chain(Some(0))
                                                    .collect();
                                                let wci = WinTrustCatalogInfo {
                                                    cbStruct: std::mem::size_of::<WinTrustCatalogInfo>(
                                                    )
                                                        as u32,
                                                    dwCatalogVersion: 0,
                                                    pcwszCatalogFilePath: cinfo
                                                        .wszCatalogFile
                                                        .as_ptr(),
                                                    pcwszMemberTag: tag_w.as_ptr(),
                                                    pcwszMemberFilePath: file_w.as_ptr(),
                                                    hMemberFile: raw_h,
                                                    pbCalculatedFileHash: hash_buf.as_ptr(),
                                                    cbCalculatedFileHash: hash_len,
                                                    pcCatalogContext: std::ptr::null(),
                                                    hCatAdmin: h_admin,
                                                };
                                                let mut wvt_cat = WinTrustData {
                                                    cbStruct: std::mem::size_of::<WinTrustData>()
                                                        as u32,
                                                    pPolicyCallbackData: std::ptr::null(),
                                                    pSIPClientData: std::ptr::null(),
                                                    dwUIChoice: WTD_UI_NONE,
                                                    fdwRevocationChecks: WTD_REVOKE_NONE,
                                                    dwUnionChoice: WTD_CHOICE_CATALOG,
                                                    pFileOrCatalog: (&wci
                                                        as *const WinTrustCatalogInfo)
                                                        as *const c_void,
                                                    dwStateAction: WTD_STATEACTION_VERIFY,
                                                    hWVTStateData: 0,
                                                    pwszURLReference: std::ptr::null(),
                                                    dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
                                                    dwUIContext: 0,
                                                    pSignatureSettings: std::ptr::null(),
                                                };
                                                let chr =
                                                    win_verify_trust(0, &action_guid, &mut wvt_cat);
                                                wvt_cat.dwStateAction = WTD_STATEACTION_CLOSE;
                                                let _ =
                                                    win_verify_trust(0, &action_guid, &mut wvt_cat);
                                                cat_verified = chr == 0;
                                            }
                                            let _ = rel_cat(h_cat, 0, 0);
                                        }
                                    }
                                }
                            }
                            let _ = rel_ctx(h_admin, 0);
                        }
                    }
                    status = if cat_verified {
                        "signed_valid"
                    } else {
                        "unsigned_or_invalid"
                    };
                }
            }
        }
    }

    if let Ok(mut guard) = signer_cache().lock() {
        guard.insert(key, status);
    }
    status
}

/// Redacts sensitive credentials, bearer tokens, API keys, and passwords from command-line strings.
pub fn redact_command_line(cmd: &str) -> String {
    if cmd.trim().is_empty() {
        return String::new();
    }
    let secret_flags = [
        "--password",
        "-password",
        "--passwd",
        "-passwd",
        "-p",
        "--token",
        "-token",
        "--secret",
        "-secret",
        "--api-key",
        "--apikey",
        "-apikey",
        "--access-key",
        "--connection-string",
        "--auth",
        "--bearer",
    ];
    let kv_prefixes = [
        "password=",
        "passwd=",
        "pwd=",
        "token=",
        "access_token=",
        "api_key=",
        "apikey=",
        "secret=",
        "client_secret=",
        "connectionstring=",
    ];

    let tokens: Vec<&str> = cmd.split_whitespace().collect();
    let mut out = Vec::with_capacity(tokens.len());
    let mut redact_next = false;

    for tok in tokens {
        if redact_next {
            out.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        let low = tok.to_ascii_lowercase();

        // Redact URL embedded user:pass@host cleanly
        if let Some(scheme_end) = low.find("://") {
            let after_scheme = &tok[scheme_end + 3..];
            if let Some(at_pos) = after_scheme.find('@') {
                let creds = &after_scheme[..at_pos];
                if creds.contains(':') {
                    let prefix = &tok[..scheme_end + 3];
                    let host_part = &after_scheme[at_pos..];
                    out.push(format!("{prefix}[REDACTED]{host_part}"));
                    continue;
                }
            }
        }

        // Redact Bearer/Basic token pairs
        if low == "bearer" || low == "basic" {
            out.push(tok.to_string());
            redact_next = true;
            continue;
        }

        // Redact key=value secret assignments
        if let Some(eq_idx) = tok.find('=') {
            let left_low = tok[..=eq_idx].to_ascii_lowercase();
            let stripped_flag = left_low.trim_start_matches('-');
            if kv_prefixes
                .iter()
                .any(|p| left_low == *p || stripped_flag == *p)
                || secret_flags
                    .iter()
                    .any(|f| left_low.starts_with(&format!("{f}=")))
            {
                let key_part = &tok[..=eq_idx];
                out.push(format!("{key_part}[REDACTED]"));
                continue;
            }
        }

        // Redact flag followed by space-separated secret value (`--password hunter2`)
        if secret_flags.iter().any(|f| low == *f) {
            out.push(tok.to_string());
            redact_next = true;
            continue;
        }

        out.push(tok.to_string());
    }

    out.join(" ")
}

/// Processes running now. ETW only reports starts, so it cannot give this number.
fn count_running_processes() -> Option<usize> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut count = 0usize;
        let mut more = Process32FirstW(snapshot, &mut entry).is_ok();
        while more {
            count += 1;
            more = Process32NextW(snapshot, &mut entry).is_ok();
        }
        let _ = CloseHandle(snapshot);
        (count > 0).then_some(count)
    }
}
static RUNTIME_REDACT_COMMAND_LINES: OnceLock<Arc<AtomicBool>> = OnceLock::new();
static INITIAL_REDACT_FROM_CONFIG: OnceLock<bool> = OnceLock::new();

pub fn runtime_redact_command_lines_flag() -> &'static Arc<AtomicBool> {
    RUNTIME_REDACT_COMMAND_LINES.get_or_init(|| Arc::new(AtomicBool::new(true)))
}

pub fn set_runtime_redact_command_lines(enabled: bool) -> bool {
    runtime_redact_command_lines_flag().store(enabled, Ordering::SeqCst);
    enabled
}

#[derive(Clone)]
pub struct ProcessWatcherCollector {
    explicit_redact: Option<bool>,
    shared_redact: Option<Arc<AtomicBool>>,
}

impl ProcessWatcherCollector {
    pub fn new() -> Self {
        Self {
            explicit_redact: None,
            shared_redact: None,
        }
    }

    pub fn with_redact(redact_enabled: bool) -> Self {
        Self {
            explicit_redact: Some(redact_enabled),
            shared_redact: None,
        }
    }

    pub fn with_shared_redact(flag: Arc<AtomicBool>) -> Self {
        Self {
            explicit_redact: None,
            shared_redact: Some(flag),
        }
    }

    fn redact_enabled(&self) -> bool {
        if let Some(explicit) = self.explicit_redact {
            return explicit;
        }
        if let Some(ref shared) = self.shared_redact {
            return shared.load(Ordering::Relaxed);
        }
        if let Some(shared) = RUNTIME_REDACT_COMMAND_LINES.get() {
            return shared.load(Ordering::Relaxed);
        }
        *INITIAL_REDACT_FROM_CONFIG.get_or_init(|| {
            AgentConfig::shared()
                .map(|c| c.redact_command_lines)
                .unwrap_or(true)
        })
    }

    /// Captures a point-in-time running process tree snapshot without draining `EtwCollectorHub`.
    /// Used for on-demand case evidence retrieval so periodic telemetry streams are preserved.
    pub fn collect_process_tree_snapshot(&self) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let now_ms = chrono::Utc::now().timestamp_millis();
        let tunneling_names = ["ngrok", "ssh", "plink", "localtunnel", "chisel", "frpc"];
        let redact_enabled = self.redact_enabled();
        let proc_guard = ProcessRegistry::global().lock().ok();
        let (processes, temp_exe_count, tunneling_count, admin_process_count, unsigned_count) =
            snapshot_running_processes(
                proc_guard.as_deref(),
                now_ms,
                &tunneling_names,
                redact_enabled,
                "snapshot-on-demand",
            );
        let total = processes.len();
        CollectorResult::success(
            self.name(),
            now,
            json!({
                "daily_unique_process_count": total,
                "executables_from_temp_folder": temp_exe_count,
                "admin_process_count": admin_process_count,
                "tunneling_process_count": tunneling_count,
                "unsigned_process_count": unsigned_count,
                "cmd_redaction_enabled": redact_enabled,
                "process_count": total,
                "etw_realtime_active": EtwCollectorHub::global().is_active(),
                "processes": processes,
            }),
            QualityFlags {
                exact: true,
                partial: false,
                elevated: false,
                heuristic: false,
            },
        )
    }
}

fn snapshot_running_processes(
    proc_registry: Option<&ProcessRegistry>,
    now_ms: i64,
    tunneling_names: &[&str],
    redact_enabled: bool,
    source_label: &str,
) -> (Vec<serde_json::Value>, usize, usize, usize, usize) {
    let mut processes = Vec::new();
    let mut temp_exe_count = 0usize;
    let mut tunneling_count = 0usize;
    let mut admin_process_count = 0usize;
    let mut unsigned_count = 0usize;

    unsafe {
        if let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

            if Process32FirstW(snapshot, &mut entry).is_ok() {
                loop {
                    let len = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let exe_name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_lowercase();

                    if tunneling_names.iter().any(|&t| exe_name.contains(t)) {
                        tunneling_count += 1;
                    }
                    let p_inst =
                        proc_registry.and_then(|r| r.resolve_at(entry.th32ProcessID, now_ms));
                    if let Some(sid) = p_inst.as_ref().and_then(|p| p.user_sid.as_deref()) {
                        if sid.contains("S-1-5-18") || sid.contains("S-1-5-32-544") {
                            admin_process_count += 1;
                        }
                    }
                    let full_img = query_process_full_image_path(entry.th32ProcessID);
                    let sig = full_img
                        .as_deref()
                        .map(query_pe_signature_status)
                        .unwrap_or("unknown");
                    if sig == "unsigned_or_invalid" {
                        unsigned_count += 1;
                    }
                    if let Some(ref p) = full_img {
                        let pl = p.to_ascii_lowercase();
                        if pl.contains("\\temp\\") || pl.contains("\\tmp\\") {
                            temp_exe_count += 1;
                        }
                    }

                    let cmd = p_inst.as_ref().and_then(|p| {
                        if p.command_line.is_empty() {
                            None
                        } else if redact_enabled {
                            Some(redact_command_line(&p.command_line))
                        } else {
                            Some(p.command_line.clone())
                        }
                    });

                    processes.push(json!({
                        "pid": entry.th32ProcessID,
                        "ppid": entry.th32ParentProcessID,
                        "process_guid": p_inst.as_ref().map(|p| p.process_guid.clone()),
                        "name": exe_name,
                        "image_path": full_img,
                        "command_line": cmd,
                        "user_name": p_inst.as_ref().and_then(|p| p.user_name.clone()),
                        "session_id": p_inst.as_ref().and_then(|p| p.session_id),
                        "session_type": p_inst.as_ref().map(|p| p.session_type.as_str()).unwrap_or("unknown"),
                        "signature_status": sig,
                        "source": source_label,
                    }));

                    if Process32NextW(snapshot, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snapshot);
        }
    }

    (
        processes,
        temp_exe_count,
        tunneling_count,
        admin_process_count,
        unsigned_count,
    )
}

fn query_process_command_line(pid: u32) -> Option<String> {
    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            process_handle: *mut core::ffi::c_void,
            process_information_class: u32,
            process_information: *mut core::ffi::c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    if pid <= 4 {
        return None;
    }
    unsafe {
        let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return None;
        };
        let mut needed: u32 = 0;
        let _ = NtQueryInformationProcess(
            h.0 as *mut core::ffi::c_void,
            60, // ProcessCommandLineInformation
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
        if needed == 0 || needed > 32_768 {
            let _ = CloseHandle(h);
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        let mut written: u32 = 0;
        let status = NtQueryInformationProcess(
            h.0 as *mut core::ffi::c_void,
            60,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            needed,
            &mut written,
        );
        let _ = CloseHandle(h);
        if status < 0 || (written as usize) < std::mem::size_of::<UnicodeString>() {
            return None;
        }
        let us = std::ptr::read_unaligned(buf.as_ptr() as *const UnicodeString);
        if us.buffer.is_null() || us.length == 0 {
            return None;
        }
        let base_addr = buf.as_ptr() as usize;
        let ptr_addr = us.buffer as usize;
        let end_addr = ptr_addr.checked_add(us.length as usize)?;
        if ptr_addr < base_addr || end_addr > base_addr + buf.len() {
            return None;
        }
        let words = std::slice::from_raw_parts(us.buffer, (us.length / 2) as usize);
        let cmd = String::from_utf16_lossy(words)
            .replace('\0', "")
            .trim()
            .to_string();
        (!cmd.is_empty()).then_some(cmd)
    }
}

impl Default for ProcessWatcherCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for ProcessWatcherCollector {
    fn id(&self) -> crate::collectors::CollectorId {
        crate::collectors::CollectorId::ProcessWatcher
    }

    fn collect(&self) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let now_ms = chrono::Utc::now().timestamp_millis();
        let tunneling_names = ["ngrok", "ssh", "plink", "localtunnel", "chisel", "frpc"];
        let hub = EtwCollectorHub::global();
        let redact_enabled = self.redact_enabled();

        let mut processes = Vec::new();
        let mut temp_exe_count = 0usize;
        let mut tunneling_count = 0usize;
        let mut admin_process_count = 0usize;
        let mut unsigned_count = 0usize;
        let etw_active = hub.is_kernel_process_active();
        let proc_guard = ProcessRegistry::global().lock().ok();

        if etw_active {
            let (mut starts, stops) = hub.drain_process_events();
            let image_loads =
                crate::etw::parser::IMAGE_LOADS.swap(0, std::sync::atomic::Ordering::Relaxed);
            for start in &mut starts {
                let start_ms = start.timestamp.timestamp_millis();
                let p_inst = proc_guard
                    .as_deref()
                    .and_then(|r| r.resolve_at(start.pid, start_ms));
                // The kernel's own record is right even if the program ended before it could be asked.
                if let Some(p) = p_inst.as_ref().filter(|p| !p.command_line.is_empty()) {
                    start.command_line = p.command_line.clone();
                }
                if redact_enabled && !start.command_line.is_empty() {
                    start.command_line = redact_command_line(&start.command_line);
                }
                let img_lower = start.image_name.to_lowercase();
                let cmd_lower = start.command_line.to_lowercase();

                if img_lower.contains("\\temp\\") || img_lower.contains("\\tmp\\") {
                    temp_exe_count += 1;
                }
                if tunneling_names
                    .iter()
                    .any(|&t| img_lower.contains(t) || cmd_lower.contains(t))
                {
                    tunneling_count += 1;
                }

                let sid_ref = start
                    .user_sid
                    .as_deref()
                    .or_else(|| p_inst.as_ref().and_then(|p| p.user_sid.as_deref()));
                if let Some(sid) = sid_ref {
                    if sid.contains("S-1-5-18") || sid.contains("S-1-5-32-544") {
                        admin_process_count += 1;
                    }
                }

                // By now the process id may belong to another program, so only a missing path is asked for.
                let full_img = Some(start.image_name.clone())
                    .filter(|path| path.get(1..2) == Some(":"))
                    .or_else(|| query_process_full_image_path(start.pid))
                    .unwrap_or_else(|| start.image_name.clone());
                let sig = query_pe_signature_status(&full_img);
                if sig == "unsigned_or_invalid" {
                    unsigned_count += 1;
                }

                processes.push(json!({
                    "event_id": uuid::Uuid::new_v4().to_string(),
                    "event_time": start.timestamp.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    "action": "process_start",
                    "pid": start.pid,
                    "ppid": start.parent_pid,
                    "process_guid": p_inst.as_ref().map(|p| p.process_guid.clone()),
                    "name": start.image_name,
                    "image_path": full_img,
                    "cmd": start.command_line,
                    "cmd_redacted": redact_enabled,
                    "user_sid": sid_ref,
                    "user_name": p_inst.as_ref().and_then(|p| p.user_name.clone()),
                    "attribution_confidence": p_inst.as_ref().map(|p| p.attribution_confidence.clone()),
                    "session_id": p_inst.as_ref().and_then(|p| p.session_id),
                    "session_type": p_inst.as_ref().map(|p| p.session_type.as_str()).unwrap_or("unknown"),
                    "signature_status": sig,
                    "source": "etw-kernel-realtime",
                }));
            }

            // The kernel names an ended program only by its process id, which Windows soon gives to another.
            let stops: Vec<serde_json::Value> = stops
                .iter()
                .map(|stop| {
                    let p = proc_guard
                        .as_deref()
                        .and_then(|r| r.resolve_at(stop.pid, stop.timestamp.timestamp_millis()));
                    json!({
                        "pid": stop.pid,
                        "exit_code": stop.exit_code,
                        "timestamp": stop.timestamp,
                        "process_guid": p.as_ref().map(|p| p.process_guid.clone()),
                        "name": p.as_ref().map(|p| p.process_name.clone()),
                        "image_path": p.as_ref().map(|p| p.image_path.clone()),
                        "user_name": p.as_ref().and_then(|p| p.user_name.clone()),
                        "session_id": p.as_ref().and_then(|p| p.session_id),
                    })
                })
                .collect();

            if processes.is_empty() {
                let (snap_procs, snap_temp, snap_tun, snap_admin, snap_unsigned) =
                    snapshot_running_processes(
                        proc_guard.as_deref(),
                        now_ms,
                        &tunneling_names,
                        redact_enabled,
                        "snapshot-baseline",
                    );
                processes = snap_procs;
                temp_exe_count += snap_temp;
                tunneling_count += snap_tun;
                admin_process_count += snap_admin;
                unsigned_count += snap_unsigned;
            }

            let total = processes.len();
            CollectorResult::success(
                self.name(),
                now,
                json!({
                    "daily_unique_process_count": total,
                    "executables_from_temp_folder": temp_exe_count,
                    "admin_process_count": admin_process_count,
                    "tunneling_process_count": tunneling_count,
                    "unsigned_process_count": unsigned_count,
                    "cmd_redaction_enabled": redact_enabled,
                    "process_count": count_running_processes(),
                    "etw_realtime_active": true,
                    "processes": processes,
                    "etw_lifecycle_events": {
                        "started_count": starts.len(),
                        "stopped_count": stops.len(),
                        "image_loads_count": image_loads,
                    },
                    "lifecycle_details": {
                        "starts": starts,
                        "stops": stops,
                    }
                }),
                QualityFlags {
                    exact: true,
                    partial: false,
                    elevated: true,
                    heuristic: false,
                },
            )
        } else {
            let (mut snap_procs, snap_temp, mut snap_tun, snap_admin, snap_unsigned) =
                snapshot_running_processes(
                    proc_guard.as_deref(),
                    now_ms,
                    &tunneling_names,
                    redact_enabled,
                    "snapshot-fallback",
                );
            for p_obj in &mut snap_procs {
                if p_obj.get("command_line").map_or(true, |v| v.is_null()) {
                    if let Some(pid) = p_obj.get("pid").and_then(|v| v.as_u64()).map(|n| n as u32) {
                        if let Some(raw_cmd) = query_process_command_line(pid) {
                            let cmd_lower = raw_cmd.to_lowercase();
                            if tunneling_names.iter().any(|&t| cmd_lower.contains(t)) {
                                snap_tun += 1;
                            }
                            let stored = if redact_enabled {
                                redact_command_line(&raw_cmd)
                            } else {
                                raw_cmd
                            };
                            if let Some(map) = p_obj.as_object_mut() {
                                map.insert("command_line".to_string(), json!(stored));
                            }
                        }
                    }
                }
            }
            let total = snap_procs.len();
            CollectorResult::success(
                self.name(),
                now,
                json!({
                    "daily_unique_process_count": total,
                    "executables_from_temp_folder": snap_temp,
                    "admin_process_count": snap_admin,
                    "tunneling_process_count": snap_tun,
                    "unsigned_process_count": snap_unsigned,
                    "cmd_redaction_enabled": redact_enabled,
                    "process_count": total,
                    "etw_realtime_active": false,
                    "processes": snap_procs,
                }),
                QualityFlags {
                    exact: true,
                    partial: false,
                    elevated: false,
                    heuristic: false,
                },
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_process_watcher_collector_runs() {
        let collector = ProcessWatcherCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "process-watcher");
        assert!(res.success);
        assert!(res.metrics.get("process_count").is_some());
        assert_eq!(res.metrics["cmd_redaction_enabled"], true);
    }

    #[test]
    fn command_line_redacts_secrets_and_verifies_system_pe_signature() {
        let dirty = r#"curl.exe -X POST https://alice:SuperSecret99@api.example.com/upload --token tok_12345 -p mypass --password=topsecret Authorization: Bearer jwt.abc.xyz file.zip"#;
        let clean = redact_command_line(dirty);
        assert!(!clean.contains("SuperSecret99"));
        assert!(!clean.contains("tok_12345"));
        assert!(!clean.contains("mypass"));
        assert!(!clean.contains("topsecret"));
        assert!(!clean.contains("jwt.abc.xyz"));
        assert!(clean.contains("[REDACTED]"));
        assert!(clean.contains("file.zip"));

        // Verify signed OS binary (`notepad.exe`), unsigned dummy file, and non-existent path
        let notepad = r"C:\Windows\System32\notepad.exe";
        if std::path::Path::new(notepad).exists() {
            assert_eq!(query_pe_signature_status(notepad), "signed_valid");
        }
        let unsigned_tmp =
            std::env::temp_dir().join(format!("insiedr_unsigned_{}.exe", std::process::id()));
        let _ = std::fs::write(&unsigned_tmp, b"MZ_UNSIGNED_TEST_BINARY");
        assert_eq!(
            query_pe_signature_status(&unsigned_tmp.to_string_lossy()),
            "unsigned_or_invalid"
        );
        let _ = std::fs::remove_file(&unsigned_tmp);
        assert_eq!(
            query_pe_signature_status(r"C:\nonexistent\fake_123.exe"),
            "unknown"
        );
    }
}
