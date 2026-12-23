//! Active session & boot-scoped process identity detection for Windows Terminal Services
//! (Console, RDP, and Session 0 services).
//!
//! Ensures operations are attributed to the initiating process's actual token SID and
//! WTS session ID across concurrent Console + RDP sessions and across 180s window boundaries,
//! never substituting the active console user for RDP or background service writes.

use crate::etw::types::{EtwProcessDetails, EtwProcessStart};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::sync::{Arc, Mutex, OnceLock};

#[repr(C)]
struct WTS_SESSION_INFOW {
    session_id: u32,
    p_win_station_name: *mut u16,
    state: i32, // WTS_CONNECTSTATE_CLASS: 0 = WTSActive
}

const WTS_CURRENT_SERVER_HANDLE: isize = 0;
const WTS_ACTIVE_STATE: i32 = 0;
const WTS_USER_NAME: u32 = 5;
const _WTS_DOMAIN_NAME: u32 = 7;
const WTS_CLIENT_PROTOCOL_TYPE: u32 = 16;

const UNIX_EPOCH_FILETIME: i64 = 116_444_736_000_000_000;
pub const MAX_PROCESS_HISTORY_RECORDS: usize = 8192;
pub const EXITED_PROCESS_RETENTION_MS: i64 = 3_600_000;

#[link(name = "kernel32")]
extern "system" {
    fn WTSGetActiveConsoleSessionId() -> u32;
    fn GetCurrentProcessId() -> u32;
    fn ProcessIdToSessionId(process_id: u32, p_session_id: *mut u32) -> i32;
}

#[link(name = "wtsapi32")]
extern "system" {
    fn WTSEnumerateSessionsW(
        h_server: isize,
        reserved: u32,
        version: u32,
        pp_session_info: *mut *mut WTS_SESSION_INFOW,
        p_count: *mut u32,
    ) -> i32;

    fn WTSQuerySessionInformationW(
        h_server: isize,
        session_id: u32,
        wts_info_class: u32,
        pp_buffer: *mut *mut u16,
        p_bytes_returned: *mut u32,
    ) -> i32;

    fn WTSQueryUserToken(session_id: u32, ph_token: *mut isize) -> i32;

    fn WTSFreeMemory(p_memory: *mut c_void);
}

#[link(name = "userenv")]
extern "system" {
    fn CreateEnvironmentBlock(
        lp_environment: *mut *mut c_void,
        h_token: isize,
        b_inherit: i32,
    ) -> i32;
    fn DestroyEnvironmentBlock(lp_environment: *mut c_void) -> i32;
}

unsafe fn query_wts_string(session_id: u32, info_class: u32) -> Option<String> {
    let mut buffer: *mut u16 = std::ptr::null_mut();
    let mut bytes_returned: u32 = 0;

    let res = WTSQuerySessionInformationW(
        WTS_CURRENT_SERVER_HANDLE,
        session_id,
        info_class,
        &mut buffer,
        &mut bytes_returned,
    );

    if res != 0 && !buffer.is_null() && bytes_returned > 2 {
        let max_words = (bytes_returned as usize) / 2;
        let mut len = 0;
        while len < max_words && *buffer.add(len) != 0 {
            len += 1;
        }

        let slice = std::slice::from_raw_parts(buffer, len);
        let value = String::from_utf16_lossy(slice).trim().to_string();
        WTSFreeMemory(buffer as *mut _);

        if !value.is_empty() {
            return Some(value);
        }
    } else if !buffer.is_null() {
        WTSFreeMemory(buffer as *mut _);
    }

    None
}

const WTS_SESSION_INFO_CLASS: u32 = 24; // WTSSessionInfo -> WTSINFOW
/// Byte offset of WTSINFOW.LogonTime (LARGE_INTEGER, FILETIME units): 8 header bytes, six u32
/// counters, WinStationName[32], Domain[17], UserName[21] UTF-16, aligned to 8, then CurrentTime,
/// DisconnectTime, LastInputTime, LogonTime.
const WTSINFOW_LOGON_TIME_OFFSET: usize = 200;

/// When the user of a WTS session logged on, as Unix seconds. None if Windows does not say.
pub fn query_session_logon_unix(session_id: u32) -> Option<i64> {
    unsafe {
        let mut buffer: *mut u16 = std::ptr::null_mut();
        let mut bytes_returned: u32 = 0;
        let ok = WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            WTS_SESSION_INFO_CLASS,
            &mut buffer,
            &mut bytes_returned,
        ) != 0;
        if buffer.is_null() {
            return None;
        }
        let mut result = None;
        if ok && bytes_returned as usize >= WTSINFOW_LOGON_TIME_OFFSET + 8 {
            let bytes = std::slice::from_raw_parts(buffer as *const u8, bytes_returned as usize);
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[WTSINFOW_LOGON_TIME_OFFSET..WTSINFOW_LOGON_TIME_OFFSET + 8]);
            let filetime = i64::from_le_bytes(raw);
            if filetime > UNIX_EPOCH_FILETIME {
                result = Some((filetime - UNIX_EPOCH_FILETIME) / 10_000_000);
            }
        }
        WTSFreeMemory(buffer as *mut _);
        result
    }
}

unsafe fn query_wts_u16(session_id: u32, info_class: u32) -> Option<u16> {
    let mut buffer: *mut u16 = std::ptr::null_mut();
    let mut bytes_returned: u32 = 0;
    let res = WTSQuerySessionInformationW(
        WTS_CURRENT_SERVER_HANDLE,
        session_id,
        info_class,
        &mut buffer,
        &mut bytes_returned,
    );
    let val = if res != 0 && !buffer.is_null() && bytes_returned >= 2 {
        Some(*buffer)
    } else {
        None
    };
    if !buffer.is_null() {
        WTSFreeMemory(buffer as *mut _);
    }
    val
}

pub fn get_process_session_id(pid: u32, p_session_id: &mut u32) -> bool {
    unsafe { ProcessIdToSessionId(pid, p_session_id as *mut u32) != 0 }
}

pub fn get_current_process_session_id() -> u32 {
    let mut session_id = 0u32;
    if get_process_session_id(unsafe { GetCurrentProcessId() }, &mut session_id) {
        session_id
    } else {
        0
    }
}

pub fn is_session_zero() -> bool {
    get_current_process_session_id() == 0
}

pub fn get_session_username(session_id: u32) -> Option<String> {
    unsafe { query_wts_string(session_id, WTS_USER_NAME) }
}

/// The active interactive session and its user: the console session first, then any other active one.
pub fn get_active_interactive_session() -> Option<(u32, String)> {
    unsafe {
        let console_id = WTSGetActiveConsoleSessionId();
        if console_id != 0xFFFF_FFFF && console_id != 0 {
            if let Some(user) = query_wts_string(console_id, WTS_USER_NAME) {
                return Some((console_id, user));
            }
        }

        let mut session_info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count: u32 = 0;

        if WTSEnumerateSessionsW(
            WTS_CURRENT_SERVER_HANDLE,
            0,
            1,
            &mut session_info,
            &mut count,
        ) != 0
        {
            if !session_info.is_null() && count > 0 {
                let sessions = std::slice::from_raw_parts(session_info, count as usize);
                for s in sessions {
                    if s.session_id != 0 && s.state == WTS_ACTIVE_STATE {
                        if let Some(user) = query_wts_string(s.session_id, WTS_USER_NAME) {
                            WTSFreeMemory(session_info as *mut _);
                            return Some((s.session_id, user));
                        }
                    }
                }
                WTSFreeMemory(session_info as *mut _);
            }
        }
    }

    None
}

pub fn get_active_interactive_session_user() -> Option<String> {
    get_active_interactive_session().map(|(_, user)| user)
}

pub fn get_active_console_username() -> Option<String> {
    get_active_interactive_session_user()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ActiveWtsSession {
    pub session_id: u32,
    pub username: String,
    pub session_type: SessionType,
}

/// Enumerates all active non-Session-0 WTS sessions with usernames and Console/RDP classification.
pub fn enumerate_active_wts_sessions() -> Vec<ActiveWtsSession> {
    let mut sessions = Vec::new();
    unsafe {
        let mut session_info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count: u32 = 0;
        if WTSEnumerateSessionsW(
            WTS_CURRENT_SERVER_HANDLE,
            0,
            1,
            &mut session_info,
            &mut count,
        ) != 0
        {
            if !session_info.is_null() && count > 0 {
                let slice = std::slice::from_raw_parts(session_info, count as usize);
                for s in slice {
                    if s.session_id != 0 && s.state == WTS_ACTIVE_STATE {
                        if let Some(user) = query_wts_string(s.session_id, WTS_USER_NAME) {
                            sessions.push(ActiveWtsSession {
                                session_id: s.session_id,
                                username: user,
                                session_type: classify_session_type(s.session_id),
                            });
                        }
                    }
                }
                WTSFreeMemory(session_info as *mut _);
            }
        }
    }
    sessions.sort_by_key(|s| s.session_id);
    sessions
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionType {
    Console,
    Rdp,
    Service,
    Unknown,
}

impl SessionType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Console => "console",
            Self::Rdp => "rdp",
            Self::Service => "service",
            Self::Unknown => "unknown",
        }
    }
}

pub fn classify_session_type(session_id: u32) -> SessionType {
    if session_id == 0 {
        return SessionType::Service;
    }
    unsafe {
        match query_wts_u16(session_id, WTS_CLIENT_PROTOCOL_TYPE) {
            Some(0) => SessionType::Console,
            Some(2) => SessionType::Rdp,
            Some(_) => SessionType::Rdp,
            None => {
                let console_id = WTSGetActiveConsoleSessionId();
                if console_id != 0xFFFF_FFFF && console_id == session_id {
                    SessionType::Console
                } else {
                    SessionType::Unknown
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessTokenIdentity {
    pub pid: u32,
    pub session_id: Option<u32>,
    pub session_type: SessionType,
    pub user_sid: Option<String>,
    pub user_name: Option<String>,
    pub start_unix_ms: Option<i64>,
    pub attribution_confidence: String,
}

fn filetime_to_unix_ms(ft: windows::Win32::Foundation::FILETIME) -> Option<i64> {
    let raw = ((ft.dwHighDateTime as i64) << 32) | (ft.dwLowDateTime as i64);
    let ticks = raw.checked_sub(UNIX_EPOCH_FILETIME)?;
    Some(ticks / 10_000)
}

pub fn resolve_sid_bytes_to_account(
    sid_ptr: *const c_void,
    sid_len: usize,
) -> (Option<String>, Option<String>) {
    if sid_ptr.is_null() || sid_len < 8 {
        return (None, None);
    }
    let slice = unsafe { std::slice::from_raw_parts(sid_ptr as *const u8, sid_len) };
    let sid_str = crate::etw::parser::parse_sid_bytes(slice);

    unsafe {
        use windows::core::PWSTR;
        use windows::Win32::Security::{LookupAccountSidW, PSID, SID_NAME_USE};

        let mut name_len = 0u32;
        let mut dom_len = 0u32;
        let mut use_kind = SID_NAME_USE::default();
        let _ = LookupAccountSidW(
            windows::core::PCWSTR::null(),
            PSID(sid_ptr as *mut c_void),
            PWSTR::null(),
            &mut name_len,
            PWSTR::null(),
            &mut dom_len,
            &mut use_kind,
        );
        if name_len > 0 {
            let mut name_buf = vec![0u16; name_len as usize];
            let mut dom_buf = vec![0u16; dom_len.max(1) as usize];
            let ok = LookupAccountSidW(
                windows::core::PCWSTR::null(),
                PSID(sid_ptr as *mut c_void),
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                PWSTR(dom_buf.as_mut_ptr()),
                &mut dom_len,
                &mut use_kind,
            )
            .is_ok();
            if ok {
                let user = String::from_utf16_lossy(&name_buf[..name_len as usize])
                    .trim_end_matches('\0')
                    .to_string();
                let dom = String::from_utf16_lossy(&dom_buf[..dom_len as usize])
                    .trim_end_matches('\0')
                    .to_string();
                let acct = if dom.is_empty() {
                    user
                } else {
                    format!("{dom}\\{user}")
                };
                return (sid_str, Some(acct));
            }
        }
    }
    (sid_str, None)
}

/// Queries the actual token user SID, WTS session ID, session type, and creation time for a live PID.
/// Never substitutes the console user for Session 0 services or exited processes.
pub fn query_process_token_identity(pid: u32) -> ProcessTokenIdentity {
    use windows::Win32::Foundation::{CloseHandle, FILETIME};
    use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut session_id_val = 0u32;
    let has_session = get_process_session_id(pid, &mut session_id_val);
    let session_id = has_session.then_some(session_id_val);
    let session_type = session_id
        .map(classify_session_type)
        .unwrap_or(SessionType::Unknown);

    let mut start_unix_ms = None;
    let mut user_sid = None;
    let mut user_name = None;
    let mut confidence = "unknown".to_string();

    unsafe {
        if let Ok(proc_h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            let mut creation = FILETIME::default();
            let mut exit = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();
            if GetProcessTimes(proc_h, &mut creation, &mut exit, &mut kernel, &mut user).is_ok() {
                start_unix_ms = filetime_to_unix_ms(creation);
            }

            let mut token_h = windows::Win32::Foundation::HANDLE::default();
            if OpenProcessToken(proc_h, TOKEN_QUERY, &mut token_h).is_ok() {
                let mut needed = 0u32;
                let _ = GetTokenInformation(token_h, TokenUser, None, 0, &mut needed);
                if needed > 0 {
                    let mut buf = vec![0u8; needed as usize];
                    if GetTokenInformation(
                        token_h,
                        TokenUser,
                        Some(buf.as_mut_ptr() as *mut c_void),
                        needed,
                        &mut needed,
                    )
                    .is_ok()
                    {
                        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
                        let sid_ptr = tu.User.Sid.0 as *const c_void;
                        let sid_offset = (sid_ptr as usize).saturating_sub(buf.as_ptr() as usize);
                        let sid_len = buf.len().saturating_sub(sid_offset);
                        let (sid_opt, acct_opt) = resolve_sid_bytes_to_account(sid_ptr, sid_len);
                        user_sid = sid_opt;
                        user_name = acct_opt;
                        if user_sid.is_some() || user_name.is_some() {
                            confidence = "token_exact".to_string();
                        }
                    }
                }
                let _ = CloseHandle(token_h);
            }
            let _ = CloseHandle(proc_h);
        }
    }

    if user_name.is_none() {
        match session_id {
            Some(0) => {
                user_name = Some("NT AUTHORITY\\SYSTEM".to_string());
                if user_sid.is_none() {
                    user_sid = Some("S-1-5-18".to_string());
                }
                confidence = "wts_session".to_string();
            }
            Some(sid) if has_session => {
                if let Some(wts_user) = get_session_username(sid) {
                    user_name = Some(wts_user);
                    confidence = "wts_session".to_string();
                }
            }
            _ => {}
        }
    }

    ProcessTokenIdentity {
        pid,
        session_id,
        session_type,
        user_sid,
        user_name,
        start_unix_ms,
        attribution_confidence: confidence,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessInstance {
    pub process_guid: String,
    pub boot_id: String,
    pub pid: u32,
    pub parent_pid: u32,
    pub parent_process_guid: Option<String>,
    pub image_path: String,
    pub process_name: String,
    pub command_line: String,
    pub session_id: Option<u32>,
    pub session_type: SessionType,
    pub user_sid: Option<String>,
    pub user_name: Option<String>,
    pub attribution_confidence: String,
    pub start_unix_ms: i64,
    pub stop_unix_ms: Option<i64>,
}

impl ProcessInstance {
    /// Fills in what the kernel's own record of the start knows better.
    fn complete(&mut self, details: &EtwProcessDetails) {
        // Windows is asked for the command line by process id, which may belong to another program by then.
        // Only a reply that goes on where the record was cut off says more than the record.
        if !self.command_line.starts_with(&details.command_line) {
            self.command_line = details.command_line.clone();
        }
        // A token that could be read says the same as the record. Everything else was a guess.
        if self.attribution_confidence != "token_exact" {
            let sid = &details.user_sid;
            let (sid, name) = resolve_sid_bytes_to_account(sid.as_ptr().cast(), sid.len());
            if sid.is_some() {
                self.user_sid = sid;
                self.user_name = name.or_else(|| self.user_name.take());
                self.attribution_confidence = "kernel_event".to_string();
            }
        }
    }
}

pub fn compute_process_guid(
    boot_id: &str,
    pid: u32,
    start_unix_ms: i64,
    image_path: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(boot_id.as_bytes());
    hasher.update(b":");
    hasher.update(pid.to_le_bytes());
    hasher.update(b":");
    hasher.update(start_unix_ms.to_le_bytes());
    hasher.update(b":");
    hasher.update(image_path.to_ascii_lowercase().as_bytes());
    let digest = hasher.finalize();
    hex_uuid_v5_like(&digest[..16])
}

fn hex_uuid_v5_like(b: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3],
        b[4], b[5],
        (b[6] & 0x0f) | 0x50, b[7],
        (b[8] & 0x3f) | 0x80, b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn extract_process_name(image_path: &str) -> String {
    image_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(image_path)
        .to_string()
}

/// Boot-scoped process table retained across 180-second windows so long-lived processes
/// and recently exited processes resolve with accurate actor user/session without PID-reuse mixups.
pub struct ProcessRegistry {
    boot_id: String,
    by_guid: HashMap<String, ProcessInstance>,
    by_pid: HashMap<u32, Vec<String>>,
    /// Records of starts that are not known here yet.
    early_details: Vec<EtwProcessDetails>,
    /// Starts that have their record. The next one with the same process id belongs to another program.
    detailed: HashSet<String>,
}

static GLOBAL_PROCESS_REGISTRY: OnceLock<Arc<Mutex<ProcessRegistry>>> = OnceLock::new();

impl ProcessRegistry {
    pub fn new(boot_id: impl Into<String>) -> Self {
        Self {
            boot_id: boot_id.into(),
            by_guid: HashMap::new(),
            by_pid: HashMap::new(),
            early_details: Vec::new(),
            detailed: HashSet::new(),
        }
    }

    pub fn global() -> &'static Arc<Mutex<ProcessRegistry>> {
        GLOBAL_PROCESS_REGISTRY.get_or_init(|| {
            let boot_id = format!(
                "boot-{}",
                crate::core::window::current_boot_time_unix_secs()
            );
            Arc::new(Mutex::new(Self::new(boot_id)))
        })
    }

    pub fn set_boot_id(&mut self, boot_id: impl Into<String>) {
        self.boot_id = boot_id.into();
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    /// Adds the running processes this registry does not know. Start events get lost when Windows
    /// produces them faster than they are read, so the service repeats this in every cycle.
    pub fn seed_from_os(&mut self) {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };

        let now_ms = Utc::now().timestamp_millis();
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
                        let exe_name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                        let pid = entry.th32ProcessID;
                        let known = self
                            .resolve_at(pid, now_ms)
                            .is_some_and(|p| p.process_name.eq_ignore_ascii_case(&exe_name));
                        // PID 0 is the idle loop. Windows also lists closed connections under it.
                        if pid != 0 && !known {
                            let ident = query_process_token_identity(pid);
                            // The full path, as in the start event, gives the process the same GUID.
                            let image_path =
                                crate::collectors::process_watcher::query_process_full_image_path(
                                    pid,
                                )
                                .unwrap_or(exe_name);
                            self.record_start(
                                pid,
                                entry.th32ParentProcessID,
                                image_path,
                                String::new(),
                                ident.start_unix_ms.unwrap_or(now_ms),
                                ident.user_sid,
                                ident.user_name,
                                ident.session_id,
                                ident.session_type,
                                &ident.attribution_confidence,
                            );
                        }
                        if Process32NextW(snapshot, &mut entry).is_err() {
                            break;
                        }
                    }
                }
                let _ = CloseHandle(snapshot);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_start(
        &mut self,
        pid: u32,
        parent_pid: u32,
        image_path: String,
        command_line: String,
        start_unix_ms: i64,
        user_sid: Option<String>,
        user_name: Option<String>,
        session_id: Option<u32>,
        session_type: SessionType,
        confidence: &str,
    ) -> ProcessInstance {
        let parent_guid = self
            .resolve_at(parent_pid, start_unix_ms)
            .map(|p| p.process_guid);
        let guid = compute_process_guid(&self.boot_id, pid, start_unix_ms, &image_path);

        // Close out any prior live incarnation for the same PID if OS missed a stop event
        if let Some(list) = self.by_pid.get(&pid).cloned() {
            for existing_guid in list {
                if existing_guid != guid {
                    if let Some(existing) = self.by_guid.get_mut(&existing_guid) {
                        if existing.stop_unix_ms.is_none() {
                            existing.stop_unix_ms = Some(start_unix_ms.saturating_sub(1));
                        }
                    }
                }
            }
        }

        let rec = ProcessInstance {
            process_guid: guid.clone(),
            boot_id: self.boot_id.clone(),
            pid,
            parent_pid,
            parent_process_guid: parent_guid,
            process_name: extract_process_name(&image_path),
            image_path,
            command_line,
            session_id,
            session_type,
            user_sid,
            user_name,
            attribution_confidence: confidence.to_string(),
            start_unix_ms,
            stop_unix_ms: None,
        };
        self.by_guid.insert(guid.clone(), rec.clone());
        let entry = self.by_pid.entry(pid).or_default();
        if !entry.contains(&guid) {
            entry.push(guid);
        }
        if self.by_guid.len() > MAX_PROCESS_HISTORY_RECORDS {
            self.prune_expired(start_unix_ms);
        }
        rec
    }

    pub fn ingest_etw_start(&mut self, ps: &EtwProcessStart) -> ProcessInstance {
        let start_ms = ps.timestamp.timestamp_millis();
        let mut ident = query_process_token_identity(ps.pid);
        // A program that started after this event only got the process id of the one that has ended.
        if ident
            .start_unix_ms
            .is_some_and(|started| started > start_ms)
        {
            ident = ProcessTokenIdentity {
                pid: ps.pid,
                session_id: None,
                session_type: SessionType::Unknown,
                user_sid: None,
                user_name: None,
                start_unix_ms: None,
                attribution_confidence: "unknown".to_string(),
            };
        }
        // Short-lived programs are gone before their token can be read. The kernel event still names the
        // session, and a child normally runs under the token of its parent.
        if let (None, Some(session)) = (ident.session_id, ps.session_id) {
            ident.session_id = Some(session);
            ident.session_type = classify_session_type(session);
        }
        if ident.attribution_confidence == "unknown" && ps.user_sid.is_none() {
            if let Some(parent) = self
                .resolve_at(ps.parent_pid, start_ms)
                .filter(|p| p.session_id == ident.session_id && p.user_sid.is_some())
            {
                ident.user_sid = parent.user_sid;
                ident.user_name = parent.user_name;
                ident.attribution_confidence = "parent_process".to_string();
            }
        }
        let user_sid = ident.user_sid.or_else(|| ps.user_sid.clone());
        let user_name = ident.user_name;
        let confidence = if ident.attribution_confidence != "unknown" {
            ident.attribution_confidence
        } else if user_sid.is_some() {
            "etw_sid".to_string()
        } else {
            "unknown".to_string()
        };
        let mut started = self.record_start(
            ps.pid,
            ps.parent_pid,
            ps.image_name.clone(),
            ps.command_line.clone(),
            ident.start_unix_ms.unwrap_or(start_ms),
            user_sid,
            user_name,
            ident.session_id,
            ident.session_type,
            &confidence,
        );
        let distance =
            |d: &EtwProcessDetails| (d.timestamp - ps.timestamp).num_milliseconds().abs();
        let early = (0..self.early_details.len())
            .filter(|&i| self.early_details[i].pid == ps.pid)
            .min_by_key(|&i| distance(&self.early_details[i]))
            .filter(|&i| distance(&self.early_details[i]) < 1_000);
        if let Some(i) = early {
            let details = self.early_details.swap_remove(i);
            self.add_details(&details);
            if let Some(completed) = self.by_guid.get(&started.process_guid) {
                started = completed.clone();
            }
        }
        started
    }

    /// Completes a start with the kernel's own record of it. The two come from different trace sessions,
    /// so either can be first.
    pub fn add_details(&mut self, details: &EtwProcessDetails) {
        let at = details.timestamp.timestamp_millis();
        let distance = |p: &ProcessInstance| (p.start_unix_ms - at).abs();
        let guid = self
            .by_pid
            .get(&details.pid)
            .into_iter()
            .flatten()
            .filter(|guid| !self.detailed.contains(*guid))
            .filter_map(|guid| self.by_guid.get(guid))
            .filter(|p| distance(p) < 1_000)
            .min_by_key(|p| distance(p))
            .map(|p| p.process_guid.clone());
        match guid.and_then(|guid| self.by_guid.get_mut(&guid)) {
            Some(started) => {
                started.complete(details);
                self.detailed.insert(started.process_guid.clone());
            }
            None => {
                self.early_details
                    .retain(|d| at - d.timestamp.timestamp_millis() < 60_000);
                self.early_details.push(details.clone());
            }
        }
    }

    pub fn record_stop(&mut self, pid: u32, stop_unix_ms: i64) {
        if let Some(guids) = self.by_pid.get(&pid) {
            if let Some(last_guid) = guids.iter().rev().find(|g| {
                self.by_guid
                    .get(*g)
                    .is_some_and(|p| p.stop_unix_ms.is_none() && p.start_unix_ms <= stop_unix_ms)
            }) {
                if let Some(proc_rec) = self.by_guid.get_mut(last_guid) {
                    proc_rec.stop_unix_ms = Some(stop_unix_ms);
                }
            }
        }
    }

    /// Resolves a PID at a specific timestamp `at_unix_ms`, distinguishing exited instances
    /// from later processes that reused the same PID.
    pub fn resolve_at(&self, pid: u32, at_unix_ms: i64) -> Option<ProcessInstance> {
        let guids = self.by_pid.get(&pid)?;
        // Newest first. An exact lifetime match wins, because Windows can reuse a PID within
        // milliseconds; only then the grace for delayed events applies.
        [(0, 0), (2_000, 5_000)]
            .into_iter()
            .find_map(|(early_ms, late_ms)| {
                guids
                    .iter()
                    .rev()
                    .filter_map(|guid| self.by_guid.get(guid))
                    .find(|rec| {
                        rec.start_unix_ms <= at_unix_ms + early_ms
                            && rec
                                .stop_unix_ms
                                .is_none_or(|stop_ms| at_unix_ms <= stop_ms + late_ms)
                    })
            })
            .cloned()
    }

    pub fn resolve_by_guid(&self, guid: &str) -> Option<ProcessInstance> {
        self.by_guid.get(guid).cloned()
    }

    pub fn prune_expired(&mut self, now_ms: i64) {
        let cutoff = now_ms - EXITED_PROCESS_RETENTION_MS;
        let remove_guids: Vec<String> = self
            .by_guid
            .iter()
            .filter(|(_, p)| p.stop_unix_ms.is_some_and(|s| s < cutoff))
            .map(|(g, _)| g.clone())
            .collect();
        for guid in remove_guids {
            self.detailed.remove(&guid);
            if let Some(rec) = self.by_guid.remove(&guid) {
                if let Some(list) = self.by_pid.get_mut(&rec.pid) {
                    list.retain(|g| g != &guid);
                    if list.is_empty() {
                        self.by_pid.remove(&rec.pid);
                    }
                }
            }
        }
    }

    pub fn len(&self) -> usize {
        self.by_guid.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_guid.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActivityInterval {
    pub start_ms: i64,
    pub end_ms: i64,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BrokerSessionPartition {
    pub session_id: u32,
    pub username: String,
    pub session_type: SessionType,
    pub clipboard_changes_delta: u64,
    pub clipboard_last_app: Option<String>,
    pub active_ms_delta: u64,
    pub idle_ms_delta: u64,
    pub activity_intervals: Vec<ActivityInterval>,
    pub last_idle_seconds: f64,
    pub is_user_active: bool,
    pub last_heartbeat_ms: i64,
}

/// Thread-safe per-session interactive telemetry store bridged from concurrent
/// per-session `insiedr-broker` instances over authenticated Named Pipe IPC.
#[derive(Default)]
pub struct BrokerSessionStore {
    sessions: HashMap<u32, BrokerSessionPartition>,
}

static GLOBAL_BROKER_STORE: OnceLock<Mutex<BrokerSessionStore>> = OnceLock::new();

impl BrokerSessionStore {
    pub fn global() -> &'static Mutex<BrokerSessionStore> {
        GLOBAL_BROKER_STORE.get_or_init(|| Mutex::new(Self::default()))
    }

    pub fn new() -> Self {
        Self::default()
    }

    fn ensure_entry(
        &mut self,
        session_id: u32,
        username: &str,
        now_ms: i64,
    ) -> &mut BrokerSessionPartition {
        let stype = classify_session_type(session_id);
        self.sessions
            .entry(session_id)
            .or_insert_with(|| BrokerSessionPartition {
                session_id,
                username: username.to_string(),
                session_type: stype,
                clipboard_changes_delta: 0,
                clipboard_last_app: None,
                active_ms_delta: 0,
                idle_ms_delta: 0,
                activity_intervals: Vec::new(),
                last_idle_seconds: 0.0,
                is_user_active: true,
                last_heartbeat_ms: now_ms,
            })
    }

    pub fn record_clipboard(
        &mut self,
        session_id: u32,
        username: &str,
        changes_delta: u64,
        foreground_app: Option<String>,
        now_ms: i64,
    ) {
        let entry = self.ensure_entry(session_id, username, now_ms);
        entry.username = username.to_string();
        entry.clipboard_changes_delta = entry.clipboard_changes_delta.saturating_add(changes_delta);
        if foreground_app.is_some() {
            entry.clipboard_last_app = foreground_app;
        }
        entry.last_heartbeat_ms = now_ms;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_activity(
        &mut self,
        session_id: u32,
        username: &str,
        idle_seconds: f64,
        is_user_active: bool,
        active_ms_delta: u64,
        idle_ms_delta: u64,
        now_ms: i64,
    ) {
        let total_ms = active_ms_delta.saturating_add(idle_ms_delta) as i64;
        let start_ms = now_ms.saturating_sub(total_ms);
        self.record_activity_interval(
            session_id,
            username,
            idle_seconds,
            is_user_active,
            active_ms_delta,
            idle_ms_delta,
            start_ms,
            now_ms,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_activity_interval(
        &mut self,
        session_id: u32,
        username: &str,
        idle_seconds: f64,
        is_user_active: bool,
        active_ms_delta: u64,
        idle_ms_delta: u64,
        interval_start_ms: i64,
        interval_end_ms: i64,
    ) {
        let now_ms = interval_end_ms;
        let entry = self.ensure_entry(session_id, username, now_ms);
        entry.username = username.to_string();
        entry.last_idle_seconds = idle_seconds;
        entry.is_user_active = is_user_active;
        entry.active_ms_delta = entry.active_ms_delta.saturating_add(active_ms_delta);
        entry.idle_ms_delta = entry.idle_ms_delta.saturating_add(idle_ms_delta);
        if interval_end_ms > interval_start_ms {
            if entry.activity_intervals.len() >= 512 {
                entry.activity_intervals.remove(0);
            }
            entry.activity_intervals.push(ActivityInterval {
                start_ms: interval_start_ms,
                end_ms: interval_end_ms,
                active: is_user_active,
            });
        }
        entry.last_heartbeat_ms = now_ms;
    }

    /// Drains current per-session deltas cleanly while keeping recent active sessions
    /// valid up to `stale_after_ms` (e.g. 240_000 ms).
    pub fn drain_recent_sessions(
        &mut self,
        now_ms: i64,
        stale_after_ms: i64,
    ) -> Vec<BrokerSessionPartition> {
        self.sessions
            .retain(|_, p| now_ms.saturating_sub(p.last_heartbeat_ms) <= stale_after_ms);
        let mut snapshot: Vec<BrokerSessionPartition> = self
            .sessions
            .values_mut()
            .map(|p| {
                let cloned = p.clone();
                p.clipboard_changes_delta = 0;
                p.active_ms_delta = 0;
                p.idle_ms_delta = 0;
                p.activity_intervals.clear();
                cloned
            })
            .collect();
        snapshot.sort_by_key(|p| p.session_id);
        snapshot
    }

    /// Peeks clipboard delta for all fresh interactive sessions without consuming activity counters,
    /// resetting ONLY `clipboard_changes_delta`.
    pub fn drain_clipboard_sessions(
        &mut self,
        now_ms: i64,
        stale_after_ms: i64,
    ) -> Vec<BrokerSessionPartition> {
        self.sessions
            .retain(|_, p| now_ms.saturating_sub(p.last_heartbeat_ms) <= stale_after_ms);
        let mut out: Vec<BrokerSessionPartition> = self
            .sessions
            .values_mut()
            .map(|p| {
                let cloned = p.clone();
                p.clipboard_changes_delta = 0;
                cloned
            })
            .collect();
        out.sort_by_key(|p| p.session_id);
        out
    }

    /// Peeks activity deltas for all fresh interactive sessions, resetting ONLY `active_ms_delta` / `idle_ms_delta`.
    pub fn drain_activity_sessions(
        &mut self,
        now_ms: i64,
        stale_after_ms: i64,
    ) -> Vec<BrokerSessionPartition> {
        self.sessions
            .retain(|_, p| now_ms.saturating_sub(p.last_heartbeat_ms) <= stale_after_ms);
        let mut out: Vec<BrokerSessionPartition> = self
            .sessions
            .values_mut()
            .map(|p| {
                let cloned = p.clone();
                p.active_ms_delta = 0;
                p.idle_ms_delta = 0;
                p.activity_intervals.clear();
                cloned
            })
            .collect();
        out.sort_by_key(|p| p.session_id);
        out
    }

    pub fn active_session_count(&self, now_ms: i64, stale_after_ms: i64) -> usize {
        self.sessions
            .values()
            .filter(|p| now_ms.saturating_sub(p.last_heartbeat_ms) <= stale_after_ms)
            .count()
    }

    pub fn connected_session_ids(&self, now_ms: i64, stale_after_ms: i64) -> Vec<u32> {
        let mut ids: Vec<u32> = self
            .sessions
            .values()
            .filter(|p| now_ms.saturating_sub(p.last_heartbeat_ms) <= stale_after_ms)
            .map(|p| p.session_id)
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        process: *mut std::ffi::c_void,
        class: u32,
        info: *mut std::ffi::c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}

/// Command line of a running process. `None` if it has already exited or is protected.
pub fn query_process_command_line(pid: u32) -> Option<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    if pid <= 4 {
        return None;
    }
    // The reply is a UNICODE_STRING followed by its text. u64 keeps it aligned.
    let mut buffer = vec![0u64; 512];
    let mut status = -1;
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        for _ in 0..2 {
            let mut returned = 0u32;
            let length = (buffer.len() * 8) as u32;
            status = NtQueryInformationProcess(
                handle.0,
                PROCESS_COMMAND_LINE_INFORMATION,
                buffer.as_mut_ptr().cast(),
                length,
                &mut returned,
            );
            if status >= 0 || returned <= length {
                break;
            }
            buffer = vec![0u64; returned as usize / 8 + 1];
        }
        let _ = CloseHandle(handle);
    }
    if status < 0 {
        return None;
    }
    let header = std::mem::size_of::<usize>() * 2;
    let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_le_bytes()).collect();
    let text_len = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
    let text = bytes.get(header..header + text_len)?;
    let units: Vec<u16> = text
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line_of_a_running_process_is_readable() {
        let own = query_process_command_line(std::process::id()).expect("own command line");
        let exe = std::env::current_exe().unwrap();
        assert!(
            own.contains(&*exe.file_stem().unwrap().to_string_lossy()),
            "{own}"
        );
        assert!(query_process_command_line(4).is_none());
    }

    #[test]
    fn test_get_active_interactive_session_user_validity() {
        let user = get_active_interactive_session_user();
        if let Some(ref username) = user {
            assert!(!username.is_empty());
            assert!(!username.contains('\0'));
            assert_eq!(username, username.trim());
            if let Ok(env_user) = std::env::var("USERNAME") {
                if !env_user.is_empty() && env_user != "SYSTEM" {
                    assert_eq!(username.to_lowercase(), env_user.to_lowercase());
                }
            }
        }
    }

    #[test]
    fn test_query_wts_string_handles_invalid_session() {
        unsafe {
            let res = query_wts_string(0x0FFF_FFFF, WTS_USER_NAME);
            assert!(res.is_none());
        }
    }

    #[test]
    fn test_current_process_session_query() {
        let sid = get_current_process_session_id();
        assert_eq!(sid == 0, is_session_zero());
        let ident = query_process_token_identity(unsafe { GetCurrentProcessId() });
        assert_eq!(ident.session_id, Some(sid));
        assert!(ident.user_sid.is_some());
    }

    #[test]
    fn process_registry_preserves_cross_window_identity_and_handles_pid_reuse() {
        let mut reg = ProcessRegistry::new("boot-100");
        // Window 1 (t=10s): Alice starts explorer.exe (Console Session 1) and Bob starts robocopy.exe (RDP Session 2)
        let explorer = reg.record_start(
            4200,
            1000,
            r"C:\Windows\explorer.exe".into(),
            "explorer.exe".into(),
            10_000,
            Some("S-1-5-21-1001".into()),
            Some("CORP\\alice".into()),
            Some(1),
            SessionType::Console,
            "token_exact",
        );
        let robocopy_rdp = reg.record_start(
            8100,
            4200,
            r"C:\Windows\System32\robocopy.exe".into(),
            "robocopy.exe C:\\data E:\\out".into(),
            12_000,
            Some("S-1-5-21-2002".into()),
            Some("CORP\\bob".into()),
            Some(2),
            SessionType::Rdp,
            "token_exact",
        );

        // Window 2 (t=220s): Bob's robocopy is STILL running and inherits parent guid across windows
        let resolved_bob = reg.resolve_at(8100, 220_000).unwrap();
        assert_eq!(resolved_bob.process_guid, robocopy_rdp.process_guid);
        assert_eq!(resolved_bob.user_name.as_deref(), Some("CORP\\bob"));
        assert_eq!(resolved_bob.session_type, SessionType::Rdp);
        assert_eq!(
            resolved_bob.parent_process_guid,
            Some(explorer.process_guid.clone())
        );

        // Bob exits at t=230s; OS reuses PID 8100 for Service account at t=260s
        reg.record_stop(8100, 230_000);
        let svc_reuse = reg.record_start(
            8100,
            500,
            r"C:\Windows\System32\svchost.exe".into(),
            "svchost.exe -k netsvcs".into(),
            260_000,
            Some("S-1-5-18".into()),
            Some("NT AUTHORITY\\SYSTEM".into()),
            Some(0),
            SessionType::Service,
            "token_exact",
        );

        // Historical query at t=225s still resolves Bob, query at t=270s resolves SYSTEM (never mixing PIDs)
        assert_eq!(
            reg.resolve_at(8100, 225_000).unwrap().process_guid,
            robocopy_rdp.process_guid
        );
        assert_eq!(
            reg.resolve_at(8100, 270_000).unwrap().process_guid,
            svc_reuse.process_guid
        );
        assert_ne!(robocopy_rdp.process_guid, svc_reuse.process_guid);

        // A PID reused within the grace period keeps both processes apart.
        reg.record_stop(8100, 300_000);
        let next = reg.record_start(
            8100,
            500,
            "net.exe".into(),
            String::new(),
            300_100,
            None,
            None,
            None,
            SessionType::Unknown,
            "unknown",
        );
        let at = |ms| reg.resolve_at(8100, ms).unwrap().process_guid;
        assert_eq!(at(299_900), svc_reuse.process_guid);
        assert_eq!(at(300_100), next.process_guid);
        assert_eq!(at(300_050), next.process_guid);
    }

    #[test]
    fn repeated_seeding_adds_lost_processes_and_keeps_known_ones() {
        let me = unsafe { GetCurrentProcessId() };
        let mut reg = ProcessRegistry::new("boot-seed");
        reg.seed_from_os();
        let now = Utc::now().timestamp_millis();
        let first = reg.resolve_at(me, now).unwrap();
        assert!(first.image_path.contains('\\'), "{}", first.image_path);
        assert!(reg.resolve_at(0, now).is_none());
        reg.seed_from_os();
        assert_eq!(reg.resolve_at(me, now).unwrap(), first);
    }

    #[test]
    fn exited_process_gets_session_from_the_kernel_and_user_from_its_parent() {
        let mut reg = ProcessRegistry::new("boot-short");
        reg.record_start(
            4_000_000_000,
            4,
            r"C:\Windows\explorer.exe".into(),
            String::new(),
            1_000,
            Some("S-1-5-21-101".into()),
            Some("CORP\\alice".into()),
            Some(3),
            SessionType::Console,
            "token_exact",
        );
        let mut start = EtwProcessStart {
            pid: 4_000_000_004, // no such process
            parent_pid: 4_000_000_000,
            image_name: r"C:\Windows\System32\ROUTE.EXE".into(),
            command_line: String::new(),
            user_sid: None,
            session_id: Some(3),
            timestamp: chrono::DateTime::from_timestamp_millis(2_000).unwrap(),
        };
        let short = reg.ingest_etw_start(&start);
        assert_eq!(short.session_id, Some(3));
        assert_eq!(short.user_name.as_deref(), Some("CORP\\alice"));
        assert_eq!(short.attribution_confidence, "parent_process");

        // A child in another session runs under another token, so nothing is guessed.
        start.session_id = Some(9);
        let other = reg.ingest_etw_start(&start);
        assert_eq!(other.session_id, Some(9));
        assert_eq!(other.user_name, None);
        assert_eq!(other.attribution_confidence, "unknown");

        // The kernel's own record names the account and the command line, before or after the start.
        let mut details = EtwProcessDetails {
            pid: 4_000_000_004,
            user_sid: vec![1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0], // SYSTEM
            command_line: "route print".into(),
            timestamp: start.timestamp,
        };
        reg.add_details(&details);
        let late = reg.resolve_at(4_000_000_004, 2_000).unwrap();
        assert_eq!(late.command_line, "route print");
        assert_eq!(late.user_sid.as_deref(), Some("S-1-5-18"));
        assert!(late.user_name.is_some());
        assert_eq!(late.attribution_confidence, "kernel_event");

        // Windows gives the id of an ended process to the next one at once. Each start keeps its own record.
        start.pid = 4_000_000_008;
        details.pid = start.pid;
        let at = |ms| chrono::DateTime::from_timestamp_millis(ms).unwrap();
        for (ms, command) in [(5_000, "first"), (5_300, "second"), (5_600, "third")] {
            details.timestamp = at(ms);
            details.command_line = command.into();
            reg.add_details(&details);
        }
        for (ms, command) in [(5_001, "first"), (5_301, "second"), (5_601, "third")] {
            start.timestamp = at(ms);
            let early = reg.ingest_etw_start(&start);
            assert_eq!(early.command_line, command);
            assert_eq!(early.user_sid.as_deref(), Some("S-1-5-18"));
        }
        details.timestamp = at(5_900);
        details.command_line = "fourth".into();
        reg.add_details(&details); // of a start still on its way, not of the third
        let third = reg.resolve_at(start.pid, 5_700).unwrap();
        assert_eq!(third.command_line, "third");

        // This process id belongs to a program that is running now, not to the one the event is about.
        start.pid = std::process::id();
        start.timestamp = at(6_000);
        start.command_line = "asked too late".into();
        let reused = reg.ingest_etw_start(&start);
        assert_eq!(reused.start_unix_ms, 6_000);
        assert_ne!(reused.attribution_confidence, "token_exact");
        details.pid = start.pid;
        details.timestamp = at(6_001);
        details.command_line = "the right one".into();
        reg.add_details(&details);
        let reused = reg.resolve_at(start.pid, 6_000).unwrap();
        assert_eq!(reused.command_line, "the right one");
        assert_eq!(reused.attribution_confidence, "kernel_event");
    }

    #[test]
    fn broker_session_store_connected_session_ids_filters_stale_and_sorts() {
        let mut store = BrokerSessionStore::new();
        let now = 100_000i64;
        store.record_activity(3, "charlie", 1.0, true, 1000, 0, now - 5_000);
        store.record_clipboard(1, "alice", 2, Some("notepad.exe".into()), now - 25_000);
        store.record_activity(2, "bob", 10.0, true, 1000, 0, now - 35_000);

        let connected = store.connected_session_ids(now, 30_000);
        assert_eq!(connected, vec![1, 3]);
    }

    #[test]
    fn compute_missing_sessions_returns_uncovered_sorted() {
        let active = vec![
            ActiveWtsSession {
                session_id: 2,
                username: "bob".to_string(),
                session_type: SessionType::Rdp,
            },
            ActiveWtsSession {
                session_id: 1,
                username: "alice".to_string(),
                session_type: SessionType::Console,
            },
            ActiveWtsSession {
                session_id: 4,
                username: "dave".to_string(),
                session_type: SessionType::Rdp,
            },
        ];
        let mut running = std::collections::HashSet::new();
        running.insert(2);

        let missing = compute_missing_sessions(&active, &running);
        let missing_ids: Vec<u32> = missing.iter().map(|s| s.session_id).collect();
        assert_eq!(missing_ids, vec![1, 4]);
    }

    #[test]
    fn broker_coverage_report_round_trips_json() {
        let report = BrokerCoverageReport {
            active_sessions: vec![ActiveWtsSession {
                session_id: 1,
                username: "alice".to_string(),
                session_type: SessionType::Console,
            }],
            running_broker_sessions: vec![1],
            running_brokers: vec![(4321, 1)],
            missing_sessions: Vec::new(),
            session_zero_pids: Vec::new(),
            supervisor_privilege_unavailable: false,
            last_supervisor_error: None,
        };
        let json = serde_json::to_string(&report).unwrap();
        let parsed: BrokerCoverageReport = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, report);
    }

    #[test]
    fn cooldown_for_attempt_tiered_backoff() {
        assert_eq!(
            cooldown_for_attempt(0, false),
            std::time::Duration::from_secs(5)
        );
        assert_eq!(
            cooldown_for_attempt(1, false),
            std::time::Duration::from_secs(5)
        );
        assert_eq!(
            cooldown_for_attempt(2, false),
            std::time::Duration::from_secs(30)
        );
        assert_eq!(
            cooldown_for_attempt(5, false),
            std::time::Duration::from_secs(30)
        );
        assert_eq!(
            cooldown_for_attempt(1, true),
            std::time::Duration::from_secs(60)
        );
        assert_eq!(
            cooldown_for_attempt(4, true),
            std::time::Duration::from_secs(60)
        );
    }

    #[test]
    fn format_session_errors_summary_avoids_multi_session_clobbering() {
        let mut errs = HashMap::new();
        errs.insert(
            2,
            SessionSupervisorError {
                privilege_unavailable: false,
                message: "session 2: WTSQueryUserToken failed (Win32 error 1008)".to_string(),
            },
        );
        errs.insert(
            1,
            SessionSupervisorError {
                privilege_unavailable: true,
                message: "session 1: WTSQueryUserToken failed (Win32 error 1314)".to_string(),
            },
        );
        let (priv_unavail, summary) = format_session_errors_summary(&errs);
        assert!(priv_unavail);
        let msg = summary.unwrap();
        assert!(msg.contains("session 1"), "{msg}");
        assert!(msg.contains("session 2"), "{msg}");

        errs.remove(&2);
        let (priv_unavail_after, summary_after) = format_session_errors_summary(&errs);
        assert!(priv_unavail_after);
        assert!(summary_after.unwrap().contains("session 1"));

        errs.remove(&1);
        let (priv_unavail_clear, summary_clear) = format_session_errors_summary(&errs);
        assert!(!priv_unavail_clear);
        assert!(summary_clear.is_none());
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrokerCoverageReport {
    pub active_sessions: Vec<ActiveWtsSession>,
    pub running_broker_sessions: Vec<u32>,
    pub running_brokers: Vec<(u32, u32)>,
    pub missing_sessions: Vec<ActiveWtsSession>,
    pub session_zero_pids: Vec<u32>,
    pub supervisor_privilege_unavailable: bool,
    pub last_supervisor_error: Option<String>,
}

const ERROR_PRIVILEGE_NOT_HELD_CODE: u32 = 1314;

#[derive(Debug, Clone, Copy)]
struct AttemptState {
    last_attempt: std::time::Instant,
    consecutive_failures: u32,
    privilege_not_held: bool,
}

#[derive(Debug, Clone)]
struct SessionSupervisorError {
    privilege_unavailable: bool,
    message: String,
}

static SUPERVISOR_LOCK: Mutex<()> = Mutex::new(());
static SUPERVISOR_PRIVILEGE_UNAVAILABLE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static LAST_SUPERVISOR_ERROR: Mutex<Option<String>> = Mutex::new(None);
static SESSION_ERRORS: Mutex<Option<HashMap<u32, SessionSupervisorError>>> = Mutex::new(None);
static LAST_ATTEMPT: Mutex<Option<HashMap<u32, AttemptState>>> = Mutex::new(None);

fn cooldown_for_attempt(
    consecutive_failures: u32,
    privilege_not_held: bool,
) -> std::time::Duration {
    if privilege_not_held {
        std::time::Duration::from_secs(60)
    } else if consecutive_failures >= 2 {
        std::time::Duration::from_secs(30)
    } else {
        std::time::Duration::from_secs(5)
    }
}

fn format_session_errors_summary(
    errs: &HashMap<u32, SessionSupervisorError>,
) -> (bool, Option<String>) {
    if errs.is_empty() {
        return (false, None);
    }
    let any_priv = errs.values().any(|e| e.privilege_unavailable);
    let mut keys: Vec<u32> = errs.keys().copied().collect();
    keys.sort_unstable();
    let joined = keys
        .into_iter()
        .filter_map(|k| errs.get(&k).map(|e| e.message.as_str()))
        .collect::<Vec<_>>()
        .join("; ");
    (any_priv, Some(joined))
}

fn scan_broker_processes() -> Vec<(u32, u32)> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut found = Vec::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return found;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe = String::from_utf16_lossy(&entry.szExeFile[..end]);
                if exe.eq_ignore_ascii_case("insiedr-broker.exe") {
                    let mut sid = 0u32;
                    if get_process_session_id(entry.th32ProcessID, &mut sid) {
                        found.push((entry.th32ProcessID, sid));
                    }
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    found
}

/// Returns `(pid, session_id)` for all running `insiedr-broker.exe` processes in interactive sessions (`session_id > 0`).
pub fn running_broker_processes() -> Vec<(u32, u32)> {
    let mut brokers: Vec<(u32, u32)> = scan_broker_processes()
        .into_iter()
        .filter(|&(_, sid)| sid > 0)
        .collect();
    brokers.sort_by_key(|&(pid, sid)| (sid, pid));
    brokers
}

/// Returns PIDs of any rogue `insiedr-broker.exe` processes running in Session 0.
pub fn session_zero_broker_pids() -> Vec<u32> {
    let mut pids: Vec<u32> = scan_broker_processes()
        .into_iter()
        .filter_map(|(pid, sid)| (sid == 0).then_some(pid))
        .collect();
    pids.sort_unstable();
    pids
}

fn sessions_with_running_broker() -> std::collections::HashSet<u32> {
    running_broker_processes()
        .into_iter()
        .map(|(_, sid)| sid)
        .collect()
}

pub fn compute_missing_sessions(
    active: &[ActiveWtsSession],
    running_sessions: &std::collections::HashSet<u32>,
) -> Vec<ActiveWtsSession> {
    let mut missing: Vec<ActiveWtsSession> = active
        .iter()
        .filter(|s| !running_sessions.contains(&s.session_id))
        .cloned()
        .collect();
    missing.sort_by_key(|s| s.session_id);
    missing
}

pub fn inspect_broker_coverage() -> BrokerCoverageReport {
    let active_sessions = enumerate_active_wts_sessions();
    let running_brokers = running_broker_processes();
    let running_set: std::collections::HashSet<u32> =
        running_brokers.iter().map(|&(_, sid)| sid).collect();
    let mut running_broker_sessions: Vec<u32> = running_set.iter().copied().collect();
    running_broker_sessions.sort_unstable();
    let missing_sessions = compute_missing_sessions(&active_sessions, &running_set);
    let session_zero_pids = session_zero_broker_pids();
    let supervisor_privilege_unavailable =
        SUPERVISOR_PRIVILEGE_UNAVAILABLE.load(std::sync::atomic::Ordering::SeqCst);
    let last_supervisor_error = LAST_SUPERVISOR_ERROR
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    BrokerCoverageReport {
        active_sessions,
        running_broker_sessions,
        running_brokers,
        missing_sessions,
        session_zero_pids,
        supervisor_privilege_unavailable,
        last_supervisor_error,
    }
}

/// Ensures `insiedr-broker.exe` is running in every active interactive user session when the
/// service executes in Session 0. Safe to call repeatedly; serialized against reentrancy and
/// rate-limited per session with tiered backoff.
pub fn ensure_interactive_brokers_running(broker_exe: &std::path::Path) {
    use std::collections::{HashMap, HashSet};
    use std::sync::atomic::Ordering;
    use std::time::Instant;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows::Win32::System::Threading::{
        CreateProcessAsUserW, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
        STARTUPINFOW,
    };

    if !is_session_zero() {
        return;
    }

    let _reentrancy_guard = SUPERVISOR_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    if !broker_exe.is_file() {
        static MISSING_BROKER_WARNED: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        let msg = format!("insiedr-broker.exe not found at {}", broker_exe.display());
        if !MISSING_BROKER_WARNED.swap(true, Ordering::Relaxed) {
            eprintln!(
                "[Broker-Supervisor] {msg}; interactive session broker supervision disabled."
            );
        }
        *LAST_SUPERVISOR_ERROR
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(msg);
        return;
    }

    let active = enumerate_active_wts_sessions();
    let active_ids: HashSet<u32> = active.iter().map(|s| s.session_id).collect();
    {
        let mut guard = LAST_ATTEMPT.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(map) = guard.as_mut() {
            map.retain(|sid, _| active_ids.contains(sid));
        }
    }
    {
        let mut guard = SESSION_ERRORS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(errs) = guard.as_mut() {
            errs.retain(|sid, _| active_ids.contains(sid));
        }
    }

    if active.is_empty() {
        SUPERVISOR_PRIVILEGE_UNAVAILABLE.store(false, Ordering::SeqCst);
        *LAST_SUPERVISOR_ERROR
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        return;
    }

    let running: HashSet<u32> = sessions_with_running_broker();
    static PRIVILEGE_WARNED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    let now = Instant::now();
    for sess in active {
        if running.contains(&sess.session_id) {
            {
                let mut guard = SESSION_ERRORS.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(errs) = guard.as_mut() {
                    errs.remove(&sess.session_id);
                }
            }
            {
                let mut guard = LAST_ATTEMPT.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(map) = guard.as_mut() {
                    map.remove(&sess.session_id);
                }
            }
            continue;
        }

        {
            let guard = LAST_ATTEMPT.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(prev) = guard.as_ref().and_then(|m| m.get(&sess.session_id)) {
                let cooldown =
                    cooldown_for_attempt(prev.consecutive_failures, prev.privilege_not_held);
                if now.duration_since(prev.last_attempt) < cooldown {
                    continue;
                }
            }
        }

        unsafe {
            let mut raw_token: isize = 0;
            if WTSQueryUserToken(sess.session_id, &mut raw_token) == 0 || raw_token == 0 {
                let err = GetLastError().0;
                let priv_unavail = err == ERROR_PRIVILEGE_NOT_HELD_CODE;
                let failures = {
                    let mut guard = LAST_ATTEMPT.lock().unwrap_or_else(|e| e.into_inner());
                    let map = guard.get_or_insert_with(HashMap::new);
                    let prev_failures = map
                        .get(&sess.session_id)
                        .map(|s| s.consecutive_failures)
                        .unwrap_or(0);
                    let next_failures = prev_failures.saturating_add(1);
                    map.insert(
                        sess.session_id,
                        AttemptState {
                            last_attempt: now,
                            consecutive_failures: next_failures,
                            privilege_not_held: priv_unavail,
                        },
                    );
                    next_failures
                };

                let err_msg = if priv_unavail {
                    if !PRIVILEGE_WARNED.swap(true, Ordering::Relaxed) {
                        eprintln!(
                            "[Broker-Supervisor] WTSQueryUserToken failed for session {} (Win32 error 1314: SeTcbPrivilege missing; relying on InsiEDR-Broker scheduled task).",
                            sess.session_id
                        );
                    }
                    format!(
                        "session {}: WTSQueryUserToken failed with Win32 error 1314 (SeTcbPrivilege missing; relying on InsiEDR-Broker scheduled task)",
                        sess.session_id
                    )
                } else {
                    if failures == 1 || failures % 10 == 0 {
                        eprintln!(
                            "[Broker-Supervisor] WTSQueryUserToken failed for session {} (Win32 error {}); retrying with backoff.",
                            sess.session_id, err
                        );
                    }
                    format!(
                        "session {}: WTSQueryUserToken failed with Win32 error {}",
                        sess.session_id, err
                    )
                };

                let mut guard = SESSION_ERRORS.lock().unwrap_or_else(|e| e.into_inner());
                let errs = guard.get_or_insert_with(HashMap::new);
                errs.insert(
                    sess.session_id,
                    SessionSupervisorError {
                        privilege_unavailable: priv_unavail,
                        message: err_msg,
                    },
                );
                continue;
            }
            let user_token = HANDLE(raw_token as *mut c_void);

            let mut env_block: *mut c_void = std::ptr::null_mut();
            let has_env =
                CreateEnvironmentBlock(&mut env_block, raw_token, 0) != 0 && !env_block.is_null();
            if !has_env {
                let env_err = GetLastError().0;
                eprintln!(
                    "[Broker-Supervisor] Warning: CreateEnvironmentBlock failed for session {} (Win32 error {}); falling back to inherited environment",
                    sess.session_id, env_err
                );
            }

            let mut desktop_w: Vec<u16> =
                "winsta0\\default".encode_utf16().chain(Some(0)).collect();
            let si = STARTUPINFOW {
                cb: std::mem::size_of::<STARTUPINFOW>() as u32,
                lpDesktop: PWSTR(desktop_w.as_mut_ptr()),
                ..Default::default()
            };
            let mut pi = PROCESS_INFORMATION::default();

            let app_w: Vec<u16> = broker_exe
                .as_os_str()
                .to_string_lossy()
                .encode_utf16()
                .chain(Some(0))
                .collect();
            let mut cmd_w: Vec<u16> = format!("\"{}\"", broker_exe.display())
                .encode_utf16()
                .chain(Some(0))
                .collect();
            let work_dir_w: Option<Vec<u16>> = broker_exe.parent().map(|p| {
                p.as_os_str()
                    .to_string_lossy()
                    .encode_utf16()
                    .chain(Some(0))
                    .collect()
            });

            let mut flags = CREATE_NO_WINDOW;
            if has_env {
                flags |= CREATE_UNICODE_ENVIRONMENT;
            }

            let created = CreateProcessAsUserW(
                user_token,
                PCWSTR(app_w.as_ptr()),
                PWSTR(cmd_w.as_mut_ptr()),
                None,
                None,
                false,
                flags,
                if has_env {
                    Some(env_block as *const c_void)
                } else {
                    None
                },
                work_dir_w
                    .as_ref()
                    .map(|w| PCWSTR(w.as_ptr()))
                    .unwrap_or(PCWSTR::null()),
                &si,
                &mut pi,
            );

            if has_env {
                let _ = DestroyEnvironmentBlock(env_block);
            }
            let _ = CloseHandle(user_token);

            match created {
                Ok(()) => {
                    let _ = CloseHandle(pi.hThread);
                    let _ = CloseHandle(pi.hProcess);
                    {
                        let mut guard = LAST_ATTEMPT.lock().unwrap_or_else(|e| e.into_inner());
                        let map = guard.get_or_insert_with(HashMap::new);
                        map.insert(
                            sess.session_id,
                            AttemptState {
                                last_attempt: now,
                                consecutive_failures: 0,
                                privilege_not_held: false,
                            },
                        );
                    }
                    {
                        let mut guard = SESSION_ERRORS.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(errs) = guard.as_mut() {
                            errs.remove(&sess.session_id);
                        }
                    }
                    println!(
                        "[Broker-Supervisor] Launched insiedr-broker.exe in interactive session {} (user '{}', PID {})",
                        sess.session_id, sess.username, pi.dwProcessId
                    );
                }
                Err(e) => {
                    {
                        let mut guard = LAST_ATTEMPT.lock().unwrap_or_else(|e| e.into_inner());
                        let map = guard.get_or_insert_with(HashMap::new);
                        let prev_failures = map
                            .get(&sess.session_id)
                            .map(|s| s.consecutive_failures)
                            .unwrap_or(0);
                        map.insert(
                            sess.session_id,
                            AttemptState {
                                last_attempt: now,
                                consecutive_failures: prev_failures.saturating_add(1),
                                privilege_not_held: false,
                            },
                        );
                    }
                    {
                        let mut guard = SESSION_ERRORS.lock().unwrap_or_else(|e| e.into_inner());
                        let errs = guard.get_or_insert_with(HashMap::new);
                        errs.insert(
                            sess.session_id,
                            SessionSupervisorError {
                                privilege_unavailable: false,
                                message: format!(
                                    "session {}: CreateProcessAsUserW failed: {e}",
                                    sess.session_id
                                ),
                            },
                        );
                    }
                    eprintln!(
                        "[Broker-Supervisor] Failed launching insiedr-broker.exe in session {}: {e}",
                        sess.session_id
                    );
                }
            }
        }
    }

    let (any_priv_unavail, summary_err) = {
        let guard = SESSION_ERRORS.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .as_ref()
            .map(format_session_errors_summary)
            .unwrap_or((false, None))
    };
    SUPERVISOR_PRIVILEGE_UNAVAILABLE.store(any_priv_unavail, Ordering::SeqCst);
    *LAST_SUPERVISOR_ERROR
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = summary_err;
}
