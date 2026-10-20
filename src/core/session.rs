/// Active session detection utilities for Windows Terminal Services (Console & RDP)
///
/// ARCHITECTURAL NOTE: Windows Session 0 Isolation
/// -----------------------------------------------
/// On Windows Vista and later, Windows Services run exclusively in Session 0 (non-interactive).
/// Low-level keyboard hooks (WH_KEYBOARD_LL) installed within Session 0 CANNOT intercept keystrokes
/// from user desktops in Session 1, 2, or RDP sessions due to UIPI and desktop isolation.
///
/// InsiEDR resolves this through a dual-process architecture:
/// 1. `insiedr-broker`: A lightweight agent process running directly in the interactive user's
///    session (Session 1+). It runs with standard user privileges, installs the hook, and streams
///    keystroke timing pairs over local IPC Named Pipe (`IPC_PIPE_NAME`).
/// 2. `insiedr-service`: The core service in Session 0 that hosts the Named Pipe Server, receives
///    the biometric timings, correlates with OS-level sensors (ETW, LSASS, USN), and handles transport.
///
/// This module provides discovery of who the active user is across both local Console and RDP.

use std::ffi::c_void;

#[repr(C)]
struct WTS_SESSION_INFOW {
    session_id: u32,
    p_win_station_name: *mut u16,
    state: i32, // WTS_CONNECTSTATE_CLASS: 0 = WTSActive
}

const WTS_CURRENT_SERVER_HANDLE: isize = 0;
const WTS_ACTIVE_STATE: i32 = 0; // WTSActive
const WTS_USER_NAME: u32 = 5;
const _WTS_DOMAIN_NAME: u32 = 7;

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

    fn WTSFreeMemory(p_memory: *mut c_void);
}

/// Safely queries a UTF-16 string property for a specific WTS session ID.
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

/// Safely queries the Terminal Services Session ID for an arbitrary process ID.
pub fn get_process_session_id(pid: u32, p_session_id: &mut u32) -> bool {
    unsafe { ProcessIdToSessionId(pid, p_session_id as *mut u32) != 0 }
}

/// Get the Terminal Services Session ID of the current process.
pub fn get_current_process_session_id() -> u32 {
    let mut session_id = 0u32;
    if get_process_session_id(unsafe { GetCurrentProcessId() }, &mut session_id) {
        session_id
    } else {
        0
    }
}

/// Returns true if the calling process is executing in Windows Session 0 (non-interactive service session).
pub fn is_session_zero() -> bool {
    get_current_process_session_id() == 0
}

/// Safely queries the active username for a specific session ID.
pub fn get_session_username(session_id: u32) -> Option<String> {
    unsafe { query_wts_string(session_id, WTS_USER_NAME) }
}

/// Query the username of the user currently active in an interactive session.
/// Prioritizes the physical console session attached to the local keyboard/display,
/// falling back to active remote desktop / terminal server sessions.
pub fn get_active_interactive_session_user() -> Option<String> {
    unsafe {
        // 1. Direct physical console session check first (local workstation user)
        let console_id = WTSGetActiveConsoleSessionId();
        if console_id != 0xFFFF_FFFF && console_id != 0 {
            if let Some(user) = query_wts_string(console_id, WTS_USER_NAME) {
                return Some(user);
            }
        }

        // 2. Enumerate active non-zero sessions (RDP or secondary interactive sessions)
        let mut session_info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count: u32 = 0;

        if WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut session_info, &mut count) != 0 {
            if !session_info.is_null() && count > 0 {
                let sessions = std::slice::from_raw_parts(session_info, count as usize);

                // Find active interactive session (skip Session 0 non-interactive service session)
                for s in sessions {
                    if s.session_id != 0 && s.state == WTS_ACTIVE_STATE {
                        if let Some(user) = query_wts_string(s.session_id, WTS_USER_NAME) {
                            WTSFreeMemory(session_info as *mut _);
                            return Some(user);
                        }
                    }
                }
                WTSFreeMemory(session_info as *mut _);
            }
        }
    }

    None
}

/// Convenience alias maintaining backwards compatibility
pub fn get_active_console_username() -> Option<String> {
    get_active_interactive_session_user()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_active_interactive_session_user_validity() {
        let user = get_active_interactive_session_user();
        if let Some(ref username) = user {
            // Must be trimmed, non-empty, and contain no null bytes
            assert!(!username.is_empty(), "Username must not be empty string");
            assert!(!username.contains('\0'), "Username must not contain null characters");
            assert_eq!(username, username.trim(), "Username must be properly trimmed");

            // On Windows desktop, when run under an interactive user, should match USERNAME
            if let Ok(env_user) = std::env::var("USERNAME") {
                if !env_user.is_empty() && env_user != "SYSTEM" {
                    assert_eq!(
                        username.to_lowercase(),
                        env_user.to_lowercase(),
                        "Detected WTS interactive user should match environment USERNAME"
                    );
                }
            }
        }
    }

    #[test]
    fn test_query_wts_string_handles_invalid_session() {
        // Querying an absurdly high session ID must gracefully return None without panicking
        unsafe {
            let res = query_wts_string(0x0FFF_FFFF, WTS_USER_NAME);
            assert!(res.is_none());
        }
    }

    #[test]
    fn test_current_process_session_query() {
        let sid = get_current_process_session_id();
        let is_s0 = is_session_zero();
        assert_eq!(sid == 0, is_s0);
        // Session ID on Windows is a valid non-negative integer (e.g. 0 for services/CI, 1+ for interactive desktop)
        let _user = get_session_username(sid);
    }
}
