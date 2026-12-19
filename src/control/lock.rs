use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::process::Command;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Shutdown::LockWorkStation;
use windows::Win32::System::Threading::WaitForSingleObject;

const CREATE_NO_WINDOW: u32 = 0x08000000;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x00000400;

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: isize,
    h_std_output: isize,
    h_std_error: isize,
}

#[repr(C)]
#[derive(Default)]
struct ProcessInformation {
    h_process: isize,
    h_thread: isize,
    dw_process_id: u32,
    dw_thread_id: u32,
}

#[link(name = "wtsapi32")]
extern "system" {
    fn WTSQueryUserToken(session_id: u32, ph_token: *mut isize) -> i32;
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

#[link(name = "advapi32")]
extern "system" {
    fn CreateProcessAsUserW(
        h_token: isize,
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *const c_void,
        lp_thread_attributes: *const c_void,
        b_inherit_handles: i32,
        dw_creation_flags: u32,
        lp_environment: *const c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *const StartupInfoW,
        lp_process_information: *mut ProcessInformation,
    ) -> i32;
}

fn lock_session_as_user(session_id: u32) -> Result<(), String> {
    unsafe {
        let mut token: isize = 0;
        if WTSQueryUserToken(session_id, &mut token) == 0 || token == 0 {
            return Err(format!("WTSQueryUserToken failed for session {session_id}"));
        }
        let mut env_block: *mut c_void = std::ptr::null_mut();
        let has_env = CreateEnvironmentBlock(&mut env_block, token, 0) != 0 && !env_block.is_null();

        let mut desktop: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();
        let mut cmd: Vec<u16> = "rundll32.exe user32.dll,LockWorkStation\0"
            .encode_utf16()
            .collect();
        let si = StartupInfoW {
            cb: std::mem::size_of::<StartupInfoW>() as u32,
            lp_reserved: std::ptr::null_mut(),
            lp_desktop: desktop.as_mut_ptr(),
            lp_title: std::ptr::null_mut(),
            dw_x: 0,
            dw_y: 0,
            dw_x_size: 0,
            dw_y_size: 0,
            dw_x_count_chars: 0,
            dw_y_count_chars: 0,
            dw_fill_attribute: 0,
            dw_flags: 0,
            w_show_window: 0,
            cb_reserved2: 0,
            lp_reserved2: std::ptr::null_mut(),
            h_std_input: 0,
            h_std_output: 0,
            h_std_error: 0,
        };
        let mut pi = ProcessInformation::default();
        let flags = CREATE_NO_WINDOW
            | if has_env {
                CREATE_UNICODE_ENVIRONMENT
            } else {
                0
            };
        let ok = CreateProcessAsUserW(
            token,
            std::ptr::null(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            flags,
            if has_env { env_block } else { std::ptr::null() },
            std::ptr::null(),
            &si,
            &mut pi,
        ) != 0;

        if has_env {
            let _ = DestroyEnvironmentBlock(env_block);
        }
        let _ = CloseHandle(HANDLE(token as *mut c_void));

        if !ok {
            return Err(format!(
                "CreateProcessAsUserW failed for session {session_id}"
            ));
        }
        if pi.h_process != 0 {
            let h_proc = HANDLE(pi.h_process as *mut c_void);
            let _ = WaitForSingleObject(h_proc, 5_000);
            let _ = CloseHandle(h_proc);
        }
        if pi.h_thread != 0 {
            let _ = CloseHandle(HANDLE(pi.h_thread as *mut c_void));
        }
        Ok(())
    }
}

/// Instantly locks the user desktop using native Win32 LockWorkStation,
/// with WTS interactive-session impersonation for Session 0 Windows Service contexts.
pub fn lock_workstation() -> Result<(), String> {
    if !crate::core::session::is_session_zero() {
        unsafe {
            if LockWorkStation().is_ok() {
                return Ok(());
            }
        }
        let status = Command::new("rundll32.exe")
            .args(["user32.dll,LockWorkStation"])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map_err(|e| format!("Failed to spawn rundll32 LockWorkStation: {e}"))?;
        if status.success() {
            return Ok(());
        }
        return Err("LockWorkStation failed in interactive session".to_string());
    }

    // Session 0 Service path: target every active interactive WTS session using its user token
    let sessions = crate::core::session::enumerate_active_wts_sessions();
    let mut locked_any = false;
    let mut errors = Vec::new();
    for s in sessions {
        match lock_session_as_user(s.session_id) {
            Ok(()) => locked_any = true,
            Err(e) => errors.push(e),
        }
    }
    if locked_any {
        return Ok(());
    }
    Err(if errors.is_empty() {
        "No active interactive WTS sessions available to lock from Session 0".to_string()
    } else {
        format!("Session 0 LockWorkStation failed: {}", errors.join("; "))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lock_workstation_callable() {
        // Verify function pointer and presence
        let f: fn() -> Result<(), String> = lock_workstation;
        assert!((f as usize) != 0);
    }
}
