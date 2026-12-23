#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use insiedr_core::collectors::clipboard::sequence_delta;
use insiedr_core::collectors::keystroke_biometrics::{
    get_or_init_state, set_runtime_keystroke_policy_enabled, start_keystroke_hook,
};
use insiedr_core::core::ipc::{NamedPipeClient, IPC_PIPE_NAME};
use insiedr_core::core::session::{get_current_process_session_id, get_session_username};
use std::fs::{create_dir_all, OpenOptions};
use std::io::Write;
use std::mem;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

fn broker_log(msg: &str) {
    let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let line = format!("[{ts}] {msg}\n");
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let dir = PathBuf::from(local_app_data).join("InsiEDR");
        let _ = create_dir_all(&dir);
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("broker.log"))
        {
            let _ = f.write_all(line.as_bytes());
        }
    }
    println!("{msg}");
}
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
use windows::Win32::System::DataExchange::GetClipboardSequenceNumber;
use windows::Win32::System::ProcessStatus::K32GetProcessImageFileNameW;
use windows::Win32::System::SystemInformation::GetTickCount64;
use windows::Win32::System::Threading::{
    CreateMutexW, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

fn foreground_process_name() -> Option<String> {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return None;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == 0 {
            return None;
        }
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 260];
        let len = K32GetProcessImageFileNameW(h, &mut buf);
        let _ = CloseHandle(h);
        if len == 0 {
            return None;
        }
        let raw = String::from_utf16_lossy(&buf[..len as usize]);
        raw.rsplit('\\').next().map(|s| s.to_string())
    }
}

/// Asks the service, because the configuration file is readable by administrators only.
/// Returns `None` if the service is not ready yet so the broker can retry in the main loop.
fn query_keystroke_policy_once() -> Option<bool> {
    if let Ok(status) = insiedr_core::core::updater::query_service_ipc_status(IPC_PIPE_NAME) {
        if status["ready"] == true {
            return Some(status["keystroke_biometrics_enabled"] == true);
        }
    }
    None
}

fn keystroke_policy_from_service() -> Option<bool> {
    for _ in 0..5 {
        if let Some(enabled) = query_keystroke_policy_once() {
            return Some(enabled);
        }
        thread::sleep(Duration::from_secs(1));
    }
    None
}

fn refresh_keystroke_policy_and_hook(
    keystrokes_enabled: &mut bool,
    hook_started: &mut bool,
    state_arc: &std::sync::Arc<
        std::sync::Mutex<insiedr_core::collectors::keystroke_biometrics::KeystrokeState>,
    >,
) {
    if let Some(pol) = query_keystroke_policy_once() {
        if pol != *keystrokes_enabled {
            broker_log(&format!(
                "[Broker] Keystroke biometrics policy updated: {} -> {}",
                *keystrokes_enabled, pol
            ));
            *keystrokes_enabled = pol;
            set_runtime_keystroke_policy_enabled(*keystrokes_enabled);
            if !*keystrokes_enabled {
                if let Ok(mut s) = state_arc.lock() {
                    s.completed_pairs.clear();
                    s.key_down_at.clear();
                    s.last_key_up_at = None;
                    s.backspace_count = 0;
                    s.total_keys = 0;
                }
            }
        }
    }
    if *keystrokes_enabled && !*hook_started {
        *hook_started = start_keystroke_hook();
        broker_log(&format!(
            "[Broker] Low-level keyboard hook installation status: {}",
            *hook_started
        ));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MutexAcquireOutcome {
    Acquired,
    AlreadyExists,
    Failed,
}

fn classify_mutex_result(create_ok: bool, last_err: u32) -> MutexAcquireOutcome {
    if create_ok {
        if last_err == ERROR_ALREADY_EXISTS.0 {
            MutexAcquireOutcome::AlreadyExists
        } else {
            MutexAcquireOutcome::Acquired
        }
    } else {
        MutexAcquireOutcome::Failed
    }
}

fn should_reject_session(session_id: u32) -> bool {
    session_id == 0
}

fn acquire_session_broker_mutex(session_id: u32) -> Option<HANDLE> {
    let name = format!("Local\\InsiEDR-Broker-Session-{session_id}");
    let name_w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        match CreateMutexW(None, false, PCWSTR(name_w.as_ptr())) {
            Ok(h) => match classify_mutex_result(true, GetLastError().0) {
                MutexAcquireOutcome::Acquired => Some(h),
                MutexAcquireOutcome::AlreadyExists | MutexAcquireOutcome::Failed => {
                    let _ = CloseHandle(h);
                    None
                }
            },
            Err(e) => {
                let _ = classify_mutex_result(false, e.code().0 as u32);
                eprintln!(
                    "[Broker] CreateMutexW failed for session {session_id}: {e}; refusing duplicate instance."
                );
                None
            }
        }
    }
}

fn main() {
    println!("=== InsiEDR Multi-Session User Broker (Interactive Desktop Context) ===");

    let session_id = get_current_process_session_id();
    if should_reject_session(session_id) {
        eprintln!(
            "[Broker] Refusing to execute in Session 0 (non-interactive). insiedr-broker must run in an interactive user session (Session 1+)."
        );
        std::process::exit(1);
    }

    let Some(_instance_mutex) = acquire_session_broker_mutex(session_id) else {
        println!("[Broker] Another insiedr-broker instance is already running or mutex check failed in session {session_id}; exiting.");
        return;
    };

    let username = get_session_username(session_id)
        .or_else(|| std::env::var("USERNAME").ok())
        .or_else(|| std::env::var("USER").ok())
        .unwrap_or_else(|| "DesktopUser".to_string());
    let mut keystrokes_enabled = keystroke_policy_from_service().unwrap_or(false);
    let mut hook_started = false;
    set_runtime_keystroke_policy_enabled(keystrokes_enabled);

    broker_log(&format!(
        "[Broker] Running in interactive session {} for user: {} (keystroke_biometrics={})",
        session_id, username, keystrokes_enabled
    ));

    if keystrokes_enabled {
        hook_started = start_keystroke_hook();
        broker_log(&format!(
            "[Broker] Low-level keyboard hook installation status: {hook_started}"
        ));
    } else {
        broker_log("[Broker] Keystroke biometrics awaiting service policy or disabled");
    }

    let state_arc = get_or_init_state();
    let mut prev_clip_seq = unsafe { GetClipboardSequenceNumber() };
    let mut last_tick = Instant::now();
    let mut policy_check_ticks: u32 = 0;

    loop {
        refresh_keystroke_policy_and_hook(&mut keystrokes_enabled, &mut hook_started, state_arc);

        match NamedPipeClient::connect(IPC_PIPE_NAME) {
            Ok(client) => {
                broker_log(&format!(
                    "[Broker] Connected to InsiEDR Service IPC Pipe: {IPC_PIPE_NAME}"
                ));

                loop {
                    policy_check_ticks = policy_check_ticks.wrapping_add(1);
                    if policy_check_ticks % 15 == 0 {
                        refresh_keystroke_policy_and_hook(
                            &mut keystrokes_enabled,
                            &mut hook_started,
                            state_arc,
                        );
                    }
                    let now = Instant::now();
                    let interval_ms = now.duration_since(last_tick).as_millis() as u64;
                    last_tick = now;

                    // 1. Clipboard sequence delta + source foreground process (no clipboard content read!)
                    let curr_clip_seq = unsafe { GetClipboardSequenceNumber() };
                    let clip_delta = sequence_delta(prev_clip_seq, curr_clip_seq);
                    prev_clip_seq = curr_clip_seq;
                    let fg_app = if clip_delta > 0 {
                        foreground_process_name()
                    } else {
                        None
                    };
                    let clip_msg = serde_json::json!({
                        "source": "insiedr-broker-clipboard",
                        "session_id": session_id,
                        "username": username,
                        "clipboard_changes": clip_delta,
                        "clipboard_sequence": curr_clip_seq,
                        "includes_clear_events": true,
                        "foreground_app": fg_app,
                    });
                    if client
                        .send_message(&serde_json::to_vec(&clip_msg).unwrap_or_default())
                        .is_err()
                    {
                        break;
                    }

                    // 2. Session-scoped activity / idle interval split cleanly for 180s window accumulators
                    let interval_end_ms = chrono::Utc::now().timestamp_millis();
                    let interval_start_ms = interval_end_ms.saturating_sub(interval_ms as i64);
                    let mut lii = LASTINPUTINFO {
                        cbSize: mem::size_of::<LASTINPUTINFO>() as u32,
                        dwTime: 0,
                    };
                    if unsafe { GetLastInputInfo(&mut lii).as_bool() } {
                        let tick_now = unsafe { GetTickCount64() };
                        let idle_ms = tick_now.saturating_sub(lii.dwTime as u64);
                        let idle_secs = (idle_ms as f64) / 1000.0;
                        let is_active = idle_secs < 300.0;
                        let act_msg = serde_json::json!({
                            "source": "insiedr-broker-activity",
                            "session_id": session_id,
                            "username": username,
                            "idle_seconds": (idle_secs * 100.0).round() / 100.0,
                            "is_user_active": is_active,
                            "active_ms_delta": if is_active { interval_ms } else { 0 },
                            "idle_ms_delta": if is_active { 0 } else { interval_ms },
                            "interval_start_ms": interval_start_ms,
                            "interval_end_ms": interval_end_ms,
                        });
                        if client
                            .send_message(&serde_json::to_vec(&act_msg).unwrap_or_default())
                            .is_err()
                        {
                            break;
                        }
                    }

                    // 3. Policy-gated keystroke cadence
                    if keystrokes_enabled {
                        let (pairs, backspace_count, total_keys) = {
                            if let Ok(mut s) = state_arc.lock() {
                                (
                                    std::mem::take(&mut s.completed_pairs),
                                    std::mem::replace(&mut s.backspace_count, 0),
                                    std::mem::replace(&mut s.total_keys, 0),
                                )
                            } else {
                                (Vec::new(), 0, 0)
                            }
                        };
                        if !pairs.is_empty() || total_keys > 0 {
                            let pair_count = pairs.len();
                            let payload = serde_json::json!({
                                "source": "insiedr-broker-keystrokes",
                                "session_id": session_id,
                                "username": username,
                                "pairs": pairs,
                                "backspace_count": backspace_count,
                                "total_keys": total_keys,
                            });
                            match client
                                .send_message(&serde_json::to_vec(&payload).unwrap_or_default())
                            {
                                Ok(()) => {
                                    broker_log(&format!(
                                        "[Broker] Sent {pair_count} keystroke pairs (backspaces={backspace_count}, total_keys={total_keys})"
                                    ));
                                }
                                Err(e) => {
                                    broker_log(&format!(
                                        "[Broker] Failed to send {pair_count} keystroke pairs: {e}"
                                    ));
                                    break;
                                }
                            }
                        }
                    }

                    thread::sleep(Duration::from_secs(2));
                }
            }
            Err(e) => {
                broker_log(&format!(
                    "[Broker] Named pipe connect failed: {e}"
                ));
                thread::sleep(Duration::from_secs(5));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::ERROR_ACCESS_DENIED;

    #[test]
    fn classify_mutex_result_handles_success_already_exists_and_access_denied() {
        assert_eq!(
            classify_mutex_result(true, 0),
            MutexAcquireOutcome::Acquired
        );
        assert_eq!(
            classify_mutex_result(true, ERROR_ALREADY_EXISTS.0),
            MutexAcquireOutcome::AlreadyExists
        );
        assert_eq!(
            classify_mutex_result(false, ERROR_ACCESS_DENIED.0),
            MutexAcquireOutcome::Failed
        );
    }

    #[test]
    fn session_zero_is_rejected_by_broker_guard() {
        assert!(should_reject_session(0));
        assert!(!should_reject_session(1));
        assert!(!should_reject_session(2));
    }
}
