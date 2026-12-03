#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use insiedr_core::collectors::keystroke_biometrics::{get_or_init_state, start_keystroke_hook};
use insiedr_core::core::ipc::{NamedPipeClient, IPC_PIPE_NAME};
use insiedr_core::core::session::{get_current_process_session_id, get_session_username};
use std::mem;
use std::thread;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::DataExchange::GetClipboardSequenceNumber;
use windows::Win32::System::ProcessStatus::K32GetProcessImageFileNameW;
use windows::Win32::System::SystemInformation::GetTickCount64;
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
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
/// Without an answer the feature stays off.
fn keystroke_policy_from_service() -> bool {
    for _ in 0..30 {
        if let Ok(status) = insiedr_core::core::updater::query_service_ipc_status(IPC_PIPE_NAME) {
            if status["ready"] == true {
                return status["keystroke_biometrics_enabled"] == true;
            }
        }
        thread::sleep(Duration::from_secs(2));
    }
    false
}

fn main() {
    println!("=== InsiEDR Multi-Session User Broker (Interactive Desktop Context) ===");

    let session_id = get_current_process_session_id();
    let username = get_session_username(session_id)
        .or_else(|| std::env::var("USERNAME").ok())
        .or_else(|| std::env::var("USER").ok())
        .unwrap_or_else(|| "DesktopUser".to_string());
    let keystrokes_enabled = keystroke_policy_from_service();

    println!(
        "[Broker] Running in interactive session {} for user: {} (keystroke_biometrics={})",
        session_id, username, keystrokes_enabled
    );

    if keystrokes_enabled {
        let hook_ok = start_keystroke_hook();
        println!("[Broker] Low-level keyboard hook installation status: {hook_ok}");
    } else {
        println!("[Broker] Keystroke biometrics disabled by default policy");
    }

    let state_arc = get_or_init_state();
    let mut prev_clip_seq = unsafe { GetClipboardSequenceNumber() };
    let mut last_tick = Instant::now();

    loop {
        match NamedPipeClient::connect(IPC_PIPE_NAME) {
            Ok(client) => {
                println!("[Broker] Connected to InsiEDR Service IPC Pipe: {IPC_PIPE_NAME}");

                loop {
                    let now = Instant::now();
                    let interval_ms = now.duration_since(last_tick).as_millis() as u64;
                    last_tick = now;

                    // 1. Clipboard sequence delta + source foreground process (no clipboard content read!)
                    let curr_clip_seq = unsafe { GetClipboardSequenceNumber() };
                    let clip_delta = if prev_clip_seq == 0 {
                        0
                    } else {
                        curr_clip_seq.wrapping_sub(prev_clip_seq)
                    };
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
                        if !pairs.is_empty() {
                            let payload = serde_json::json!({
                                "source": "insiedr-broker-keystrokes",
                                "session_id": session_id,
                                "username": username,
                                "pairs": pairs,
                                "backspace_count": backspace_count,
                                "total_keys": total_keys,
                            });
                            if client
                                .send_message(&serde_json::to_vec(&payload).unwrap_or_default())
                                .is_err()
                            {
                                break;
                            }
                        }
                    }

                    thread::sleep(Duration::from_secs(2));
                }
            }
            Err(_) => {
                thread::sleep(Duration::from_secs(5));
            }
        }
    }
}
