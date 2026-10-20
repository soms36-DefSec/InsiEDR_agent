#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use insiedr_core::collectors::keystroke_biometrics::{get_or_init_state, start_keystroke_hook};
use insiedr_core::core::ipc::{NamedPipeClient, IPC_PIPE_NAME};
use insiedr_core::core::session::{get_current_process_session_id, get_session_username};
use std::thread;
use std::time::Duration;

fn main() {
    println!("=== InsiEDR User Session Broker (Session 1+ UI Context) ===");

    let session_id = get_current_process_session_id();
    let username = get_session_username(session_id)
        .or_else(|| std::env::var("USERNAME").ok())
        .or_else(|| std::env::var("USER").ok())
        .unwrap_or_else(|| "DesktopUser".to_string());
    println!("[Broker] Running in interactive session {} for user: {}", session_id, username);

    // Eagerly install the low-level keyboard hook inside this interactive desktop session (Session 1+)
    let hook_ok = start_keystroke_hook();
    println!("[Broker] Low-level keyboard hook installation status: {}", hook_ok);

    let state_arc = get_or_init_state();
    println!("[Broker] Connecting to Session 0 Service IPC Pipe: {}", IPC_PIPE_NAME);

    loop {
        match NamedPipeClient::connect(IPC_PIPE_NAME) {
            Ok(client) => {
                println!("[Broker] Connected to InsiEDR Service Named Pipe successfully.");

                loop {
                    // Drain newly captured keystroke timing pairs, backspaces, and total keys
                    let (pairs, backspace_count, total_keys) = {
                        if let Ok(mut s) = state_arc.lock() {
                            let p = std::mem::take(&mut s.completed_pairs);
                            let bc = s.backspace_count;
                            let tk = s.total_keys;
                            s.backspace_count = 0;
                            s.total_keys = 0;
                            (p, bc, tk)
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
                        let msg_bytes = serde_json::to_vec(&payload).unwrap_or_default();
                        if client.send_message(&msg_bytes).is_err() {
                            eprintln!("[Broker] Pipe connection severed while sending keystrokes. Reconnecting...");
                            break;
                        }
                    } else {
                        // Periodic heartbeat
                        let heartbeat_msg = serde_json::json!({
                            "event": "user_session_heartbeat",
                            "session_id": session_id,
                            "username": username,
                            "active": true
                        });
                        let hb_bytes = serde_json::to_vec(&heartbeat_msg).unwrap_or_default();
                        if client.send_message(&hb_bytes).is_err() {
                            eprintln!("[Broker] Pipe connection severed. Reconnecting...");
                            break;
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
