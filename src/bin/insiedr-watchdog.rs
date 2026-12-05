#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use insiedr_core::core::config::AgentConfig;
use insiedr_core::core::updater::{query_scm_service_state, start_scm_service};
use insiedr_core::protocol::payload::{BatchPriority, CollectorResult, QualityFlags};
use insiedr_core::transport::client::InsiTransportClient;
use insiedr_core::transport::sender::build_frozen_batch_wire_for_config;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::Duration;
use uuid::Uuid;
use windows::core::PCWSTR;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::EventLog::{
    DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_ERROR_TYPE,
};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, WaitForSingleObject, INFINITE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};

const CREATE_NO_WINDOW: u32 = 0x08000000;
const SERVICE_NAME: &str = "InsiEDR";
const SERVICE_RUNNING_STATE: u32 = 4;

fn find_service_pid() -> Option<u32> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
        let mut entry = PROCESSENTRY32W::default();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe_name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_lowercase();
                if exe_name == "insiedr-service.exe" {
                    let _ = CloseHandle(snapshot);
                    return Some(entry.th32ProcessID);
                }

                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
    None
}

fn resolve_service_exe_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("insiedr-service.exe")))
        .unwrap_or_else(|| PathBuf::from("insiedr-service.exe"))
}

fn append_tamper_jsonl(record: &serde_json::Value) {
    let candidates = [
        PathBuf::from(r"C:\ProgramData\InsiEDR\watchdog_tamper.jsonl"),
        std::env::temp_dir().join("insiedr_watchdog_tamper.jsonl"),
    ];
    let line = format!("{record}\n");
    for path in candidates {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
            if f.write_all(line.as_bytes()).is_ok() {
                break;
            }
        }
    }
}

fn write_windows_event_log(message: &str) {
    let src_w: Vec<u16> = "InsiEDRWatchdog\0".encode_utf16().collect();
    let msg_w: Vec<u16> = message.encode_utf16().chain(Some(0)).collect();
    unsafe {
        if let Ok(h) = RegisterEventSourceW(PCWSTR::null(), PCWSTR(src_w.as_ptr())) {
            let strings = [PCWSTR(msg_w.as_ptr())];
            let _ = ReportEventW(
                h,
                EVENTLOG_ERROR_TYPE,
                0,
                1001,
                None,
                0,
                Some(&strings),
                None,
            );
            let _ = DeregisterEventSource(h);
        }
    }
}

fn emit_watchdog_tamper_telemetry(terminated_pid: u32, exit_code: Option<u32>) {
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let unexpected = exit_code.map(|c| c != 0).unwrap_or(true);
    let event_json = serde_json::json!({
        "timestamp": now,
        "service_name": SERVICE_NAME,
        "terminated_pid": terminated_pid,
        "exit_code": exit_code,
        "unexpected_termination": unexpected,
        "tamper_detected": unexpected,
        "severity": if unexpected { 95 } else { 20 },
    });
    append_tamper_jsonl(&event_json);
    write_windows_event_log(&format!(
        "InsiEDR watchdog detected termination of insiedr-service.exe (pid={terminated_pid}, exit_code={exit_code:?}, unexpected={unexpected})"
    ));

    if !unexpected {
        return;
    }

    if let Ok(cfg) = AgentConfig::load() {
        let mut res = CollectorResult::success(
            "tamper",
            &now,
            serde_json::json!({
                "event_id": Uuid::new_v4().to_string(),
                "event_type": "service_terminated_unexpectedly",
                "service_name": SERVICE_NAME,
                "terminated_pid": terminated_pid,
                "exit_code": exit_code,
                "tamper_detected": true,
                "severity": 95,
                "source": "insiedr-watchdog",
            }),
            QualityFlags {
                exact: true,
                partial: false,
                elevated: false,
                heuristic: false,
            },
        );
        res.status = "critical".to_string();
        res.hostname = cfg.hostname.clone();

        let batch_id = Uuid::new_v4().to_string();
        if let Ok((wire, is_proto, hdr_json, _decoded, _wire_len)) =
            build_frozen_batch_wire_for_config(
                &cfg,
                &batch_id,
                "watchdog",
                1,
                BatchPriority::Critical,
                &cfg.hostname,
                &cfg.username,
                &[res],
                None,
                None,
            )
        {
            let headers: HashMap<String, String> =
                serde_json::from_str(&hdr_json).unwrap_or_default();
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                let transport = InsiTransportClient::new(&cfg.server_url)
                    .with_agent_token(cfg.agent_token.clone());
                let send_res = rt.block_on(async {
                    tokio::time::timeout(
                        Duration::from_millis(2500),
                        transport.send_batch_wire(&wire, is_proto, &headers, &batch_id, Some(1), false, 3),
                    )
                    .await
                });
                match send_res {
                    Ok(Ok(_)) => {
                        println!("[Watchdog] Critical anti-tamper batch {batch_id} delivered to server.");
                    }
                    Ok(Err(e)) => {
                        eprintln!("[Watchdog] Anti-tamper server delivery failed: {e}");
                    }
                    Err(_) => {
                        eprintln!("[Watchdog] Anti-tamper server delivery timed out (2500ms).");
                    }
                }
            }
        }
    }
}

fn main() {
    println!("=== InsiEDR Enterprise Watchdog Supervisor ===");
    let service_bin = resolve_service_exe_path();
    let console_supervisor = std::env::args().any(|a| a == "--console-supervisor");
    println!("[Watchdog] Target service binary: {:?}", service_bin);

    loop {
        if let Some(pid) = find_service_pid() {
            println!("[Watchdog] Attached to active insiedr-service.exe (PID {pid}). Standing guard...");
            unsafe {
                let handle_res = OpenProcess(
                    PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                    false,
                    pid,
                )
                .or_else(|_| OpenProcess(PROCESS_SYNCHRONIZE, false, pid));
                if let Ok(handle) = handle_res {
                    // Event-driven kernel wait: 0.00% CPU usage, wakes instantly when process dies
                    let _ = WaitForSingleObject(handle, INFINITE);
                    let mut exit_code_raw: u32 = 0;
                    let exit_code = GetExitCodeProcess(handle, &mut exit_code_raw)
                        .ok()
                        .map(|()| exit_code_raw);
                    let _ = CloseHandle(handle);
                    eprintln!("[Watchdog] ALERT: insiedr-service.exe (PID {pid}, exit={exit_code:?}) terminated! Emitting anti-tamper telemetry...");
                    emit_watchdog_tamper_telemetry(pid, exit_code);
                } else {
                    thread::sleep(Duration::from_secs(3));
                }
            }
        } else if !console_supervisor {
            match query_scm_service_state(SERVICE_NAME) {
                Ok(state) if state == SERVICE_RUNNING_STATE => {
                    thread::sleep(Duration::from_secs(3));
                }
                Ok(_) => {
                    eprintln!("[Watchdog] Service '{}' is not running; requesting start via Windows SCM...", SERVICE_NAME);
                    if let Err(e) = start_scm_service(SERVICE_NAME) {
                        eprintln!("[Watchdog] SCM start request failed: {e}");
                    }
                    thread::sleep(Duration::from_secs(5));
                }
                Err(e) => {
                    eprintln!("[Watchdog] Service '{}' unavailable in SCM ({e}); waiting before retry...", SERVICE_NAME);
                    thread::sleep(Duration::from_secs(5));
                }
            }
        } else {
            eprintln!("[Watchdog] insiedr-service.exe not found running (console supervisor mode). Spawning --console...");
            let res = Command::new(&service_bin)
                .arg("--console")
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();

            match res {
                Ok(child) => {
                    println!("[Watchdog] Successfully respawned insiedr-service.exe (--console) with PID {}", child.id());
                }
                Err(e) => {
                    eprintln!("[Watchdog] Failed to launch insiedr-service.exe ({e}). Retrying in 5 seconds...");
                }
            }
            thread::sleep(Duration::from_secs(3));
        }
    }
}
