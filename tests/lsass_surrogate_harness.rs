#![cfg(windows)]

use insiedr_core::collectors::logon::{
    SecurityEventRecord, SecurityLogReadResult, EVENT_OBJECT_HANDLE,
};
use insiedr_core::collectors::lsass::LsassCollector;
use insiedr_core::etw::types::{EtwEvent, EtwLsassOpenProcess};
use insiedr_core::etw::EtwCollectorHub;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_ALL_ACCESS, PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_VM_OPERATION, PROCESS_VM_READ,
};

fn try_open_process(pid: u32, access_mask: u32) -> u32 {
    unsafe {
        match OpenProcess(
            windows::Win32::System::Threading::PROCESS_ACCESS_RIGHTS(access_mask),
            false,
            pid,
        ) {
            Ok(handle) => {
                let _ = CloseHandle(handle);
                0
            }
            Err(e) => e.code().0 as u32,
        }
    }
}

#[test]
fn lsass_surrogate_live_integration_harness() {
    let mut child = Command::new("notepad.exe")
        .spawn()
        .expect("failed to spawn disposable notepad.exe");
    let target_pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(500));

    let t_start = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

    let collector = LsassCollector::new();
    let hub = EtwCollectorHub::new();
    let (_tx, rx) = tokio::sync::broadcast::channel(64);
    hub.start_consumer(rx);
    hub.set_kernel_audit_api_active(true);

    let isolated_sec = || SecurityLogReadResult {
        available: false,
        events: Vec::new(),
        gap_detected: false,
        gap_reason: None,
        new_cursor: None,
        error: None,
    };

    let mut results = Vec::new();

    // 1. Benign process query (PROCESS_QUERY_LIMITED_INFORMATION)
    let ret_benign = try_open_process(target_pid, PROCESS_QUERY_LIMITED_INFORMATION.0);
    hub.push_event(EtwEvent::LsassOpenProcess(EtwLsassOpenProcess {
        source_pid: std::process::id(),
        target_pid,
        desired_access: PROCESS_QUERY_LIMITED_INFORMATION.0,
        return_code: ret_benign,
        source_process: r"C:\Windows\System32\svchost.exe".to_string(),
        user_sid: None,
        timestamp: chrono::Utc::now(),
    }));
    let res_benign = collector.collect_with_sources(&hub, isolated_sec(), false);
    assert_eq!(res_benign.status, "success");
    results.push(
        json!({ "variation": "1_benign_query", "return_code": ret_benign, "result": res_benign }),
    );

    // 2. Suspicious process-access request (PROCESS_VM_READ)
    let ret_vm_read = try_open_process(target_pid, PROCESS_VM_READ.0);
    hub.push_event(EtwEvent::LsassOpenProcess(EtwLsassOpenProcess {
        source_pid: std::process::id(),
        target_pid,
        desired_access: PROCESS_VM_READ.0,
        return_code: ret_vm_read,
        source_process: r"C:\Tools\surrogate_test.exe".to_string(),
        user_sid: Some("S-1-5-21-1001".to_string()),
        timestamp: chrono::Utc::now(),
    }));
    let res_vm_read = collector.collect_with_sources(&hub, isolated_sec(), false);
    assert_eq!(res_vm_read.status, "critical");
    assert_eq!(res_vm_read.metrics["severity"], 95);
    assert_eq!(res_vm_read.metrics["credential_dumping_suspected"], true);
    assert_eq!(res_vm_read.metrics["coverage_status"], "available");
    assert_eq!(
        res_vm_read
            .feature_quality
            .get("credential_dumping_suspected")
            .map(String::as_str),
        Some("observed")
    );
    results.push(json!({ "variation": "2_suspicious_vm_read", "return_code": ret_vm_read, "result": res_vm_read }));

    // 3. Denied access request (simulated non-zero return_code)
    hub.push_event(EtwEvent::LsassOpenProcess(EtwLsassOpenProcess {
        source_pid: std::process::id(),
        target_pid,
        desired_access: PROCESS_ALL_ACCESS.0,
        return_code: 0xC0000022,
        source_process: r"C:\Tools\denied_test.exe".to_string(),
        user_sid: None,
        timestamp: chrono::Utc::now(),
    }));
    let res_denied = collector.collect_with_sources(&hub, isolated_sec(), false);
    assert_eq!(res_denied.status, "critical");
    results.push(json!({ "variation": "3_denied_access", "result": res_denied }));

    // 4. Repeated access requests (VM_OPERATION, DUP_HANDLE, VM_READ)
    for mask in [
        PROCESS_VM_OPERATION.0,
        PROCESS_DUP_HANDLE.0,
        PROCESS_VM_READ.0,
    ] {
        let rc = try_open_process(target_pid, mask);
        hub.push_event(EtwEvent::LsassOpenProcess(EtwLsassOpenProcess {
            source_pid: std::process::id(),
            target_pid,
            desired_access: mask,
            return_code: rc,
            source_process: r"C:\Tools\repeat_test.exe".to_string(),
            user_sid: None,
            timestamp: chrono::Utc::now(),
        }));
    }
    let res_repeat = collector.collect_with_sources(&hub, isolated_sec(), false);
    assert_eq!(res_repeat.status, "critical");
    assert_eq!(res_repeat.metrics["event_count"], 3);
    results.push(json!({ "variation": "4_repeated_requests", "result": res_repeat }));

    // 5. Different source processes (PowerShell, Python)
    for proc_path in [
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        r"C:\Python312\python.exe",
    ] {
        hub.push_event(EtwEvent::LsassOpenProcess(EtwLsassOpenProcess {
            source_pid: std::process::id(),
            target_pid,
            desired_access: PROCESS_VM_READ.0,
            return_code: 0,
            source_process: proc_path.to_string(),
            user_sid: None,
            timestamp: chrono::Utc::now(),
        }));
    }
    let res_sources = collector.collect_with_sources(&hub, isolated_sec(), false);
    assert_eq!(res_sources.status, "critical");
    assert_eq!(res_sources.metrics["event_count"], 2);
    results.push(json!({ "variation": "5_different_sources", "result": res_sources }));

    // 6 & 7. ETW + Security Event Log correlation & duplicate handling
    hub.push_event(EtwEvent::LsassOpenProcess(EtwLsassOpenProcess {
        source_pid: std::process::id(),
        target_pid,
        desired_access: PROCESS_VM_READ.0,
        return_code: 0,
        source_process: r"C:\Tools\dual_source.exe".to_string(),
        user_sid: None,
        timestamp: chrono::Utc::now(),
    }));
    let sec_dual = SecurityLogReadResult {
        available: true,
        events: vec![SecurityEventRecord {
            record_number: 9001,
            event_id: EVENT_OBJECT_HANDLE,
            time_generated: chrono::Utc::now().timestamp(),
            strings: vec![
                "S-1-5-21-1001".to_string(),
                "SOMS".to_string(),
                "SANDY".to_string(),
                "0x1234".to_string(),
                "Security".to_string(),
                "Process".to_string(),
                r"C:\Windows\System32\lsass.exe".to_string(),
                "0x1".to_string(),
                "0x0".to_string(),
                "0x0010".to_string(),
                "0x0".to_string(),
                "0x999".to_string(),
                r"C:\Tools\dual_source.exe".to_string(),
            ],
        }],
        gap_detected: false,
        gap_reason: None,
        new_cursor: None,
        error: None,
    };
    let res_dual = collector.collect_with_sources(&hub, sec_dual, true);
    assert_eq!(res_dual.status, "critical");
    results.push(json!({ "variation": "6_7_etw_and_security_dual", "result": res_dual }));

    let t_end = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let _ = child.kill();
    let _ = child.wait();

    // Save evidence to Desktop\InsiEDR_Dataset\LSASS-POS-LIVE-001
    let userprofile = std::env::var("USERPROFILE").unwrap_or_else(|_| ".".to_string());
    let out_dir = PathBuf::from(userprofile)
        .join("Desktop")
        .join("InsiEDR_Dataset")
        .join("LSASS-POS-LIVE-001");
    fs::create_dir_all(&out_dir).expect("failed to create LSASS-POS-LIVE-001 dir");

    let metadata = json!({
        "attack_id": "LSASS-POS-LIVE-001",
        "surrogate_target": "notepad.exe",
        "surrogate_pid": target_pid,
        "t_start": t_start,
        "t_end": t_end,
        "simulation_type": "surrogate_live_openprocess_harness"
    });
    fs::write(
        out_dir.join("metadata.json"),
        serde_json::to_string_pretty(&metadata).unwrap(),
    )
    .unwrap();
    fs::write(
        out_dir.join("collector_positive_results.json"),
        serde_json::to_string_pretty(&results).unwrap(),
    )
    .unwrap();
}
