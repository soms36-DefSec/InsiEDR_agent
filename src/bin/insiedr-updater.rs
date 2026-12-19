use insiedr_core::core::config::AgentConfig;
use insiedr_core::core::diagnostics::collect_redacted_diagnostics;
use insiedr_core::core::ipc::IPC_PIPE_NAME;
use insiedr_core::core::session::{
    inspect_broker_coverage, ActiveWtsSession, BrokerCoverageReport,
};
use insiedr_core::core::updater::{
    apply_binary_update_with_ops, apply_verified_artifact_atomic, decode_ed25519_pubkey_hex,
    query_service_ipc_status, recover_interrupted_update, rollback_to_lkg, start_scm_service,
    stop_scm_service, verify_service_running_and_version, verify_signed_artifact, ArtifactKind,
    BinaryUpdateRequest, BinaryUpdateStatus, LiveScmServiceOps, SignedUpdateManifest,
    UpdateApplyOutcome,
};
use insiedr_core::engine::policy_matrix::PolicyMatrix;
use serde::Serialize;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn resolve_ed25519_pubkey(
    args: &[String],
    cfg: Option<&AgentConfig>,
) -> Result<Option<Vec<u8>>, String> {
    if let Some(w) = args.windows(2).find(|w| w[0] == "--ed25519-pubkey") {
        return decode_ed25519_pubkey_hex(&w[1]).map(Some);
    }
    if let Some(w) = args.windows(2).find(|w| w[0] == "--ed25519-pubkey-file") {
        let raw = fs::read_to_string(&w[1])
            .map_err(|e| format!("Failed reading Ed25519 public key {:?}: {e}", w[1]))?;
        return decode_ed25519_pubkey_hex(&raw).map(Some);
    }
    if let Some(hex) = cfg.and_then(|c| c.ed25519_public_key_hex.as_deref()) {
        return decode_ed25519_pubkey_hex(hex).map(Some);
    }
    if let Ok(hex) = env::var("INSIEDR_ED25519_PUBKEY_HEX") {
        if !hex.trim().is_empty() {
            return decode_ed25519_pubkey_hex(&hex).map(Some);
        }
    }
    Ok(None)
}

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CheckBrokersArgs {
    service_name: String,
    wait_secs: u64,
    json: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct CheckBrokersReport {
    service_name: String,
    service_start_name: Option<String>,
    ipc_reachable: bool,
    active_sessions: Vec<ActiveWtsSession>,
    running_broker_sessions: Vec<u32>,
    running_brokers: Vec<(u32, u32)>,
    connected_broker_sessions: Vec<u32>,
    missing_sessions: Vec<ActiveWtsSession>,
    session_zero_pids: Vec<u32>,
    supervisor_privilege_unavailable: bool,
    broker_supervisor_error: Option<String>,
    exit_code: i32,
}

fn parse_check_brokers_args(args: &[String]) -> Result<CheckBrokersArgs, String> {
    let mut service_name = "InsiEDR".to_string();
    let mut wait_secs = 0u64;
    let mut json = false;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--check-brokers" => {}
            "--json" => json = true,
            "--service-name" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing value for --service-name".to_string())?;
                if val.trim().is_empty() || val.starts_with("--") {
                    return Err("Invalid value for --service-name".to_string());
                }
                service_name = val.clone();
                i += 1;
            }
            "--wait-secs" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing value for --wait-secs".to_string())?;
                let parsed = val
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --wait-secs value '{val}'; expected 0..=60"))?;
                if parsed > 60 {
                    return Err(format!(
                        "Out-of-range --wait-secs value '{val}'; expected 0..=60"
                    ));
                }
                wait_secs = parsed;
                i += 1;
            }
            other => {
                return Err(format!("Unknown argument for --check-brokers: '{other}'"));
            }
        }
        i += 1;
    }

    Ok(CheckBrokersArgs {
        service_name,
        wait_secs,
        json,
    })
}

fn is_non_localsystem_start_name(start_name: &str) -> bool {
    let trimmed = start_name.trim();
    if trimmed.is_empty() {
        return false;
    }
    !trimmed.eq_ignore_ascii_case("LocalSystem")
        && !trimmed.eq_ignore_ascii_case("NT AUTHORITY\\LocalSystem")
}

fn check_brokers_exit_code(missing_count: usize, session_zero_count: usize) -> i32 {
    match (missing_count > 0, session_zero_count > 0) {
        (false, false) => 0,
        (true, false) => 3,
        (false, true) => 4,
        (true, true) => 5,
    }
}

fn query_scm_service_start_name(service_name: &str) -> Result<String, String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
        QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT, SERVICE_QUERY_CONFIG,
    };

    let wide: Vec<u16> = service_name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
            .map_err(|e| format!("OpenSCManagerW failed: {e}"))?;
        let svc = OpenServiceW(scm, PCWSTR(wide.as_ptr()), SERVICE_QUERY_CONFIG).map_err(|e| {
            let _ = CloseServiceHandle(scm);
            format!("OpenServiceW('{service_name}') failed: {e}")
        })?;

        let mut needed = 0u32;
        let _ = QueryServiceConfigW(svc, None, 0, &mut needed);
        if needed == 0 {
            let _ = CloseServiceHandle(svc);
            let _ = CloseServiceHandle(scm);
            return Err(format!(
                "QueryServiceConfigW('{service_name}') returned 0 bytes needed"
            ));
        }

        let mut buf = vec![0u64; (needed as usize).div_ceil(std::mem::size_of::<u64>())];
        let buf_bytes = u32::try_from(buf.len() * std::mem::size_of::<u64>()).unwrap_or(needed);
        let res = QueryServiceConfigW(
            svc,
            Some(buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
            buf_bytes,
            &mut needed,
        );
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        res.map_err(|e| format!("QueryServiceConfigW('{service_name}') failed: {e}"))?;

        let cfg = &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
        if cfg.lpServiceStartName.is_null() {
            return Ok(String::new());
        }
        let mut len = 0usize;
        while *cfg.lpServiceStartName.0.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(cfg.lpServiceStartName.0, len);
        Ok(String::from_utf16_lossy(slice))
    }
}

fn build_check_brokers_report(
    service_name: &str,
    coverage: BrokerCoverageReport,
    ipc_status: Option<&serde_json::Value>,
    service_start_name: Option<String>,
) -> CheckBrokersReport {
    let ipc_reachable = ipc_status.is_some();
    let connected_broker_sessions: Vec<u32> = ipc_status
        .and_then(|v| v.get("connected_broker_sessions"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            let mut ids: Vec<u32> = arr
                .iter()
                .filter_map(|x| x.as_u64().map(|n| n as u32))
                .collect();
            ids.sort_unstable();
            ids.dedup();
            ids
        })
        .unwrap_or_default();

    let ipc_priv_unavail = ipc_status
        .and_then(|v| v.get("supervisor_privilege_unavailable"))
        .and_then(|v| v.as_bool());
    let ipc_err = ipc_status
        .and_then(|v| v.get("broker_supervisor_error"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let scm_non_localsystem = service_start_name
        .as_deref()
        .is_some_and(is_non_localsystem_start_name);

    let supervisor_privilege_unavailable = ipc_priv_unavail.unwrap_or(false)
        || coverage.supervisor_privilege_unavailable
        || scm_non_localsystem;

    let broker_supervisor_error = ipc_err
        .or(coverage.last_supervisor_error.clone())
        .or_else(|| {
            if scm_non_localsystem {
                Some(format!(
                    "Service '{service_name}' StartName is '{}' (non-LocalSystem; lacks SeTcbPrivilege for WTSQueryUserToken)",
                    service_start_name.as_deref().unwrap_or("unknown")
                ))
            } else {
                None
            }
        });

    let exit_code = check_brokers_exit_code(
        coverage.missing_sessions.len(),
        coverage.session_zero_pids.len(),
    );

    CheckBrokersReport {
        service_name: service_name.to_string(),
        service_start_name,
        ipc_reachable,
        active_sessions: coverage.active_sessions,
        running_broker_sessions: coverage.running_broker_sessions,
        running_brokers: coverage.running_brokers,
        connected_broker_sessions,
        missing_sessions: coverage.missing_sessions,
        session_zero_pids: coverage.session_zero_pids,
        supervisor_privilege_unavailable,
        broker_supervisor_error,
        exit_code,
    }
}

fn format_check_brokers_json(report: &CheckBrokersReport) -> String {
    serde_json::to_string(report).unwrap_or_else(|_| "{}".to_string())
}

fn print_check_brokers_human(report: &CheckBrokersReport) {
    if report.active_sessions.is_empty() {
        println!("[i] No active interactive user sessions detected (0 active sessions).");
    } else if report.missing_sessions.is_empty() {
        let mut details = Vec::new();
        for sess in &report.active_sessions {
            let pids: Vec<String> = report
                .running_brokers
                .iter()
                .filter(|&&(_, sid)| sid == sess.session_id)
                .map(|&(pid, _)| pid.to_string())
                .collect();
            details.push(format!(
                "Session {} (user '{}', type={}, PID {})",
                sess.session_id,
                sess.username,
                sess.session_type.as_str(),
                if pids.is_empty() {
                    "unknown".to_string()
                } else {
                    pids.join(",")
                }
            ));
        }
        println!(
            "[+] All {} active interactive session(s) covered by insiedr-broker.exe: {}",
            report.active_sessions.len(),
            details.join("; ")
        );
        if report.ipc_reachable {
            println!(
                "[i] Service IPC connected broker session(s): {:?}",
                report.connected_broker_sessions
            );
        }
    } else {
        let missing_desc: Vec<String> = report
            .missing_sessions
            .iter()
            .map(|s| {
                format!(
                    "Session {} (user '{}', type={})",
                    s.session_id,
                    s.username,
                    s.session_type.as_str()
                )
            })
            .collect();
        println!(
            "[!] Missing insiedr-broker.exe in active interactive session(s): {}",
            missing_desc.join("; ")
        );
        if !report.running_brokers.is_empty() {
            println!(
                "[i] Running Session 1+ broker(s) (pid, session_id): {:?}",
                report.running_brokers
            );
        }
        if report.supervisor_privilege_unavailable {
            println!(
                "[!] Hint: Service '{}' is running without SeTcbPrivilege (StartName={}); interactive broker launch relies on the InsiEDR-Broker scheduled task or interactive user launch.",
                report.service_name,
                report.service_start_name.as_deref().unwrap_or("non-LocalSystem")
            );
        }
        if let Some(ref err) = report.broker_supervisor_error {
            println!("[!] Broker supervisor status: {err}");
        }
    }

    if !report.session_zero_pids.is_empty() {
        println!(
            "[!] Rogue insiedr-broker.exe detected in Session 0 (PIDs: {:?}).",
            report.session_zero_pids
        );
    }
}

fn print_usage() {
    eprintln!("Usage:");
    eprintln!("  insiedr-updater --manifest <m.json> --payload <file> --target <dest> [--service-name <name> | --skip-scm-check] [--ed25519-pubkey <hex> | --ed25519-pubkey-file <path>] [--verify-only]");
    eprintln!("  insiedr-updater --check-service [--service-name <InsiEDR>] [--expected-version <ver>] [--timeout-secs 30]");
    eprintln!("  insiedr-updater --check-brokers [--service-name <InsiEDR>] [--wait-secs <0..60>] [--json]");
    eprintln!("  insiedr-updater --rollback <target> [--service-name <InsiEDR>]");
    eprintln!("  insiedr-updater --export-diagnostics [--out <file.json>]");
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--check-service") {
        let svc_name = arg_value(&args, "--service-name").unwrap_or_else(|| "InsiEDR".to_string());
        let expected_ver = arg_value(&args, "--expected-version");
        let timeout_secs = arg_value(&args, "--timeout-secs")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(30)
            .clamp(1, 120);
        match verify_service_running_and_version(
            &svc_name,
            expected_ver.as_deref(),
            Duration::from_secs(timeout_secs),
        ) {
            Ok(info) => {
                println!(
                    "[Updater] Service '{}' running under SCM (health={}, etw_active={}, version={}, pid={})",
                    svc_name,
                    info.get("health").and_then(|v| v.as_str()).unwrap_or("unknown"),
                    info.get("etw_active").and_then(|v| v.as_bool()).unwrap_or(false),
                    info.get("version").and_then(|v| v.as_str()).unwrap_or("unknown"),
                    info.get("pid").and_then(|v| v.as_u64()).unwrap_or(0),
                );
                return;
            }
            Err(e) => {
                eprintln!("[Updater] Service health verification failed: {e}");
                std::process::exit(1);
            }
        }
    }

    if args.iter().any(|a| a == "--check-brokers") {
        let opts = match parse_check_brokers_args(&args) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("[Updater] {e}");
                print_usage();
                std::process::exit(2);
            }
        };

        let mut coverage = inspect_broker_coverage();
        if opts.wait_secs > 0
            && !coverage.active_sessions.is_empty()
            && !coverage.missing_sessions.is_empty()
        {
            let deadline = Instant::now() + Duration::from_secs(opts.wait_secs);
            while Instant::now() < deadline {
                let remaining = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(Duration::from_millis(500).min(remaining));
                coverage = inspect_broker_coverage();
                if coverage.active_sessions.is_empty() || coverage.missing_sessions.is_empty() {
                    break;
                }
            }
        }

        let ipc_status = query_service_ipc_status(IPC_PIPE_NAME).ok();
        let service_start_name = query_scm_service_start_name(&opts.service_name).ok();
        let report = build_check_brokers_report(
            &opts.service_name,
            coverage,
            ipc_status.as_ref(),
            service_start_name,
        );

        if opts.json {
            println!("{}", format_check_brokers_json(&report));
        } else {
            print_check_brokers_human(&report);
        }

        if report.exit_code != 0 {
            std::process::exit(report.exit_code);
        }
        return;
    }

    if args.iter().any(|a| a == "--export-diagnostics") {
        let out_path = arg_value(&args, "--out").map(PathBuf::from);
        match AgentConfig::load() {
            Ok(cfg) => {
                let bundle = collect_redacted_diagnostics(&cfg);
                let json_str = serde_json::to_string_pretty(&bundle).unwrap_or_default();
                if let Some(p) = out_path {
                    if let Err(e) = fs::write(&p, &json_str) {
                        eprintln!("[Updater] Failed writing diagnostics {:?}: {e}", p);
                        std::process::exit(1);
                    }
                    println!("[Updater] Exported redacted diagnostics to {:?}", p);
                } else {
                    println!("{json_str}");
                }
            }
            Err(e) => {
                eprintln!("[Updater] Config load failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    if let Some(target_str) = arg_value(&args, "--rollback") {
        let target = PathBuf::from(target_str);
        let svc_name = arg_value(&args, "--service-name").or_else(|| {
            target
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| n.eq_ignore_ascii_case("insiedr-service.exe"))
                .map(|_| "InsiEDR".to_string())
        });
        if let Some(ref svc) = svc_name {
            let _ = stop_scm_service(svc, Duration::from_secs(15));
        }
        match rollback_to_lkg(&target) {
            Ok(st) => {
                if let Some(ref svc) = svc_name {
                    if let Err(e) = start_scm_service(svc).and_then(|_| {
                        verify_service_running_and_version(svc, None, Duration::from_secs(30))
                            .map(|_| ())
                    }) {
                        eprintln!("[Updater] Rollback restored file but failed starting SCM service '{svc}': {e}");
                        std::process::exit(1);
                    }
                }
                println!(
                    "[Updater] Rolled back {:?} to LKG version '{}'",
                    target, st.active_version
                );
            }
            Err(e) => {
                eprintln!("[Updater] Rollback failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    let manifest_p = arg_value(&args, "--manifest").map(PathBuf::from);
    let payload_p = arg_value(&args, "--payload").map(PathBuf::from);
    let target_p = arg_value(&args, "--target").map(PathBuf::from);
    let skip_scm_check = args.iter().any(|a| a == "--skip-scm-check");
    let timeout_secs = arg_value(&args, "--timeout-secs")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(30)
        .clamp(1, 120);

    match (manifest_p, payload_p, target_p) {
        (Some(mp), Some(pp), Some(tp)) => {
            let raw_m = fs::read_to_string(&mp).unwrap_or_else(|e| {
                eprintln!("[Updater] Failed reading manifest {:?}: {e}", mp);
                std::process::exit(1);
            });
            let manifest: SignedUpdateManifest = serde_json::from_str(&raw_m).unwrap_or_else(|e| {
                eprintln!("[Updater] Invalid manifest JSON: {e}");
                std::process::exit(1);
            });
            let cfg = AgentConfig::load().ok();
            let ed25519_pub = match resolve_ed25519_pubkey(&args, cfg.as_ref()) {
                Ok(pk) => pk,
                Err(e) => {
                    eprintln!("[Updater] Invalid Ed25519 public key: {e}");
                    std::process::exit(1);
                }
            };
            // Every endpoint holds the AES key, so it proves less than the publisher's signature.
            // Once a publisher key is configured, only that signature counts.
            let hmac_key = if ed25519_pub.is_some() {
                None
            } else {
                cfg.as_ref().map(|c| c.aes_key_bytes.clone())
            };
            if let Err(e) = recover_interrupted_update(&tp) {
                eprintln!("[Updater] Interrupted-update recovery error: {e}");
                std::process::exit(1);
            }
            if args.iter().any(|a| a == "--verify-only") {
                match verify_signed_artifact(
                    &manifest,
                    &pp,
                    None,
                    ed25519_pub.as_deref(),
                    hmac_key.as_deref(),
                ) {
                    Ok(_) => println!(
                        "[Updater] Verified staged artifact cleanly ({})",
                        manifest.version
                    ),
                    Err(e) => {
                        eprintln!("[Updater] Verification failed: {e}");
                        std::process::exit(1);
                    }
                }
            } else {
                let svc_name_opt = if skip_scm_check {
                    None
                } else {
                    arg_value(&args, "--service-name").or_else(|| {
                        (manifest.artifact_kind == ArtifactKind::BinaryPackage
                            && tp
                                .file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|n| n.eq_ignore_ascii_case("insiedr-service.exe")))
                        .then(|| "InsiEDR".to_string())
                    })
                };
                if manifest.artifact_kind == ArtifactKind::PolicyBundle {
                    match apply_verified_artifact_atomic(
                        &manifest,
                        &pp,
                        &tp,
                        ed25519_pub.as_deref(),
                        hmac_key.as_deref(),
                        |p| {
                            let raw = fs::read_to_string(p).map_err(|e| {
                                format!("Failed reading applied policy bundle: {e}")
                            })?;
                            serde_json::from_str::<PolicyMatrix>(&raw)
                                .map(|_| ())
                                .map_err(|e| format!("Invalid PolicyMatrix JSON after swap: {e}"))
                        },
                    ) {
                        Ok(UpdateApplyOutcome::Applied {
                            version,
                            sha256,
                            lkg_preserved,
                        }) => {
                            println!(
                                "[Updater] Applied and verified policy bundle version='{}' sha256={} lkg_preserved={}",
                                version, sha256, lkg_preserved
                            );
                        }
                        Ok(UpdateApplyOutcome::RolledBackAfterFailedCheck {
                            failed_version,
                            restored_version,
                            reason,
                        }) => {
                            eprintln!(
                                "[Updater] FAILED policy validation for '{}' (rolled back to {:?}): {}",
                                failed_version, restored_version, reason
                            );
                            std::process::exit(1);
                        }
                        Err(e) => {
                            eprintln!("[Updater] Policy apply failed: {e}");
                            std::process::exit(1);
                        }
                    }
                } else {
                    let probe_timeout = Duration::from_secs(timeout_secs.min(15));
                    let ready_timeout = Duration::from_secs(timeout_secs);
                    let mut live_ops = LiveScmServiceOps;
                    let req = BinaryUpdateRequest {
                        manifest: &manifest,
                        staged_payload_path: &pp,
                        target_path: &tp,
                        service_name: svc_name_opt.as_deref(),
                        skip_scm_check,
                        ed25519_pub_bytes: ed25519_pub.as_deref(),
                        hmac_key: hmac_key.as_deref(),
                        probe_timeout,
                        ready_timeout,
                    };
                    match apply_binary_update_with_ops(&req, &mut live_ops) {
                        Ok(BinaryUpdateStatus::Applied {
                            version,
                            sha256,
                            lkg_preserved,
                        }) => {
                            println!(
                                "[Updater] Applied and verified healthy update version='{}' sha256={} lkg_preserved={}",
                                version, sha256, lkg_preserved
                            );
                        }
                        Ok(BinaryUpdateStatus::RolledBackHealthy {
                            failed_version,
                            restored_version,
                            reason,
                        }) => {
                            eprintln!(
                                "[Updater] FAILED readiness check for '{}' ({}); rolled back to {:?} and verified LKG service readiness",
                                failed_version, reason, restored_version
                            );
                            std::process::exit(1);
                        }
                        Err(e) => {
                            eprintln!("[Updater] Binary update failed: {e}");
                            std::process::exit(1);
                        }
                    }
                }
            }
        }
        _ => {
            print_usage();
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use insiedr_core::core::session::SessionType;

    fn sample_session(id: u32, user: &str) -> ActiveWtsSession {
        ActiveWtsSession {
            session_id: id,
            username: user.to_string(),
            session_type: SessionType::Console,
        }
    }

    #[test]
    fn parse_check_brokers_args_defaults_and_flags() {
        let args = vec![
            "insiedr-updater.exe".to_string(),
            "--check-brokers".to_string(),
        ];
        let parsed = parse_check_brokers_args(&args).unwrap();
        assert_eq!(
            parsed,
            CheckBrokersArgs {
                service_name: "InsiEDR".to_string(),
                wait_secs: 0,
                json: false,
            }
        );

        let args = vec![
            "insiedr-updater.exe".to_string(),
            "--check-brokers".to_string(),
            "--service-name".to_string(),
            "CustomSvc".to_string(),
            "--wait-secs".to_string(),
            "15".to_string(),
            "--json".to_string(),
        ];
        let parsed = parse_check_brokers_args(&args).unwrap();
        assert_eq!(
            parsed,
            CheckBrokersArgs {
                service_name: "CustomSvc".to_string(),
                wait_secs: 15,
                json: true,
            }
        );
    }

    #[test]
    fn parse_check_brokers_args_rejects_invalid_usage() {
        let bad_wait = vec![
            "insiedr-updater.exe".to_string(),
            "--check-brokers".to_string(),
            "--wait-secs".to_string(),
            "not-a-number".to_string(),
        ];
        assert!(parse_check_brokers_args(&bad_wait).is_err());

        let out_of_range_wait = vec![
            "insiedr-updater.exe".to_string(),
            "--check-brokers".to_string(),
            "--wait-secs".to_string(),
            "99".to_string(),
        ];
        assert!(parse_check_brokers_args(&out_of_range_wait).is_err());

        let boundary_60 = vec![
            "insiedr-updater.exe".to_string(),
            "--check-brokers".to_string(),
            "--wait-secs".to_string(),
            "60".to_string(),
        ];
        assert_eq!(
            parse_check_brokers_args(&boundary_60).unwrap().wait_secs,
            60
        );

        let missing_val = vec![
            "insiedr-updater.exe".to_string(),
            "--check-brokers".to_string(),
            "--service-name".to_string(),
        ];
        assert!(parse_check_brokers_args(&missing_val).is_err());

        let unknown = vec![
            "insiedr-updater.exe".to_string(),
            "--check-brokers".to_string(),
            "--unknown-flag".to_string(),
        ];
        assert!(parse_check_brokers_args(&unknown).is_err());
    }

    #[test]
    fn check_brokers_exit_code_matrix() {
        assert_eq!(check_brokers_exit_code(0, 0), 0);
        assert_eq!(check_brokers_exit_code(1, 0), 3);
        assert_eq!(check_brokers_exit_code(0, 1), 4);
        assert_eq!(check_brokers_exit_code(2, 1), 5);
    }

    #[test]
    fn check_brokers_json_output_is_single_valid_json_object_and_merges_ipc_scm() {
        let coverage = BrokerCoverageReport {
            active_sessions: vec![sample_session(1, "alice")],
            running_broker_sessions: Vec::new(),
            running_brokers: Vec::new(),
            missing_sessions: vec![sample_session(1, "alice")],
            session_zero_pids: vec![999],
            supervisor_privilege_unavailable: false,
            last_supervisor_error: None,
        };
        let ipc = serde_json::json!({
            "connected_broker_sessions": [1],
            "supervisor_privilege_unavailable": true,
            "broker_supervisor_error": "session 1: WTSQueryUserToken failed (1314)"
        });
        let report = build_check_brokers_report(
            "InsiEDR",
            coverage,
            Some(&ipc),
            Some("NT AUTHORITY\\LocalService".to_string()),
        );
        assert_eq!(report.exit_code, 5);
        assert!(report.ipc_reachable);
        assert!(report.supervisor_privilege_unavailable);
        assert_eq!(report.connected_broker_sessions, vec![1]);

        let json_out = format_check_brokers_json(&report);
        assert!(!json_out.contains('\n'));
        assert!(!json_out.starts_with("[+]"));
        let parsed: serde_json::Value = serde_json::from_str(&json_out).unwrap();
        assert_eq!(parsed["exit_code"], serde_json::json!(5));
        assert_eq!(parsed["session_zero_pids"], serde_json::json!([999]));
        assert_eq!(
            parsed["supervisor_privilege_unavailable"],
            serde_json::json!(true)
        );
    }

    #[test]
    fn check_brokers_scm_fallback_detects_local_service_when_ipc_unavailable() {
        let coverage = BrokerCoverageReport {
            active_sessions: vec![sample_session(1, "alice")],
            running_broker_sessions: Vec::new(),
            running_brokers: Vec::new(),
            missing_sessions: vec![sample_session(1, "alice")],
            session_zero_pids: Vec::new(),
            supervisor_privilege_unavailable: false,
            last_supervisor_error: None,
        };
        let report = build_check_brokers_report(
            "InsiEDR",
            coverage,
            None,
            Some("NT AUTHORITY\\LocalService".to_string()),
        );
        assert_eq!(report.exit_code, 3);
        assert!(!report.ipc_reachable);
        assert!(report.supervisor_privilege_unavailable);
        assert!(report.broker_supervisor_error.is_some());

        assert!(!is_non_localsystem_start_name("LocalSystem"));
        assert!(!is_non_localsystem_start_name("NT AUTHORITY\\LocalSystem"));
        assert!(is_non_localsystem_start_name("NT AUTHORITY\\LocalService"));
    }
}
