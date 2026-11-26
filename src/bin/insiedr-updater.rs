use insiedr_core::collectors::process_watcher::query_pe_signature_status;
use insiedr_core::core::config::AgentConfig;
use insiedr_core::core::diagnostics::collect_redacted_diagnostics;
use insiedr_core::core::updater::{
    apply_verified_artifact_atomic, decode_ed25519_pubkey_hex, recover_interrupted_update,
    rollback_to_lkg, start_scm_service, stop_scm_service, verify_service_running_and_version,
    verify_signed_artifact, ArtifactKind, SignedUpdateManifest, UpdateApplyOutcome,
};
use insiedr_core::engine::policy_matrix::PolicyMatrix;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

fn resolve_ed25519_pubkey(args: &[String], cfg: Option<&AgentConfig>) -> Result<Option<Vec<u8>>, String> {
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
                    "[Updater] Service '{}' healthy under SCM (version={}, pid={})",
                    svc_name,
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
                        verify_service_running_and_version(svc, None, Duration::from_secs(30)).map(|_| ())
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
            let hmac_key = cfg.as_ref().map(|c| c.aes_key_bytes.clone());
            let ed25519_pub = match resolve_ed25519_pubkey(&args, cfg.as_ref()) {
                Ok(pk) => pk,
                Err(e) => {
                    eprintln!("[Updater] Invalid Ed25519 public key: {e}");
                    std::process::exit(1);
                }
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
                    Ok(_) => println!("[Updater] Verified staged artifact cleanly ({})", manifest.version),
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
                if manifest.artifact_kind == ArtifactKind::BinaryPackage
                    && svc_name_opt.is_none()
                    && !skip_scm_check
                {
                    eprintln!("[Updater] Refusing BinaryPackage install without --service-name <name> (or explicit --skip-scm-check for non-service binaries)");
                    std::process::exit(2);
                }
                if let Some(ref svc) = svc_name_opt {
                    if let Err(e) = stop_scm_service(svc, Duration::from_secs(15)) {
                        eprintln!("[Updater] Warning stopping service '{svc}' before swap: {e}");
                    }
                }
                match apply_verified_artifact_atomic(
                    &manifest,
                    &pp,
                    &tp,
                    ed25519_pub.as_deref(),
                    hmac_key.as_deref(),
                    |p| match manifest.artifact_kind {
                        ArtifactKind::PolicyBundle => {
                            let raw = fs::read_to_string(p)
                                .map_err(|e| format!("Failed reading applied policy bundle: {e}"))?;
                            serde_json::from_str::<PolicyMatrix>(&raw)
                                .map(|_| ())
                                .map_err(|e| format!("Invalid PolicyMatrix JSON after swap: {e}"))
                        }
                        ArtifactKind::BinaryPackage => {
                            let bytes = fs::read(p)
                                .map_err(|e| format!("Failed reading applied binary: {e}"))?;
                            if bytes.len() < 4096 || !bytes.starts_with(b"MZ") {
                                return Err("Applied binary failed PE header sanity check".to_string());
                            }
                            if manifest.require_authenticode {
                                let status = query_pe_signature_status(&p.to_string_lossy());
                                if status != "signed_valid" {
                                    return Err(format!("Applied binary Authenticode check failed ({status})"));
                                }
                            }
                            if let Some(ref svc) = svc_name_opt {
                                if let Err(e) = start_scm_service(svc) {
                                    let _ = stop_scm_service(svc, Duration::from_secs(10));
                                    return Err(format!("Service '{svc}' failed starting under SCM: {e}"));
                                }
                                if let Err(e) = verify_service_running_and_version(
                                    svc,
                                    Some(&manifest.version),
                                    Duration::from_secs(timeout_secs),
                                ) {
                                    let _ = stop_scm_service(svc, Duration::from_secs(10));
                                    return Err(e);
                                }
                            } else {
                                let out = std::process::Command::new(p)
                                    .arg("--version")
                                    .output()
                                    .map_err(|e| format!("Applied binary --version probe failed: {e}"))?;
                                if !out.status.success() {
                                    return Err(format!(
                                        "Applied binary --version returned non-zero status {:?}",
                                        out.status.code()
                                    ));
                                }
                                let stdout = String::from_utf8_lossy(&out.stdout);
                                if !stdout.contains(manifest.version.trim()) {
                                    return Err(format!(
                                        "Applied binary reported '{}', expected '{}'",
                                        stdout.trim(),
                                        manifest.version
                                    ));
                                }
                            }
                            Ok(())
                        }
                    },
                ) {
                    Ok(UpdateApplyOutcome::Applied {
                        version,
                        sha256,
                        lkg_preserved,
                    }) => {
                        println!(
                            "[Updater] Applied and verified healthy update version='{}' sha256={} lkg_preserved={}",
                            version, sha256, lkg_preserved
                        );
                    }
                    Ok(UpdateApplyOutcome::RolledBackAfterFailedCheck {
                        failed_version,
                        restored_version,
                        reason,
                    }) => {
                        if let Some(ref svc) = svc_name_opt {
                            let _ = start_scm_service(svc);
                        }
                        eprintln!(
                            "[Updater] FAILED health check for '{}' (rolled back to {:?}): {}",
                            failed_version, restored_version, reason
                        );
                        std::process::exit(1);
                    }
                    Err(e) => {
                        if let Some(ref svc) = svc_name_opt {
                            let _ = start_scm_service(svc);
                        }
                        eprintln!("[Updater] Apply failed: {e}");
                        std::process::exit(1);
                    }
                }
            }
        }
        _ => {
            eprintln!("Usage:");
            eprintln!("  insiedr-updater --manifest <m.json> --payload <file> --target <dest> [--service-name <name> | --skip-scm-check] [--ed25519-pubkey <hex> | --ed25519-pubkey-file <path>] [--verify-only]");
            eprintln!("  insiedr-updater --check-service [--service-name <InsiEDR>] [--expected-version <ver>] [--timeout-secs 30]");
            eprintln!("  insiedr-updater --rollback <target> [--service-name <InsiEDR>]");
            eprintln!("  insiedr-updater --export-diagnostics [--out <file.json>]");
            std::process::exit(2);
        }
    }
}
