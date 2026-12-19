use crate::collectors::process_watcher::query_pe_signature_status;
use hmac::{Hmac, Mac};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    BinaryPackage,
    PolicyBundle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedUpdateManifest {
    pub artifact_kind: ArtifactKind,
    pub version: String,
    pub min_compatible_version: Option<String>,
    pub published_at: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub signature_scheme: String, // "ed25519" | "hmac_sha256"
    pub signature_hex: String,
    #[serde(default)]
    pub require_authenticode: bool,
}

use std::os::windows::io::AsRawHandle;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::{ReplaceFileW, REPLACE_FILE_FLAGS};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LkgStateRecord {
    pub active_version: String,
    pub active_sha256: String,
    pub lkg_version: Option<String>,
    pub lkg_sha256: Option<String>,
    pub updated_at: String,
    #[serde(default = "default_health_healthy")]
    pub health_state: String,
}

fn default_health_healthy() -> String {
    "healthy".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateApplyOutcome {
    Applied {
        version: String,
        sha256: String,
        lkg_preserved: bool,
    },
    RolledBackAfterFailedCheck {
        failed_version: String,
        restored_version: Option<String>,
        reason: String,
    },
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let clean = s.trim();
    if !clean.len().is_multiple_of(2) || clean.is_empty() {
        return Err("Invalid hex string length".to_string());
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

/// Canonical message signed by publisher for every binary/policy manifest:
/// `insiedr-update-v1|<kind>|<version>|<min_compatible_version>|<published_at>|<sha256>|<size_bytes>|<require_authenticode>`
pub fn canonical_manifest_message(m: &SignedUpdateManifest) -> Vec<u8> {
    let kind_str = match m.artifact_kind {
        ArtifactKind::BinaryPackage => "binary_package",
        ArtifactKind::PolicyBundle => "policy_bundle",
    };
    format!(
        "insiedr-update-v1|{}|{}|{}|{}|{}|{}|{}",
        kind_str,
        m.version,
        m.min_compatible_version.as_deref().unwrap_or(""),
        m.published_at,
        m.sha256,
        m.size_bytes,
        m.require_authenticode
    )
    .into_bytes()
}

pub fn decode_ed25519_pubkey_hex(raw: &str) -> Result<Vec<u8>, String> {
    let bytes = decode_hex(raw)?;
    if bytes.len() != 32 {
        return Err(format!(
            "Expected 32-byte Ed25519 public key, got {} bytes",
            bytes.len()
        ));
    }
    Ok(bytes)
}

fn compare_semver_like(a: &str, b: &str) -> std::cmp::Ordering {
    let parse_parts = |s: &str| -> Vec<u64> {
        s.trim_start_matches('v')
            .split(['.', '-', '_'])
            .filter_map(|p| p.parse::<u64>().ok())
            .collect()
    };
    let pa = parse_parts(a);
    let pb = parse_parts(b);
    let len = pa.len().max(pb.len());
    for i in 0..len {
        let va = *pa.get(i).unwrap_or(&0);
        let vb = *pb.get(i).unwrap_or(&0);
        match va.cmp(&vb) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    a.cmp(b)
}

/// Cryptographically verifies a staged payload + manifest before any filesystem swap occurs.
pub fn verify_signed_artifact(
    manifest: &SignedUpdateManifest,
    staged_payload_path: &Path,
    current_version: Option<&str>,
    ed25519_pub_bytes: Option<&[u8]>,
    hmac_key: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    if manifest.version.trim().is_empty() {
        return Err("Manifest version cannot be empty".to_string());
    }
    if let Some(ref min_v) = manifest.min_compatible_version {
        if compare_semver_like(&manifest.version, min_v) == std::cmp::Ordering::Less {
            return Err(format!(
                "Manifest version '{}' violates min_compatible_version '{}'",
                manifest.version, min_v
            ));
        }
    }
    if let Some(curr) = current_version {
        if compare_semver_like(&manifest.version, curr) == std::cmp::Ordering::Less {
            return Err(format!(
                "Anti-rollback check rejected downgrade from '{curr}' to '{}'",
                manifest.version
            ));
        }
    }

    let bytes = fs::read(staged_payload_path).map_err(|e| {
        format!(
            "Failed to read staged payload {:?}: {e}",
            staged_payload_path
        )
    })?;
    if bytes.len() as u64 != manifest.size_bytes {
        return Err(format!(
            "Size mismatch: manifest {} != staged {} bytes",
            manifest.size_bytes,
            bytes.len()
        ));
    }
    let actual_sha = sha256_hex(&bytes);
    if !actual_sha.eq_ignore_ascii_case(&manifest.sha256) {
        return Err(format!(
            "SHA-256 mismatch: expected {}, got {}",
            manifest.sha256, actual_sha
        ));
    }

    let msg = canonical_manifest_message(manifest);
    let sig_bytes = decode_hex(&manifest.signature_hex)?;
    match manifest
        .signature_scheme
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "ed25519" => {
            let pk = ed25519_pub_bytes
                .ok_or_else(|| "Missing Ed25519 publisher public key".to_string())?;
            UnparsedPublicKey::new(&ED25519, pk)
                .verify(&msg, &sig_bytes)
                .map_err(|_| "Ed25519 signature verification failed".to_string())?;
        }
        "hmac_sha256" => {
            let key = hmac_key.ok_or_else(|| "Missing HMAC verification key".to_string())?;
            let mut mac = HmacSha256::new_from_slice(key)
                .map_err(|e| format!("Invalid HMAC key length: {e}"))?;
            mac.update(&msg);
            mac.verify_slice(&sig_bytes)
                .map_err(|_| "HMAC-SHA256 manifest signature verification failed".to_string())?;
        }
        other => return Err(format!("Unsupported signature_scheme '{other}'")),
    }

    if manifest.require_authenticode && manifest.artifact_kind == ArtifactKind::BinaryPackage {
        let p_str = staged_payload_path.to_string_lossy();
        let sig_st = query_pe_signature_status(&p_str);
        if sig_st != "signed_valid" {
            return Err(format!(
                "Authenticode verification failed for binary package (status={sig_st})"
            ));
        }
    }

    Ok(bytes)
}

fn write_staged_file_synced(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut f =
        fs::File::create(path).map_err(|e| format!("Create file {:?} failed: {e}", path))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("Write/sync {:?} failed: {e}", path))
}

/// Replaces `target` with `staged` without ever deleting `target` prior to replacement.
/// Preserves `backup_path` when supplied.
pub fn replace_file_atomically(
    staged: &Path,
    target: &Path,
    backup_path: Option<&Path>,
) -> Result<(), String> {
    if target.exists() {
        let target_w: Vec<u16> = target
            .to_string_lossy()
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let staged_w: Vec<u16> = staged
            .to_string_lossy()
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let backup_w: Option<Vec<u16>> =
            backup_path.map(|b| b.to_string_lossy().encode_utf16().chain(Some(0)).collect());
        let backup_ptr = backup_w
            .as_ref()
            .map(|v| PCWSTR(v.as_ptr()))
            .unwrap_or(PCWSTR::null());

        let replace_res = unsafe {
            ReplaceFileW(
                PCWSTR(target_w.as_ptr()),
                PCWSTR(staged_w.as_ptr()),
                backup_ptr,
                REPLACE_FILE_FLAGS(0x0000_0001), // REPLACEFILE_WRITE_THROUGH
                None,
                None,
            )
        };
        if replace_res.is_ok() {
            return Ok(());
        }

        // Cross-volume or pre-existing backup collision fallback without leaving target empty:
        // move target -> prev_tmp first; only swap staged -> target; immediately restore prev_tmp if swap fails.
        let prev_tmp = target.with_file_name(format!(
            "{}.prev.tmp",
            target
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "artifact".to_string())
        ));
        if prev_tmp.exists() {
            fs::remove_file(&prev_tmp)
                .map_err(|e| format!("Clear stale prev backup {:?} failed: {e}", prev_tmp))?;
        }
        fs::rename(target, &prev_tmp).map_err(|e| {
            format!(
                "Rename existing target {:?} to {:?} failed: {e}",
                target, prev_tmp
            )
        })?;
        if let Err(e) = fs::rename(staged, target) {
            if let Err(copy_err) = fs::copy(staged, target) {
                let _ = fs::rename(&prev_tmp, target);
                return Err(format!(
                    "Atomic swap failed ({e}; copy fallback: {copy_err})"
                ));
            }
            let _ = fs::remove_file(staged);
        }
        if let Some(bak) = backup_path {
            let bak_tmp = bak.with_extension("bak.tmp");
            if fs::copy(&prev_tmp, &bak_tmp).is_ok() {
                let _ = fs::rename(&bak_tmp, bak);
            }
        }
        let _ = fs::remove_file(&prev_tmp);
        return Ok(());
    }

    fs::rename(staged, target).or_else(|_| {
        fs::copy(staged, target)
            .map(|_| {
                let _ = fs::remove_file(staged);
            })
            .map_err(|e| format!("Install new artifact {:?} failed: {e}", target))
    })
}

fn lkg_backup_path(target_path: &Path) -> PathBuf {
    let fname = target_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "artifact".to_string());
    target_path.with_file_name(format!("{fname}.lkg.bak"))
}

fn staging_path(target_path: &Path) -> PathBuf {
    let fname = target_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "artifact".to_string());
    target_path.with_file_name(format!("{fname}.staging.tmp"))
}

fn lkg_meta_path(target_path: &Path) -> PathBuf {
    let fname = target_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "artifact".to_string());
    target_path.with_file_name(format!("{fname}.lkg_state.json"))
}

fn read_lkg_state_strict(meta_file: &Path) -> Result<Option<LkgStateRecord>, String> {
    if !meta_file.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(meta_file).map_err(|e| {
        format!(
            "Refusing update: unreadable LKG metadata {:?}: {e}",
            meta_file
        )
    })?;
    let parsed: LkgStateRecord = serde_json::from_str(&raw)
        .map_err(|e| format!("Refusing update: corrupt LKG metadata {:?}: {e}", meta_file))?;
    if parsed.active_version.trim().is_empty() {
        return Err(format!(
            "Refusing update: LKG metadata {:?} has empty active_version",
            meta_file
        ));
    }
    Ok(Some(parsed))
}

/// True while a replaced binary is still waiting for its post-update health check.
pub fn update_pending_verification(target_path: &Path) -> bool {
    matches!(
        read_lkg_state_strict(&lkg_meta_path(target_path)),
        Ok(Some(state)) if state.health_state == "pending_verify"
    )
}

fn write_lkg_state_atomic(meta_file: &Path, record: &LkgStateRecord) -> Result<(), String> {
    let json_str = serde_json::to_string_pretty(record)
        .map_err(|e| format!("Serialize LKG metadata failed: {e}"))?;
    let meta_tmp = meta_file.with_extension("json.tmp");
    write_staged_file_synced(&meta_tmp, json_str.as_bytes())?;
    replace_file_atomically(&meta_tmp, meta_file, None)
}

/// Restores a runnable binary at `target_path` if a previous update was interrupted mid-swap or mid-verify.
pub fn recover_interrupted_update(target_path: &Path) -> Result<Option<String>, String> {
    let lkg_path = lkg_backup_path(target_path);
    let prev_tmp = target_path.with_file_name(format!(
        "{}.prev.tmp",
        target_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "artifact".to_string())
    ));
    let meta_file = lkg_meta_path(target_path);

    if !target_path.exists() {
        if prev_tmp.exists() {
            fs::rename(&prev_tmp, target_path)
                .map_err(|e| format!("Recover target from {:?} failed: {e}", prev_tmp))?;
            return Ok(Some("restored_from_prev_tmp".to_string()));
        }
        if lkg_path.exists() {
            let bak_tmp = staging_path(target_path);
            fs::copy(&lkg_path, &bak_tmp)
                .map_err(|e| format!("Copy LKG backup failed during recovery: {e}"))?;
            replace_file_atomically(&bak_tmp, target_path, None)?;
            return Ok(Some("restored_missing_target_from_lkg".to_string()));
        }
    }

    if let Some(st) = read_lkg_state_strict(&meta_file)? {
        if st.health_state == "pending_verify" && lkg_path.exists() {
            let bak_tmp = staging_path(target_path);
            let lkg_bytes = fs::read(&lkg_path)
                .map_err(|e| format!("Read LKG during pending_verify recovery failed: {e}"))?;
            if let Some(ref exp) = st.lkg_sha256 {
                if !sha256_hex(&lkg_bytes).eq_ignore_ascii_case(exp) {
                    return Err(
                        "LKG backup SHA-256 mismatch during interrupted-update recovery"
                            .to_string(),
                    );
                }
            }
            write_staged_file_synced(&bak_tmp, &lkg_bytes)?;
            replace_file_atomically(&bak_tmp, target_path, None)?;
            let restored = LkgStateRecord {
                active_version: st.lkg_version.clone().unwrap_or(st.active_version),
                active_sha256: st.lkg_sha256.unwrap_or_default(),
                lkg_version: None,
                lkg_sha256: None,
                updated_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                health_state: "rolled_back".to_string(),
            };
            write_lkg_state_atomic(&meta_file, &restored)?;
            return Ok(Some("rolled_back_interrupted_pending_verify".to_string()));
        }
    }
    Ok(None)
}

/// Atomically applies a verified artifact with Last-Known-Good backup and automatic health-check rollback.
pub fn apply_verified_artifact_atomic<F>(
    manifest: &SignedUpdateManifest,
    staged_payload_path: &Path,
    target_path: &Path,
    ed25519_pub_bytes: Option<&[u8]>,
    hmac_key: Option<&[u8]>,
    health_check: F,
) -> Result<UpdateApplyOutcome, String>
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    let meta_file = lkg_meta_path(target_path);
    let _ = recover_interrupted_update(target_path)?;
    let prev_state = read_lkg_state_strict(&meta_file)?;
    let current_ver = prev_state.as_ref().map(|s| s.active_version.as_str());

    let verified_bytes = verify_signed_artifact(
        manifest,
        staged_payload_path,
        current_ver,
        ed25519_pub_bytes,
        hmac_key,
    )?;

    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;
    }

    // 1. Preserve existing live target atomically as `.lkg.bak` before touching `target_path`
    let lkg_path = lkg_backup_path(target_path);
    let mut lkg_preserved = false;
    let mut prev_sha = None;
    if target_path.exists() {
        let prev_bytes =
            fs::read(target_path).map_err(|e| format!("Read previous target failed: {e}"))?;
        let computed_prev_sha = sha256_hex(&prev_bytes);
        prev_sha = Some(computed_prev_sha.clone());
        let lkg_tmp = target_path.with_file_name(format!(
            "{}.lkg.bak.tmp",
            target_path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "artifact".to_string())
        ));
        write_staged_file_synced(&lkg_tmp, &prev_bytes)?;
        replace_file_atomically(&lkg_tmp, &lkg_path, None)?;
        let readback = fs::read(&lkg_path).map_err(|e| format!("Verify LKG backup failed: {e}"))?;
        if sha256_hex(&readback) != computed_prev_sha {
            return Err("LKG backup verification checksum mismatch".to_string());
        }
        lkg_preserved = true;
    }

    // 2. Persist pending_verify metadata BEFORE swap so interruptions always know LKG floor/state
    let new_sha = sha256_hex(&verified_bytes);
    let pending_record = LkgStateRecord {
        active_version: current_ver.unwrap_or(&manifest.version).to_string(),
        active_sha256: prev_sha.clone().unwrap_or_else(|| new_sha.clone()),
        lkg_version: current_ver.map(|s| s.to_string()),
        lkg_sha256: prev_sha.clone(),
        updated_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        health_state: "pending_verify".to_string(),
    };
    write_lkg_state_atomic(&meta_file, &pending_record)?;

    // 3. Atomically replace target WITHOUT pre-deleting target_path
    let stage = staging_path(target_path);
    write_staged_file_synced(&stage, &verified_bytes)?;
    if let Err(e) = replace_file_atomically(&stage, target_path, None) {
        let _ = fs::remove_file(&stage);
        let rolled = LkgStateRecord {
            health_state: "rolled_back".to_string(),
            ..pending_record
        };
        let _ = write_lkg_state_atomic(&meta_file, &rolled);
        return Err(format!("Atomic swap into target failed: {e}"));
    }

    // 4. Execute post-apply health probe; roll back automatically to LKG on failure
    if let Err(reason) = health_check(target_path) {
        if lkg_preserved && lkg_path.exists() {
            let rb_stage = staging_path(target_path);
            let lkg_bytes = fs::read(&lkg_path)
                .map_err(|e| format!("Health check failed ({reason}) and LKG read failed: {e}"))?;
            write_staged_file_synced(&rb_stage, &lkg_bytes)?;
            replace_file_atomically(&rb_stage, target_path, None).map_err(|e| {
                format!("Health check failed ({reason}) and atomic LKG restore failed: {e}")
            })?;
        }
        let rolled_record = LkgStateRecord {
            active_version: prev_state
                .as_ref()
                .map(|s| s.active_version.clone())
                .unwrap_or_else(|| "lkg".to_string()),
            active_sha256: prev_sha.unwrap_or_default(),
            lkg_version: None,
            lkg_sha256: None,
            updated_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            health_state: "rolled_back".to_string(),
        };
        write_lkg_state_atomic(&meta_file, &rolled_record)?;
        return Ok(UpdateApplyOutcome::RolledBackAfterFailedCheck {
            failed_version: manifest.version.clone(),
            restored_version: prev_state.map(|s| s.active_version),
            reason,
        });
    }

    // 5. Mark healthy ONLY AFTER health check passes (SCM started + expected version verified)
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let record = LkgStateRecord {
        active_version: manifest.version.clone(),
        active_sha256: new_sha,
        lkg_version: current_ver.map(|s| s.to_string()),
        lkg_sha256: prev_sha,
        updated_at: now,
        health_state: "healthy".to_string(),
    };
    write_lkg_state_atomic(&meta_file, &record)?;

    Ok(UpdateApplyOutcome::Applied {
        version: manifest.version.clone(),
        sha256: record.active_sha256,
        lkg_preserved,
    })
}

/// Explicitly restores the last-known-good artifact backup onto `target_path`.
pub fn rollback_to_lkg(target_path: &Path) -> Result<LkgStateRecord, String> {
    let lkg_path = lkg_backup_path(target_path);
    if !lkg_path.exists() {
        return Err(format!("No LKG backup present at {:?}", lkg_path));
    }
    let meta_file = lkg_meta_path(target_path);
    let prev_state = read_lkg_state_strict(&meta_file)?;
    let lkg_bytes = fs::read(&lkg_path).map_err(|e| format!("Read LKG failed: {e}"))?;
    let actual = sha256_hex(&lkg_bytes);
    if let Some(ref st) = prev_state {
        if let Some(ref expected_lkg_sha) = st.lkg_sha256 {
            if !actual.eq_ignore_ascii_case(expected_lkg_sha) {
                return Err("LKG backup integrity check failed".to_string());
            }
        }
    }
    let rb_stage = staging_path(target_path);
    write_staged_file_synced(&rb_stage, &lkg_bytes)?;
    replace_file_atomically(&rb_stage, target_path, None)?;

    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let restored = LkgStateRecord {
        active_version: prev_state
            .as_ref()
            .and_then(|s| s.lkg_version.clone())
            .unwrap_or_else(|| "lkg".to_string()),
        active_sha256: prev_state
            .as_ref()
            .and_then(|s| s.lkg_sha256.clone())
            .unwrap_or(actual),
        lkg_version: None,
        lkg_sha256: None,
        updated_at: now,
        health_state: "rolled_back".to_string(),
    };
    write_lkg_state_atomic(&meta_file, &restored)?;
    Ok(restored)
}

/// Queries the current Win32 Service Control Manager state for `service_name` (`SERVICE_RUNNING = 4`, `SERVICE_STOPPED = 1`).
pub fn query_scm_service_state(service_name: &str) -> Result<u32, String> {
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
        SERVICE_QUERY_STATUS, SERVICE_STATUS,
    };
    let wide: Vec<u16> = service_name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
            .map_err(|e| format!("OpenSCManagerW failed: {e}"))?;
        let svc = OpenServiceW(scm, PCWSTR(wide.as_ptr()), SERVICE_QUERY_STATUS).map_err(|e| {
            let _ = CloseServiceHandle(scm);
            format!("OpenServiceW('{service_name}') failed: {e}")
        })?;
        let mut status = SERVICE_STATUS::default();
        let q = QueryServiceStatus(svc, &mut status);
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        q.map_err(|e| format!("QueryServiceStatus('{service_name}') failed: {e}"))?;
        Ok(status.dwCurrentState.0)
    }
}

/// Issues a Win32 SCM start request for `service_name`.
pub fn start_scm_service(service_name: &str) -> Result<(), String> {
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, StartServiceW, SC_MANAGER_CONNECT,
        SERVICE_START,
    };
    let wide: Vec<u16> = service_name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
            .map_err(|e| format!("OpenSCManagerW failed: {e}"))?;
        let svc = OpenServiceW(scm, PCWSTR(wide.as_ptr()), SERVICE_START).map_err(|e| {
            let _ = CloseServiceHandle(scm);
            format!("OpenServiceW('{service_name}') failed: {e}")
        })?;
        let res = StartServiceW(svc, None);
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        res.map_err(|e| format!("StartServiceW('{service_name}') failed: {e}"))
    }
}

/// Issues a Win32 SCM stop request and waits up to `timeout` for `SERVICE_STOPPED`.
pub fn stop_scm_service(service_name: &str, timeout: std::time::Duration) -> Result<(), String> {
    use windows::Win32::System::Services::{
        CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
        SC_MANAGER_CONNECT, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_STATUS,
        SERVICE_STOP, SERVICE_STOPPED,
    };
    let wide: Vec<u16> = service_name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
            .map_err(|e| format!("OpenSCManagerW failed: {e}"))?;
        let svc = OpenServiceW(
            scm,
            PCWSTR(wide.as_ptr()),
            SERVICE_STOP | SERVICE_QUERY_STATUS,
        )
        .map_err(|e| {
            let _ = CloseServiceHandle(scm);
            format!("OpenServiceW('{service_name}') failed: {e}")
        })?;
        let mut status = SERVICE_STATUS::default();
        if QueryServiceStatus(svc, &mut status).is_ok() && status.dwCurrentState == SERVICE_STOPPED
        {
            let _ = CloseServiceHandle(svc);
            let _ = CloseServiceHandle(scm);
            return Ok(());
        }
        let ctrl_res = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
        if let Err(e) = ctrl_res {
            let _ = CloseServiceHandle(svc);
            let _ = CloseServiceHandle(scm);
            return Err(format!(
                "ControlService(STOP, '{service_name}') failed: {e}"
            ));
        }
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if QueryServiceStatus(svc, &mut status).is_ok()
                && status.dwCurrentState == SERVICE_STOPPED
            {
                let _ = CloseServiceHandle(svc);
                let _ = CloseServiceHandle(scm);
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        Err(format!(
            "Timed out stopping service '{service_name}' under SCM"
        ))
    }
}

/// Queries the running service binary's reported status JSON over the InsiEDR IPC named pipe.
pub fn query_service_ipc_status(pipe_name: &str) -> Result<serde_json::Value, String> {
    let client = crate::core::ipc::NamedPipeClient::connect(pipe_name)?;
    client.send_message(br#"{"source":"insiedr-status-query"}"#)?;
    let resp = client.read_message()?;
    serde_json::from_slice(&resp)
        .map_err(|e| format!("Invalid status JSON from service IPC pipe: {e}"))
}

struct ProbeJobGuard(Option<HANDLE>);

impl ProbeJobGuard {
    fn create_and_assign(child: &std::process::Child) -> Self {
        unsafe {
            let Ok(job) = CreateJobObjectW(None, None) else {
                return Self(None);
            };
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &limits as *const _ as *const std::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
            .is_err()
            {
                let _ = CloseHandle(job);
                return Self(None);
            }
            let proc_handle = HANDLE(child.as_raw_handle());
            if AssignProcessToJobObject(job, proc_handle).is_err() {
                let _ = CloseHandle(job);
                return Self(None);
            }
            Self(Some(job))
        }
    }

    fn terminate_tree(&mut self, child: &mut std::process::Child) {
        if let Some(job) = self.0.take() {
            unsafe {
                let _ = TerminateJobObject(job, 1);
                let _ = CloseHandle(job);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

impl Drop for ProbeJobGuard {
    fn drop(&mut self) {
        if let Some(job) = self.0.take() {
            unsafe {
                let _ = CloseHandle(job);
            }
        }
    }
}

/// Executes `program` with `args` and optional `env_overrides`, killing the child process
/// tree via a Win32 Job Object if it does not exit before `timeout`.
pub fn run_command_with_timeout(
    program: &Path,
    args: &[&str],
    env_overrides: &[(&str, &str)],
    timeout: Duration,
) -> Result<Output, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env_overrides {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed spawning probe {:?} {:?}: {e}", program, args))?;
    let mut job = ProbeJobGuard::create_and_assign(&child);

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = out_handle.join().unwrap_or_default();
                let stderr = err_handle.join().unwrap_or_default();
                return Ok(Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    job.terminate_tree(&mut child);
                    drop(out_handle);
                    drop(err_handle);
                    return Err(format!(
                        "Probe {:?} {:?} timed out after {:?} and was terminated",
                        program, args, timeout
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                job.terminate_tree(&mut child);
                drop(out_handle);
                drop(err_handle);
                return Err(format!("Failed polling probe {:?}: {e}", program));
            }
        }
    }
}

pub trait ServiceLifecycleOps {
    fn stop_service(&mut self, service_name: &str, timeout: Duration) -> Result<(), String>;
    fn start_service(&mut self, service_name: &str) -> Result<(), String>;
    fn verify_ready(
        &mut self,
        service_name: &str,
        expected_version: Option<&str>,
        timeout: Duration,
    ) -> Result<serde_json::Value, String>;
    fn run_probe(
        &mut self,
        binary_path: &Path,
        args: &[&str],
        timeout: Duration,
    ) -> Result<Output, String>;
}

pub struct LiveScmServiceOps;

impl ServiceLifecycleOps for LiveScmServiceOps {
    fn stop_service(&mut self, service_name: &str, timeout: Duration) -> Result<(), String> {
        stop_scm_service(service_name, timeout)
    }

    fn start_service(&mut self, service_name: &str) -> Result<(), String> {
        start_scm_service(service_name)
    }

    fn verify_ready(
        &mut self,
        service_name: &str,
        expected_version: Option<&str>,
        timeout: Duration,
    ) -> Result<serde_json::Value, String> {
        verify_service_running_and_version(service_name, expected_version, timeout)
    }

    fn run_probe(
        &mut self,
        binary_path: &Path,
        args: &[&str],
        timeout: Duration,
    ) -> Result<Output, String> {
        run_command_with_timeout(binary_path, args, &[], timeout)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryUpdateStatus {
    Applied {
        version: String,
        sha256: String,
        lkg_preserved: bool,
    },
    RolledBackHealthy {
        failed_version: String,
        restored_version: Option<String>,
        reason: String,
    },
}

pub struct BinaryUpdateRequest<'a> {
    pub manifest: &'a SignedUpdateManifest,
    pub staged_payload_path: &'a Path,
    pub target_path: &'a Path,
    pub service_name: Option<&'a str>,
    pub skip_scm_check: bool,
    pub ed25519_pub_bytes: Option<&'a [u8]>,
    pub hmac_key: Option<&'a [u8]>,
    pub probe_timeout: Duration,
    pub ready_timeout: Duration,
}

fn verify_candidate_version_probe<O: ServiceLifecycleOps>(
    ops: &mut O,
    binary_path: &Path,
    expected_version: &str,
    timeout: Duration,
) -> Result<(), String> {
    let out = ops.run_probe(binary_path, &["--version"], timeout)?;
    if !out.status.success() {
        return Err(format!(
            "Applied binary --version returned non-zero status {:?}",
            out.status.code()
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !stdout.contains(expected_version.trim()) {
        return Err(format!(
            "Applied binary reported '{}', expected '{}'",
            stdout.trim(),
            expected_version
        ));
    }
    Ok(())
}

/// Applies a verified binary update atomically, binds candidate success to full service readiness
/// (not `--version` alone), bounds candidate probes with termination on timeout, and on rollback
/// restarts the LKG service and verifies LKG readiness within `ready_timeout`.
pub fn apply_binary_update_with_ops<O: ServiceLifecycleOps>(
    req: &BinaryUpdateRequest<'_>,
    ops: &mut O,
) -> Result<BinaryUpdateStatus, String> {
    if req.manifest.artifact_kind != ArtifactKind::BinaryPackage {
        return Err(
            "apply_binary_update_with_ops requires ArtifactKind::BinaryPackage".to_string(),
        );
    }
    if req.service_name.is_none() && !req.skip_scm_check {
        return Err(
            "Refusing BinaryPackage install without service name (or explicit skip_scm_check)"
                .to_string(),
        );
    }

    let _ = recover_interrupted_update(req.target_path)?;
    let pre_state = read_lkg_state_strict(&lkg_meta_path(req.target_path))?;
    let current_ver = pre_state.as_ref().map(|s| s.active_version.as_str());
    verify_signed_artifact(
        req.manifest,
        req.staged_payload_path,
        current_ver,
        req.ed25519_pub_bytes,
        req.hmac_key,
    )?;

    if let Some(svc) = req.service_name {
        if let Err(e) = ops.stop_service(svc, Duration::from_secs(15)) {
            eprintln!("[Updater] Warning stopping service '{svc}' before swap: {e}");
        }
    }

    let apply_res = apply_verified_artifact_atomic(
        req.manifest,
        req.staged_payload_path,
        req.target_path,
        req.ed25519_pub_bytes,
        req.hmac_key,
        |p| {
            let bytes = fs::read(p).map_err(|e| format!("Failed reading applied binary: {e}"))?;
            if bytes.len() < 4096 || !bytes.starts_with(b"MZ") {
                return Err("Applied binary failed PE header sanity check".to_string());
            }
            if req.manifest.require_authenticode {
                let status = query_pe_signature_status(&p.to_string_lossy());
                if status != "signed_valid" {
                    return Err(format!(
                        "Applied binary Authenticode check failed ({status})"
                    ));
                }
            }
            verify_candidate_version_probe(ops, p, &req.manifest.version, req.probe_timeout)?;

            if let Some(svc) = req.service_name {
                if let Err(e) = ops.start_service(svc) {
                    let _ = ops.stop_service(svc, Duration::from_secs(10));
                    return Err(format!("Service '{svc}' failed starting under SCM: {e}"));
                }
                if let Err(e) =
                    ops.verify_ready(svc, Some(&req.manifest.version), req.ready_timeout)
                {
                    let _ = ops.stop_service(svc, Duration::from_secs(10));
                    return Err(e);
                }
            } else {
                let sc_out = ops.run_probe(p, &["--self-check"], req.ready_timeout)?;
                if !sc_out.status.success() {
                    let stderr = String::from_utf8_lossy(&sc_out.stderr);
                    return Err(format!(
                        "Applied binary --self-check failed spool/init (status={:?}): {}",
                        sc_out.status.code(),
                        stderr.trim()
                    ));
                }
            }
            Ok(())
        },
    );

    match apply_res {
        Ok(UpdateApplyOutcome::Applied {
            version,
            sha256,
            lkg_preserved,
        }) => Ok(BinaryUpdateStatus::Applied {
            version,
            sha256,
            lkg_preserved,
        }),
        Ok(UpdateApplyOutcome::RolledBackAfterFailedCheck {
            failed_version,
            restored_version,
            reason,
        }) => {
            if let Some(svc) = req.service_name {
                let _ = ops.stop_service(svc, Duration::from_secs(10));
                ops.start_service(svc).map_err(|e| {
                    format!(
                        "Candidate '{}' failed ({}); LKG file restored, but restarting LKG service '{}' failed: {e}",
                        failed_version, reason, svc
                    )
                })?;
                ops.verify_ready(svc, restored_version.as_deref(), req.ready_timeout)
                    .map_err(|e| {
                        format!(
                            "Candidate '{}' failed ({}); LKG file restored, but LKG service '{}' did not reach ready state within {:?}: {e}",
                            failed_version, reason, svc, req.ready_timeout
                        )
                    })?;
            } else {
                let sc_out = ops
                    .run_probe(req.target_path, &["--self-check"], req.ready_timeout)
                    .map_err(|e| {
                        format!(
                            "Candidate '{}' failed ({}); LKG file restored, but LKG self-check failed: {e}",
                            failed_version, reason
                        )
                    })?;
                if !sc_out.status.success() {
                    return Err(format!(
                        "Candidate '{}' failed ({}); LKG file restored, but LKG --self-check exited {:?}",
                        failed_version,
                        reason,
                        sc_out.status.code()
                    ));
                }
            }
            Ok(BinaryUpdateStatus::RolledBackHealthy {
                failed_version,
                restored_version,
                reason,
            })
        }
        Err(apply_err) => {
            let _ = recover_interrupted_update(req.target_path);
            if let Some(svc) = req.service_name {
                let _ = ops.start_service(svc);
                let _ = ops.verify_ready(svc, current_ver, req.ready_timeout);
            }
            Err(apply_err)
        }
    }
}

/// Verifies that the installed service reaches `SERVICE_RUNNING` under SCM AND actively reports
/// `ready == true` and `expected_version` via its live status probe.
pub fn verify_service_running_and_version_with<Q, P>(
    service_name: &str,
    expected_version: Option<&str>,
    timeout: std::time::Duration,
    mut query_scm_state_fn: Q,
    mut probe_ipc_fn: P,
) -> Result<serde_json::Value, String>
where
    Q: FnMut(&str) -> Result<u32, String>,
    P: FnMut() -> Result<serde_json::Value, String>,
{
    const SCM_RUNNING: u32 = 4; // SERVICE_RUNNING
    let deadline = std::time::Instant::now() + timeout;
    let mut last_err = format!("Service '{service_name}' health check did not complete");
    loop {
        match query_scm_state_fn(service_name) {
            Ok(state) if state == SCM_RUNNING => match probe_ipc_fn() {
                Ok(val) => {
                    let ok = val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                    let ready = val.get("ready").and_then(|v| v.as_bool()).unwrap_or(false);
                    let ver = val.get("version").and_then(|v| v.as_str()).unwrap_or("");
                    if !ok || !ready || ver.trim().is_empty() {
                        last_err =
                            format!("Service status probe not ready or missing version: {val}");
                    } else if let Some(exp) = expected_version {
                        if ver.trim() != exp.trim() {
                            return Err(format!(
                                "Installed service '{service_name}' reported version '{ver}', expected '{exp}'"
                            ));
                        }
                        return Ok(val);
                    } else {
                        return Ok(val);
                    }
                }
                Err(e) => {
                    last_err = format!(
                        "Service '{service_name}' running in SCM but status probe failed: {e}"
                    );
                }
            },
            Ok(state) => {
                last_err =
                    format!("Service '{service_name}' SCM state is {state} (expected RUNNING=4)");
            }
            Err(e) => {
                last_err = e;
            }
        }
        if std::time::Instant::now() >= deadline {
            return Err(last_err);
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

pub fn verify_service_running_and_version(
    service_name: &str,
    expected_version: Option<&str>,
    timeout: std::time::Duration,
) -> Result<serde_json::Value, String> {
    verify_service_running_and_version_with(
        service_name,
        expected_version,
        timeout,
        query_scm_service_state,
        || query_service_ipc_status(crate::core::ipc::IPC_PIPE_NAME),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn ed25519_signed_artifact_applies_atomically_and_rolls_back_on_failed_health() {
        let tmp = std::env::temp_dir().join(format!("insiedr_upd_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let target = tmp.join("policy_matrix.json");
        fs::write(&target, br#"{"version":"1.0.0","mode":"audit"}"#).unwrap();

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_bytes = kp.public_key().as_ref();

        let v2_bytes = br#"{"version":"1.1.0","mode":"audit"}"#;
        let v2_stage = tmp.join("v2.json");
        fs::write(&v2_stage, v2_bytes).unwrap();
        let mut m2 = SignedUpdateManifest {
            artifact_kind: ArtifactKind::PolicyBundle,
            version: "1.1.0".into(),
            min_compatible_version: Some("1.0.0".into()),
            published_at: "2026-11-26T10:00:00Z".into(),
            sha256: sha256_hex(v2_bytes),
            size_bytes: v2_bytes.len() as u64,
            signature_scheme: "ed25519".into(),
            signature_hex: String::new(),
            require_authenticode: false,
        };
        let sig2 = kp.sign(&canonical_manifest_message(&m2));
        m2.signature_hex = sig2.as_ref().iter().map(|b| format!("{b:02x}")).collect();

        // 1. Tampered payload fails verification before touching target
        let mut bad_m = m2.clone();
        bad_m.signature_hex = "00".repeat(64);
        assert!(
            verify_signed_artifact(&bad_m, &v2_stage, Some("1.0.0"), Some(pub_bytes), None)
                .is_err()
        );

        // 2. Valid v1.1.0 applies cleanly & preserves LKG backup + marks health_state=healthy
        let out =
            apply_verified_artifact_atomic(&m2, &v2_stage, &target, Some(pub_bytes), None, |_| {
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            out,
            UpdateApplyOutcome::Applied {
                lkg_preserved: true,
                ..
            }
        ));
        assert_eq!(fs::read(&target).unwrap(), v2_bytes);
        let st_ok = read_lkg_state_strict(&lkg_meta_path(&target))
            .unwrap()
            .unwrap();
        assert_eq!(st_ok.health_state, "healthy");

        // 3. v1.2.0 passes signature but fails post-apply SCM/version health check -> auto rollback to v1.1.0 & NOT healthy!
        let v3_bytes = br#"{"version":"1.2.0","broken":true}"#;
        let v3_stage = tmp.join("v3.json");
        fs::write(&v3_stage, v3_bytes).unwrap();
        let mut m3 = SignedUpdateManifest {
            artifact_kind: ArtifactKind::PolicyBundle,
            version: "1.2.0".into(),
            min_compatible_version: Some("1.0.0".into()),
            published_at: "2026-11-26T10:05:00Z".into(),
            sha256: sha256_hex(v3_bytes),
            size_bytes: v3_bytes.len() as u64,
            signature_scheme: "ed25519".into(),
            signature_hex: String::new(),
            require_authenticode: false,
        };
        let sig3 = kp.sign(&canonical_manifest_message(&m3));
        m3.signature_hex = sig3.as_ref().iter().map(|b| format!("{b:02x}")).collect();

        let rb =
            apply_verified_artifact_atomic(&m3, &v3_stage, &target, Some(pub_bytes), None, |_| {
                Err("service version mismatch under SCM".to_string())
            })
            .unwrap();
        assert!(matches!(
            rb,
            UpdateApplyOutcome::RolledBackAfterFailedCheck { .. }
        ));
        assert_eq!(fs::read(&target).unwrap(), v2_bytes);
        let st_rb = read_lkg_state_strict(&lkg_meta_path(&target))
            .unwrap()
            .unwrap();
        assert_eq!(st_rb.health_state, "rolled_back");
        assert_eq!(st_rb.active_version, "1.1.0");

        // 4. Downgrade v1.1.0 -> v0.9.0 is blocked by anti-rollback check
        let mut m_old = m2.clone();
        m_old.version = "0.9.0".into();
        let sig_old = kp.sign(&canonical_manifest_message(&m_old));
        m_old.signature_hex = sig_old
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(
            verify_signed_artifact(&m_old, &v2_stage, Some("1.1.0"), Some(pub_bytes), None)
                .is_err()
        );

        // 5. Corrupt LKG metadata fails closed instead of bypassing version floor
        fs::write(lkg_meta_path(&target), b"{corrupt json").unwrap();
        assert!(apply_verified_artifact_atomic(
            &m2,
            &v2_stage,
            &target,
            Some(pub_bytes),
            None,
            |_| Ok(())
        )
        .is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn interrupted_update_recovery_preserves_runnable_lkg_and_scm_probe_verifies_version() {
        let tmp = std::env::temp_dir().join(format!("insiedr_rec_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let target = tmp.join("insiedr-service.exe");
        let lkg_bytes = b"MZ-RUNNABLE-1.0.0";
        fs::write(lkg_backup_path(&target), lkg_bytes).unwrap();
        let st = LkgStateRecord {
            active_version: "1.0.0".into(),
            active_sha256: sha256_hex(lkg_bytes),
            lkg_version: Some("1.0.0".into()),
            lkg_sha256: Some(sha256_hex(lkg_bytes)),
            updated_at: "2026-11-26T10:00:00Z".into(),
            health_state: "pending_verify".into(),
        };
        write_lkg_state_atomic(&lkg_meta_path(&target), &st).unwrap();

        // Simulate crash mid-swap leaving target missing while LKG exists -> recovery restores runnable target
        assert!(!target.exists());
        let outcome = recover_interrupted_update(&target).unwrap();
        assert!(outcome.is_some());
        assert_eq!(fs::read(&target).unwrap(), lkg_bytes);

        // SCM health + version + ready probe rejects stopped service, ready=false, & mismatched version, accepts matching version
        assert!(verify_service_running_and_version_with(
            "InsiEDR",
            Some("2.0.0"),
            std::time::Duration::ZERO,
            |_| Ok(1), // SERVICE_STOPPED
            || Ok(serde_json::json!({"ok": true, "ready": true, "version": "2.0.0"})),
        )
        .is_err());

        assert!(verify_service_running_and_version_with(
            "InsiEDR",
            Some("2.0.0"),
            std::time::Duration::ZERO,
            |_| Ok(4), // SERVICE_RUNNING but ready == false (e.g. spool still initializing/failed)
            || Ok(serde_json::json!({"ok": true, "ready": false, "version": "2.0.0"})),
        )
        .is_err());

        assert!(verify_service_running_and_version_with(
            "InsiEDR",
            Some("2.0.0"),
            std::time::Duration::ZERO,
            |_| Ok(4), // SERVICE_RUNNING
            || Ok(serde_json::json!({"ok": true, "ready": true, "version": "1.0.0"})),
        )
        .is_err());

        let ok_res = verify_service_running_and_version_with(
            "InsiEDR",
            Some("2.0.0"),
            std::time::Duration::ZERO,
            |_| Ok(4),
            || Ok(serde_json::json!({"ok": true, "ready": true, "version": "2.0.0"})),
        );
        assert!(ok_res.is_ok());

        let _ = fs::remove_dir_all(&tmp);
    }

    fn write_fixture_marker_atomic(dir: &Path, name: &str, contents: &str) {
        let tmp_path = dir.join(format!("{name}.tmp"));
        let final_path = dir.join(name);
        let _ = fs::write(&tmp_path, contents);
        let _ = fs::rename(&tmp_path, &final_path);
    }

    fn helper_test_filter_name() -> String {
        let mod_prefix = module_path!()
            .split_once("::")
            .map(|(_, rest)| rest)
            .unwrap_or(module_path!());
        format!("{mod_prefix}::probe_timeout_fixture_helper")
    }

    fn assert_pid_terminated(pid: u32, label: &str) {
        use windows::Win32::Foundation::WAIT_OBJECT_0;
        use windows::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, WaitForSingleObject,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        };
        const STILL_ACTIVE_CODE: u32 = 259;

        unsafe {
            if let Ok(handle) = OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid,
            ) {
                let wait_res = WaitForSingleObject(handle, 1500);
                let mut exit_code = 0u32;
                let got_exit = GetExitCodeProcess(handle, &mut exit_code).is_ok();
                let _ = CloseHandle(handle);
                assert!(
                    wait_res == WAIT_OBJECT_0 && (!got_exit || exit_code != STILL_ACTIVE_CODE),
                    "{label} PID {pid} remained active after timeout kill (wait={wait_res:?}, got_exit={got_exit}, exit_code={exit_code})"
                );
            }
        }
    }

    #[test]
    fn probe_timeout_fixture_helper() {
        let Ok(role) = std::env::var("INSIEDR_TIMEOUT_FIXTURE_ROLE") else {
            return;
        };
        let dir = PathBuf::from(
            std::env::var("INSIEDR_TIMEOUT_FIXTURE_DIR")
                .expect("INSIEDR_TIMEOUT_FIXTURE_DIR must be set for timeout fixture helper"),
        );

        match role.as_str() {
            "grandchild" => {
                write_fixture_marker_atomic(
                    &dir,
                    "grandchild.pid",
                    &std::process::id().to_string(),
                );
                std::thread::sleep(Duration::from_secs(30));
            }
            "parent" => {
                let exe = std::env::current_exe().expect("current_exe required");
                let helper = helper_test_filter_name();
                let mut grandchild = Command::new(&exe)
                    .args([helper.as_str(), "--exact", "--nocapture"])
                    .env("INSIEDR_TIMEOUT_FIXTURE_ROLE", "grandchild")
                    .env("INSIEDR_TIMEOUT_FIXTURE_DIR", &dir)
                    .stdin(Stdio::null())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit())
                    .spawn()
                    .expect("spawn grandchild timeout fixture");

                let grandchild_pid_path = dir.join("grandchild.pid");
                let wait_deadline = Instant::now() + Duration::from_secs(5);
                while !grandchild_pid_path.exists() && Instant::now() < wait_deadline {
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert!(
                    grandchild_pid_path.exists(),
                    "grandchild fixture must signal PID before parent signals readiness"
                );

                write_fixture_marker_atomic(&dir, "parent.pid", &std::process::id().to_string());
                write_fixture_marker_atomic(&dir, "ready", "ready");
                let _ = std::io::Write::write_all(&mut std::io::stdout(), b"READY\n");
                let _ = std::io::Write::flush(&mut std::io::stdout());

                std::thread::sleep(Duration::from_secs(30));
                let _ = grandchild.kill();
                let _ = grandchild.wait();
            }
            other => panic!("unexpected INSIEDR_TIMEOUT_FIXTURE_ROLE={other}"),
        }
    }

    #[test]
    fn run_command_with_timeout_kills_hanging_probe() {
        let tmp = std::env::temp_dir().join(format!("insiedr_to_tree_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let tmp_str = tmp.to_string_lossy().to_string();

        let exe = std::env::current_exe().expect("current_exe required");
        let helper = helper_test_filter_name();
        let timeout = Duration::from_millis(600);

        let start = std::time::Instant::now();
        let res = run_command_with_timeout(
            &exe,
            &[helper.as_str(), "--exact", "--nocapture"],
            &[
                ("INSIEDR_TIMEOUT_FIXTURE_ROLE", "parent"),
                ("INSIEDR_TIMEOUT_FIXTURE_DIR", &tmp_str),
            ],
            timeout,
        );
        let elapsed = start.elapsed();

        let ready_exists = tmp.join("ready").exists();
        let parent_pid: u32 = fs::read_to_string(tmp.join("parent.pid"))
            .expect("parent fixture must have written parent.pid before timeout")
            .trim()
            .parse()
            .expect("valid parent PID");
        let grandchild_pid: u32 = fs::read_to_string(tmp.join("grandchild.pid"))
            .expect("grandchild fixture must have written grandchild.pid before timeout")
            .trim()
            .parse()
            .expect("valid grandchild PID");

        let _ = fs::remove_dir_all(&tmp);

        assert!(
            ready_exists,
            "local child process must signal readiness before timeout"
        );
        assert!(res.is_err(), "Hanging probe must fail on timeout");
        let msg = res.unwrap_err();
        assert!(
            msg.contains("timed out") && msg.contains("terminated"),
            "got: {msg}"
        );
        assert!(
            elapsed >= Duration::from_millis(550),
            "Timeout must wait until deadline (~{:?}), exited too early in {:?}",
            timeout,
            elapsed
        );
        assert!(
            elapsed < Duration::from_secs(4),
            "Timeout + kill should finish quickly, took {:?}",
            elapsed
        );
        assert_pid_terminated(parent_pid, "probe parent");
        assert_pid_terminated(grandchild_pid, "probe grandchild");
    }

    #[test]
    fn updater_restores_lkg_restarts_service_and_requires_lkg_readiness_within_deadline() {
        use std::os::windows::process::ExitStatusExt;

        struct MockOps {
            events: Vec<String>,
            installed_ver: String,
            probe_timeout_for_v2: bool,
            candidate_ready: bool,
            lkg_starts: bool,
            lkg_ready: bool,
            target_path: PathBuf,
        }

        impl MockOps {
            fn on_disk_version(&self) -> String {
                let b = fs::read(&self.target_path).unwrap_or_default();
                if b.get(2..7) == Some(b"2.0.0") {
                    "2.0.0".to_string()
                } else {
                    "1.0.0".to_string()
                }
            }
        }

        impl ServiceLifecycleOps for MockOps {
            fn stop_service(
                &mut self,
                service_name: &str,
                _timeout: Duration,
            ) -> Result<(), String> {
                self.events.push(format!("stop:{service_name}"));
                Ok(())
            }
            fn start_service(&mut self, service_name: &str) -> Result<(), String> {
                self.installed_ver = self.on_disk_version();
                self.events
                    .push(format!("start:{service_name}:{}", self.installed_ver));
                if self.installed_ver == "1.0.0" && !self.lkg_starts {
                    return Err("LKG service failed to start".to_string());
                }
                Ok(())
            }
            fn verify_ready(
                &mut self,
                service_name: &str,
                expected_version: Option<&str>,
                _timeout: Duration,
            ) -> Result<serde_json::Value, String> {
                self.events.push(format!(
                    "verify_ready:{service_name}:{:?}",
                    expected_version
                ));
                let cur = self.installed_ver.clone();
                let ready = if cur == "2.0.0" {
                    self.candidate_ready
                } else {
                    self.lkg_ready
                };
                if !ready {
                    return Err(format!(
                        "Service '{service_name}' v{cur} failed spool initialization"
                    ));
                }
                if let Some(exp) = expected_version {
                    if cur != exp {
                        return Err(format!("Version mismatch: {cur} != {exp}"));
                    }
                }
                Ok(serde_json::json!({"ok": true, "ready": true, "version": cur}))
            }
            fn run_probe(
                &mut self,
                _binary_path: &Path,
                args: &[&str],
                _timeout: Duration,
            ) -> Result<Output, String> {
                let ver = self.on_disk_version();
                self.events.push(format!("probe:{}:{ver}", args.join(" ")));
                if ver == "2.0.0" && self.probe_timeout_for_v2 {
                    return Err("Probe timed out and was terminated".to_string());
                }
                Ok(Output {
                    status: std::process::ExitStatus::from_raw(0),
                    stdout: format!("insiedr-service {ver}\n").into_bytes(),
                    stderr: Vec::new(),
                })
            }
        }

        let tmp = std::env::temp_dir().join(format!("insiedr_bin_rb_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let target = tmp.join("insiedr-service.exe");

        let mut v1_bytes = b"MZ1.0.0".to_vec();
        v1_bytes.resize(4096, 0x90);
        let mut v2_bytes = b"MZ2.0.0".to_vec();
        v2_bytes.resize(4096, 0xCC);
        fs::write(&target, &v1_bytes).unwrap();

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_bytes = kp.public_key().as_ref();

        let v1_stage = tmp.join("v1.exe");
        fs::write(&v1_stage, &v1_bytes).unwrap();
        let mut m1 = SignedUpdateManifest {
            artifact_kind: ArtifactKind::BinaryPackage,
            version: "1.0.0".into(),
            min_compatible_version: None,
            published_at: "2026-11-27T09:00:00Z".into(),
            sha256: sha256_hex(&v1_bytes),
            size_bytes: v1_bytes.len() as u64,
            signature_scheme: "ed25519".into(),
            signature_hex: String::new(),
            require_authenticode: false,
        };
        let sig1 = kp.sign(&canonical_manifest_message(&m1));
        m1.signature_hex = sig1.as_ref().iter().map(|b| format!("{b:02x}")).collect();

        // Establish initial healthy 1.0.0 LKG metadata cleanly
        let mut init_ops = MockOps {
            events: Vec::new(),
            installed_ver: "1.0.0".into(),
            probe_timeout_for_v2: false,
            candidate_ready: true,
            lkg_starts: true,
            lkg_ready: true,
            target_path: target.clone(),
        };
        let init_res = apply_binary_update_with_ops(
            &BinaryUpdateRequest {
                manifest: &m1,
                staged_payload_path: &v1_stage,
                target_path: &target,
                service_name: Some("InsiEDR"),
                skip_scm_check: false,
                ed25519_pub_bytes: Some(pub_bytes),
                hmac_key: None,
                probe_timeout: Duration::from_secs(2),
                ready_timeout: Duration::from_secs(2),
            },
            &mut init_ops,
        )
        .unwrap();
        assert!(matches!(init_res, BinaryUpdateStatus::Applied { .. }));

        let v2_stage = tmp.join("v2.exe");
        fs::write(&v2_stage, &v2_bytes).unwrap();
        let mut m2 = SignedUpdateManifest {
            artifact_kind: ArtifactKind::BinaryPackage,
            version: "2.0.0".into(),
            min_compatible_version: Some("1.0.0".into()),
            published_at: "2026-11-27T09:10:00Z".into(),
            sha256: sha256_hex(&v2_bytes),
            size_bytes: v2_bytes.len() as u64,
            signature_scheme: "ed25519".into(),
            signature_hex: String::new(),
            require_authenticode: false,
        };
        let sig2 = kp.sign(&canonical_manifest_message(&m2));
        m2.signature_hex = sig2.as_ref().iter().map(|b| format!("{b:02x}")).collect();

        // 1. Candidate v2.0.0 passes --version, starts, but fails spool init -> restores v1.0.0, restarts service, verifies v1.0.0 ready
        let mut rb_ops = MockOps {
            events: Vec::new(),
            installed_ver: "1.0.0".into(),
            probe_timeout_for_v2: false,
            candidate_ready: false,
            lkg_starts: true,
            lkg_ready: true,
            target_path: target.clone(),
        };
        let rb_res = apply_binary_update_with_ops(
            &BinaryUpdateRequest {
                manifest: &m2,
                staged_payload_path: &v2_stage,
                target_path: &target,
                service_name: Some("InsiEDR"),
                skip_scm_check: false,
                ed25519_pub_bytes: Some(pub_bytes),
                hmac_key: None,
                probe_timeout: Duration::from_secs(2),
                ready_timeout: Duration::from_secs(2),
            },
            &mut rb_ops,
        )
        .unwrap();
        assert!(matches!(
            rb_res,
            BinaryUpdateStatus::RolledBackHealthy {
                ref failed_version,
                restored_version: Some(ref rv),
                ..
            } if failed_version == "2.0.0" && rv == "1.0.0"
        ));
        assert_eq!(fs::read(&target).unwrap(), v1_bytes);
        assert!(rb_ops.events.contains(&"probe:--version:2.0.0".to_string()));
        assert!(rb_ops.events.contains(&"start:InsiEDR:1.0.0".to_string()));
        assert!(rb_ops
            .events
            .contains(&"verify_ready:InsiEDR:Some(\"1.0.0\")".to_string()));

        // 2. Restored file alone is INSUFFICIENT: if LKG service does not become ready, updater MUST return Err
        let mut fail_lkg_ops = MockOps {
            events: Vec::new(),
            installed_ver: "1.0.0".into(),
            probe_timeout_for_v2: false,
            candidate_ready: false,
            lkg_starts: true,
            lkg_ready: false,
            target_path: target.clone(),
        };
        let fail_res = apply_binary_update_with_ops(
            &BinaryUpdateRequest {
                manifest: &m2,
                staged_payload_path: &v2_stage,
                target_path: &target,
                service_name: Some("InsiEDR"),
                skip_scm_check: false,
                ed25519_pub_bytes: Some(pub_bytes),
                hmac_key: None,
                probe_timeout: Duration::from_secs(2),
                ready_timeout: Duration::from_secs(2),
            },
            &mut fail_lkg_ops,
        );
        assert!(fail_res.is_err());
        assert_eq!(fs::read(&target).unwrap(), v1_bytes);

        // 3. Probe timeout for v2.0.0 aborts update, restores v1.0.0, restarts LKG, and verifies v1.0.0 ready
        let mut to_ops = MockOps {
            events: Vec::new(),
            installed_ver: "1.0.0".into(),
            probe_timeout_for_v2: true,
            candidate_ready: true,
            lkg_starts: true,
            lkg_ready: true,
            target_path: target.clone(),
        };
        let to_res = apply_binary_update_with_ops(
            &BinaryUpdateRequest {
                manifest: &m2,
                staged_payload_path: &v2_stage,
                target_path: &target,
                service_name: Some("InsiEDR"),
                skip_scm_check: false,
                ed25519_pub_bytes: Some(pub_bytes),
                hmac_key: None,
                probe_timeout: Duration::from_secs(2),
                ready_timeout: Duration::from_secs(2),
            },
            &mut to_ops,
        )
        .unwrap();
        assert!(matches!(
            to_res,
            BinaryUpdateStatus::RolledBackHealthy { .. }
        ));
        assert!(to_ops
            .events
            .contains(&"verify_ready:InsiEDR:Some(\"1.0.0\")".to_string()));

        let _ = fs::remove_dir_all(&tmp);
    }
}
