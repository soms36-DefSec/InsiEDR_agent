pub mod isolate;
pub mod lock;
pub mod rollback;
pub mod terminate;

use crate::protocol::heartbeat::RemoteTask;
use hmac::{Hmac, Mac};
use rusqlite::Connection;
use sha2::Sha256;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

type HmacSha256 = Hmac<Sha256>;

const MAX_MEMORY_LEDGER_ENTRIES: usize = 10_000;
/// A signed task without an expiry can be sent again once the agent forgets it. Rows are small,
/// so they are kept for more than a year.
const LEDGER_RETENTION_DAYS: i64 = 400;

struct MemoryTaskLedger {
    order: VecDeque<String>,
    results: HashMap<String, (i32, String)>,
}

impl MemoryTaskLedger {
    fn new() -> Self {
        Self {
            order: VecDeque::new(),
            results: HashMap::new(),
        }
    }

    fn get(&self, task_id: &str) -> Option<(i32, String)> {
        self.results.get(task_id).cloned()
    }

    fn insert(&mut self, task_id: String, exit_code: i32, message: String) {
        if self.results.contains_key(&task_id) {
            self.results.insert(task_id, (exit_code, message));
            return;
        }

        // Sliding window eviction: remove ONLY the oldest entry if capacity reached
        if self.order.len() >= MAX_MEMORY_LEDGER_ENTRIES {
            if let Some(oldest) = self.order.pop_front() {
                self.results.remove(&oldest);
            }
        }

        self.order.push_back(task_id.clone());
        self.results.insert(task_id, (exit_code, message));
    }

    #[allow(dead_code)]
    fn clear(&mut self) {
        self.order.clear();
        self.results.clear();
    }
}

static TASK_LEDGER: Mutex<Option<MemoryTaskLedger>> = Mutex::new(None);
static SQLITE_DB_PATH: Mutex<Option<String>> = Mutex::new(None);

pub fn set_task_ledger_db(path: &str) {
    if let Ok(mut lock) = SQLITE_DB_PATH.lock() {
        *lock = Some(path.to_string());
    }
}

pub(crate) const TASK_LEDGER_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS task_ledger (
            task_id TEXT PRIMARY KEY,
            command TEXT NOT NULL,
            status TEXT NOT NULL,
            exit_code INTEGER NOT NULL,
            message TEXT NOT NULL,
            executed_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_task_ledger_expires ON task_ledger(expires_at);";

fn get_db_conn() -> Option<Connection> {
    let path = {
        let lock = SQLITE_DB_PATH.lock().ok()?;
        lock.clone().unwrap_or_else(|| "spool.db".to_string())
    };

    let conn = Connection::open(&path).ok()?;
    let _ = conn.execute_batch(TASK_LEDGER_SCHEMA);
    Some(conn)
}

fn decode_hex_or_b64(sig: &str) -> Result<Vec<u8>, String> {
    let clean = sig.trim();
    if clean.len() % 2 == 0 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).map_err(|e| e.to_string()))
            .collect()
    } else {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        STANDARD.decode(clean).map_err(|e| e.to_string())
    }
}

/// Computes an HMAC-SHA256 signature for a RemoteTask.
/// Canonical format: "{task_id}:{command}:{serialized_params}"
pub fn sign_task(task: &RemoteTask, secret_key: &[u8]) -> Result<String, String> {
    let params_str = serde_json::to_string(&task.params).unwrap_or_default();
    let payload = format!("{}:{}:{}", task.task_id, task.command, params_str);
    let mut mac =
        HmacSha256::new_from_slice(secret_key).map_err(|e| format!("Invalid HMAC key: {e}"))?;
    mac.update(payload.as_bytes());
    let code = mac.finalize().into_bytes();
    Ok(code.iter().map(|b| format!("{:02x}", b)).collect())
}

/// Verifies the HMAC-SHA256 signature of a RemoteTask against a shared secret key.
/// Strictly rejects unsigned commands.
pub fn verify_task_signature(task: &RemoteTask, secret_key: &[u8]) -> Result<(), String> {
    let sig_str = task
        .signature
        .as_deref()
        .ok_or_else(|| "Missing required command signature".to_string())?;
    let params_str = serde_json::to_string(&task.params).unwrap_or_default();
    let payload = format!("{}:{}:{}", task.task_id, task.command, params_str);

    let mut mac =
        HmacSha256::new_from_slice(secret_key).map_err(|e| format!("Invalid HMAC key: {e}"))?;
    mac.update(payload.as_bytes());

    let expected_bytes = decode_hex_or_b64(sig_str)?;
    mac.verify_slice(&expected_bytes).map_err(|_| {
        "HMAC-SHA256 signature verification failed (tampered or unauthorized task)".to_string()
    })?;
    Ok(())
}

/// Checks durable task ledger for previous execution of task_id.
/// Returns Some((exit_code, message)) if previously completed.
pub fn check_task_ledger(task_id: &str) -> Option<(i32, String)> {
    // 1. Try SQLite durable ledger
    if let Some(conn) = get_db_conn() {
        let mut stmt = conn
            .prepare("SELECT exit_code, message, status FROM task_ledger WHERE task_id = ?1;")
            .ok()?;
        let row = stmt
            .query_row([task_id], |r| {
                let code: i32 = r.get(0)?;
                let msg: String = r.get(1)?;
                let status: String = r.get(2)?;
                Ok((code, msg, status))
            })
            .ok();

        if let Some((code, msg, status)) = row {
            if status == "completed" || status == "failed" {
                return Some((code, msg));
            } else if status == "in_progress" {
                return Some((
                    4,
                    "Task execution currently in progress (concurrent replay detected)".to_string(),
                ));
            }
        }
    }

    // 2. Check sliding memory ledger
    if let Ok(lock) = TASK_LEDGER.lock() {
        if let Some(ref ledger) = *lock {
            return ledger.get(task_id);
        }
    }

    None
}

/// Records task as in-progress to prevent concurrent execution races.
pub fn record_task_in_progress(task_id: &str, command: &str) -> Result<(), String> {
    let now = chrono::Utc::now();
    let now_str = now.to_rfc3339();
    let expires = (now + chrono::Duration::days(LEDGER_RETENTION_DAYS)).to_rfc3339();

    if let Some(conn) = get_db_conn() {
        let _ = conn.execute(
            "INSERT INTO task_ledger (task_id, command, status, exit_code, message, executed_at, expires_at)
             VALUES (?1, ?2, 'in_progress', 0, '', ?3, ?4)
             ON CONFLICT(task_id) DO NOTHING;",
            rusqlite::params![task_id, command, now_str, expires],
        );
    }

    let mut lock = TASK_LEDGER.lock().map_err(|e| e.to_string())?;
    let ledger = lock.get_or_insert_with(MemoryTaskLedger::new);
    ledger.insert(task_id.to_string(), 0, "in_progress".to_string());
    Ok(())
}

/// Records final execution result in durable task ledger.
pub fn record_task_completed(task_id: &str, command: &str, exit_code: i32, message: &str) {
    let now = chrono::Utc::now();
    let now_str = now.to_rfc3339();
    let expires = (now + chrono::Duration::days(LEDGER_RETENTION_DAYS)).to_rfc3339();
    let status = if exit_code == 0 {
        "completed"
    } else {
        "failed"
    };

    if let Some(conn) = get_db_conn() {
        let _ = conn.execute(
            "INSERT INTO task_ledger (task_id, command, status, exit_code, message, executed_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(task_id) DO UPDATE SET
                 status = excluded.status,
                 exit_code = excluded.exit_code,
                 message = excluded.message,
                 executed_at = excluded.executed_at,
                 expires_at = excluded.expires_at;",
            rusqlite::params![task_id, command, status, exit_code, message, now_str, expires],
        );

        // Prune expired ledger entries
        let _ = conn.execute(
            "DELETE FROM task_ledger WHERE expires_at < ?1;",
            rusqlite::params![now_str],
        );
    }

    if let Ok(mut lock) = TASK_LEDGER.lock() {
        let ledger = lock.get_or_insert_with(MemoryTaskLedger::new);
        ledger.insert(task_id.to_string(), exit_code, message.to_string());
    }
}

/// Resets the replay cache (useful for testing).
#[cfg(test)]
pub fn reset_replay_cache() {
    if let Ok(mut lock) = TASK_LEDGER.lock() {
        if let Some(ref mut ledger) = *lock {
            ledger.clear();
        }
    }
    if let Some(conn) = get_db_conn() {
        let _ = conn.execute("DELETE FROM task_ledger;", []);
    }
}

pub fn execute_remote_task(
    task: &RemoteTask,
    server_target: &str,
    secret_key: Option<&[u8]>,
) -> (i32, String) {
    execute_remote_task_with_context(task, server_target, secret_key, None, None)
}

pub fn execute_remote_task_with_context(
    task: &RemoteTask,
    server_target: &str,
    secret_key: Option<&[u8]>,
    active_config: Option<&crate::core::config::AgentConfig>,
    spooler: Option<&crate::spool::sqlite_spool::SqliteSpooler>,
) -> (i32, String) {
    // 1. Mandatory Cryptographic Signature Verification
    // A command MUST be signed and verified before it is considered eligible for execution or recorded in the ledger.
    let key = match secret_key {
        Some(k) if !k.is_empty() => k,
        _ => {
            return (
                5,
                "Remote task rejected: no secret key configured for command authentication"
                    .to_string(),
            )
        }
    };
    if let Err(e) = verify_task_signature(task, key) {
        return (5, format!("Remote task signature rejection: {e}"));
    }

    // Any signed task may carry an expiry. Case evidence reports its own, more detailed error.
    if task.command != "retrieve_case_evidence" {
        if let Some(raw) = task.params.get("expires_at").and_then(|v| v.as_str()) {
            match chrono::DateTime::parse_from_rfc3339(raw) {
                Ok(expiry) if expiry.with_timezone(&chrono::Utc) > chrono::Utc::now() => {}
                Ok(_) => return (6, format!("Remote task expired at {raw}")),
                Err(e) => return (2, format!("Invalid expires_at '{raw}': {e}")),
            }
        }
    }

    // 2. Replay Prevention & Idempotent Result Retrieval
    // If the task has already executed to completion, return the previously computed result.
    if let Some((prev_code, prev_msg)) = check_task_ledger(&task.task_id) {
        return (prev_code, format!("{prev_msg} (idempotent replay)"));
    }

    // Mark in progress
    if let Err(e) = record_task_in_progress(&task.task_id, &task.command) {
        return (4, format!("Failed to record task progress: {e}"));
    }

    // 3. Dispatch validated command
    let (exit_code, msg) = match task.command.as_str() {
        "isolate_host" => {
            let effective_server = task
                .params
                .get("server_ip")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(server_target);
            match isolate::isolate_host(effective_server) {
                Ok(_) => (
                    0,
                    "Host isolated successfully. Windows firewall containment active.".to_string(),
                ),
                Err(e) => (1, format!("Failed to isolate host: {e}")),
            }
        }
        "unisolate_host" => match isolate::unisolate_host() {
            Ok(_) => (
                0,
                "Host isolation removed. Normal network connectivity restored.".to_string(),
            ),
            Err(e) => (1, format!("Failed to unisolate host: {e}")),
        },
        "lock_workstation" => match lock::lock_workstation() {
            Ok(_) => (0, "Workstation locked successfully.".to_string()),
            Err(e) => (1, format!("Failed to lock workstation: {e}")),
        },
        "kill_process" => {
            if let Some(pid) = task.params.get("pid").and_then(|p| p.as_u64()) {
                match terminate::terminate_process_by_pid(pid as u32) {
                    Ok(_) => (0, format!("Process PID {pid} terminated successfully.")),
                    Err(e) => (1, format!("Failed to terminate PID {pid}: {e}")),
                }
            } else {
                (
                    2,
                    "Missing or invalid 'pid' parameter in kill_process command".to_string(),
                )
            }
        }
        "create_shadow" => {
            let volume = task
                .params
                .get("volume")
                .and_then(|v| v.as_str())
                .unwrap_or("C:");
            match rollback::create_vss_snapshot(volume) {
                Ok(dev) => (0, format!("Volume Shadow Copy created successfully: {dev}")),
                Err(e) => (1, format!("Failed to create shadow copy: {e}")),
            }
        }
        "rollback_directory" => {
            if let Some(path) = task.params.get("path").and_then(|p| p.as_str()) {
                let snap = task.params.get("snapshot").and_then(|s| s.as_str());
                match rollback::rollback_directory(path, snap) {
                    Ok(report) => {
                        let code = if report.success { 0 } else { 1 };
                        (
                            code,
                            format!(
                                "Rollback {}: {} files restored ({} bytes){}",
                                if report.success {
                                    "completed"
                                } else {
                                    "completed with errors"
                                },
                                report.files_restored,
                                report.bytes_restored,
                                if report.errors.is_empty() {
                                    String::new()
                                } else {
                                    format!("; errors={}", report.errors.join("; "))
                                }
                            ),
                        )
                    }
                    Err(e) => (1, format!("Rollback failed: {e}")),
                }
            } else {
                (
                    2,
                    "Missing 'path' parameter in rollback_directory command".to_string(),
                )
            }
        }
        "export_diagnostics" => {
            let cfg_opt = active_config
                .cloned()
                .ok_or_else(|| "missing active config".to_string())
                .or_else(|_| crate::core::config::AgentConfig::load());
            match cfg_opt {
                Ok(cfg) => {
                    let bundle = crate::core::diagnostics::collect_redacted_diagnostics_with_spool(
                        &cfg, spooler,
                    );
                    match serde_json::to_string(&bundle) {
                        Ok(s) => (0, s),
                        Err(e) => (1, format!("Diagnostics serialization error: {e}")),
                    }
                }
                Err(e) => (
                    1,
                    format!("Config load failed during diagnostics export: {e}"),
                ),
            }
        }
        "apply_signed_policy" => {
            let matrix_val = task.params.get("policy_matrix").cloned();
            match matrix_val.and_then(|v| {
                serde_json::from_value::<crate::engine::policy_matrix::PolicyMatrix>(v).ok()
            }) {
                Some(matrix) => {
                    let ver = matrix.policy_version.clone();
                    let persist_path =
                        active_config
                            .map(|c| c.policy_matrix_path.clone())
                            .or_else(|| {
                                crate::core::config::AgentConfig::load()
                                    .ok()
                                    .map(|c| c.policy_matrix_path)
                            });
                    let persisted = if let Some(ref path) = persist_path {
                        matrix.save_to_path(std::path::Path::new(path)).is_ok()
                    } else {
                        false
                    };
                    crate::engine::policy_matrix::set_active_policy_matrix(matrix);
                    if persisted {
                        (
                            0,
                            format!("Applied and persisted verified PolicyMatrix version '{ver}'"),
                        )
                    } else {
                        (0, format!("Applied verified PolicyMatrix version '{ver}'"))
                    }
                }
                None => (
                    2,
                    "Missing or invalid 'policy_matrix' parameter".to_string(),
                ),
            }
        }
        "retrieve_case_evidence" => {
            let case_id = task
                .params
                .get("case_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let operator_id = task
                .params
                .get("operator_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let expires_at_str = task
                .params
                .get("expires_at")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let ev_type = task
                .params
                .get("evidence_type")
                .and_then(|v| v.as_str())
                .unwrap_or("diagnostics");
            if case_id.is_empty() || operator_id.is_empty() || expires_at_str.is_empty() {
                (
                    6,
                    "Case evidence retrieval rejected: missing case_id, operator_id, or expires_at"
                        .to_string(),
                )
            } else {
                match chrono::DateTime::parse_from_rfc3339(expires_at_str) {
                    Ok(exp) if exp.with_timezone(&chrono::Utc) <= chrono::Utc::now() => (
                        6,
                        format!("Case '{case_id}' evidence grant expired at {expires_at_str}"),
                    ),
                    Err(e) => (
                        2,
                        format!("Invalid RFC3339 expires_at '{expires_at_str}': {e}"),
                    ),
                    Ok(_) => {
                        match ev_type {
                            "diagnostics" => {
                                let active_cfg = active_config
                                    .cloned()
                                    .or_else(|| crate::core::config::AgentConfig::load().ok())
                                    .unwrap_or_else(crate::core::config::AgentConfig::test_default);
                                let bundle = crate::core::diagnostics::collect_redacted_diagnostics_with_spool(&active_cfg, spooler);
                                let receipt = serde_json::json!({
                                    "case_id": case_id,
                                    "operator_id": operator_id,
                                    "evidence_type": "diagnostics",
                                    "retrieved_at": chrono::Utc::now().to_rfc3339(),
                                    "bundle": bundle,
                                });
                                (0, receipt.to_string())
                            }
                            "file_metadata_hash" => {
                                if let Some(target_path) =
                                    task.params.get("target_path").and_then(|v| v.as_str())
                                {
                                    let p = std::path::Path::new(target_path);
                                    if !p.exists() || !p.is_file() {
                                        (1, format!("Target file does not exist or is not regular file: {target_path}"))
                                    } else {
                                        let hashed =
                                            crate::collectors::data_movement::sha256_file_bounded(
                                                p,
                                            );
                                        let receipt = serde_json::json!({
                                            "case_id": case_id,
                                            "operator_id": operator_id,
                                            "evidence_type": "file_metadata_hash",
                                            "target_path": target_path,
                                            "size_bytes": hashed.as_ref().map(|(s, _)| *s),
                                            "sha256": hashed.as_ref().map(|(_, h)| h.clone()),
                                            "retrieved_at": chrono::Utc::now().to_rfc3339(),
                                        });
                                        (0, receipt.to_string())
                                    }
                                } else {
                                    (
                                        2,
                                        "Missing 'target_path' for file_metadata_hash retrieval"
                                            .to_string(),
                                    )
                                }
                            }
                            "process_tree" => {
                                let proc_list = crate::collectors::process_watcher::ProcessWatcherCollector::new()
                                .collect_process_tree_snapshot();
                                let raw_procs = proc_list
                                    .metrics
                                    .get("processes")
                                    .and_then(|v| v.as_array())
                                    .cloned()
                                    .unwrap_or_default();
                                let truncated = raw_procs.len() > 200;
                                let summary: Vec<serde_json::Value> = raw_procs
                                .into_iter()
                                .take(200)
                                .map(|p| {
                                    let cmd = p
                                        .get("command_line")
                                        .or_else(|| p.get("cmd"))
                                        .and_then(|v| v.as_str())
                                        .map(crate::collectors::process_watcher::redact_command_line);
                                    serde_json::json!({
                                        "pid": p.get("pid"),
                                        "ppid": p.get("ppid"),
                                        "process_guid": p.get("process_guid"),
                                        "name": p.get("name"),
                                        "image_path": p.get("image_path"),
                                        "user_name": p.get("user_name"),
                                        "session_id": p.get("session_id"),
                                        "session_type": p.get("session_type"),
                                        "signature_status": p.get("signature_status"),
                                        "command_line": cmd,
                                    })
                                })
                                .collect();
                                let receipt = serde_json::json!({
                                    "case_id": case_id,
                                    "operator_id": operator_id,
                                    "evidence_type": "process_tree",
                                    "retrieved_at": chrono::Utc::now().to_rfc3339(),
                                    "process_count": proc_list.metrics.get("process_count"),
                                    "truncated": truncated,
                                    "processes": summary,
                                });
                                (0, receipt.to_string())
                            }
                            other => (2, format!("Unsupported case evidence_type '{other}'")),
                        }
                    }
                }
            }
        }
        "update_runtime_config" => {
            let autonomous = task
                .params
                .get("autonomous_containment_enabled")
                .and_then(|v| v.as_bool());
            let keystroke = task
                .params
                .get("keystroke_biometrics_enabled")
                .and_then(|v| v.as_bool());
            let redact = task
                .params
                .get("redact_command_lines")
                .and_then(|v| v.as_bool());
            let usb_ids = task
                .params
                .get("approved_usb_ids")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<String>>()
                });

            if autonomous.is_none() && keystroke.is_none() && redact.is_none() && usb_ids.is_none()
            {
                (
                    2,
                    "Missing runtime config parameters in update_runtime_config".to_string(),
                )
            } else {
                let mut applied = Vec::new();
                if let Some(ids) = usb_ids.clone() {
                    crate::collectors::usb_devices::UsbDeviceMonitor::global()
                        .set_policy(ids.clone());
                    applied.push(format!("approved_usb_ids({} entries)", ids.len()));
                }
                if let Some(k) = keystroke {
                    crate::collectors::keystroke_biometrics::set_runtime_keystroke_policy_enabled(
                        k,
                    );
                    applied.push(format!("keystroke_biometrics_enabled={k}"));
                }
                if let Some(r) = redact {
                    crate::collectors::process_watcher::set_runtime_redact_command_lines(r);
                    applied.push(format!("redact_command_lines={r}"));
                }
                if let Some(a) = autonomous {
                    let live = crate::engine::evaluator::set_active_autonomous_enabled(a);
                    applied.push(format!("autonomous_containment_enabled={a} (live={live})"));
                }

                let config_path_opt =
                    active_config
                        .and_then(|c| c.active_config_path())
                        .or_else(|| {
                            crate::core::config::AgentConfig::load()
                                .ok()
                                .and_then(|c| c.active_config_path())
                        });
                if let Some(path) = config_path_opt {
                    match crate::core::config::AgentConfig::update_runtime_overrides_on_disk(
                        &path, autonomous, usb_ids, keystroke, redact,
                    ) {
                        Ok(_) => (
                            0,
                            format!(
                                "Updated runtime config [{}] and persisted to {}",
                                applied.join(", "),
                                path.display()
                            ),
                        ),
                        Err(e) => (
                            1,
                            format!(
                                "Applied in-memory config [{}] but failed disk persistence: {e}",
                                applied.join(", ")
                            ),
                        ),
                    }
                } else {
                    (
                        0,
                        format!("Applied in-memory runtime config [{}]", applied.join(", ")),
                    )
                }
            }
        }
        other => (
            3,
            format!("Unknown or unsupported remote command: '{other}'"),
        ),
    };

    // 4. Record result in durable task ledger
    record_task_completed(&task.task_id, &task.command, exit_code, &msg);

    (exit_code, msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_task_signing_and_verification() {
        let key = b"my_super_secret_testing_key_32b";
        let mut task = RemoteTask {
            task_id: "task-001".to_string(),
            command: "lock_workstation".to_string(),
            params: serde_json::json!({}),
            signature: None,
        };

        // Unsigned command must be rejected
        assert!(verify_task_signature(&task, key).is_err());

        let sig = sign_task(&task, key).expect("signing succeeds");
        task.signature = Some(sig);

        assert!(verify_task_signature(&task, key).is_ok());

        // Tamper with task
        task.command = "isolate_host".to_string();
        assert!(verify_task_signature(&task, key).is_err());
    }

    #[test]
    fn test_task_replay_prevention_and_idempotency() {
        reset_replay_cache();
        let key = b"my_super_secret_testing_key_32b";
        let mut task = RemoteTask {
            task_id: "replay-unique-01".to_string(),
            command: "unknown_command".to_string(),
            params: serde_json::json!({}),
            signature: None,
        };

        // 1. Unsigned task must be rejected without executing or polluting ledger
        let (code0, msg0) = execute_remote_task(&task, "127.0.0.1", Some(key));
        assert_eq!(code0, 5);
        assert!(msg0.contains("Missing required command signature"));

        // 2. Properly signed task executes
        let sig = sign_task(&task, key).expect("signing succeeds");
        task.signature = Some(sig);

        let (code1, _) = execute_remote_task(&task, "127.0.0.1", Some(key));
        assert_eq!(code1, 3); // command executed, returned unknown command code

        // 3. Second execution returns idempotent cached result
        let (code2, msg2) = execute_remote_task(&task, "127.0.0.1", Some(key));
        assert_eq!(code2, 3);
        assert!(msg2.contains("idempotent replay"));
    }

    #[test]
    fn sorted_hmac_case_evidence_and_runtime_config_work_end_to_end() {
        use hmac::Mac;
        let _reset_guard = scopeguard_reset();
        fn scopeguard_reset() -> impl Drop {
            struct Guard;
            impl Drop for Guard {
                fn drop(&mut self) {
                    crate::collectors::process_watcher::set_runtime_redact_command_lines(true);
                    crate::collectors::keystroke_biometrics::set_runtime_keystroke_policy_enabled(
                        false,
                    );
                    crate::collectors::usb_devices::UsbDeviceMonitor::global().set_policy(vec![]);
                }
            }
            Guard
        }

        let key = b"my_super_secret_testing_key_32b";
        let params = serde_json::json!({
            "z_last": "tail",
            "case_id": "CASE-SORTED-1",
            "operator_id": "soc-op",
            "expires_at": "2099-01-01T00:00:00Z",
            "evidence_type": "process_tree",
        });
        // Simulate server Python `json.dumps(params, sort_keys=True, separators=(",", ":"))`
        let sorted_str = serde_json::to_string(&params).unwrap();
        assert!(sorted_str.starts_with("{\"case_id\":"));
        let tid = format!("ev-{}", uuid::Uuid::new_v4());
        let payload = format!("{tid}:retrieve_case_evidence:{sorted_str}");
        let mut mac = <HmacSha256>::new_from_slice(key).unwrap();
        mac.update(payload.as_bytes());
        let sig_hex: String = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let task = RemoteTask {
            task_id: tid,
            command: "retrieve_case_evidence".to_string(),
            params,
            signature: Some(sig_hex),
        };
        let (code, msg) = execute_remote_task(&task, "127.0.0.1", Some(key));
        assert_eq!(code, 0, "retrieve_case_evidence failed: {msg}");
        let receipt: serde_json::Value = serde_json::from_str(&msg).unwrap();
        assert_eq!(receipt["evidence_type"], "process_tree");
        assert!(receipt["processes"].as_array().is_some());

        // Test update_runtime_config live toggle + config disk persistence
        let tmp_cfg =
            std::env::temp_dir().join(format!("insiedr_rt_cfg_{}.json", uuid::Uuid::new_v4()));
        std::fs::write(&tmp_cfg, "{}").unwrap();
        let mut cfg = crate::core::config::AgentConfig::test_default();
        cfg.loaded_config_path = Some(tmp_cfg.clone());

        let mut rt_task = RemoteTask {
            task_id: format!("rt-{}", uuid::Uuid::new_v4()),
            command: "update_runtime_config".to_string(),
            params: serde_json::json!({
                "keystroke_biometrics_enabled": true,
                "redact_command_lines": false,
                "approved_usb_ids": ["VID_0951&PID_1666"],
                "autonomous_containment_enabled": true,
            }),
            signature: None,
        };
        rt_task.signature = Some(sign_task(&rt_task, key).unwrap());
        let (rt_code, rt_msg) =
            execute_remote_task_with_context(&rt_task, "127.0.0.1", Some(key), Some(&cfg), None);
        assert_eq!(rt_code, 0, "update_runtime_config failed: {rt_msg}");
        assert!(
            crate::collectors::keystroke_biometrics::runtime_keystroke_policy_flag()
                .load(std::sync::atomic::Ordering::SeqCst)
        );
        assert!(
            !crate::collectors::process_watcher::runtime_redact_command_lines_flag()
                .load(std::sync::atomic::Ordering::SeqCst)
        );
        let persisted: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&tmp_cfg).unwrap()).unwrap();
        assert_eq!(persisted["keystroke_biometrics_enabled"], true);
        assert_eq!(persisted["redact_command_lines"], false);
        assert_eq!(persisted["approved_usb_ids"][0], "VID_0951&PID_1666");
        let _ = std::fs::remove_file(&tmp_cfg);
        let _ = std::fs::remove_file(tmp_cfg.with_extension("json.lkg.bak"));
    }
}
