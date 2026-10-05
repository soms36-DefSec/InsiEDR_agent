pub mod isolate;
pub mod terminate;
pub mod lock;
pub mod rollback;

use crate::protocol::heartbeat::RemoteTask;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashSet;
use std::sync::Mutex;

type HmacSha256 = Hmac<Sha256>;

static EXECUTED_TASKS: Mutex<Option<HashSet<String>>> = Mutex::new(None);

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
    let mut mac = HmacSha256::new_from_slice(secret_key)
        .map_err(|e| format!("Invalid HMAC key: {e}"))?;
    mac.update(payload.as_bytes());
    let code = mac.finalize().into_bytes();
    Ok(code.iter().map(|b| format!("{:02x}", b)).collect())
}

/// Verifies the HMAC-SHA256 signature of a RemoteTask against a shared secret key.
pub fn verify_task_signature(task: &RemoteTask, secret_key: &[u8]) -> Result<(), String> {
    if let Some(ref sig_str) = task.signature {
        let params_str = serde_json::to_string(&task.params).unwrap_or_default();
        let payload = format!("{}:{}:{}", task.task_id, task.command, params_str);

        let mut mac = HmacSha256::new_from_slice(secret_key)
            .map_err(|e| format!("Invalid HMAC key: {e}"))?;
        mac.update(payload.as_bytes());

        let expected_bytes = decode_hex_or_b64(sig_str)?;
        mac.verify_slice(&expected_bytes)
            .map_err(|_| "HMAC-SHA256 signature verification failed (tampered or unauthorized task)".to_string())?;
        Ok(())
    } else {
        Ok(())
    }
}

/// Checks and records a task ID in the replay cache.
pub fn check_and_record_task(task_id: &str) -> Result<(), String> {
    let mut lock = EXECUTED_TASKS.lock().map_err(|e| e.to_string())?;
    let set = lock.get_or_insert_with(HashSet::new);
    if set.contains(task_id) {
        return Err(format!("Task '{task_id}' has already been processed (replay detected)"));
    }
    if set.len() >= 10_000 {
        set.clear();
    }
    set.insert(task_id.to_string());
    Ok(())
}

/// Resets the replay cache (useful for testing).
#[cfg(test)]
pub fn reset_replay_cache() {
    if let Ok(mut lock) = EXECUTED_TASKS.lock() {
        *lock = Some(HashSet::new());
    }
}

pub fn execute_remote_task(task: &RemoteTask, server_target: &str, secret_key: Option<&[u8]>) -> (i32, String) {
    // 1. Replay prevention check
    if let Err(e) = check_and_record_task(&task.task_id) {
        return (4, e);
    }

    // 2. Cryptographic signature verification
    if let Some(key) = secret_key {
        if let Err(e) = verify_task_signature(task, key) {
            return (5, format!("Remote task signature rejection: {e}"));
        }
    }

    // 3. Dispatch validated command
    match task.command.as_str() {
        "isolate_host" => {
            match isolate::isolate_host(server_target) {
                Ok(_) => (0, "Host isolated successfully. Windows firewall containment active.".to_string()),
                Err(e) => (1, format!("Failed to isolate host: {e}")),
            }
        }
        "unisolate_host" => {
            match isolate::unisolate_host() {
                Ok(_) => (0, "Host isolation removed. Normal network connectivity restored.".to_string()),
                Err(e) => (1, format!("Failed to unisolate host: {e}")),
            }
        }
        "lock_workstation" => {
            match lock::lock_workstation() {
                Ok(_) => (0, "Workstation locked successfully.".to_string()),
                Err(e) => (1, format!("Failed to lock workstation: {e}")),
            }
        }
        "kill_process" => {
            if let Some(pid) = task.params.get("pid").and_then(|p| p.as_u64()) {
                match terminate::terminate_process_by_pid(pid as u32) {
                    Ok(_) => (0, format!("Process PID {pid} terminated successfully.")),
                    Err(e) => (1, format!("Failed to terminate PID {pid}: {e}")),
                }
            } else {
                (2, "Missing or invalid 'pid' parameter in kill_process command".to_string())
            }
        }
        "create_shadow" => {
            let volume = task.params.get("volume").and_then(|v| v.as_str()).unwrap_or("C:");
            match rollback::create_vss_snapshot(volume) {
                Ok(dev) => (0, format!("Volume Shadow Copy created successfully: {dev}")),
                Err(e) => (1, format!("Failed to create shadow copy: {e}")),
            }
        }
        "rollback_directory" => {
            if let Some(path) = task.params.get("path").and_then(|p| p.as_str()) {
                let snap = task.params.get("snapshot").and_then(|s| s.as_str());
                match rollback::rollback_directory(path, snap) {
                    Ok(report) => (0, format!("Rollback completed: {} files restored ({} bytes)", report.files_restored, report.bytes_restored)),
                    Err(e) => (1, format!("Rollback failed: {e}")),
                }
            } else {
                (2, "Missing 'path' parameter in rollback_directory command".to_string())
            }
        }
        other => (3, format!("Unknown or unsupported remote command: '{other}'")),
    }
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

        let sig = sign_task(&task, key).expect("signing succeeds");
        task.signature = Some(sig);

        assert!(verify_task_signature(&task, key).is_ok());

        // Tamper with task
        task.command = "isolate_host".to_string();
        assert!(verify_task_signature(&task, key).is_err());
    }

    #[test]
    fn test_task_replay_prevention() {
        reset_replay_cache();
        let task = RemoteTask {
            task_id: "replay-unique-01".to_string(),
            command: "unknown_command".to_string(),
            params: serde_json::json!({}),
            signature: None,
        };

        let (code1, _) = execute_remote_task(&task, "127.0.0.1", None);
        assert_eq!(code1, 3); // command executed, returned unknown command code

        // Second execution must be rejected as replay
        let (code2, msg2) = execute_remote_task(&task, "127.0.0.1", None);
        assert_eq!(code2, 4);
        assert!(msg2.contains("replay detected"));
    }
}
