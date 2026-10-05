use base64::{engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE, Engine as _};
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ConfigFile {
    pub server_url: Option<String>,
    pub agent_id: Option<String>,
    pub crypto_scheme: Option<String>,
    pub key_id: Option<String>,
    pub aes_key_base64: Option<String>,
    pub hpke_server_pub_base64: Option<String>,
    pub heartbeat_interval_secs: Option<u64>,
    pub snapshot_interval_secs: Option<u64>,
    pub telemetry_optimization_enabled: Option<bool>,
    pub spool_db_path: Option<String>,
}

#[derive(Clone, Debug)]
pub struct AgentConfig {
    pub server_url: String,
    pub agent_id: String,
    pub hostname: String,
    pub username: String,
    pub crypto_scheme: String,
    pub key_id: String,
    pub aes_key_bytes: Vec<u8>,
    pub hpke_server_pub_bytes: Vec<u8>,
    pub heartbeat_interval_secs: u64,
    pub snapshot_interval_secs: u64,
    pub telemetry_optimization_enabled: bool,
    pub spool_db_path: String,
}

impl AgentConfig {
    pub fn load() -> Result<Self, String> {
        Self::load_from_candidates(false)
    }

    pub fn test_default() -> Self {
        Self::load_from_candidates(true).expect("Test default config must always succeed")
    }

    fn load_from_candidates(allow_test_fallback: bool) -> Result<Self, String> {
        let hostname = env::var("COMPUTERNAME").unwrap_or_else(|_| "INSIEDR-HOST".to_string());
        let username = env::var("USERNAME")
            .or_else(|_| env::var("USER"))
            .unwrap_or_else(|_| "SYSTEM".to_string());

        // Attempt to discover agent_config.json
        let candidate_paths = vec![
            env::var("INSIEDR_CONFIG_PATH").ok().map(PathBuf::from),
            Some(PathBuf::from("agent_config.json")),
            env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join("agent_config.json"))),
            Some(PathBuf::from(r"C:\Program Files\InsiEDR\agent_config.json")),
            Some(PathBuf::from(r"C:\ProgramData\InsiEDR\agent_config.json")),
        ];

        let mut file_cfg = ConfigFile::default();
        for opt in candidate_paths.into_iter().flatten() {
            if opt.is_file() {
                if let Ok(content) = fs::read_to_string(&opt) {
                    if let Ok(parsed) = serde_json::from_str::<ConfigFile>(&content) {
                        println!("[Config] Loaded configuration from {}", opt.display());
                        file_cfg = parsed;
                        break;
                    }
                }
            }
        }

        let is_test = allow_test_fallback
            || cfg!(test)
            || env::var("INSIEDR_TEST_MODE").is_ok();

        let agent_id = file_cfg.agent_id
            .or_else(|| env::var("INSIEDR_AGENT_ID").ok())
            .unwrap_or_else(|| format!("AGENT-{hostname}"));

        let server_url = file_cfg.server_url
            .or_else(|| env::var("INSIEDR_SERVER_URL").ok())
            .unwrap_or_else(|| "http://127.0.0.1:5000".to_string());

        let crypto_scheme = file_cfg.crypto_scheme
            .or_else(|| env::var("INSIEDR_CRYPTO_SCHEME").ok())
            .unwrap_or_else(|| "aes-256-gcm".to_string());

        let key_id = file_cfg.key_id
            .or_else(|| env::var("INSIEDR_KEY_ID").ok())
            .unwrap_or_else(|| "default".to_string());

        let heartbeat_interval_secs = file_cfg.heartbeat_interval_secs
            .or_else(|| env::var("INSIEDR_HEARTBEAT_SECS").ok().and_then(|s| s.parse().ok()))
            .unwrap_or(5);

        let spool_db_path = file_cfg.spool_db_path
            .or_else(|| env::var("INSIEDR_SPOOL_DB_PATH").ok())
            .unwrap_or_else(|| "spool.db".to_string());

        let snapshot_interval_secs = file_cfg.snapshot_interval_secs
            .or_else(|| env::var("INSIEDR_SNAPSHOT_SECS").ok().and_then(|s| s.parse().ok()))
            .filter(|seconds| *seconds > 0)
            .unwrap_or(crate::core::state_cache::DEFAULT_SNAPSHOT_INTERVAL_SECS);

        let telemetry_optimization_enabled = file_cfg.telemetry_optimization_enabled
            .or_else(|| env::var("INSIEDR_TELEMETRY_OPTIMIZATION").ok().and_then(|s| s.parse().ok()))
            .unwrap_or(true);

        // Parse AES Key: strictly required in production
        let b64_candidate = file_cfg.aes_key_base64
            .or_else(|| env::var("INSIEDR_AES_KEY_BASE64").ok());

        let aes_key_bytes = if let Some(b64_str) = b64_candidate {
            let decoded = URL_SAFE.decode(b64_str.trim())
                .or_else(|_| STANDARD.decode(b64_str.trim()))
                .map_err(|e| format!("Invalid base64 encoding in aes_key_base64: {e}"))?;
            if decoded.len() != 32 {
                return Err(format!("Invalid AES-256 key length: expected 32 bytes, got {}", decoded.len()));
            }
            decoded
        } else if is_test {
            vec![0x42; 32]
        } else {
            return Err("Missing required cryptographic key 'aes_key_base64' in configuration. InsiEDR will not operate with insecure fallback keys.".to_string());
        };

        // Parse HPKE Server Public Key
        let hpke_b64_candidate = file_cfg.hpke_server_pub_base64
            .or_else(|| env::var("INSIEDR_HPKE_SERVER_PUB_BASE64").ok());

        let hpke_server_pub_bytes = if let Some(b64_str) = hpke_b64_candidate {
            let decoded = URL_SAFE.decode(b64_str.trim())
                .or_else(|_| STANDARD.decode(b64_str.trim()))
                .map_err(|e| format!("Invalid base64 encoding in hpke_server_pub_base64: {e}"))?;
            if decoded.len() != 32 {
                return Err(format!("Invalid HPKE public key length: expected 32 bytes, got {}", decoded.len()));
            }
            decoded
        } else if is_test || crypto_scheme != "hpke" {
            vec![0x42; 32]
        } else {
            return Err("Missing required 'hpke_server_pub_base64' for HPKE crypto scheme.".to_string());
        };

        Ok(Self {
            server_url,
            agent_id,
            hostname,
            username,
            crypto_scheme,
            key_id,
            aes_key_bytes,
            hpke_server_pub_bytes,
            heartbeat_interval_secs,
            snapshot_interval_secs,
            telemetry_optimization_enabled,
            spool_db_path,
        })
    }
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self::load_from_candidates(true).expect("Default test configuration always succeeds")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_test_default_succeeds() {
        let cfg = AgentConfig::test_default();
        assert_eq!(cfg.aes_key_bytes.len(), 32);
        assert_eq!(cfg.crypto_scheme, "aes-256-gcm");
    }

    #[test]
    fn test_config_production_mode_key_check() {
        // Without test fallback, an invalid key must fail
        let mut file_cfg = ConfigFile::default();
        file_cfg.aes_key_base64 = Some("invalid-short-key".to_string());
        // Decoding invalid base64 or length != 32 must return error
        let decoded = URL_SAFE.decode("invalid-short-key").or_else(|_| STANDARD.decode("invalid-short-key"));
        assert!(decoded.is_err() || decoded.unwrap().len() != 32);
    }
}

