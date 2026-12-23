use base64::{engine::general_purpose::STANDARD, Engine as _};
use insiedr_core::core::config::{AgentConfig, ConfigFile, EgressProfile, SerializationFormat};
use serde_json::Value;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

static ENV_LOCK: Mutex<()> = Mutex::new(());
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

const INSIEDR_ENV_VARS: &[&str] = &[
    "INSIEDR_CONFIG_PATH",
    "INSIEDR_TEST_MODE",
    "INSIEDR_SERVER_URL",
    "INSIEDR_AGENT_ID",
    "INSIEDR_CRYPTO_SCHEME",
    "INSIEDR_KEY_ID",
    "INSIEDR_AES_KEY_BASE64",
    "INSIEDR_HPKE_SERVER_PUB_BASE64",
    "INSIEDR_HEARTBEAT_SECS",
    "INSIEDR_COLLECTION_SECS",
    "INSIEDR_SNAPSHOT_SECS",
    "INSIEDR_WINDOW_SECS",
    "INSIEDR_CHECKPOINT_SECS",
    "INSIEDR_RECEIPT_RETENTION_HOURS",
    "INSIEDR_TELEMETRY_OPTIMIZATION",
    "INSIEDR_AUTONOMOUS_CONTAINMENT",
    "INSIEDR_SPOOL_DB_PATH",
    "INSIEDR_AGENT_TOKEN",
    "INSIEDR_ENROLLMENT_TOKEN",
    "INSIEDR_USE_BATCH_INGEST",
    "INSIEDR_BATCH_MAX_EVENTS",
    "INSIEDR_BATCH_MAX_BYTES",
    "INSIEDR_BATCH_FLUSH_MS",
    "INSIEDR_BATCH_JITTER_MS",
    "INSIEDR_ZSTD_LEVEL",
    "INSIEDR_SPOOL_MAX_MB",
    "INSIEDR_APPROVED_USB_IDS",
    "INSIEDR_EGRESS_PROFILE",
    "INSIEDR_RECOVERY_PACKING",
    "INSIEDR_RECOVERY_MAX_WINDOWS",
    "INSIEDR_CRITICAL_MIN_INTERVAL_MS",
    "INSIEDR_KEYSTROKE_BIOMETRICS_ENABLED",
    "INSIEDR_CORPORATE_DOMAINS",
    "INSIEDR_REDACT_COMMAND_LINES",
    "INSIEDR_POLICY_MATRIX_PATH",
    "INSIEDR_ED25519_PUBKEY_HEX",
    "INSIEDR_SERIALIZATION_FORMAT",
    "INSIEDR_JSON_FALLBACK",
    "INSIEDR_USE_WEBSOCKET_TRANSPORT",
    "INSIEDR_TLS_CA_CERT_PATH",
];

struct EnvGuard {
    _lock: MutexGuard<'static, ()>,
    saved: Vec<(&'static str, Option<String>)>,
}

impl EnvGuard {
    fn clear_all() -> Self {
        let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut saved = Vec::with_capacity(INSIEDR_ENV_VARS.len());
        for &key in INSIEDR_ENV_VARS {
            saved.push((key, env::var(key).ok()));
            env::remove_var(key);
        }
        Self { _lock: lock, saved }
    }

    fn set(&self, key: &str, value: &str) {
        env::set_var(key, value);
    }

    fn set_path(&self, key: &str, path: &Path) {
        env::set_var(key, path);
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, previous) in &self.saved {
            match previous {
                Some(val) => env::set_var(key, val),
                None => env::remove_var(key),
            }
        }
    }
}

struct TempConfigFile {
    path: PathBuf,
}

impl TempConfigFile {
    fn from_template_with_generated_aes_key(template_path: &Path, label: &str) -> Self {
        Self::from_template(template_path, label, &STANDARD.encode([0x42u8; 32]))
    }

    /// The template's settings with this AES key and no token, whatever secrets the template holds.
    fn from_template(template_path: &Path, label: &str, aes_key: &str) -> Self {
        let raw = fs::read_to_string(template_path)
            .unwrap_or_else(|e| panic!("Failed to read template {}: {e}", template_path.display()));
        let mut doc: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("Failed to parse JSON {}: {e}", template_path.display()));
        let obj = doc
            .as_object_mut()
            .unwrap_or_else(|| panic!("Expected JSON object in {}", template_path.display()));

        obj.insert("aes_key_base64".to_string(), aes_key.into());
        obj.insert("agent_token".to_string(), "".into());

        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let file_name = format!(
            "insiedr_config_validation_{}_{}_{}.json",
            label,
            std::process::id(),
            seq
        );
        let path = env::temp_dir().join(file_name);
        let rendered = serde_json::to_string_pretty(&doc).expect("Serialize temp config JSON");
        fs::write(&path, rendered)
            .unwrap_or_else(|e| panic!("Failed to write temp config {}: {e}", path.display()));
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempConfigFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn package_config_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("deploy")
        .join("InsiEDR-Package")
        .join("agent_config.json")
}

fn example_config_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("agent_config.json.example")
}

fn assert_common_collector_and_sastra_defaults(cfg: &AgentConfig) {
    assert_eq!(cfg.crypto_scheme, "aes-256-gcm");
    assert_eq!(cfg.key_id, "default");
    assert_eq!(cfg.heartbeat_interval_secs, 180);
    assert_eq!(cfg.collection_interval_secs, 60);
    assert_eq!(cfg.snapshot_interval_secs, 300);
    assert_eq!(cfg.window_interval_secs, 180);
    assert_eq!(cfg.egress_profile, EgressProfile::Default);
    assert!(cfg.use_batch_ingest);
    assert_eq!(cfg.serialization_format, SerializationFormat::Protobuf);
    assert_eq!(cfg.compression_level, 3);
    assert_eq!(cfg.batch_max_events, 500);
    assert_eq!(cfg.batch_max_uncompressed_bytes, 1_048_576);
    assert_eq!(cfg.batch_flush_interval_ms, 5000);
    assert_eq!(cfg.batch_flush_jitter_ms, 2000);
    assert!(cfg.telemetry_optimization_enabled);
    assert!(!cfg.autonomous_containment_enabled);
    assert!(cfg.keystroke_biometrics_enabled);
    assert!(cfg.redact_command_lines);
    assert!(cfg.event_telemetry_enabled);
    assert!(cfg.corporate_domains.is_empty());
    assert!(cfg.approved_usb_ids.is_empty());
    assert_eq!(cfg.spool_max_size_mb, 512);
    assert_eq!(cfg.spool_high_watermark_percent, 75);
    assert_eq!(cfg.spool_critical_watermark_percent, 90);
    assert!(cfg.recovery_packing_enabled);
    assert_eq!(cfg.recovery_pack_max_windows, 6);
    assert_eq!(cfg.critical_lane_min_interval_ms, 5000);
    assert_eq!(cfg.aes_key_bytes, vec![0x42u8; 32]);
}

#[test]
fn package_config_json_deserializes_with_sastra_baseline_and_collector_settings() {
    let path = package_config_path();
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("Failed to read {}: {e}", path.display()));
    let cfg: ConfigFile = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("Failed to deserialize {}: {e}", path.display()));

    assert_eq!(cfg.agent_id.as_deref(), Some("AUTO"));
    assert_eq!(cfg.server_url.as_deref(), Some("http://172.16.22.198:80"));
    assert_eq!(cfg.crypto_scheme.as_deref(), Some("aes-256-gcm"));
    assert_eq!(cfg.key_id.as_deref(), Some("default"));
    assert_eq!(cfg.egress_profile.as_deref(), Some("default"));
    assert_eq!(cfg.use_batch_ingest, Some(true));
    assert_eq!(cfg.serialization_format.as_deref(), Some("protobuf"));
    assert_eq!(cfg.compression_level, Some(3));
    assert_eq!(cfg.heartbeat_interval_secs, Some(180));
    assert_eq!(cfg.collection_interval_secs, Some(60));
    assert_eq!(cfg.snapshot_interval_secs, Some(300));
    assert_eq!(cfg.window_interval_secs, Some(180));
    assert_eq!(cfg.batch_max_events, Some(500));
    assert_eq!(cfg.batch_max_uncompressed_bytes, Some(1_048_576));
    assert_eq!(cfg.batch_flush_interval_ms, Some(5000));
    assert_eq!(cfg.batch_flush_jitter_ms, Some(2000));
    assert_eq!(cfg.telemetry_optimization_enabled, Some(true));
    assert_eq!(cfg.autonomous_containment_enabled, Some(false));
    assert_eq!(cfg.keystroke_biometrics_enabled, Some(true));
    assert_eq!(cfg.redact_command_lines, Some(true));
    assert_eq!(cfg.event_telemetry_enabled, Some(true));
    assert_eq!(cfg.corporate_domains, Some(Vec::new()));
    assert_eq!(cfg.approved_usb_ids, Some(Vec::new()));
    assert_eq!(
        cfg.spool_db_path.as_deref(),
        Some(r"C:\ProgramData\InsiEDR\spool.db")
    );
    assert_eq!(
        cfg.policy_matrix_path.as_deref(),
        Some(r"C:\ProgramData\InsiEDR\policy_matrix.json")
    );
    assert_eq!(cfg.spool_max_size_mb, Some(512));
    assert_eq!(cfg.spool_high_watermark_percent, Some(75));
    assert_eq!(cfg.spool_critical_watermark_percent, Some(90));
    assert_eq!(cfg.recovery_packing_enabled, Some(true));
    assert_eq!(cfg.recovery_pack_max_windows, Some(6));
    assert_eq!(cfg.critical_lane_min_interval_ms, Some(5000));
    assert_eq!(cfg.ed25519_public_key_hex.as_deref(), Some(""));
}

/// Secret hygiene: the repository template must keep all secrets empty.
#[test]
fn package_config_json_holds_no_secrets() {
    let raw = fs::read_to_string(package_config_path()).expect("read package config");
    let cfg: ConfigFile = serde_json::from_str(&raw).expect("parse package config");
    for (name, value) in [
        ("aes_key_base64", cfg.aes_key_base64),
        ("agent_token", cfg.agent_token),
        ("enrollment_token", cfg.enrollment_token),
    ] {
        assert!(value.unwrap_or_default().is_empty(), "{name} is filled in");
    }
}

#[test]
fn example_config_json_deserializes_with_safe_placeholders_and_collector_settings() {
    let path = example_config_path();
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("Failed to read {}: {e}", path.display()));
    let cfg: ConfigFile = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("Failed to deserialize {}: {e}", path.display()));

    assert_eq!(cfg.server_url.as_deref(), Some("http://127.0.0.1:5000"));
    assert_eq!(cfg.agent_id.as_deref(), Some("SASTRA-WINDOWS-AGENT-01"));
    assert_eq!(cfg.crypto_scheme.as_deref(), Some("aes-256-gcm"));
    assert_eq!(cfg.key_id.as_deref(), Some("default"));
    assert_eq!(
        cfg.aes_key_base64.as_deref(),
        Some("REPLACE_WITH_BASE64_32_BYTE_KEY")
    );
    assert_eq!(cfg.egress_profile.as_deref(), Some("default"));
    assert_eq!(cfg.use_batch_ingest, Some(true));
    assert_eq!(cfg.serialization_format.as_deref(), Some("protobuf"));
    assert_eq!(cfg.compression_level, Some(3));
    assert_eq!(cfg.heartbeat_interval_secs, Some(180));
    assert_eq!(cfg.collection_interval_secs, Some(60));
    assert_eq!(cfg.snapshot_interval_secs, Some(300));
    assert_eq!(cfg.window_interval_secs, Some(180));
    assert_eq!(cfg.batch_max_events, Some(500));
    assert_eq!(cfg.batch_max_uncompressed_bytes, Some(1_048_576));
    assert_eq!(cfg.batch_flush_interval_ms, Some(5000));
    assert_eq!(cfg.batch_flush_jitter_ms, Some(2000));
    assert_eq!(cfg.telemetry_optimization_enabled, Some(true));
    assert_eq!(cfg.autonomous_containment_enabled, Some(false));
    assert_eq!(cfg.keystroke_biometrics_enabled, Some(true));
    assert_eq!(cfg.redact_command_lines, Some(true));
    assert_eq!(cfg.event_telemetry_enabled, Some(true));
    assert_eq!(cfg.corporate_domains, Some(Vec::new()));
    assert_eq!(cfg.approved_usb_ids, Some(Vec::new()));
    assert_eq!(cfg.spool_db_path.as_deref(), Some("spool.db"));
    assert_eq!(
        cfg.policy_matrix_path.as_deref(),
        Some("policy_matrix.json")
    );
    assert_eq!(cfg.spool_max_size_mb, Some(512));
    assert_eq!(cfg.spool_high_watermark_percent, Some(75));
    assert_eq!(cfg.spool_critical_watermark_percent, Some(90));
    assert_eq!(cfg.recovery_packing_enabled, Some(true));
    assert_eq!(cfg.recovery_pack_max_windows, Some(6));
    assert_eq!(cfg.critical_lane_min_interval_ms, Some(5000));
    assert!(cfg.agent_token.is_none());
    assert!(cfg.enrollment_token.is_none());
    assert!(cfg.ed25519_public_key_hex.is_none());
}

#[cfg(debug_assertions)]
#[test]
fn agent_config_loads_package_json_in_debug_test_mode() {
    let env_guard = EnvGuard::clear_all();
    let temp_cfg = TempConfigFile::from_template(&package_config_path(), "test_mode", "");
    env_guard.set_path("INSIEDR_CONFIG_PATH", temp_cfg.path());
    env_guard.set("INSIEDR_TEST_MODE", "1");

    let cfg = AgentConfig::load().expect("AgentConfig::load() should succeed in debug test mode");

    assert_eq!(cfg.loaded_config_path.as_deref(), Some(temp_cfg.path()));
    assert_eq!(cfg.server_url, "http://172.16.22.198:80");
    assert_eq!(cfg.agent_id, format!("AGENT-{}", cfg.hostname));
    assert_eq!(cfg.spool_db_path, r"C:\ProgramData\InsiEDR\spool.db");
    assert_eq!(
        cfg.policy_matrix_path,
        r"C:\ProgramData\InsiEDR\policy_matrix.json"
    );
    assert!(cfg.agent_token.is_none());
    assert!(cfg.enrollment_token.is_none());
    assert!(cfg.ed25519_public_key_hex.is_none());
    assert_common_collector_and_sastra_defaults(&cfg);
}

#[test]
fn agent_config_loads_package_json_with_generated_aes_key_without_test_mode() {
    let env_guard = EnvGuard::clear_all();
    let temp_cfg =
        TempConfigFile::from_template_with_generated_aes_key(&package_config_path(), "package");
    env_guard.set_path("INSIEDR_CONFIG_PATH", temp_cfg.path());

    let cfg = AgentConfig::load().expect(
        "AgentConfig::load() should succeed in production key mode without INSIEDR_TEST_MODE",
    );

    assert_eq!(cfg.loaded_config_path.as_deref(), Some(temp_cfg.path()));
    assert_eq!(cfg.server_url, "http://172.16.22.198:80");
    assert_eq!(cfg.agent_id, format!("AGENT-{}", cfg.hostname));
    assert_eq!(cfg.spool_db_path, r"C:\ProgramData\InsiEDR\spool.db");
    assert_eq!(
        cfg.policy_matrix_path,
        r"C:\ProgramData\InsiEDR\policy_matrix.json"
    );
    assert!(cfg.agent_token.is_none());
    assert!(cfg.enrollment_token.is_none());
    assert!(cfg.ed25519_public_key_hex.is_none());
    assert_common_collector_and_sastra_defaults(&cfg);
}

#[test]
fn agent_config_loads_example_json_with_generated_aes_key_without_test_mode() {
    let env_guard = EnvGuard::clear_all();
    let temp_cfg =
        TempConfigFile::from_template_with_generated_aes_key(&example_config_path(), "example");
    env_guard.set_path("INSIEDR_CONFIG_PATH", temp_cfg.path());

    let cfg = AgentConfig::load().expect(
        "AgentConfig::load() should load example config when valid aes_key_base64 is populated",
    );

    assert_eq!(cfg.loaded_config_path.as_deref(), Some(temp_cfg.path()));
    assert_eq!(cfg.server_url, "http://127.0.0.1:5000");
    assert_eq!(cfg.agent_id, "SASTRA-WINDOWS-AGENT-01");
    assert_eq!(cfg.spool_db_path, "spool.db");
    assert_eq!(cfg.policy_matrix_path, "policy_matrix.json");
    assert!(cfg.agent_token.is_none());
    assert!(cfg.enrollment_token.is_none());
    assert!(cfg.ed25519_public_key_hex.is_none());
    assert_common_collector_and_sastra_defaults(&cfg);
}

#[test]
fn agent_config_rejects_empty_package_aes_key_when_test_mode_is_unset() {
    let env_guard = EnvGuard::clear_all();
    let temp_cfg = TempConfigFile::from_template(&package_config_path(), "no_key", "");
    env_guard.set_path("INSIEDR_CONFIG_PATH", temp_cfg.path());

    let err = AgentConfig::load()
        .expect_err("Empty aes_key_base64 must be rejected when INSIEDR_TEST_MODE is unset");
    assert!(
        err.contains("aes_key_base64"),
        "Expected missing aes_key_base64 error, got: {err}"
    );
}
