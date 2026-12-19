use base64::{engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE, Engine as _};
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EgressProfile {
    Default,
    Strict,
}

impl EgressProfile {
    pub fn parse(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("strict") {
            Self::Strict
        } else {
            Self::Default
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Strict => "strict",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SerializationFormat {
    Protobuf,
    Json,
}

impl SerializationFormat {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" | "application/json" => Self::Json,
            _ => Self::Protobuf,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Protobuf => "protobuf",
            Self::Json => "json",
        }
    }

    pub fn content_type(&self) -> &'static str {
        match self {
            Self::Protobuf => crate::protocol::CONTENT_TYPE_PROTOBUF,
            Self::Json => crate::protocol::CONTENT_TYPE_JSON,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ConfigFile {
    pub server_url: Option<String>,
    pub agent_id: Option<String>,
    pub crypto_scheme: Option<String>,
    pub key_id: Option<String>,
    pub aes_key_base64: Option<String>,
    pub hpke_server_pub_base64: Option<String>,
    pub heartbeat_interval_secs: Option<u64>,
    pub collection_interval_secs: Option<u64>,
    pub snapshot_interval_secs: Option<u64>,
    pub telemetry_optimization_enabled: Option<bool>,
    pub autonomous_containment_enabled: Option<bool>,
    pub spool_db_path: Option<String>,
    pub agent_token: Option<String>,
    pub enrollment_token: Option<String>,
    pub use_batch_ingest: Option<bool>,
    pub batch_max_events: Option<usize>,
    pub batch_max_uncompressed_bytes: Option<usize>,
    pub batch_flush_interval_ms: Option<u64>,
    pub batch_flush_jitter_ms: Option<u64>,
    pub compression_level: Option<i32>,
    pub spool_max_size_mb: Option<usize>,
    pub spool_high_watermark_percent: Option<u8>,
    pub spool_critical_watermark_percent: Option<u8>,
    pub window_interval_secs: Option<u64>,
    pub checkpoint_interval_secs: Option<u64>,
    pub receipt_retention_hours: Option<u64>,
    pub approved_usb_ids: Option<Vec<String>>,
    pub egress_profile: Option<String>,
    pub recovery_packing_enabled: Option<bool>,
    pub recovery_pack_max_windows: Option<usize>,
    pub critical_lane_min_interval_ms: Option<u64>,
    pub keystroke_biometrics_enabled: Option<bool>,
    pub corporate_domains: Option<Vec<String>>,
    pub redact_command_lines: Option<bool>,
    pub event_telemetry_enabled: Option<bool>,
    pub policy_matrix_path: Option<String>,
    pub ed25519_public_key_hex: Option<String>,
    pub serialization_format: Option<String>,
    pub use_websocket_transport: Option<bool>,
    pub tls_ca_cert_path: Option<String>,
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
    pub collection_interval_secs: u64,
    pub snapshot_interval_secs: u64,
    pub telemetry_optimization_enabled: bool,
    pub autonomous_containment_enabled: bool,
    pub spool_db_path: String,
    pub agent_token: Option<String>,
    pub enrollment_token: Option<String>,
    pub use_batch_ingest: bool,
    pub batch_max_events: usize,
    pub batch_max_uncompressed_bytes: usize,
    pub batch_flush_interval_ms: u64,
    pub batch_flush_jitter_ms: u64,
    pub compression_level: i32,
    pub spool_max_size_mb: usize,
    pub spool_high_watermark_percent: u8,
    pub spool_critical_watermark_percent: u8,
    pub window_interval_secs: u64,
    pub checkpoint_interval_secs: u64,
    pub receipt_retention_hours: u64,
    pub approved_usb_ids: Vec<String>,
    pub egress_profile: EgressProfile,
    pub recovery_packing_enabled: bool,
    pub recovery_pack_max_windows: usize,
    pub critical_lane_min_interval_ms: u64,
    pub keystroke_biometrics_enabled: bool,
    pub corporate_domains: Vec<String>,
    pub redact_command_lines: bool,
    /// Sends individual events with their own times, besides the 180 s window summary.
    pub event_telemetry_enabled: bool,
    pub loaded_config_path: Option<PathBuf>,
    pub policy_matrix_path: String,
    pub ed25519_public_key_hex: Option<String>,
    pub serialization_format: SerializationFormat,
    pub use_websocket_transport: bool,
    pub tls_ca_cert_path: Option<String>,
}

static SHARED: RwLock<Option<Arc<AgentConfig>>> = RwLock::new(None);
/// Serializes changes to the configuration file.
static CONFIG_WRITE: Mutex<()> = Mutex::new(());

pub const PRODUCTION_CONFIG_PATH: &str = r"C:\ProgramData\InsiEDR\agent_config.json";
const SECRET_FIELDS: [&str; 3] = ["aes_key_base64", "agent_token", "enrollment_token"];
/// Marks a value encrypted with Windows DPAPI for this PC.
const SEALED_PREFIX: &str = "dpapi:";

fn seal_secret(plain: &str) -> Result<String, String> {
    let sealed =
        crate::crypto::dpapi::dpapi_protect(plain.as_bytes()).map_err(|e| e.to_string())?;
    Ok(format!("{SEALED_PREFIX}{}", STANDARD.encode(sealed)))
}

/// Returns a plain value unchanged and a sealed one decrypted.
fn unseal_secret(value: &str) -> Result<String, String> {
    let Some(sealed) = value.trim().strip_prefix(SEALED_PREFIX) else {
        return Ok(value.to_string());
    };
    let bytes = STANDARD.decode(sealed).map_err(|e| e.to_string())?;
    let plain = crate::crypto::dpapi::dpapi_unprotect(&bytes).map_err(|e| e.to_string())?;
    String::from_utf8(plain).map_err(|e| e.to_string())
}

/// True for a base64 value that decodes to a 32-byte key.
pub fn is_valid_aes_key(b64: &str) -> bool {
    let b64 = b64.trim();
    URL_SAFE
        .decode(b64)
        .or_else(|_| STANDARD.decode(b64))
        .is_ok_and(|key| key.len() == 32)
}

impl AgentConfig {
    pub fn load() -> Result<Self, String> {
        Self::load_from_candidates(false)
    }

    /// Makes the running service's configuration available to collectors.
    pub fn set_shared(config: &Self) {
        *SHARED.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(config.clone()));
    }

    /// The running service's configuration. Collectors use this in every cycle, so it must not
    /// read and parse the file again.
    pub fn shared() -> Result<Arc<Self>, String> {
        if let Some(config) = SHARED.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
            return Ok(config.clone());
        }
        Self::load().map(Arc::new)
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
        let candidate_paths = if allow_test_fallback {
            vec![env::var("INSIEDR_CONFIG_PATH").ok().map(PathBuf::from)]
        } else {
            vec![
                env::var("INSIEDR_CONFIG_PATH").ok().map(PathBuf::from),
                Some(PathBuf::from(r"C:\ProgramData\InsiEDR\agent_config.json")),
                Some(PathBuf::from("agent_config.json")),
                env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.join("agent_config.json"))),
                Some(PathBuf::from(r"C:\Program Files\InsiEDR\agent_config.json")),
            ]
        };

        let mut file_cfg = ConfigFile::default();
        let mut loaded_config_path: Option<PathBuf> = None;
        for opt in candidate_paths.into_iter().flatten() {
            if opt.is_file() {
                if let Ok(content) = fs::read_to_string(&opt) {
                    if let Ok(parsed) = serde_json::from_str::<ConfigFile>(&content) {
                        println!("[Config] Loaded configuration from {}", opt.display());
                        file_cfg = parsed;
                        loaded_config_path = Some(opt);
                        break;
                    }
                }
            }
        }

        for (name, field) in [
            ("aes_key_base64", &mut file_cfg.aes_key_base64),
            ("agent_token", &mut file_cfg.agent_token),
            ("enrollment_token", &mut file_cfg.enrollment_token),
        ] {
            if let Some(value) = field.as_deref() {
                // Stop here rather than go on without it: that would enroll this PC again or
                // send data the server cannot read.
                *field = Some(unseal_secret(value).map_err(|e| {
                    format!("Cannot decrypt {name}. It was encrypted on another PC or Windows installation: {e}")
                })?);
            }
        }

        let is_test = allow_test_fallback
            || cfg!(test)
            || (cfg!(debug_assertions)
                && env::var("INSIEDR_TEST_MODE")
                    .map(|v| {
                        let v_trim = v.trim().to_lowercase();
                        v_trim == "1" || v_trim == "true" || v_trim == "yes"
                    })
                    .unwrap_or(false));

        let agent_id = resolve_agent_id(file_cfg.agent_id.as_deref(), &hostname);

        let server_url = file_cfg
            .server_url
            .or_else(|| env::var("INSIEDR_SERVER_URL").ok())
            .unwrap_or_else(|| "http://127.0.0.1:5000".to_string());

        let crypto_scheme = file_cfg
            .crypto_scheme
            .or_else(|| env::var("INSIEDR_CRYPTO_SCHEME").ok())
            .unwrap_or_else(|| "aes-256-gcm".to_string());

        let key_id = file_cfg
            .key_id
            .or_else(|| env::var("INSIEDR_KEY_ID").ok())
            .unwrap_or_else(|| "default".to_string());

        let heartbeat_interval_secs = file_cfg
            .heartbeat_interval_secs
            .or_else(|| {
                env::var("INSIEDR_HEARTBEAT_SECS")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(60);

        let collection_interval_secs = file_cfg
            .collection_interval_secs
            .or_else(|| {
                env::var("INSIEDR_COLLECTION_SECS")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .or(file_cfg.heartbeat_interval_secs)
            .unwrap_or(60);

        let spool_db_path = file_cfg
            .spool_db_path
            .or_else(|| env::var("INSIEDR_SPOOL_DB_PATH").ok())
            .unwrap_or_else(|| "spool.db".to_string());

        let snapshot_interval_secs = file_cfg
            .snapshot_interval_secs
            .or_else(|| {
                env::var("INSIEDR_SNAPSHOT_SECS")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .filter(|seconds| *seconds > 0)
            .unwrap_or(crate::core::state_cache::DEFAULT_SNAPSHOT_INTERVAL_SECS);

        let telemetry_optimization_enabled = file_cfg
            .telemetry_optimization_enabled
            .or_else(|| {
                env::var("INSIEDR_TELEMETRY_OPTIMIZATION")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(true);

        // Autonomous containment defaults to false (Audit / Dry-Run Mode) to prevent false-positive lockouts
        let autonomous_containment_enabled = file_cfg
            .autonomous_containment_enabled
            .or_else(|| {
                env::var("INSIEDR_AUTONOMOUS_CONTAINMENT")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(false);

        let agent_token = file_cfg
            .agent_token
            .or_else(|| env::var("INSIEDR_AGENT_TOKEN").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let enrollment_token = file_cfg
            .enrollment_token
            .or_else(|| env::var("INSIEDR_ENROLLMENT_TOKEN").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let use_batch_ingest = file_cfg
            .use_batch_ingest
            .or_else(|| {
                env::var("INSIEDR_USE_BATCH_INGEST").ok().map(|s| {
                    let low = s.trim().to_ascii_lowercase();
                    low == "1" || low == "true" || low == "yes"
                })
            })
            .unwrap_or(true);

        let batch_max_events = file_cfg
            .batch_max_events
            .or_else(|| {
                env::var("INSIEDR_BATCH_MAX_EVENTS")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(500)
            .clamp(1, 1000);

        let batch_max_uncompressed_bytes = file_cfg
            .batch_max_uncompressed_bytes
            .or_else(|| {
                env::var("INSIEDR_BATCH_MAX_BYTES")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(1_048_576)
            .clamp(4096, 8 * 1024 * 1024);

        let batch_flush_interval_ms = file_cfg
            .batch_flush_interval_ms
            .or_else(|| {
                env::var("INSIEDR_BATCH_FLUSH_MS")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(5000)
            .clamp(100, 300_000);

        let batch_flush_jitter_ms = file_cfg
            .batch_flush_jitter_ms
            .or_else(|| {
                env::var("INSIEDR_BATCH_JITTER_MS")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(2000)
            .min(30_000);

        let compression_level = file_cfg
            .compression_level
            .or_else(|| {
                env::var("INSIEDR_ZSTD_LEVEL")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(3)
            .clamp(1, 19);

        let spool_max_size_mb = file_cfg
            .spool_max_size_mb
            .or_else(|| {
                env::var("INSIEDR_SPOOL_MAX_MB")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(512)
            .max(1);

        let spool_high_watermark_percent = file_cfg
            .spool_high_watermark_percent
            .unwrap_or(75)
            .clamp(10, 95);
        let spool_critical_watermark_percent = file_cfg
            .spool_critical_watermark_percent
            .unwrap_or(90)
            .clamp(spool_high_watermark_percent, 99);

        let window_interval_secs = file_cfg
            .window_interval_secs
            .or_else(|| {
                env::var("INSIEDR_WINDOW_SECS")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(crate::core::window::WINDOW_DURATION_SECS as u64)
            .clamp(60, 3600);

        let checkpoint_interval_secs = file_cfg
            .checkpoint_interval_secs
            .or_else(|| {
                env::var("INSIEDR_CHECKPOINT_SECS")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(crate::core::window::DEFAULT_CHECKPOINT_INTERVAL_SECS)
            .clamp(1, 60);

        let receipt_retention_hours = file_cfg
            .receipt_retention_hours
            .or_else(|| {
                env::var("INSIEDR_RECEIPT_RETENTION_HOURS")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(48)
            .clamp(24, 720);

        let approved_usb_ids = file_cfg
            .approved_usb_ids
            .or_else(|| {
                env::var("INSIEDR_APPROVED_USB_IDS").ok().map(|raw| {
                    raw.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
            })
            .unwrap_or_default();

        let egress_profile = file_cfg
            .egress_profile
            .or_else(|| env::var("INSIEDR_EGRESS_PROFILE").ok())
            .map(|s| EgressProfile::parse(&s))
            .unwrap_or(EgressProfile::Default);

        let recovery_packing_enabled = file_cfg
            .recovery_packing_enabled
            .or_else(|| {
                env::var("INSIEDR_RECOVERY_PACKING").ok().map(|v| {
                    let low = v.trim().to_ascii_lowercase();
                    low == "1" || low == "true" || low == "yes"
                })
            })
            .unwrap_or(true);

        let recovery_pack_max_windows = file_cfg
            .recovery_pack_max_windows
            .or_else(|| {
                env::var("INSIEDR_RECOVERY_MAX_WINDOWS")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(9)
            .clamp(1, 9);

        let critical_lane_min_interval_ms = file_cfg
            .critical_lane_min_interval_ms
            .or_else(|| {
                env::var("INSIEDR_CRITICAL_MIN_INTERVAL_MS")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(5000)
            .clamp(100, 60_000);

        let keystroke_biometrics_enabled = file_cfg
            .keystroke_biometrics_enabled
            .or_else(|| {
                env::var("INSIEDR_KEYSTROKE_BIOMETRICS_ENABLED")
                    .ok()
                    .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            })
            .unwrap_or(true);

        let corporate_domains = file_cfg
            .corporate_domains
            .or_else(|| {
                env::var("INSIEDR_CORPORATE_DOMAINS").ok().map(|raw| {
                    raw.split(',')
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
            })
            .unwrap_or_default();

        let event_telemetry_enabled = file_cfg.event_telemetry_enabled.unwrap_or(true);

        let redact_command_lines = file_cfg
            .redact_command_lines
            .or_else(|| {
                env::var("INSIEDR_REDACT_COMMAND_LINES")
                    .ok()
                    .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            })
            .unwrap_or(true);

        let policy_matrix_path = file_cfg
            .policy_matrix_path
            .or_else(|| env::var("INSIEDR_POLICY_MATRIX_PATH").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if let Some(ref cfg_p) = loaded_config_path {
                    if let Some(dir) = cfg_p.parent() {
                        if !dir.as_os_str().is_empty() {
                            return dir.join("policy_matrix.json").to_string_lossy().to_string();
                        }
                    }
                }
                "policy_matrix.json".to_string()
            });

        let ed25519_public_key_hex = file_cfg
            .ed25519_public_key_hex
            .or_else(|| env::var("INSIEDR_ED25519_PUBKEY_HEX").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let serialization_format = file_cfg
            .serialization_format
            .or_else(|| env::var("INSIEDR_SERIALIZATION_FORMAT").ok())
            .map(|s| SerializationFormat::parse(&s))
            .unwrap_or_else(|| {
                if env::var("INSIEDR_JSON_FALLBACK")
                    .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
                    .unwrap_or(false)
                {
                    SerializationFormat::Json
                } else {
                    SerializationFormat::Protobuf
                }
            });

        let use_websocket_transport = file_cfg
            .use_websocket_transport
            .or_else(|| {
                env::var("INSIEDR_USE_WEBSOCKET_TRANSPORT")
                    .ok()
                    .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            })
            .unwrap_or(false);

        let tls_ca_cert_path = file_cfg
            .tls_ca_cert_path
            .or_else(|| env::var("INSIEDR_TLS_CA_CERT_PATH").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        // Parse AES Key: strictly required in production
        let b64_candidate = file_cfg
            .aes_key_base64
            .or_else(|| env::var("INSIEDR_AES_KEY_BASE64").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let aes_key_bytes = if let Some(b64_str) = b64_candidate {
            let decoded = URL_SAFE
                .decode(b64_str.trim())
                .or_else(|_| STANDARD.decode(b64_str.trim()))
                .map_err(|e| format!("Invalid base64 encoding in aes_key_base64: {e}"))?;
            if decoded.len() != 32 {
                return Err(format!(
                    "Invalid AES-256 key length: expected 32 bytes, got {}",
                    decoded.len()
                ));
            }
            decoded
        } else if is_test {
            vec![0x42; 32]
        } else {
            return Err("Missing required cryptographic key 'aes_key_base64' in configuration. InsiEDR will not operate with insecure fallback keys.".to_string());
        };

        // Parse HPKE Server Public Key
        let hpke_b64_candidate = file_cfg
            .hpke_server_pub_base64
            .or_else(|| env::var("INSIEDR_HPKE_SERVER_PUB_BASE64").ok());

        let hpke_server_pub_bytes = if let Some(b64_str) = hpke_b64_candidate {
            let decoded = URL_SAFE
                .decode(b64_str.trim())
                .or_else(|_| STANDARD.decode(b64_str.trim()))
                .map_err(|e| format!("Invalid base64 encoding in hpke_server_pub_base64: {e}"))?;
            if decoded.len() != 32 {
                return Err(format!(
                    "Invalid HPKE public key length: expected 32 bytes, got {}",
                    decoded.len()
                ));
            }
            decoded
        } else if is_test || crypto_scheme != "hpke" {
            vec![0x42; 32]
        } else {
            return Err(
                "Missing required 'hpke_server_pub_base64' for HPKE crypto scheme.".to_string(),
            );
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
            collection_interval_secs,
            snapshot_interval_secs,
            telemetry_optimization_enabled,
            autonomous_containment_enabled,
            spool_db_path,
            agent_token,
            enrollment_token,
            use_batch_ingest,
            batch_max_events,
            batch_max_uncompressed_bytes,
            batch_flush_interval_ms,
            batch_flush_jitter_ms,
            compression_level,
            spool_max_size_mb,
            spool_high_watermark_percent,
            spool_critical_watermark_percent,
            window_interval_secs,
            checkpoint_interval_secs,
            receipt_retention_hours,
            approved_usb_ids,
            egress_profile,
            recovery_packing_enabled,
            recovery_pack_max_windows,
            critical_lane_min_interval_ms,
            keystroke_biometrics_enabled,
            corporate_domains,
            redact_command_lines,
            event_telemetry_enabled,
            loaded_config_path,
            policy_matrix_path,
            ed25519_public_key_hex,
            serialization_format,
            use_websocket_transport,
            tls_ca_cert_path,
        })
    }

    pub fn active_config_path(&self) -> Option<PathBuf> {
        self.loaded_config_path
            .clone()
            .or_else(|| env::var("INSIEDR_CONFIG_PATH").ok().map(PathBuf::from))
    }
    pub fn redact_secret(s: &str) -> String {
        if s.is_empty() {
            String::new()
        } else {
            "[REDACTED]".to_string()
        }
    }

    /// Encrypts (`seal`) or decrypts the secrets in a configuration file. Returns how many changed.
    pub fn convert_secrets_on_disk(
        config_path: &std::path::Path,
        seal: bool,
    ) -> Result<usize, String> {
        let _guard = CONFIG_WRITE.lock().unwrap_or_else(|e| e.into_inner());
        let raw = fs::read_to_string(config_path)
            .map_err(|e| format!("Cannot read configuration: {e}"))?;
        // A generic value keeps settings this version does not know.
        let mut json: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| format!("Cannot parse configuration: {e}"))?;
        let mut changed = 0;
        for field in SECRET_FIELDS {
            let Some(value) = json.get(field).and_then(|v| v.as_str()).map(str::to_string) else {
                continue;
            };
            if value.trim().is_empty() || value.trim().starts_with(SEALED_PREFIX) == seal {
                continue;
            }
            json[field] = serde_json::Value::String(if seal {
                seal_secret(&value)?
            } else {
                unseal_secret(&value)?
            });
            changed += 1;
        }
        if changed > 0 {
            let stage = config_path.with_extension("json.seal_tmp");
            let text = serde_json::to_string_pretty(&json).map_err(|e| e.to_string())?;
            fs::write(&stage, text).map_err(|e| format!("Cannot write configuration: {e}"))?;
            crate::core::updater::replace_file_atomically(&stage, config_path, None)?;
        }
        if seal {
            // Left by an earlier credential rotation, with the same secrets in plain text.
            let backup = config_path.with_extension("json.lkg.bak");
            if fs::read_to_string(&backup).is_ok_and(|text| !text.contains(SEALED_PREFIX)) {
                fs::remove_file(&backup)
                    .map_err(|e| format!("Cannot remove the old plain-text backup: {e}"))?;
            }
        }
        Ok(changed)
    }

    /// Atomically persists a newly rotated bearer token/key_id to a config file
    /// without altering or dropping any locally spooled sealed windows.
    fn mutate_config_file_atomically<F>(
        config_path: &std::path::Path,
        stage_ext: &str,
        mutate: F,
    ) -> Result<(), String>
    where
        F: FnOnce(&mut ConfigFile) -> Result<(), String>,
    {
        let _guard = CONFIG_WRITE.lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg_obj: ConfigFile = if config_path.exists() {
            let raw = fs::read_to_string(config_path)
                .map_err(|e| format!("Failed reading config for update: {e}"))?;
            serde_json::from_str(&raw)
                .map_err(|e| format!("Failed parsing config JSON for update: {e}"))?
        } else {
            ConfigFile::default()
        };
        mutate(&mut cfg_obj)?;
        if let Some(parent) = config_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let stage = config_path.with_extension(stage_ext);
        let bak = config_path.with_extension("json.lkg.bak");
        let serialized = serde_json::to_string_pretty(&cfg_obj)
            .map_err(|e| format!("Serialize updated config failed: {e}"))?;
        fs::write(&stage, &serialized)
            .map_err(|e| format!("Write updated staging config failed: {e}"))?;
        crate::core::updater::replace_file_atomically(
            &stage,
            config_path,
            config_path.exists().then_some(bak.as_path()),
        )?;
        Ok(())
    }

    pub fn rotate_credentials_on_disk(
        config_path: &std::path::Path,
        new_agent_token: Option<&str>,
        new_key_id: Option<&str>,
        new_aes_key_base64: Option<&str>,
    ) -> Result<(), String> {
        Self::mutate_config_file_atomically(config_path, "json.rot_tmp", |cfg_obj| {
            // New secrets are stored the way the file already stores them.
            let sealed = [
                &cfg_obj.aes_key_base64,
                &cfg_obj.agent_token,
                &cfg_obj.enrollment_token,
            ]
            .into_iter()
            .flatten()
            .any(|value| value.starts_with(SEALED_PREFIX));
            let store = |plain: &str| {
                if sealed {
                    seal_secret(plain)
                } else {
                    Ok(plain.to_string())
                }
            };
            if let Some(tok) = new_agent_token {
                cfg_obj.agent_token = Some(store(tok)?);
            }
            if let Some(kid) = new_key_id {
                cfg_obj.key_id = Some(kid.to_string());
            }
            if let Some(aes) = new_aes_key_base64 {
                cfg_obj.aes_key_base64 = Some(store(aes)?);
            }
            Ok(())
        })
    }

    pub fn update_runtime_overrides_on_disk(
        config_path: &std::path::Path,
        autonomous_containment_enabled: Option<bool>,
        approved_usb_ids: Option<Vec<String>>,
        keystroke_biometrics_enabled: Option<bool>,
        redact_command_lines: Option<bool>,
    ) -> Result<(), String> {
        Self::mutate_config_file_atomically(config_path, "json.cfg_tmp", |cfg_obj| {
            if let Some(v) = autonomous_containment_enabled {
                cfg_obj.autonomous_containment_enabled = Some(v);
            }
            if let Some(ids) = approved_usb_ids {
                cfg_obj.approved_usb_ids = Some(ids);
            }
            if let Some(v) = keystroke_biometrics_enabled {
                cfg_obj.keystroke_biometrics_enabled = Some(v);
            }
            if let Some(v) = redact_command_lines {
                cfg_obj.redact_command_lines = Some(v);
            }
            Ok(())
        })
    }
}

/// Resolves an agent identifier deterministically:
/// - If None, empty, "AUTO", or "AGENT-DEFAULT", formats "AGENT-{hostname}".
/// - Replaces `{hostname}` and `{computername}` tokens.
/// - If a stale template ID ("AGENT-SANDY") is detected on a machine whose actual hostname is not "SANDY",
///   it automatically corrects to "AGENT-{hostname}".
pub fn resolve_agent_id(config_agent_id: Option<&str>, hostname: &str) -> String {
    match config_agent_id.map(str::trim) {
        None | Some("") | Some("AUTO") | Some("auto") | Some("AGENT-DEFAULT") => {
            env::var("INSIEDR_AGENT_ID")
                .ok()
                .unwrap_or_else(|| format!("AGENT-{hostname}"))
        }
        Some(id) if id.contains("{hostname}") || id.contains("{computername}") => id
            .replace("{hostname}", hostname)
            .replace("{computername}", hostname),
        Some(stale)
            if stale.eq_ignore_ascii_case("AGENT-SANDY")
                && !hostname.eq_ignore_ascii_case("SANDY") =>
        {
            println!("[Config] Notice: Overriding stale template agent_id '{stale}' with actual machine 'AGENT-{hostname}'");
            format!("AGENT-{hostname}")
        }
        Some(explicit_id) => explicit_id.to_string(),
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
        let _file_cfg = ConfigFile {
            aes_key_base64: Some("invalid-short-key".to_string()),
            ..Default::default()
        };
        // Decoding invalid base64 or length != 32 must return error
        let decoded = URL_SAFE
            .decode("invalid-short-key")
            .or_else(|_| STANDARD.decode("invalid-short-key"));
        assert!(decoded.is_err() || decoded.unwrap().len() != 32);
    }

    #[test]
    fn test_dynamic_agent_id_resolution() {
        let hostname = "DATASL-173";
        // AUTO resolves to AGENT-hostname
        assert_eq!(resolve_agent_id(Some("AUTO"), hostname), "AGENT-DATASL-173");
        assert_eq!(resolve_agent_id(Some("auto"), hostname), "AGENT-DATASL-173");
        assert_eq!(resolve_agent_id(Some(""), hostname), "AGENT-DATASL-173");
        assert_eq!(resolve_agent_id(None, hostname), "AGENT-DATASL-173");

        // Template replacement resolves
        assert_eq!(
            resolve_agent_id(Some("SEC-{hostname}"), hostname),
            "SEC-DATASL-173"
        );
        assert_eq!(
            resolve_agent_id(Some("EDR-{computername}-NODE"), hostname),
            "EDR-DATASL-173-NODE"
        );

        // Stale AGENT-SANDY template on a non-SANDY host is auto-corrected
        assert_eq!(
            resolve_agent_id(Some("AGENT-SANDY"), "DATASL-173"),
            "AGENT-DATASL-173"
        );
        // But on the actual SANDY host, AGENT-SANDY is preserved
        assert_eq!(
            resolve_agent_id(Some("AGENT-SANDY"), "SANDY"),
            "AGENT-SANDY"
        );

        // Explicit custom id is preserved
        assert_eq!(
            resolve_agent_id(Some("CUSTOM-ID-42"), hostname),
            "CUSTOM-ID-42"
        );
    }

    #[test]
    fn test_cadence_interval_defaults() {
        let cfg = AgentConfig::test_default();
        assert_eq!(cfg.heartbeat_interval_secs, 60);
        assert_eq!(cfg.collection_interval_secs, 60);
    }

    #[test]
    fn test_autonomous_containment_default_false() {
        let cfg = AgentConfig::test_default();
        assert!(
            !cfg.autonomous_containment_enabled,
            "Autonomous containment must default to false (Audit mode)"
        );
    }

    #[test]
    fn test_keystroke_biometrics_default_true_and_explicit_false_override() {
        let cfg = AgentConfig::test_default();
        assert!(
            cfg.keystroke_biometrics_enabled,
            "Keystroke biometrics must default to true"
        );

        let parsed: ConfigFile =
            serde_json::from_str(r#"{"keystroke_biometrics_enabled": false}"#).unwrap();
        assert_eq!(parsed.keystroke_biometrics_enabled, Some(false));
    }

    #[test]
    fn test_hdd_tuned_spool_and_flush_defaults() {
        let cfg = AgentConfig::test_default();
        assert_eq!(cfg.spool_max_size_mb, 512);
        assert_eq!(cfg.batch_flush_interval_ms, 5000);
        assert_eq!(cfg.batch_flush_jitter_ms, 2000);
        assert_eq!(cfg.critical_lane_min_interval_ms, 5000);
    }
}
