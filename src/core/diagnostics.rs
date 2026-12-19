use crate::collectors::process_watcher::redact_command_line;
use crate::collectors::CollectorId;
use crate::core::config::AgentConfig;
use crate::etw::EtwCollectorHub;
use crate::spool::sqlite_spool::SqliteSpooler;
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize)]
pub struct RedactedConfigSummary {
    pub agent_id: String,
    pub hostname: String,
    pub server_url: String,
    pub crypto_scheme: String,
    pub key_id: String,
    pub aes_key_configured: bool,
    pub agent_token_configured: bool,
    pub enrollment_token_configured: bool,
    pub egress_profile: String,
    pub recovery_packing_enabled: bool,
    pub keystroke_biometrics_enabled: bool,
    pub redact_command_lines: bool,
    pub autonomous_containment_enabled: bool,
    pub spool_max_size_mb: usize,
    pub collection_interval_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedDiagnosticsBundle {
    pub generated_at: String,
    pub schema_version: u16,
    pub config_redacted: RedactedConfigSummary,
    pub etw_health: crate::etw::hub::EtwHealthSnapshot,
    pub spool_stats: Value,
    pub collector_manifest: Vec<crate::collectors::SourceDeclaration>,
}

/// Scrubs any secret tokens, bearer strings, base64 keys, or credential arguments from diagnostic text.
pub fn redact_diagnostic_text(raw: &str) -> String {
    let mut lines = Vec::new();
    for line in raw.lines().take(500) {
        let mut scrubbed = redact_command_line(line);
        for key_marker in [
            "aes_key_base64",
            "agent_token",
            "enrollment_token",
            "hpke_server_pub",
            "Authorization:",
        ] {
            if let Some(idx) = scrubbed
                .to_ascii_lowercase()
                .find(&key_marker.to_ascii_lowercase())
            {
                let prefix = &scrubbed[..idx + key_marker.len()];
                scrubbed = format!("{prefix}: [REDACTED]");
            }
        }
        lines.push(scrubbed);
    }
    lines.join("\n")
}

/// Generates a redacted endpoint diagnostics bundle free of raw cryptographic keys, bearer tokens,
/// enrollment secrets, or raw clipboard/command secrets.
pub fn collect_redacted_diagnostics(cfg: &AgentConfig) -> RedactedDiagnosticsBundle {
    collect_redacted_diagnostics_with_spool(cfg, None)
}

pub fn collect_redacted_diagnostics_with_spool(
    cfg: &AgentConfig,
    spooler: Option<&SqliteSpooler>,
) -> RedactedDiagnosticsBundle {
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let config_redacted = RedactedConfigSummary {
        agent_id: cfg.agent_id.clone(),
        hostname: cfg.hostname.clone(),
        server_url: cfg.server_url.clone(),
        crypto_scheme: cfg.crypto_scheme.clone(),
        key_id: cfg.key_id.clone(),
        aes_key_configured: !cfg.aes_key_bytes.is_empty(),
        agent_token_configured: cfg.agent_token.as_ref().is_some_and(|t| !t.is_empty()),
        enrollment_token_configured: cfg.enrollment_token.as_ref().is_some_and(|t| !t.is_empty()),
        egress_profile: cfg.egress_profile.as_str().to_string(),
        recovery_packing_enabled: cfg.recovery_packing_enabled,
        keystroke_biometrics_enabled: cfg.keystroke_biometrics_enabled,
        redact_command_lines: cfg.redact_command_lines,
        autonomous_containment_enabled: cfg.autonomous_containment_enabled,
        spool_max_size_mb: cfg.spool_max_size_mb,
        collection_interval_secs: cfg.collection_interval_secs,
    };

    let spool_stats = if let Some(s) = spooler {
        serde_json::to_value(s.health_metrics()).unwrap_or_else(|_| json!({"status": "error"}))
    } else if let Ok(metrics) = SqliteSpooler::read_health_metrics_readonly(
        &cfg.spool_db_path,
        cfg.spool_max_size_mb.saturating_mul(1024 * 1024),
    ) {
        serde_json::to_value(metrics).unwrap_or_else(|_| json!({"status": "error"}))
    } else {
        json!({"status": "unavailable"})
    };

    let collector_manifest = CollectorId::ALL.iter().map(|id| id.declaration()).collect();

    RedactedDiagnosticsBundle {
        generated_at: now,
        schema_version: 1,
        config_redacted,
        etw_health: EtwCollectorHub::global().peek_health_snapshot(),
        spool_stats,
        collector_manifest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_diagnostics_never_exposes_secrets_or_tokens() {
        let mut cfg = AgentConfig::test_default();
        cfg.agent_token = Some("super-secret-agent-bearer-token-99999".into());
        cfg.enrollment_token = Some("secret-enroll-xyz-777".into());
        cfg.aes_key_bytes = vec![0x99; 32];

        let bundle = collect_redacted_diagnostics(&cfg);
        let serialized = serde_json::to_string(&bundle).unwrap();
        assert!(!serialized.contains("super-secret-agent-bearer-token-99999"));
        assert!(!serialized.contains("secret-enroll-xyz-777"));
        assert!(bundle.config_redacted.aes_key_configured);
        assert!(bundle.config_redacted.agent_token_configured);
        assert!(!bundle.collector_manifest.is_empty());

        let log_sample = "connecting with agent_token=abcSecret123 --password MyPass!";
        let scrubbed = redact_diagnostic_text(log_sample);
        assert!(!scrubbed.contains("abcSecret123"));
        assert!(!scrubbed.contains("MyPass!"));
        assert!(scrubbed.contains("[REDACTED]"));
    }
}
