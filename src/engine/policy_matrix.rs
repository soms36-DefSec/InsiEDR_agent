use serde::{Deserialize, Serialize};
use std::sync::{OnceLock, RwLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecisionKind {
    Audit,
    WarnJustify,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OfflineFallback {
    Audit,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyMatrixRule {
    pub id: String,
    pub sensitivity: String, // "*", "unclassified", "internal", "confidential", "restricted"
    pub channel: String, // "*", "usb", "smb_share", "cloud_sync_staging", "rdp_drive", "bluetooth_obex", "browser_upload", "print", "email"
    pub destination_trust: String, // "*", "untrusted_external", "personal", "smb_network_share", "approved"
    pub user_scope: String,        // "*" or specific username
    pub action: PolicyDecisionKind,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyMatrix {
    pub policy_version: String,
    #[serde(default = "default_true")]
    pub audit_only_mode: bool,
    #[serde(default = "default_warn_timeout")]
    pub warn_timeout_secs: u64,
    #[serde(default = "default_offline_fallback")]
    pub offline_warn_fallback: OfflineFallback,
    #[serde(default)]
    pub rules: Vec<PolicyMatrixRule>,
}

fn default_true() -> bool {
    true
}

fn default_warn_timeout() -> u64 {
    30
}

fn default_offline_fallback() -> OfflineFallback {
    OfflineFallback::Audit
}

impl Default for PolicyMatrix {
    fn default() -> Self {
        Self {
            policy_version: "v1-audit-default".to_string(),
            audit_only_mode: true,
            warn_timeout_secs: 30,
            offline_warn_fallback: OfflineFallback::Audit,
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PolicyEvalContext {
    pub sensitivity_provenance: String,
    pub channel: String,
    pub destination_trust: String,
    pub user_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarnResponse {
    Justified { reason: String },
    Canceled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvaluationResult {
    pub policy_version: String,
    pub decision: PolicyDecisionKind,
    pub effective_outcome: String, // "audit" | "allowed_with_justification" | "blocked"
    pub matched_rule_id: Option<String>,
    pub shadow_would_block: bool,
    pub pre_action_enforced: bool,
    pub reason: String,
}

/// True ONLY for channels with a genuine synchronous pre-action enforcement boundary.
/// Post-hoc passive sources (`usn_journal`, `history_db`, `network_flow_diff`, `browser_upload`, `print`)
/// never claim blocking until a dedicated pre-action intercept exists.
pub fn supports_pre_action_block(channel: &str) -> bool {
    matches!(
        channel.trim().to_ascii_lowercase().as_str(),
        "usb" | "smb_share" | "rdp_drive" | "explicit_local"
    )
}

fn norm_sensitivity(raw: &str) -> &str {
    let low = raw.trim();
    if low.eq_ignore_ascii_case("labeled_restricted") || low.eq_ignore_ascii_case("restricted") {
        "restricted"
    } else if low.eq_ignore_ascii_case("labeled_confidential")
        || low.eq_ignore_ascii_case("confidential")
    {
        "confidential"
    } else if low.eq_ignore_ascii_case("labeled_internal") || low.eq_ignore_ascii_case("internal") {
        "internal"
    } else if low.eq_ignore_ascii_case("unclassified") {
        "unclassified"
    } else {
        low
    }
}

fn rule_matches(rule: &PolicyMatrixRule, ctx: &PolicyEvalContext) -> bool {
    let sens_ok = rule.sensitivity == "*"
        || norm_sensitivity(&rule.sensitivity)
            .eq_ignore_ascii_case(norm_sensitivity(&ctx.sensitivity_provenance));
    let chan_ok = rule.channel == "*" || rule.channel.eq_ignore_ascii_case(&ctx.channel);
    let trust_ok = rule.destination_trust == "*"
        || rule
            .destination_trust
            .eq_ignore_ascii_case(&ctx.destination_trust);
    let user_ok = rule.user_scope == "*"
        || ctx
            .user_name
            .as_deref()
            .is_some_and(|u| u.eq_ignore_ascii_case(&rule.user_scope));
    sens_ok && chan_ok && trust_ok && user_ok
}

fn action_rank(a: PolicyDecisionKind) -> u8 {
    match a {
        PolicyDecisionKind::Audit => 1,
        PolicyDecisionKind::WarnJustify => 2,
        PolicyDecisionKind::Block => 3,
    }
}

impl PolicyMatrix {
    pub fn load_from_path(path: &std::path::Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed reading policy matrix '{}': {e}", path.display()))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("Failed parsing policy matrix '{}': {e}", path.display()))
    }

    pub fn load_or_default(path: &std::path::Path) -> Self {
        if path.is_file() {
            if let Ok(m) = Self::load_from_path(path) {
                return m;
            }
        }
        Self::default()
    }

    pub fn save_to_path(&self, path: &std::path::Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed creating policy matrix dir: {e}"))?;
            }
        }
        let stage = path.with_extension("json.tmp");
        let body = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(&stage, body)
            .map_err(|e| format!("Failed writing staged policy matrix: {e}"))?;
        if path.exists() {
            let _ = std::fs::copy(path, path.with_extension("json.bak"));
            let _ = std::fs::remove_file(path);
        }
        std::fs::rename(&stage, path)
            .map_err(|e| format!("Failed committing policy matrix '{}': {e}", path.display()))
    }

    /// Evaluates Sensitivity x Channel x Destination Trust x User Scope with audit-first defaults,
    /// strict pre-action capability validation, and deterministic offline/timeout fallbacks.
    pub fn evaluate(
        &self,
        ctx: &PolicyEvalContext,
        is_offline: bool,
        warn_response: Option<WarnResponse>,
    ) -> PolicyEvaluationResult {
        let matched = self
            .rules
            .iter()
            .filter(|r| rule_matches(r, ctx))
            .max_by_key(|r| action_rank(r.action));

        let Some(rule) = matched else {
            return PolicyEvaluationResult {
                policy_version: self.policy_version.clone(),
                decision: PolicyDecisionKind::Audit,
                effective_outcome: "audit".to_string(),
                matched_rule_id: None,
                shadow_would_block: false,
                pre_action_enforced: false,
                reason: "No blocking/warn rule matched; audit baseline".to_string(),
            };
        };

        let can_pre_block = supports_pre_action_block(&ctx.channel);
        let would_block = rule.action == PolicyDecisionKind::Block;

        // Audit-first shadow mode never blocks or disrupts workflow
        if self.audit_only_mode {
            return PolicyEvaluationResult {
                policy_version: self.policy_version.clone(),
                decision: PolicyDecisionKind::Audit,
                effective_outcome: "audit".to_string(),
                matched_rule_id: Some(rule.id.clone()),
                shadow_would_block: would_block,
                pre_action_enforced: false,
                reason: format!("Audit-only shadow match: {}", rule.reason),
            };
        }

        match rule.action {
            PolicyDecisionKind::Audit => PolicyEvaluationResult {
                policy_version: self.policy_version.clone(),
                decision: PolicyDecisionKind::Audit,
                effective_outcome: "audit".to_string(),
                matched_rule_id: Some(rule.id.clone()),
                shadow_would_block: false,
                pre_action_enforced: false,
                reason: rule.reason.clone(),
            },
            PolicyDecisionKind::Block => {
                if can_pre_block {
                    PolicyEvaluationResult {
                        policy_version: self.policy_version.clone(),
                        decision: PolicyDecisionKind::Block,
                        effective_outcome: "blocked".to_string(),
                        matched_rule_id: Some(rule.id.clone()),
                        shadow_would_block: true,
                        pre_action_enforced: true,
                        reason: rule.reason.clone(),
                    }
                } else {
                    PolicyEvaluationResult {
                        policy_version: self.policy_version.clone(),
                        decision: PolicyDecisionKind::Audit,
                        effective_outcome: "audit".to_string(),
                        matched_rule_id: Some(rule.id.clone()),
                        shadow_would_block: true,
                        pre_action_enforced: false,
                        reason: format!(
                            "Channel '{}' lacks pre-action boundary; downgraded to audit ({})",
                            ctx.channel, rule.reason
                        ),
                    }
                }
            }
            PolicyDecisionKind::WarnJustify => match warn_response {
                Some(WarnResponse::Justified { reason }) => PolicyEvaluationResult {
                    policy_version: self.policy_version.clone(),
                    decision: PolicyDecisionKind::WarnJustify,
                    effective_outcome: "allowed_with_justification".to_string(),
                    matched_rule_id: Some(rule.id.clone()),
                    shadow_would_block: false,
                    pre_action_enforced: can_pre_block,
                    reason: format!("User justified: {reason}"),
                },
                Some(WarnResponse::Canceled) => PolicyEvaluationResult {
                    policy_version: self.policy_version.clone(),
                    decision: PolicyDecisionKind::Block,
                    effective_outcome: "blocked".to_string(),
                    matched_rule_id: Some(rule.id.clone()),
                    shadow_would_block: true,
                    pre_action_enforced: can_pre_block,
                    reason: "Canceled at Warn/Justify boundary".to_string(),
                },
                None => {
                    // Prompt timed out or endpoint offline -> explicit deterministic fallback
                    if self.offline_warn_fallback == OfflineFallback::Block && can_pre_block {
                        PolicyEvaluationResult {
                            policy_version: self.policy_version.clone(),
                            decision: PolicyDecisionKind::Block,
                            effective_outcome: "blocked".to_string(),
                            matched_rule_id: Some(rule.id.clone()),
                            shadow_would_block: true,
                            pre_action_enforced: true,
                            reason: format!(
                                "Offline/timeout fallback blocked (offline={is_offline}): {}",
                                rule.reason
                            ),
                        }
                    } else {
                        PolicyEvaluationResult {
                            policy_version: self.policy_version.clone(),
                            decision: PolicyDecisionKind::Audit,
                            effective_outcome: "audit".to_string(),
                            matched_rule_id: Some(rule.id.clone()),
                            shadow_would_block: false,
                            pre_action_enforced: false,
                            reason: format!(
                                "Offline/timeout fallback audited (offline={is_offline}): {}",
                                rule.reason
                            ),
                        }
                    }
                }
            },
        }
    }
}

static ACTIVE_POLICY_MATRIX: OnceLock<RwLock<PolicyMatrix>> = OnceLock::new();

fn active_lock() -> &'static RwLock<PolicyMatrix> {
    ACTIVE_POLICY_MATRIX.get_or_init(|| RwLock::new(PolicyMatrix::default()))
}

pub fn get_active_policy_matrix() -> PolicyMatrix {
    active_lock()
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| PolicyMatrix::default())
}

pub fn set_active_policy_matrix(matrix: PolicyMatrix) {
    if let Ok(mut g) = active_lock().write() {
        *g = matrix;
    }
}

fn canonical_json_compact(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (idx, k) in keys.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let k_str = serde_json::to_string(*k).unwrap_or_else(|_| "\"\"".to_string());
                out.push_str(&k_str);
                out.push(':');
                out.push_str(&canonical_json_compact(&map[*k]));
            }
            out.push('}');
            out
        }
        serde_json::Value::Array(arr) => {
            let mut out = String::from("[");
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json_compact(item));
            }
            out.push(']');
            out
        }
        _ => serde_json::to_string(val).unwrap_or_else(|_| "null".to_string()),
    }
}

/// Verifies an HMAC-SHA256 signature computed over canonical sorted JSON of a `PolicyMatrix`
/// (matching server `/api/v1/agent/policy`) and returns the parsed matrix.
pub fn verify_signed_policy_matrix_hmac(
    matrix_val: &serde_json::Value,
    signature_hex: &str,
    secret_key: &[u8],
) -> Result<PolicyMatrix, String> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    if secret_key.is_empty() {
        return Err("Empty HMAC key for policy verification".to_string());
    }
    let clean = signature_hex.trim();
    if !clean.len().is_multiple_of(2) || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Invalid policy signature hex".to_string());
    }
    let sig_bytes: Vec<u8> = (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect::<Result<Vec<u8>, String>>()?;

    let canonical = canonical_json_compact(matrix_val);
    let mut mac =
        HmacSha256::new_from_slice(secret_key).map_err(|e| format!("Invalid HMAC key: {e}"))?;
    mac.update(canonical.as_bytes());
    mac.verify_slice(&sig_bytes)
        .map_err(|_| "PolicyMatrix HMAC verification failed".to_string())?;

    serde_json::from_value(matrix_val.clone())
        .map_err(|e| format!("Invalid PolicyMatrix payload: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purview_matrix_evaluates_audit_shadow_warn_justify_offline_and_block() {
        let mut matrix = PolicyMatrix {
            policy_version: "v2.1".into(),
            audit_only_mode: true,
            warn_timeout_secs: 30,
            offline_warn_fallback: OfflineFallback::Audit,
            rules: vec![
                PolicyMatrixRule {
                    id: "POL-USB-RESTRICTED".into(),
                    sensitivity: "restricted".into(),
                    channel: "usb".into(),
                    destination_trust: "untrusted_external".into(),
                    user_scope: "*".into(),
                    action: PolicyDecisionKind::Block,
                    reason: "Restricted data to unapproved USB blocked".into(),
                },
                PolicyMatrixRule {
                    id: "POL-CLOUD-CONF".into(),
                    sensitivity: "confidential".into(),
                    channel: "cloud_sync_staging".into(),
                    destination_trust: "*".into(),
                    user_scope: "CORP\\alice".into(),
                    action: PolicyDecisionKind::WarnJustify,
                    reason: "Confidential cloud sync requires business justification".into(),
                },
                PolicyMatrixRule {
                    id: "POL-POSTHOC-BAD".into(),
                    sensitivity: "restricted".into(),
                    channel: "usn_journal".into(),
                    destination_trust: "*".into(),
                    user_scope: "*".into(),
                    action: PolicyDecisionKind::Block,
                    reason: "Should never claim block on post-hoc channel".into(),
                },
            ],
        };

        let ctx_usb = PolicyEvalContext {
            sensitivity_provenance: "labeled_restricted".into(),
            channel: "usb".into(),
            destination_trust: "untrusted_external".into(),
            user_name: Some("CORP\\alice".into()),
        };
        // 1. Audit-first mode emits shadow_would_block=true without enforcing block
        let shadow = matrix.evaluate(&ctx_usb, false, None);
        assert_eq!(shadow.decision, PolicyDecisionKind::Audit);
        assert!(shadow.shadow_would_block);
        assert!(!shadow.pre_action_enforced);

        // 2. Enforce mode blocks supported pre-action USB transfer
        matrix.audit_only_mode = false;
        let enforced = matrix.evaluate(&ctx_usb, false, None);
        assert_eq!(enforced.decision, PolicyDecisionKind::Block);
        assert_eq!(enforced.effective_outcome, "blocked");
        assert!(enforced.pre_action_enforced);

        // 3. Post-hoc USN channel NEVER claims pre-action block
        let ctx_usn = PolicyEvalContext {
            sensitivity_provenance: "labeled_restricted".into(),
            channel: "usn_journal".into(),
            destination_trust: "unknown".into(),
            user_name: Some("CORP\\alice".into()),
        };
        let post_hoc = matrix.evaluate(&ctx_usn, false, None);
        assert_eq!(post_hoc.decision, PolicyDecisionKind::Audit);
        assert!(!post_hoc.pre_action_enforced);

        // 4. Warn/Justify offline timeout falls back deterministically to Audit unless policy mandates Block
        let ctx_cloud = PolicyEvalContext {
            sensitivity_provenance: "labeled_confidential".into(),
            channel: "cloud_sync_staging".into(),
            destination_trust: "cloud_sync_staged".into(),
            user_name: Some("CORP\\alice".into()),
        };
        let justified = matrix.evaluate(
            &ctx_cloud,
            false,
            Some(WarnResponse::Justified {
                reason: "Legal external review".into(),
            }),
        );
        assert_eq!(justified.effective_outcome, "allowed_with_justification");
        let timeout_res = matrix.evaluate(&ctx_cloud, true, None);
        assert_eq!(timeout_res.effective_outcome, "audit");
    }

    #[test]
    fn pre_action_block_excludes_unhooked_channels_and_hmac_verifies() {
        assert!(supports_pre_action_block("usb"));
        assert!(supports_pre_action_block("smb_share"));
        assert!(supports_pre_action_block("rdp_drive"));
        assert!(supports_pre_action_block("explicit_local"));
        assert!(!supports_pre_action_block("browser_upload"));
        assert!(!supports_pre_action_block("print"));
        assert!(!supports_pre_action_block("usn_journal"));

        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        type HmacSha256 = Hmac<Sha256>;
        let val = serde_json::json!({
            "policy_version": "v3-signed",
            "audit_only_mode": true,
            "warn_timeout_secs": 30,
            "offline_warn_fallback": "audit",
            "rules": []
        });
        let canon = canonical_json_compact(&val);
        let key = b"test_secret_key_for_hmac_policy_32b";
        let mut mac = HmacSha256::new_from_slice(key).unwrap();
        mac.update(canon.as_bytes());
        let hex_sig: String = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect();
        let parsed =
            verify_signed_policy_matrix_hmac(&val, &hex_sig, key).expect("valid policy hmac");
        assert_eq!(parsed.policy_version, "v3-signed");
        assert!(verify_signed_policy_matrix_hmac(&val, &hex_sig, b"wrong_key").is_err());
    }
}
