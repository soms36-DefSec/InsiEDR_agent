use chrono::{DateTime, Utc};
use log::{error, info, warn};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

static ACTIVE_AUTONOMOUS_ENGINE: OnceLock<Mutex<Option<Weak<AutonomousEngine>>>> = OnceLock::new();

pub fn register_active_engine(engine: &Arc<AutonomousEngine>) {
    let slot = ACTIVE_AUTONOMOUS_ENGINE.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(Arc::downgrade(engine));
    }
}

pub fn set_active_autonomous_enabled(enabled: bool) -> bool {
    if let Some(slot) = ACTIVE_AUTONOMOUS_ENGINE.get() {
        if let Ok(guard) = slot.lock() {
            if let Some(weak) = guard.as_ref() {
                if let Some(engine) = weak.upgrade() {
                    engine.set_autonomous_enabled(enabled);
                    return true;
                }
            }
        }
    }
    false
}

use crate::collectors::memory_scanner::MemoryThreat;
use crate::control::isolate::isolate_host;
use crate::control::lock::lock_workstation;
use crate::control::terminate::terminate_process_by_pid;
use crate::engine::rules::{
    evaluate_command_line, ContainmentAction, DetectionRule, RuleSeverity, BUILTIN_RULES,
};
use crate::etw::types::EtwProcessStart;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAlert {
    pub alert_id: String,
    pub timestamp: DateTime<Utc>,
    pub rule_id: String,
    pub rule_name: String,
    pub mitre_technique: String,
    pub severity: RuleSeverity,
    pub offending_pid: u32,
    pub process_name: String,
    pub evidence: String,
    pub action_taken: String,
    pub containment_success: bool,
}

pub struct AutonomousEngine {
    server_ip: String,
    alert_history: Arc<Mutex<Vec<SecurityAlert>>>,
    dry_run: AtomicBool,
}

impl AutonomousEngine {
    pub fn new(server_target: String, autonomous_enabled: bool) -> Self {
        let is_dry_run = cfg!(test)
            || !autonomous_enabled
            || std::env::var("INSIEDR_CONTAINMENT_DRY_RUN")
                .map(|v| v != "0" && v != "false")
                .unwrap_or(false);
        Self::with_dry_run(server_target, is_dry_run)
    }

    pub fn with_dry_run(server_target: String, dry_run: bool) -> Self {
        Self {
            server_ip: server_target,
            alert_history: Arc::new(Mutex::new(Vec::new())),
            dry_run: AtomicBool::new(dry_run),
        }
    }

    pub fn set_autonomous_enabled(&self, enabled: bool) {
        let force_dry = cfg!(test)
            || std::env::var("INSIEDR_CONTAINMENT_DRY_RUN")
                .map(|v| v != "0" && v != "false")
                .unwrap_or(false);
        self.dry_run.store(force_dry || !enabled, Ordering::SeqCst);
    }

    pub fn is_autonomous_enabled(&self) -> bool {
        !self.dry_run.load(Ordering::SeqCst)
    }

    pub fn evaluate_process_start(&self, ps: &EtwProcessStart) -> Option<SecurityAlert> {
        if let Some(rule) = evaluate_command_line(&ps.command_line) {
            let alert = self.execute_containment(
                rule,
                ps.pid,
                &ps.image_name,
                // The evidence leaves this PC, so secrets in the command line are removed.
                &crate::collectors::process_watcher::redact_command_line(&ps.command_line),
                ps.timestamp,
            );
            return Some(alert);
        }
        None
    }

    pub fn evaluate_memory_threat(&self, threat: &MemoryThreat) -> SecurityAlert {
        let rule = crate::engine::rules::get_rule_by_id("IOA-003").unwrap_or(&BUILTIN_RULES[2]);
        self.execute_containment(
            rule,
            threat.pid,
            &threat.process_name,
            &threat.details,
            Utc::now(),
        )
    }

    pub fn evaluate_decoy_tampering(&self, decoy_path: &str, pid: Option<u32>) -> SecurityAlert {
        let rule = crate::engine::rules::get_rule_by_id("IOA-002").unwrap_or(&BUILTIN_RULES[1]);
        let target_pid = pid.unwrap_or(0);
        self.execute_containment(
            rule,
            target_pid,
            "decoy-monitor",
            &format!("Canary decoy file tampered: {}", decoy_path),
            Utc::now(),
        )
    }

    pub fn evaluate_amsi_threat(
        &self,
        reason: &str,
        pid: u32,
        process_name: &str,
        content_len: usize,
    ) -> SecurityAlert {
        let lower = reason.to_ascii_lowercase();
        let rule_id = if lower.contains("shadow") {
            "IOA-001"
        } else if lower.contains("mimikatz")
            || lower.contains("lsass")
            || lower.contains("credential")
        {
            "IOA-004"
        } else if lower.contains("memory")
            || lower.contains("injection")
            || lower.contains("thread")
        {
            "IOA-003"
        } else {
            "IOA-005"
        };
        let rule = crate::engine::rules::get_rule_by_id(rule_id).unwrap_or(&BUILTIN_RULES[4]);
        self.execute_containment(
            rule,
            pid,
            process_name,
            &format!("AMSI blocked malicious script buffer ({content_len} bytes): {reason}"),
            Utc::now(),
        )
    }

    fn execute_containment(
        &self,
        rule: &DetectionRule,
        pid: u32,
        process_name: &str,
        evidence: &str,
        occurred_at: DateTime<Utc>,
    ) -> SecurityAlert {
        let mut action_taken = String::new();
        let mut containment_success = true;

        warn!(
            "[AUTONOMOUS DETECT] Rule [{}] {} triggered by PID {} ({}) - Severity: {:?}",
            rule.id, rule.name, pid, process_name, rule.severity
        );

        let current_pid = std::process::id();

        if self.dry_run.load(Ordering::SeqCst) {
            action_taken = format!(
                "[DRY RUN] Containment action {:?} simulated for PID {} (rule: {})",
                rule.action, pid, rule.id
            );
            info!("[AUTONOMOUS SIMULATION] {}", action_taken);
            containment_success = true;
        } else {
            match rule.action {
                ContainmentAction::AlertOnly => {
                    action_taken = "Audit Alert Logged".to_string();
                }
                ContainmentAction::KillProcess => {
                    if pid > 4 && pid != current_pid {
                        match terminate_process_by_pid(pid) {
                            Ok(_) => {
                                action_taken = format!("Sub-ms Process PID {} terminated", pid);
                                info!("[AUTONOMOUS CONTAINMENT] {}", action_taken);
                            }
                            Err(e) => {
                                action_taken = format!("Failed to terminate PID {}: {}", pid, e);
                                error!("[AUTONOMOUS ERROR] {}", action_taken);
                                containment_success = false;
                            }
                        }
                    } else if pid == current_pid {
                        action_taken = "Self-termination prevented by defensive policy".to_string();
                    }
                }
                ContainmentAction::KillProcessAndIsolate => {
                    let mut actions = Vec::new();
                    if pid > 4 && pid != current_pid {
                        match terminate_process_by_pid(pid) {
                            Ok(_) => actions.push(format!("PID {} killed", pid)),
                            Err(e) => {
                                actions.push(format!("PID kill failed ({})", e));
                                containment_success = false;
                            }
                        }
                    } else if pid == current_pid {
                        actions.push("Self-kill skipped".to_string());
                    }
                    match isolate_host(&self.server_ip) {
                        Ok(_) => actions
                            .push("Host network quarantined via Windows Firewall".to_string()),
                        Err(e) => {
                            actions.push(format!("Host isolation failed ({})", e));
                            containment_success = false;
                        }
                    }
                    action_taken = actions.join("; ");
                    info!("[AUTONOMOUS CONTAINMENT] {}", action_taken);
                }
                ContainmentAction::KillProcessAndLockWorkstation => {
                    let mut actions = Vec::new();
                    if pid > 4 && pid != current_pid {
                        match terminate_process_by_pid(pid) {
                            Ok(_) => actions.push(format!("PID {} killed", pid)),
                            Err(e) => {
                                actions.push(format!("PID kill failed ({})", e));
                                containment_success = false;
                            }
                        }
                    } else if pid == current_pid {
                        actions.push("Self-kill skipped".to_string());
                    }
                    match lock_workstation() {
                        Ok(_) => actions.push("Workstation locked".to_string()),
                        Err(e) => {
                            actions.push(format!("Workstation lock failed ({})", e));
                            containment_success = false;
                        }
                    }
                    action_taken = actions.join("; ");
                    info!("[AUTONOMOUS CONTAINMENT] {}", action_taken);
                }
            }
        }

        let alert = SecurityAlert {
            alert_id: uuid::Uuid::new_v4().to_string(),
            timestamp: occurred_at,
            rule_id: rule.id.to_string(),
            rule_name: rule.name.to_string(),
            mitre_technique: rule.mitre_technique.to_string(),
            severity: rule.severity,
            offending_pid: pid,
            process_name: process_name.to_string(),
            evidence: evidence.to_string(),
            action_taken,
            containment_success,
        };

        if let Ok(mut hist) = self.alert_history.lock() {
            // Keep recent 100 alerts in memory
            if hist.len() > 100 {
                hist.remove(0);
            }
            hist.push(alert.clone());
        }

        alert
    }

    pub fn drain_alerts(&self) -> Vec<SecurityAlert> {
        if let Ok(mut hist) = self.alert_history.lock() {
            std::mem::take(&mut *hist)
        } else {
            Vec::new()
        }
    }

    pub fn pop_alert_by_id(&self, alert_id: &str) -> bool {
        if let Ok(mut hist) = self.alert_history.lock() {
            if let Some(pos) = hist.iter().position(|a| a.alert_id == alert_id) {
                hist.remove(pos);
                return true;
            }
        }
        false
    }
}

/// Consumes real-time ETW events for the Autonomous IOA Engine without exiting on
/// `RecvError::Lagged`, recording missed-event gaps on `EtwCollectorHub` instead.
pub async fn run_ioa_etw_loop(
    rx: tokio::sync::broadcast::Receiver<crate::etw::EtwEvent>,
    engine: Arc<AutonomousEngine>,
    hub: &crate::etw::EtwCollectorHub,
) {
    run_ioa_etw_loop_with_notifier(rx, engine, hub, None).await;
}

/// Consumes real-time ETW events for the Autonomous IOA Engine without exiting on
/// `RecvError::Lagged`, notifying an optional critical-alert channel immediately on match.
pub async fn run_ioa_etw_loop_with_notifier(
    mut rx: tokio::sync::broadcast::Receiver<crate::etw::EtwEvent>,
    engine: Arc<AutonomousEngine>,
    hub: &crate::etw::EtwCollectorHub,
    on_alert: Option<tokio::sync::mpsc::UnboundedSender<SecurityAlert>>,
) {
    loop {
        match rx.recv().await {
            Ok(event) => {
                if let crate::etw::EtwEvent::ProcessStart(ref ps) = event {
                    if let Some(alert) = engine.evaluate_process_start(ps) {
                        println!(
                            "[IOA-ALERT] Autonomous engine detected threat: {} (Rule {})",
                            alert.rule_name, alert.rule_id
                        );
                        if let Some(ref tx) = on_alert {
                            engine.pop_alert_by_id(&alert.alert_id);
                            let _ = tx.send(alert);
                        }
                    }
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                warn!(
                    "[ETW-IOA] Receiver lagged by {} events; recording coverage gap and resuming",
                    missed
                );
                hub.record_ioa_lag(missed);
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                hub.record_ioa_closed();
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ioa_etw_loop_survives_receiver_lag_and_resumes_detection() {
        let (tx, rx) = tokio::sync::broadcast::channel(2);
        let engine = Arc::new(AutonomousEngine::with_dry_run(
            "127.0.0.1".to_string(),
            true,
        ));
        let hub = crate::etw::EtwCollectorHub::new();

        // Overflow channel capacity (2) before consumer starts to force RecvError::Lagged
        for pid in 100..105 {
            let _ = tx.send(crate::etw::EtwEvent::ProcessStart(EtwProcessStart {
                pid,
                parent_pid: 1,
                image_name: "notepad.exe".to_string(),
                command_line: "notepad.exe".to_string(),
                user_sid: None,
                session_id: None,
                timestamp: Utc::now(),
            }));
        }

        // Send an actual malicious command after the overflow burst
        let _ = tx.send(crate::etw::EtwEvent::ProcessStart(EtwProcessStart {
            pid: 9999,
            parent_pid: 1000,
            image_name: "vssadmin.exe".to_string(),
            command_line: "vssadmin.exe delete shadows /all /quiet".to_string(),
            user_sid: None,
            session_id: None,
            timestamp: Utc::now(),
        }));
        drop(tx);

        run_ioa_etw_loop(rx, engine.clone(), &hub).await;

        let health = hub.peek_health_snapshot();
        assert!(health.ioa_lagged_events > 0, "Expected lag to be recorded");
        assert!(health.coverage_gap);

        let alerts = engine.drain_alerts();
        assert_eq!(
            alerts.len(),
            1,
            "Loop must resume after lag and catch IOA-001"
        );
        assert_eq!(alerts[0].rule_id, "IOA-001");
    }

    #[test]
    fn test_autonomous_evaluation_and_rules() {
        let engine = AutonomousEngine::with_dry_run("127.0.0.1".to_string(), true);

        // 1. Test Benign Command -> No Alert
        let benign = EtwProcessStart {
            pid: 1234,
            parent_pid: 1000,
            image_name: "notepad.exe".to_string(),
            command_line: "notepad.exe C:\\Users\\user\\notes.txt".to_string(),
            user_sid: None,
            session_id: None,
            timestamp: Utc::now(),
        };
        assert!(engine.evaluate_process_start(&benign).is_none());

        // 2. Test Ransomware VSS Deletion -> IOA-001 Match
        let vss_threat = EtwProcessStart {
            pid: 9999, // non-existent PID, containment gracefully handles invalid PID
            parent_pid: 1000,
            image_name: "vssadmin.exe".to_string(),
            command_line: "vssadmin.exe delete shadows /all /quiet".to_string(),
            user_sid: None,
            session_id: None,
            timestamp: Utc::now(),
        };
        let alert1 = engine.evaluate_process_start(&vss_threat);
        assert!(alert1.is_some());
        let a1 = alert1.unwrap();
        assert_eq!(a1.rule_id, "IOA-001");
        assert_eq!(a1.severity, RuleSeverity::Critical);

        // 3. Test Mimikatz In-Memory Credential Theft -> IOA-004 Match
        let mimi_threat = EtwProcessStart {
            pid: 9998,
            parent_pid: 1000,
            image_name: "powershell.exe".to_string(),
            command_line: "powershell.exe -ep bypass -c Invoke-Mimikatz".to_string(),
            user_sid: None,
            session_id: None,
            timestamp: Utc::now(),
        };
        let alert2 = engine.evaluate_process_start(&mimi_threat);
        assert!(alert2.is_some());
        let a2 = alert2.unwrap();
        assert_eq!(a2.rule_id, "IOA-004");
        assert_eq!(a2.severity, RuleSeverity::High);

        // 4. Test Memory Threat -> IOA-003 Match
        let mem_threat = MemoryThreat {
            pid: 9997,
            process_name: "svchost.exe".to_string(),
            base_address: "0x2A0000".to_string(),
            region_size: 65536,
            threat_type: "Reflective PE Injection (Unbacked MZ Header)".to_string(),
            details: "Private executable memory region contains portable executable MZ header"
                .to_string(),
        };
        let alert3 = engine.evaluate_memory_threat(&mem_threat);
        assert_eq!(alert3.rule_id, "IOA-003");
        assert_eq!(alert3.severity, RuleSeverity::High);

        // 5. Verify Alert History Drain
        let drained = engine.drain_alerts();
        assert_eq!(drained.len(), 3);
        assert!(engine.drain_alerts().is_empty());
    }
}
