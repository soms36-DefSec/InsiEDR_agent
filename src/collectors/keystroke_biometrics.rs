use super::Collector;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, GetMessageW, SetWindowsHookExW, UnhookWindowsHookEx, HHOOK, KBDLLHOOKSTRUCT,
    MSG, WH_KEYBOARD_LL, WM_KEYDOWN, WM_KEYUP, WM_SYSKEYDOWN, WM_SYSKEYUP,
};

// VK_BACK = 0x08
const VK_BACK_CODE: u32 = 0x08;

// ─── Shared State ────────────────────────────────────────────────────────────

#[derive(Default, Clone, Debug)]
pub struct SessionKeystrokePartition {
    pub session_id: u32,
    pub username: String,
    pub completed_pairs: Vec<[f64; 2]>,
    pub backspace_count: u32,
    pub total_keys: u32,
}

#[derive(Default, Clone)]
pub struct KeystrokeState {
    /// Atomic [dwell_ms, flight_ms] pairs captured in strict chronological order on the local hook
    pub completed_pairs: Vec<[f64; 2]>,
    pub backspace_count: u32,
    pub total_keys: u32,
    /// Per-key press: vk_code -> (down_instant, flight_ms_measured_at_press)
    pub key_down_at: HashMap<u32, (Instant, f64)>,
    /// Instant when most recent key was released
    pub last_key_up_at: Option<Instant>,

    /// Partitions by (session_id, username) to isolate concurrent interactive sessions
    pub partitions: HashMap<(u32, String), SessionKeystrokePartition>,
}

impl KeystrokeState {
    /// Pure state transition function for key events.
    /// Handles timing calculation, validation, and atomic pairing.
    pub fn handle_key_event(&mut self, msg: u32, vk: u32, now: Instant) {
        if msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN {
            // Measure flight time from last key release to this key press
            let flight_ms = match self.last_key_up_at {
                Some(up_at) => {
                    match now.checked_duration_since(up_at) {
                        Some(d) => {
                            let ms = d.as_secs_f64() * 1000.0;
                            // Valid human typing flight range: 0 to 2000 ms
                            if (0.0..=2_000.0).contains(&ms) {
                                ms
                            } else {
                                0.0 // Idle pause before new typing burst
                            }
                        }
                        None => 0.0,
                    }
                }
                None => 0.0, // First key in session
            };

            // Associate the calculated flight time directly with this specific key
            self.key_down_at.insert(vk, (now, flight_ms));
            self.total_keys += 1;
            if vk == VK_BACK_CODE {
                self.backspace_count += 1;
            }
        } else if msg == WM_KEYUP || msg == WM_SYSKEYUP {
            // Retrieve the exact keydown timestamp and flight time for THIS key
            if let Some((down_at, flight_ms)) = self.key_down_at.remove(&vk) {
                if let Some(dwell_ms) = now
                    .checked_duration_since(down_at)
                    .map(|d| d.as_secs_f64() * 1000.0)
                {
                    // Human key-hold duration: 1–500 ms
                    if (1.0..=500.0).contains(&dwell_ms) {
                        // Push the ATOMIC pair: dwell and flight stay permanently synchronized!
                        self.completed_pairs.push([
                            (dwell_ms * 100.0).round() / 100.0,
                            (flight_ms * 100.0).round() / 100.0,
                        ]);
                    }
                }
            }
            self.last_key_up_at = Some(now);
        }

        // Safety memory bound: retain at most 2,000 pairs if collect() is delayed
        if self.completed_pairs.len() > 2_000 {
            self.completed_pairs.drain(..1_000);
        }
    }

    /// Ingests pairs forwarded from insiedr-broker across Session 0 boundary,
    /// partitioning strictly by (session_id, username) to prevent cross-session contamination.
    pub fn ingest_broker_batch(
        &mut self,
        session_id: u32,
        username: String,
        pairs: Vec<[f64; 2]>,
        backspace_count: u32,
        total_keys: u32,
    ) {
        let entry = self
            .partitions
            .entry((session_id, username.clone()))
            .or_insert_with(|| SessionKeystrokePartition {
                session_id,
                username,
                completed_pairs: Vec::new(),
                backspace_count: 0,
                total_keys: 0,
            });

        entry.backspace_count += backspace_count;
        // A key can be pressed in one report and completed in the next, so a report may hold more pairs than
        // keys. Taking the larger number counted such a key twice.
        entry.total_keys += total_keys;
        entry.completed_pairs.extend(pairs);
        if entry.completed_pairs.len() > 2_000 {
            let excess = entry.completed_pairs.len() - 2_000;
            entry.completed_pairs.drain(..excess);
        }
    }
}

static KEYSTROKE_STATE: OnceLock<Arc<Mutex<KeystrokeState>>> = OnceLock::new();
static HOOK_INITIALIZED: AtomicBool = AtomicBool::new(false);
static HOOK_START_LOCK: Mutex<()> = Mutex::new(());
static HOOK_GENERATION: AtomicU64 = AtomicU64::new(0);
static BROKER_TELEMETRY_RECEIVED: AtomicBool = AtomicBool::new(false);

const HOOK_HANDOFF_PENDING: u8 = 0;
const HOOK_HANDOFF_READY: u8 = 1;
const HOOK_HANDOFF_ABANDONED: u8 = 2;

/// Provides access to the shared KeystrokeState buffer.
/// Safe to call from any process or thread; does NOT install hooks.
pub fn get_or_init_state() -> &'static Arc<Mutex<KeystrokeState>> {
    KEYSTROKE_STATE.get_or_init(|| Arc::new(Mutex::new(KeystrokeState::default())))
}

pub(crate) fn start_keystroke_hook_with<H, E, FInstall, FPump, FUnhook>(
    hook_initialized: &'static AtomicBool,
    start_lock: &'static Mutex<()>,
    hook_generation: &'static AtomicU64,
    is_session_zero: bool,
    readiness_timeout: Duration,
    install: FInstall,
    pump: FPump,
    unhook: FUnhook,
) -> bool
where
    E: std::fmt::Display,
    FInstall: FnOnce() -> Result<H, E> + Send + 'static,
    FPump: FnOnce() + Send + 'static,
    FUnhook: FnOnce(H) + Send + 'static,
{
    if is_session_zero {
        eprintln!("[KeystrokeHook] Session 0 detected (Windows Service). Keyboard hook disabled; running in passive broker-ingestion mode.");
        return false;
    }

    if hook_initialized.load(Ordering::SeqCst) {
        return true;
    }

    let _start_guard = match start_lock.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if hook_initialized.load(Ordering::SeqCst) {
        return true;
    }

    let _ = get_or_init_state();
    let generation = hook_generation
        .fetch_add(1, Ordering::SeqCst)
        .wrapping_add(1);
    let handoff = Arc::new(AtomicU8::new(HOOK_HANDOFF_PENDING));
    let handoff_thread = Arc::clone(&handoff);

    let (tx, rx) = mpsc::sync_channel::<bool>(1);
    let builder = thread::Builder::new().name("insiedr-keystroke-hook".into());
    let res = builder.spawn(move || match install() {
        Ok(hook) => {
            if handoff_thread
                .compare_exchange(
                    HOOK_HANDOFF_PENDING,
                    HOOK_HANDOFF_READY,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_err()
            {
                // Caller timed out and abandoned; unhook immediately without touching hook_initialized or entering pump.
                unhook(hook);
                return;
            }
            let _ = tx.send(true);
            pump();
            unhook(hook);
            let _exit_guard = match start_lock.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if hook_generation.load(Ordering::SeqCst) == generation {
                hook_initialized.store(false, Ordering::SeqCst);
            }
        }
        Err(e) => {
            eprintln!("[KeystrokeHook] SetWindowsHookExW failed ({e}) — running without keyboard telemetry");
            let _ = handoff_thread.compare_exchange(
                HOOK_HANDOFF_PENDING,
                HOOK_HANDOFF_ABANDONED,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
            let _ = tx.send(false);
        }
    });

    if let Err(e) = res {
        eprintln!("[KeystrokeHook] Failed to spawn hook thread: {}", e);
        return false;
    }

    match rx.recv_timeout(readiness_timeout) {
        Ok(true) => {
            hook_initialized.store(true, Ordering::SeqCst);
            set_runtime_keystroke_policy_enabled(true);
            println!("[KeystrokeHook] Low-level keyboard hook installed successfully in interactive session.");
            true
        }
        Ok(false) | Err(mpsc::RecvTimeoutError::Disconnected) => false,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            if handoff
                .compare_exchange(
                    HOOK_HANDOFF_PENDING,
                    HOOK_HANDOFF_ABANDONED,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_ok()
            {
                false
            } else {
                match rx.recv() {
                    Ok(true) => {
                        hook_initialized.store(true, Ordering::SeqCst);
                        set_runtime_keystroke_policy_enabled(true);
                        println!("[KeystrokeHook] Low-level keyboard hook installed successfully in interactive session.");
                        true
                    }
                    Ok(false) | Err(_) => false,
                }
            }
        }
    }
}

/// Explicitly starts the low-level keyboard hook thread with a Windows message pump.
/// CRITICAL ARCHITECTURAL BOUNDARY:
/// Windows Services execute in Session 0 (non-interactive). SetWindowsHookExW(WH_KEYBOARD_LL)
/// installed within Session 0 cannot intercept keystrokes from interactive user desktops (Session 1+).
/// This function verifies that the calling process is NOT in Session 0 before installing the hook.
/// Session 0 services must leave the hook uninstalled and consume bridged timings via IPC from `insiedr-broker`.
pub fn start_keystroke_hook() -> bool {
    start_keystroke_hook_with(
        &HOOK_INITIALIZED,
        &HOOK_START_LOCK,
        &HOOK_GENERATION,
        crate::core::session::is_session_zero(),
        Duration::from_secs(2),
        || unsafe {
            SetWindowsHookExW(
                WH_KEYBOARD_LL,
                Some(keyboard_hook_proc),
                None, // hmod = NULL works for low-level (global) hooks
                0,    // dwThreadId = 0 → system-wide
            )
        },
        || unsafe {
            // Message pump — the hook only fires when this thread pumps messages
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {}
        },
        |hook| unsafe {
            let _ = UnhookWindowsHookEx(hook);
        },
    )
}

/// Global ingestion entry point called by the Session 0 IPC Named Pipe handler in insiedr-service.
/// Accepts kernel-verified session_id and username alongside timing pairs, backspace_count, and total_keys.
pub fn ingest_broker_keystroke_telemetry(
    session_id: u32,
    username: String,
    pairs: Vec<[f64; 2]>,
    backspace_count: u32,
    total_keys: u32,
) {
    BROKER_TELEMETRY_RECEIVED.store(true, Ordering::Relaxed);
    let arc = get_or_init_state();
    if let Ok(mut s) = arc.lock() {
        s.ingest_broker_batch(session_id, username, pairs, backspace_count, total_keys);
    }
}

/// Low-level keyboard hook callback — runs on the hook thread only.
/// Note: On Windows Services (Session 0), low-level keyboard hooks cannot observe
/// interactive desktops (Session 1+). For service deployments, keystroke telemetry
/// is captured in Session 1+ by `insiedr-broker` and bridged via IPC.
unsafe extern "system" fn keyboard_hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 && runtime_keystroke_policy_flag().load(Ordering::Relaxed) {
        let kb = &*(lparam.0 as *const KBDLLHOOKSTRUCT);
        let vk = kb.vkCode;

        if let Some(arc) = KEYSTROKE_STATE.get() {
            if let Ok(mut s) = arc.try_lock() {
                let msg = wparam.0 as u32;
                s.handle_key_event(msg, vk, Instant::now());
            }
        }
    }

    CallNextHookEx(HHOOK::default(), code, wparam, lparam)
}

// ─── Stats helpers ───────────────────────────────────────────────────────────

fn mean(v: &[f64]) -> f64 {
    if v.is_empty() {
        0.0
    } else {
        v.iter().sum::<f64>() / v.len() as f64
    }
}

fn std_dev(v: &[f64]) -> f64 {
    if v.len() < 2 {
        return 0.0;
    }
    let m = mean(v);
    (v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / v.len() as f64).sqrt()
}

fn chars_per_minute(mean_dwell_ms: f64, mean_flight_ms: f64) -> f64 {
    let cycle_ms = mean_dwell_ms + mean_flight_ms;
    if cycle_ms <= 0.0 {
        0.0
    } else {
        60_000.0 / cycle_ms
    }
}

// ─── Collector ───────────────────────────────────────────────────────────────

static RUNTIME_KEYSTROKE_ENABLED: OnceLock<Arc<AtomicBool>> = OnceLock::new();

pub fn runtime_keystroke_policy_flag() -> &'static Arc<AtomicBool> {
    RUNTIME_KEYSTROKE_ENABLED.get_or_init(|| Arc::new(AtomicBool::new(false)))
}

pub fn set_runtime_keystroke_policy_enabled(enabled: bool) -> bool {
    runtime_keystroke_policy_flag().store(enabled, Ordering::SeqCst);
    enabled
}

pub struct KeystrokeBiometricsCollector {
    policy_enabled: bool,
    shared_flag: Option<Arc<AtomicBool>>,
}

impl KeystrokeBiometricsCollector {
    pub fn new() -> Self {
        Self::with_enabled(false)
    }

    pub fn with_enabled(policy_enabled: bool) -> Self {
        // Initialize in-memory state buffer without installing the Windows keyboard hook.
        // In Session 0 (service mode), WH_KEYBOARD_LL cannot observe interactive desktops;
        // keystrokes are captured in Session 1+ by insiedr-broker and ingested via IPC
        // only when explicitly enabled by enterprise policy.
        let _ = get_or_init_state();
        Self {
            policy_enabled,
            shared_flag: None,
        }
    }

    pub fn with_shared_policy_flag(flag: Arc<AtomicBool>) -> Self {
        let _ = get_or_init_state();
        Self {
            policy_enabled: flag.load(Ordering::Relaxed),
            shared_flag: Some(flag),
        }
    }

    fn is_policy_enabled(&self) -> bool {
        self.shared_flag
            .as_ref()
            .map(|f| f.load(Ordering::Relaxed))
            .unwrap_or(self.policy_enabled)
    }
}

impl Default for KeystrokeBiometricsCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for KeystrokeBiometricsCollector {
    fn id(&self) -> crate::collectors::CollectorId {
        crate::collectors::CollectorId::KeystrokeCollector
    }

    fn collect(&self) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        if !self.is_policy_enabled() {
            let mut fq = std::collections::BTreeMap::new();
            fq.insert(
                "keystroke_timings".to_string(),
                "policy_disabled".to_string(),
            );
            return CollectorResult::unsupported(
                self.name(),
                now,
                json!({
                    "coverage_status": "policy_disabled",
                    "policy_enabled": false,
                    "reason": "Keystroke biometrics disabled by default policy unless enabled via enterprise config"
                }),
                "Keystroke biometrics disabled by policy",
                QualityFlags {
                    exact: false,
                    partial: false,
                    elevated: false,
                    heuristic: false,
                },
            )
            .with_feature_quality(fq);
        }
        let arc = get_or_init_state();

        let (local_pairs, local_bc, local_tk, mut partitions) = {
            let mut s = arc.lock().expect("keystroke mutex poisoned");
            (
                std::mem::take(&mut s.completed_pairs),
                std::mem::replace(&mut s.backspace_count, 0),
                std::mem::replace(&mut s.total_keys, 0),
                std::mem::take(&mut s.partitions),
            )
        };

        // If local pairs exist on hook (e.g. broker context or unit tests), treat as local partition
        if !local_pairs.is_empty() {
            let sid = crate::core::session::get_current_process_session_id();
            let user = crate::core::session::get_session_username(sid)
                .or_else(|| std::env::var("USERNAME").ok())
                .unwrap_or_else(|| "LocalUser".to_string());
            let part = partitions.entry((sid, user.clone())).or_insert_with(|| {
                SessionKeystrokePartition {
                    session_id: sid,
                    username: user,
                    completed_pairs: Vec::new(),
                    backspace_count: 0,
                    total_keys: 0,
                }
            });
            part.completed_pairs.extend(local_pairs);
            part.backspace_count += local_bc;
            part.total_keys += local_tk;
        }

        let console_user = crate::core::session::get_active_console_username()
            .unwrap_or_else(|| "SYSTEM".to_string());

        // Process each partition strictly isolated — ZERO cross-session contamination!
        let mut session_metrics_list = Vec::new();
        let mut primary_metrics: Option<serde_json::Value> = None;
        let mut primary_quality = QualityFlags {
            exact: false,
            partial: true,
            elevated: false,
            heuristic: true,
        };

        let mut sorted_partitions: Vec<_> = partitions.into_iter().collect();
        sorted_partitions.sort_by(|((sid_a, user_a), _), ((sid_b, user_b), _)| {
            sid_a.cmp(sid_b).then_with(|| user_a.cmp(user_b))
        });

        for ((sid, user), part) in sorted_partitions {
            let sample_count = part.completed_pairs.len();
            let (mean_dwell_val, std_dwell_val, mean_flight_val, std_flight_val, cpm_val) =
                if sample_count > 0 {
                    let dwells: Vec<f64> = part.completed_pairs.iter().map(|p| p[0]).collect();
                    let flights: Vec<f64> = part.completed_pairs.iter().map(|p| p[1]).collect();
                    let mean_dwell = mean(&dwells);
                    let mean_flight = mean(&flights);
                    let cpm = chars_per_minute(mean_dwell, mean_flight);
                    let (std_dwell_val, std_flight_val) = if sample_count >= 2 {
                        (
                            json!((std_dev(&dwells) * 100.0).round() / 100.0),
                            json!((std_dev(&flights) * 100.0).round() / 100.0),
                        )
                    } else {
                        (serde_json::Value::Null, serde_json::Value::Null)
                    };
                    (
                        json!((mean_dwell * 100.0).round() / 100.0),
                        std_dwell_val,
                        json!((mean_flight * 100.0).round() / 100.0),
                        std_flight_val,
                        json!((cpm * 10.0).round() / 10.0),
                    )
                } else {
                    (
                        serde_json::Value::Null,
                        serde_json::Value::Null,
                        serde_json::Value::Null,
                        serde_json::Value::Null,
                        serde_json::Value::Null,
                    )
                };
            let backspace_ratio_val = if part.total_keys > 0 {
                let ratio = part.backspace_count as f64 / part.total_keys as f64;
                json!((ratio * 1000.0).round() / 1000.0)
            } else {
                serde_json::Value::Null
            };

            let val = json!({
                "session_id":           sid,
                "active_user":          user,
                "keystroke_timings":    part.completed_pairs,
                "mean_dwell_time_ms":   mean_dwell_val,
                "std_dwell_time_ms":    std_dwell_val,
                "mean_flight_time_ms":  mean_flight_val,
                "std_flight_time_ms":   std_flight_val,
                "typing_speed_cpm":     cpm_val,
                "backspace_ratio":      backspace_ratio_val,
                "backspace_count":      part.backspace_count,
                "total_keys_sampled":   part.total_keys,
                "dwell_sample_count":   sample_count,
                "flight_sample_count":  sample_count
            });

            let is_console = user.eq_ignore_ascii_case(&console_user);
            if is_console || primary_metrics.is_none() {
                primary_quality = if sample_count > 0 {
                    QualityFlags {
                        exact: true,
                        partial: false,
                        elevated: false,
                        heuristic: false,
                    }
                } else {
                    QualityFlags {
                        exact: false,
                        partial: true,
                        elevated: false,
                        heuristic: true,
                    }
                };
                primary_metrics = Some(val.clone());
            }

            session_metrics_list.push(val);
        }

        let mut top_level = primary_metrics.unwrap_or_else(|| {
            json!({
                "active_user":          console_user,
                "keystroke_timings":    [],
                "mean_dwell_time_ms":   null,
                "std_dwell_time_ms":    null,
                "mean_flight_time_ms":  null,
                "std_flight_time_ms":   null,
                "typing_speed_cpm":     null,
                "backspace_ratio":      null,
                "backspace_count":      0,
                "total_keys_sampled":   0,
                "dwell_sample_count":   0,
                "flight_sample_count":  0
            })
        });

        let broker_seen = BROKER_TELEMETRY_RECEIVED.load(Ordering::Relaxed);
        let coverage_status = if !session_metrics_list.is_empty() || broker_seen {
            "active"
        } else if crate::core::session::is_session_zero() {
            "awaiting_broker"
        } else {
            "active"
        };

        if let Some(obj) = top_level.as_object_mut() {
            obj.insert("policy_enabled".to_string(), json!(true));
            obj.insert("coverage_status".to_string(), json!(coverage_status));
            obj.insert(
                "collected_at".to_string(),
                json!(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
            );
            obj.insert("sessions".to_string(), json!(session_metrics_list));
        }

        CollectorResult::success(self.name(), now, top_level, primary_quality)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static GLOBAL_STATE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn test_mean_and_stddev() {
        let v = vec![10.0, 20.0, 30.0];
        assert!((mean(&v) - 20.0).abs() < 0.001);
        assert!(std_dev(&v) > 0.0);
    }

    #[test]
    fn test_keystroke_collector_runs() {
        let _global_guard = GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let disabled = KeystrokeBiometricsCollector::new();
        let disabled_res = disabled.collect();
        assert_eq!(disabled_res.name, "keystroke-biometrics");
        assert_eq!(disabled_res.status, "unsupported");
        assert_eq!(disabled_res.metrics["policy_enabled"], false);

        let collector = KeystrokeBiometricsCollector::with_enabled(true);
        let res = collector.collect();
        assert_eq!(res.name, "keystroke-biometrics");
        assert!(res.success);
        assert_eq!(res.metrics["policy_enabled"], true);
        assert_ne!(res.metrics["coverage_status"], "policy_disabled");
        assert!(res.metrics.get("mean_dwell_time_ms").is_some());
        assert_eq!(
            res.metrics.get("dwell_sample_count"),
            res.metrics.get("flight_sample_count")
        );
    }

    #[test]
    fn test_shared_policy_flag_and_broker_ingestion_coverage_status() {
        let _global_guard = GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let flag = Arc::new(AtomicBool::new(true));
        let collector = KeystrokeBiometricsCollector::with_shared_policy_flag(flag.clone());

        ingest_broker_keystroke_telemetry(
            1,
            "alice".to_string(),
            vec![[80.0, 110.0], [90.0, 120.0]],
            1,
            10,
        );
        let active_res = collector.collect();
        assert!(active_res.success);
        assert_eq!(active_res.status, "success");
        assert_eq!(active_res.metrics["policy_enabled"], true);
        assert_eq!(active_res.metrics["coverage_status"], "active");
        assert_eq!(active_res.metrics["dwell_sample_count"], 2);
        assert_eq!(active_res.metrics["total_keys_sampled"], 10);

        // A key pressed in one report and released in the next is one key.
        ingest_broker_keystroke_telemetry(1, "alice".to_string(), vec![[80.0, 110.0]], 0, 2);
        ingest_broker_keystroke_telemetry(1, "alice".to_string(), vec![[80.0, 110.0]], 0, 0);
        let split = collector.collect().metrics;
        assert_eq!(split["total_keys_sampled"], 2);
        assert_eq!(split["dwell_sample_count"], 2);

        flag.store(false, Ordering::SeqCst);
        let disabled_res = collector.collect();
        assert_eq!(disabled_res.status, "unsupported");
        assert_eq!(disabled_res.metrics["coverage_status"], "policy_disabled");
        assert_eq!(disabled_res.metrics["policy_enabled"], false);
    }

    #[test]
    fn test_production_handle_key_event_atomic_alignment() {
        // Exercise the ACTUAL production handle_key_event method
        let mut state = KeystrokeState::default();

        let t0 = Instant::now();
        state.last_key_up_at = Some(t0);

        // Key A pressed (flight: 50ms)
        let t1 = t0 + std::time::Duration::from_millis(50);
        state.handle_key_event(WM_KEYDOWN, 0x41, t1);

        // Key B pressed before Key A released (rollover typing, 20ms later)
        let t2 = t1 + std::time::Duration::from_millis(20);
        state.handle_key_event(WM_KEYDOWN, 0x42, t2);

        // Key A released at t3 (dwell: 80ms)
        let t3 = t1 + std::time::Duration::from_millis(80);
        state.handle_key_event(WM_KEYUP, 0x41, t3);

        // Key B released at t4 (dwell: 90ms)
        let t4 = t2 + std::time::Duration::from_millis(90);
        state.handle_key_event(WM_KEYUP, 0x42, t4);

        assert_eq!(state.completed_pairs.len(), 2);
        // Pair 0 is Key A: dwell ~80ms, flight ~50ms
        assert!((state.completed_pairs[0][0] - 80.0).abs() < 1.0);
        assert!((state.completed_pairs[0][1] - 50.0).abs() < 1.0);
        // Pair 1 is Key B: dwell ~90ms, flight ~70ms (from t0 to t2)
        assert!((state.completed_pairs[1][0] - 90.0).abs() < 1.0);
        assert!((state.completed_pairs[1][1] - 70.0).abs() < 1.0);
    }

    #[test]
    fn test_production_handle_key_event_out_of_bounds_dwell_dropped() {
        // Exercise the ACTUAL production handle_key_event method with out-of-bounds keys
        let mut state = KeystrokeState::default();
        let t0 = Instant::now();
        state.last_key_up_at = Some(t0);

        // Key A (Normal: flight 40ms, dwell 70ms)
        let t1 = t0 + std::time::Duration::from_millis(40);
        state.handle_key_event(WM_KEYDOWN, 0x41, t1);
        let t2 = t1 + std::time::Duration::from_millis(70);
        state.handle_key_event(WM_KEYUP, 0x41, t2);

        // Key B (Abnormal: held for 1500ms > 500ms max human dwell threshold)
        let t3 = t2 + std::time::Duration::from_millis(30);
        state.handle_key_event(WM_KEYDOWN, 0x42, t3);
        let t4 = t3 + std::time::Duration::from_millis(1500);
        state.handle_key_event(WM_KEYUP, 0x42, t4);

        // Key C (Normal: flight 60ms, dwell 85ms)
        let t5 = t4 + std::time::Duration::from_millis(60);
        state.handle_key_event(WM_KEYDOWN, 0x43, t5);
        let t6 = t5 + std::time::Duration::from_millis(85);
        state.handle_key_event(WM_KEYUP, 0x43, t6);

        // Exactly 2 pairs: Key A and Key C. Key B dropped without desynchronizing Key C!
        assert_eq!(state.completed_pairs.len(), 2);
        assert!((state.completed_pairs[0][0] - 70.0).abs() < 1.0);
        assert!((state.completed_pairs[0][1] - 40.0).abs() < 1.0);
        assert!((state.completed_pairs[1][0] - 85.0).abs() < 1.0);
        assert!((state.completed_pairs[1][1] - 60.0).abs() < 1.0);
    }

    #[test]
    fn test_broker_batch_ingestion_and_user_attribution() {
        let mut state = KeystrokeState::default();

        // Session 1: Alice types with backspaces
        let alice_pairs = vec![[85.5, 120.0], [90.2, 95.5]];
        state.ingest_broker_batch(1, "alice".to_string(), alice_pairs, 2, 20);

        // Session 2: Bob types concurrently without backspaces
        let bob_pairs = vec![[70.0, 110.0]];
        state.ingest_broker_batch(2, "bob".to_string(), bob_pairs, 0, 15);

        // Concurrent sessions MUST remain strictly partitioned
        assert_eq!(state.partitions.len(), 2);

        let alice_part = state
            .partitions
            .get(&(1, "alice".to_string()))
            .expect("alice partition missing");
        assert_eq!(alice_part.completed_pairs.len(), 2);
        assert_eq!(alice_part.backspace_count, 2);
        assert_eq!(alice_part.total_keys, 20);
        assert!((alice_part.completed_pairs[0][0] - 85.5).abs() < 1e-3);

        let bob_part = state
            .partitions
            .get(&(2, "bob".to_string()))
            .expect("bob partition missing");
        assert_eq!(bob_part.completed_pairs.len(), 1);
        assert_eq!(bob_part.backspace_count, 0);
        assert_eq!(bob_part.total_keys, 15);
        assert!((bob_part.completed_pairs[0][0] - 70.0).abs() < 1e-3);
    }

    #[test]
    fn test_start_keystroke_hook_session_zero_skips_install() {
        static GUARD: AtomicBool = AtomicBool::new(false);
        static LOCK: Mutex<()> = Mutex::new(());
        static GEN: AtomicU64 = AtomicU64::new(0);
        let installed = Arc::new(AtomicBool::new(false));
        let installed_clone = installed.clone();

        let started = start_keystroke_hook_with(
            &GUARD,
            &LOCK,
            &GEN,
            true,
            Duration::from_millis(200),
            move || -> Result<usize, &'static str> {
                installed_clone.store(true, Ordering::SeqCst);
                Ok(1)
            },
            || {},
            |_| {},
        );

        assert!(!started);
        assert!(!installed.load(Ordering::SeqCst));
        assert!(!GUARD.load(Ordering::SeqCst));
    }

    #[test]
    fn test_start_keystroke_hook_install_failure_resets_guard_and_permits_retry() {
        let _global_guard = GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        static GUARD: AtomicBool = AtomicBool::new(false);
        static LOCK: Mutex<()> = Mutex::new(());
        static GEN: AtomicU64 = AtomicU64::new(0);

        let first = start_keystroke_hook_with(
            &GUARD,
            &LOCK,
            &GEN,
            false,
            Duration::from_millis(500),
            || -> Result<usize, &'static str> { Err("access denied") },
            || panic!("pump must not run when install fails"),
            |_| panic!("unhook must not run when install fails"),
        );

        assert!(!first);
        assert!(!GUARD.load(Ordering::SeqCst));

        // Retry after transient failure should succeed cleanly
        let (pump_tx, pump_rx) = mpsc::channel::<()>();
        let (unhook_tx, unhook_rx) = mpsc::channel::<usize>();
        let second = start_keystroke_hook_with(
            &GUARD,
            &LOCK,
            &GEN,
            false,
            Duration::from_millis(500),
            || -> Result<usize, &'static str> { Ok(42) },
            move || {
                let _ = pump_rx.recv_timeout(Duration::from_secs(2));
            },
            move |h| {
                let _ = unhook_tx.send(h);
            },
        );

        assert!(second);
        assert!(GUARD.load(Ordering::SeqCst));
        let _ = pump_tx.send(());
        assert_eq!(unhook_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 42);
        for _ in 0..50 {
            if !GUARD.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(!GUARD.load(Ordering::SeqCst));
    }

    #[test]
    fn test_start_keystroke_hook_duplicate_guard_and_unhook_on_exit() {
        let _global_guard = GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        static GUARD: AtomicBool = AtomicBool::new(false);
        static LOCK: Mutex<()> = Mutex::new(());
        static GEN: AtomicU64 = AtomicU64::new(0);
        let install_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let install_count_clone = install_count.clone();
        let (pump_tx, pump_rx) = mpsc::channel::<()>();
        let (unhook_tx, unhook_rx) = mpsc::channel::<usize>();

        let started = start_keystroke_hook_with(
            &GUARD,
            &LOCK,
            &GEN,
            false,
            Duration::from_millis(500),
            move || -> Result<usize, &'static str> {
                install_count_clone.fetch_add(1, Ordering::SeqCst);
                Ok(77)
            },
            move || {
                let _ = pump_rx.recv_timeout(Duration::from_secs(2));
            },
            move |h| {
                let _ = unhook_tx.send(h);
            },
        );

        assert!(started);
        assert!(GUARD.load(Ordering::SeqCst));

        // Duplicate call while active returns true without installing another hook
        let dup_install_count = install_count.clone();
        let dup = start_keystroke_hook_with(
            &GUARD,
            &LOCK,
            &GEN,
            false,
            Duration::from_millis(500),
            move || -> Result<usize, &'static str> {
                dup_install_count.fetch_add(1, Ordering::SeqCst);
                Ok(88)
            },
            || {},
            |_| {},
        );
        assert!(dup);
        assert_eq!(install_count.load(Ordering::SeqCst), 1);

        // Allow message loop to exit and verify UnhookWindowsHookEx + guard reset
        let _ = pump_tx.send(());
        assert_eq!(unhook_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 77);
        for _ in 0..50 {
            if !GUARD.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(!GUARD.load(Ordering::SeqCst));
    }

    #[test]
    fn test_start_keystroke_hook_readiness_timeout_resets_guard_and_cleans_up_late_hook() {
        let _global_guard = GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        static GUARD: AtomicBool = AtomicBool::new(false);
        static LOCK: Mutex<()> = Mutex::new(());
        static GEN: AtomicU64 = AtomicU64::new(0);
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (unhook_tx, unhook_rx) = mpsc::channel::<usize>();
        let pump_ran = Arc::new(AtomicBool::new(false));
        let pump_ran_clone = pump_ran.clone();

        let started = start_keystroke_hook_with(
            &GUARD,
            &LOCK,
            &GEN,
            false,
            Duration::from_millis(30),
            move || -> Result<usize, &'static str> {
                let _ = release_rx.recv_timeout(Duration::from_secs(2));
                Ok(99)
            },
            move || {
                pump_ran_clone.store(true, Ordering::SeqCst);
            },
            move |h| {
                let _ = unhook_tx.send(h);
            },
        );

        assert!(!started);
        assert!(!GUARD.load(Ordering::SeqCst));

        // Unblock late install; thread must immediately unhook without entering pump
        let _ = release_tx.send(());
        assert_eq!(unhook_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 99);
        assert!(!pump_ran.load(Ordering::SeqCst));
        assert!(!GUARD.load(Ordering::SeqCst));
    }

    #[test]
    fn test_start_keystroke_hook_concurrent_caller_waits_for_in_flight_success() {
        let _global_guard = GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        static GUARD: AtomicBool = AtomicBool::new(false);
        static LOCK: Mutex<()> = Mutex::new(());
        static GEN: AtomicU64 = AtomicU64::new(0);

        let install_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (pump_tx, pump_rx) = mpsc::channel::<()>();
        let (unhook_tx, unhook_rx) = mpsc::channel::<usize>();

        let c1_count = install_count.clone();
        let t1 = thread::spawn(move || {
            start_keystroke_hook_with(
                &GUARD,
                &LOCK,
                &GEN,
                false,
                Duration::from_secs(2),
                move || -> Result<usize, &'static str> {
                    c1_count.fetch_add(1, Ordering::SeqCst);
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv_timeout(Duration::from_secs(2));
                    Ok(101)
                },
                move || {
                    let _ = pump_rx.recv_timeout(Duration::from_secs(2));
                },
                move |h| {
                    let _ = unhook_tx.send(h);
                },
            )
        });

        // Wait until t1 is actively inside install(), holding LOCK.
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let c2_count = install_count.clone();
        let (t2_done_tx, t2_done_rx) = mpsc::channel::<bool>();
        let t2 = thread::spawn(move || {
            let res = start_keystroke_hook_with(
                &GUARD,
                &LOCK,
                &GEN,
                false,
                Duration::from_secs(2),
                move || -> Result<usize, &'static str> {
                    c2_count.fetch_add(1, Ordering::SeqCst);
                    Ok(102)
                },
                || {},
                |_| {},
            );
            let _ = t2_done_tx.send(res);
            res
        });

        // t2 must block waiting for t1 rather than returning true prematurely.
        thread::sleep(Duration::from_millis(50));
        assert!(t2_done_rx.try_recv().is_err());

        // Let t1's install succeed; both callers must return true with install called only once.
        let _ = release_tx.send(());
        assert!(t1.join().unwrap());
        assert!(t2.join().unwrap());
        assert_eq!(install_count.load(Ordering::SeqCst), 1);
        assert!(GUARD.load(Ordering::SeqCst));

        let _ = pump_tx.send(());
        assert_eq!(unhook_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 101);
        for _ in 0..50 {
            if !GUARD.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(!GUARD.load(Ordering::SeqCst));
    }

    #[test]
    fn test_start_keystroke_hook_concurrent_caller_waits_for_in_flight_failure() {
        let _global_guard = GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        static GUARD: AtomicBool = AtomicBool::new(false);
        static LOCK: Mutex<()> = Mutex::new(());
        static GEN: AtomicU64 = AtomicU64::new(0);

        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        let t1 = thread::spawn(move || {
            start_keystroke_hook_with(
                &GUARD,
                &LOCK,
                &GEN,
                false,
                Duration::from_secs(2),
                move || -> Result<usize, &'static str> {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv_timeout(Duration::from_secs(2));
                    Err("desktop unavailable")
                },
                || panic!("pump must not run on failure"),
                |_| panic!("unhook must not run on failure"),
            )
        });

        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let (t2_done_tx, t2_done_rx) = mpsc::channel::<bool>();
        let t2 = thread::spawn(move || {
            let res = start_keystroke_hook_with(
                &GUARD,
                &LOCK,
                &GEN,
                false,
                Duration::from_secs(2),
                || -> Result<usize, &'static str> { Err("still unavailable") },
                || panic!("pump must not run on failure"),
                |_| panic!("unhook must not run on failure"),
            );
            let _ = t2_done_tx.send(res);
            res
        });

        // t2 must wait for t1's in-flight install rather than returning true prematurely.
        thread::sleep(Duration::from_millis(50));
        assert!(t2_done_rx.try_recv().is_err());

        let _ = release_tx.send(());
        assert!(!t1.join().unwrap());
        assert!(!t2.join().unwrap());
        assert!(!GUARD.load(Ordering::SeqCst));
    }

    #[test]
    fn test_start_keystroke_hook_timeout_ready_boundary_and_generation_isolation() {
        let _global_guard = GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        static GUARD: AtomicBool = AtomicBool::new(false);
        static LOCK: Mutex<()> = Mutex::new(());
        static GEN: AtomicU64 = AtomicU64::new(0);

        // 1. Exercise tight timeout/ready boundary multiple times: every installed hook must be unhooked.
        let installed_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let unhooked_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for i in 0..8 {
            let ic = installed_count.clone();
            let uc = unhooked_count.clone();
            let (pump_tx, pump_rx) = mpsc::channel::<()>();
            let started = start_keystroke_hook_with(
                &GUARD,
                &LOCK,
                &GEN,
                false,
                Duration::from_millis(12),
                move || -> Result<usize, &'static str> {
                    thread::sleep(Duration::from_millis(8 + (i % 9) as u64));
                    ic.fetch_add(1, Ordering::SeqCst);
                    Ok(i + 1)
                },
                move || {
                    let _ = pump_rx.recv_timeout(Duration::from_millis(50));
                },
                move |_| {
                    uc.fetch_add(1, Ordering::SeqCst);
                },
            );
            if started {
                let _ = pump_tx.send(());
            }
            for _ in 0..50 {
                if !GUARD.load(Ordering::SeqCst)
                    && unhooked_count.load(Ordering::SeqCst)
                        == installed_count.load(Ordering::SeqCst)
                {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            assert!(!GUARD.load(Ordering::SeqCst));
        }
        assert_eq!(
            unhooked_count.load(Ordering::SeqCst),
            installed_count.load(Ordering::SeqCst)
        );

        // 2. Late abandoned gen-1 install must unhook itself and never clobber active gen-2 GUARD.
        let (g1_release_tx, g1_release_rx) = mpsc::channel::<()>();
        let (g1_unhook_tx, g1_unhook_rx) = mpsc::channel::<usize>();
        let g1_pump_ran = Arc::new(AtomicBool::new(false));
        let g1_pump_ran_clone = g1_pump_ran.clone();

        let g1_started = start_keystroke_hook_with(
            &GUARD,
            &LOCK,
            &GEN,
            false,
            Duration::from_millis(20),
            move || -> Result<usize, &'static str> {
                let _ = g1_release_rx.recv_timeout(Duration::from_secs(2));
                Ok(501)
            },
            move || {
                g1_pump_ran_clone.store(true, Ordering::SeqCst);
            },
            move |h| {
                let _ = g1_unhook_tx.send(h);
            },
        );
        assert!(!g1_started);
        assert!(!GUARD.load(Ordering::SeqCst));

        // Start generation 2 while generation 1 is still finishing install().
        let (g2_pump_tx, g2_pump_rx) = mpsc::channel::<()>();
        let (g2_unhook_tx, g2_unhook_rx) = mpsc::channel::<usize>();
        let g2_started = start_keystroke_hook_with(
            &GUARD,
            &LOCK,
            &GEN,
            false,
            Duration::from_secs(2),
            || -> Result<usize, &'static str> { Ok(502) },
            move || {
                let _ = g2_pump_rx.recv_timeout(Duration::from_secs(2));
            },
            move |h| {
                let _ = g2_unhook_tx.send(h);
            },
        );
        assert!(g2_started);
        assert!(GUARD.load(Ordering::SeqCst));

        // Now unblock gen-1's late install; it must unhook 501 and leave gen-2 GUARD intact.
        let _ = g1_release_tx.send(());
        assert_eq!(
            g1_unhook_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            501
        );
        assert!(!g1_pump_ran.load(Ordering::SeqCst));
        assert!(GUARD.load(Ordering::SeqCst));

        // Finally exit gen-2 pump and verify clean unhook + GUARD reset.
        let _ = g2_pump_tx.send(());
        assert_eq!(
            g2_unhook_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            502
        );
        for _ in 0..50 {
            if !GUARD.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(!GUARD.load(Ordering::SeqCst));
    }

    #[test]
    fn test_empty_samples_emit_null_and_collected_at() {
        set_runtime_keystroke_policy_enabled(true);
        let collector = KeystrokeBiometricsCollector {
            policy_enabled: true,
            shared_flag: None,
        };
        let res = collector.collect();
        for field in [
            "mean_dwell_time_ms",
            "std_dwell_time_ms",
            "mean_flight_time_ms",
            "std_flight_time_ms",
            "typing_speed_cpm",
            "backspace_ratio",
        ] {
            let val = res.metrics.get(field).expect("field should exist");
            assert!(val.is_null(), "expected {} to be null, got {:?}", field, val);
        }
        assert!(res.metrics.get("collected_at").and_then(|v| v.as_str()).is_some());
    }
}
