//! Agent health reported in the heartbeat `status` field.
//!
//! OFFLINE is never reported here: the server derives it from missing heartbeats.

use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthState {
    Healthy,
    Degraded,
    Recovering,
    Updating,
    Error,
}

impl HealthState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Recovering => "recovering",
            Self::Updating => "updating",
            Self::Error => "error",
        }
    }
}

/// What the running service currently knows about itself.
#[derive(Debug, Clone, Default)]
pub struct HealthSignals {
    /// Collectors whose last run panicked, timed out or is still hung.
    failing_collectors: BTreeSet<&'static str>,
    cycle_failures: u32,
    seal_failures: u32,
    last_cycle_ms: i64,
    /// 0 until the service starts collecting, which turns the stale check off.
    cycle_stale_after_ms: i64,
}

impl HealthSignals {
    const fn new() -> Self {
        Self {
            failing_collectors: BTreeSet::new(),
            cycle_failures: 0,
            seal_failures: 0,
            last_cycle_ms: 0,
            cycle_stale_after_ms: 0,
        }
    }

    pub fn start(&mut self, now_ms: i64, collection_interval_secs: u64) {
        self.last_cycle_ms = now_ms;
        self.cycle_stale_after_ms = (collection_interval_secs
            .saturating_mul(3)
            .clamp(300, 86_400)
            * 1_000) as i64;
    }

    pub fn collector(&mut self, name: &'static str, ok: bool) {
        if ok {
            self.failing_collectors.remove(name);
        } else {
            self.failing_collectors.insert(name);
        }
    }

    pub fn cycle_finished(&mut self, now_ms: i64, consecutive_failures: u32) {
        self.last_cycle_ms = now_ms;
        self.cycle_failures = consecutive_failures;
    }

    pub fn seal_failures(&mut self, consecutive_failures: u32) {
        self.seal_failures = consecutive_failures;
    }

    /// Most serious condition first. `was_unreachable` means earlier heartbeats failed.
    pub fn evaluate(
        &self,
        now_ms: i64,
        spool_critical: bool,
        update_pending: bool,
        was_unreachable: bool,
    ) -> HealthState {
        let cycle_stale = self.cycle_stale_after_ms > 0
            && now_ms.saturating_sub(self.last_cycle_ms) > self.cycle_stale_after_ms;
        if self.cycle_failures > 0 || self.seal_failures > 0 {
            HealthState::Error
        } else if update_pending {
            HealthState::Updating
        } else if spool_critical || cycle_stale || !self.failing_collectors.is_empty() {
            HealthState::Degraded
        } else if was_unreachable {
            HealthState::Recovering
        } else {
            HealthState::Healthy
        }
    }
}

static SIGNALS: Mutex<HealthSignals> = Mutex::new(HealthSignals::new());

pub fn signals() -> MutexGuard<'static, HealthSignals> {
    SIGNALS.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_follow_signals_and_clear_again() {
        let mut s = HealthSignals::new();
        assert_eq!(
            s.evaluate(i64::MAX, false, false, false),
            HealthState::Healthy
        );
        assert_eq!(s.evaluate(0, false, false, true), HealthState::Recovering);
        assert_eq!(s.evaluate(0, true, false, true), HealthState::Degraded);
        assert_eq!(s.evaluate(0, true, true, true), HealthState::Updating);

        s.collector("dns-monitor", false);
        assert_eq!(s.evaluate(0, false, false, false), HealthState::Degraded);
        s.collector("dns-monitor", true);
        assert_eq!(s.evaluate(0, false, false, false), HealthState::Healthy);

        s.seal_failures(1);
        assert_eq!(s.evaluate(0, false, true, false), HealthState::Error);
        s.seal_failures(0);
        s.cycle_finished(0, 2);
        assert_eq!(s.evaluate(0, false, false, false), HealthState::Error);
        s.cycle_finished(0, 0);
        assert_eq!(s.evaluate(0, false, false, false), HealthState::Healthy);
    }

    #[test]
    fn stalled_collection_is_degraded_after_the_threshold() {
        let mut s = HealthSignals::new();
        s.start(1_000, 60);
        assert_eq!(
            s.evaluate(301_000, false, false, false),
            HealthState::Healthy
        );
        assert_eq!(
            s.evaluate(301_001, false, false, false),
            HealthState::Degraded
        );
        s.cycle_finished(301_001, 0);
        assert_eq!(
            s.evaluate(301_002, false, false, false),
            HealthState::Healthy
        );
    }
}
