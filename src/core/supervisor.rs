//! Runs each collector on its own thread so a panic or hang in one cannot stop the others.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, TryRecvError};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

type PendingTasks<T> = HashMap<&'static str, Receiver<Result<T, String>>>;

#[derive(Debug, PartialEq)]
pub enum Outcome<T> {
    Done(T),
    /// The task panicked or its thread could not be started.
    Failed(String),
    /// The task is still running; a later `poll_late` returns its result.
    TimedOut,
}

#[derive(Debug, PartialEq)]
pub enum Late<T> {
    Idle,
    StillRunning,
    Finished(Result<T, String>),
}

/// At most one thread per task name: callers must skip a task while `poll_late` says `StillRunning`.
pub struct TaskSupervisor<T> {
    pending: Mutex<PendingTasks<T>>,
}

impl<T: Send + 'static> Default for TaskSupervisor<T> {
    fn default() -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
        }
    }
}

impl<T: Send + 'static> TaskSupervisor<T> {
    fn pending(&self) -> MutexGuard<'_, PendingTasks<T>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Collects the result of an earlier run that exceeded its timeout, so its events are not lost.
    pub fn poll_late(&self, name: &'static str) -> Late<T> {
        let mut pending = self.pending();
        let Some(rx) = pending.get(name) else {
            return Late::Idle;
        };
        let finished = match rx.try_recv() {
            Err(TryRecvError::Empty) => return Late::StillRunning,
            Ok(result) => result,
            Err(TryRecvError::Disconnected) => {
                Err("task thread ended without a result".to_string())
            }
        };
        pending.remove(name);
        Late::Finished(finished)
    }

    pub fn run(
        &self,
        name: &'static str,
        timeout: Duration,
        task: impl FnOnce() -> T + Send + 'static,
    ) -> Outcome<T> {
        let (tx, rx) = channel();
        let spawned = std::thread::Builder::new()
            .name(name.to_string())
            .spawn(move || {
                let result = catch_unwind(AssertUnwindSafe(task)).map_err(|panic| {
                    panic
                        .downcast_ref::<&str>()
                        .map(|s| s.to_string())
                        .or_else(|| panic.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "unknown panic".to_string())
                });
                let _ = tx.send(result);
            });
        if let Err(e) = spawned {
            return Outcome::Failed(format!("could not start thread: {e}"));
        }
        match rx.recv_timeout(timeout) {
            Ok(Ok(value)) => Outcome::Done(value),
            Ok(Err(message)) => Outcome::Failed(message),
            Err(RecvTimeoutError::Disconnected) => {
                Outcome::Failed("task thread ended without a result".to_string())
            }
            Err(RecvTimeoutError::Timeout) => {
                self.pending().insert(name, rx);
                Outcome::TimedOut
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_is_contained_and_next_run_succeeds() {
        let s = TaskSupervisor::<u32>::default();
        let long = Duration::from_secs(5);
        assert_eq!(
            s.run("t", long, || panic!("boom")),
            Outcome::Failed("boom".to_string())
        );
        assert_eq!(s.poll_late("t"), Late::Idle);
        assert_eq!(s.run("t", long, || 7), Outcome::Done(7));
    }

    #[test]
    fn hung_task_is_reported_and_its_late_result_is_kept() {
        let s = TaskSupervisor::<u32>::default();
        let (release, wait) = channel::<()>();
        let outcome = s.run("slow", Duration::from_millis(20), move || {
            let _ = wait.recv();
            42
        });
        assert_eq!(outcome, Outcome::TimedOut);
        assert_eq!(s.poll_late("slow"), Late::StillRunning);
        // Other tasks are unaffected while one hangs.
        assert_eq!(
            s.run("other", Duration::from_secs(5), || 1),
            Outcome::Done(1)
        );

        release.send(()).unwrap();
        let late = (0..500)
            .find_map(|_| match s.poll_late("slow") {
                Late::StillRunning => {
                    std::thread::sleep(Duration::from_millis(10));
                    None
                }
                other => Some(other),
            })
            .expect("late result never arrived");
        assert_eq!(late, Late::Finished(Ok(42)));
        assert_eq!(s.poll_late("slow"), Late::Idle);
    }
}
