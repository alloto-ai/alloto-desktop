//! Bounded probe workers for WSL distribution share roots.
//!
//! A wedged Windows network provider can block `GetFileAttributesW` past the
//! five second fallback budget, and `CancelSynchronousIo` is best-effort. The
//! fallback spelling must still be probed in its own independent worker, while
//! hung workers stay accounted in a bounded pool instead of accumulating
//! unbounded threads. This module is platform-neutral (the Windows probe
//! callback lives in [`super::win`]) so the timeout and fallback behavior is
//! exercised by local synthetic tests.

#![cfg_attr(not(any(windows, test)), allow(dead_code))]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::io::AsRawHandle;

use crate::setup::types::{ErrorCode, Issue};

/// Maximum number of probe workers that may exist at once, counting both an
/// active probe that is still awaited and a timed-out worker still blocked in
/// the operating system call.
pub(crate) const MAX_OUTSTANDING_PROBES: usize = 4;

/// How long a cancelled worker gets to finish before its slot stays accounted.
#[cfg(windows)]
const CANCEL_GRACE: Duration = Duration::from_secs(1);

struct Attempt {
    receiver: mpsc::Receiver<bool>,
    handle: Option<JoinHandle<()>>,
    done: Arc<AtomicBool>,
}

impl Attempt {
    fn is_finished(&self) -> bool {
        self.done.load(Ordering::SeqCst)
            || self
                .handle
                .as_ref()
                .is_some_and(|handle| handle.is_finished())
    }

    fn join(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }

    #[cfg(windows)]
    fn cancel_io(&self) {
        if let Some(handle) = &self.handle {
            // `JoinHandle::as_raw_handle` is the Win32 thread handle on Windows.
            let raw = handle.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
            unsafe {
                windows_sys::Win32::System::IO::CancelSynchronousIo(raw);
            }
        }
    }

    #[cfg(not(windows))]
    fn cancel_io(&self) {}
}

struct PoolState {
    active: usize,
    outstanding: Vec<Attempt>,
}

/// A bounded pool of independent probe workers.
pub(crate) struct ProbePool {
    limit: usize,
    state: Mutex<PoolState>,
}

impl ProbePool {
    pub(crate) const fn new() -> Self {
        Self::with_limit(MAX_OUTSTANDING_PROBES)
    }

    pub(crate) const fn with_limit(limit: usize) -> Self {
        Self {
            limit,
            state: Mutex::new(PoolState {
                active: 0,
                outstanding: Vec::new(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, PoolState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn reap(&self, state: &mut PoolState) {
        let mut index = 0;
        while index < state.outstanding.len() {
            if state.outstanding[index].is_finished() {
                let mut finished = state.outstanding.remove(index);
                finished.join();
            } else {
                index += 1;
            }
        }
    }

    /// Run one probe callback in an independent worker and wait at most
    /// `timeout` for its `bool` answer. `Err(FileBusy)` means the wait timed
    /// out, the worker did not answer, or the bounded worker budget is full;
    /// the caller may still probe another, independent root when a slot is
    /// available.
    pub(crate) fn probe<F>(&self, timeout: Duration, task: F) -> Result<bool, Issue>
    where
        F: FnOnce() -> bool + Send + 'static,
    {
        {
            let mut state = self.lock();
            self.reap(&mut state);
            if state.active + state.outstanding.len() >= self.limit {
                return Err(Issue::new(
                    ErrorCode::FileBusy,
                    "The WSL share probe worker limit is already waiting; nothing was read or changed.",
                ));
            }
            state.active += 1;
        }

        let (sender, receiver) = mpsc::channel();
        let done = Arc::new(AtomicBool::new(false));
        let thread_done = Arc::clone(&done);
        struct DoneGuard(Arc<AtomicBool>);
        impl Drop for DoneGuard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let handle = match thread::Builder::new()
            .name("alloto-wsl-share-probe".to_owned())
            .spawn(move || {
                let _guard = DoneGuard(thread_done);
                let result = task();
                let _ = sender.send(result);
            }) {
            Ok(handle) => handle,
            Err(_) => {
                let mut state = self.lock();
                state.active = state.active.saturating_sub(1);
                return Err(Issue::new(
                    ErrorCode::FileBusy,
                    "The WSL share probe could not start; nothing was read or changed.",
                ));
            }
        };
        let mut attempt = Attempt {
            receiver,
            handle: Some(handle),
            done,
        };

        match attempt.receiver.recv_timeout(timeout) {
            Ok(result) => {
                self.finish_active();
                attempt.join();
                Ok(result)
            }
            Err(RecvTimeoutError::Disconnected) => {
                self.finish_active();
                attempt.join();
                Err(Issue::new(
                    ErrorCode::FileBusy,
                    "The WSL share probe did not answer; nothing was read or changed.",
                ))
            }
            Err(RecvTimeoutError::Timeout) => {
                attempt.cancel_io();
                #[cfg(windows)]
                let grace = Instant::now() + CANCEL_GRACE;
                #[cfg(not(windows))]
                let grace = Instant::now();
                while !attempt.done.load(Ordering::SeqCst) && Instant::now() < grace {
                    thread::sleep(Duration::from_millis(5));
                }
                if attempt.done.load(Ordering::SeqCst) {
                    self.finish_active();
                    attempt.join();
                } else {
                    // Keep this one cancelled worker accounted; another call
                    // cannot exceed the bounded budget. The fallback root is
                    // still independently probeable while a slot remains.
                    let mut state = self.lock();
                    state.active = state.active.saturating_sub(1);
                    state.outstanding.push(attempt);
                }
                Err(Issue::new(
                    ErrorCode::FileBusy,
                    "The WSL share probe timed out; trying the other share spelling.",
                ))
            }
        }
    }

    fn finish_active(&self) {
        let mut state = self.lock();
        state.active = state.active.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::paths::wsl_paths::{
        WslDriveMount, WslRuntimeProof, WslShareKind, resolve_share_root_with,
    };
    use std::sync::Condvar;

    type Gate = Arc<(Mutex<bool>, Condvar)>;

    fn gate() -> Gate {
        Arc::new((Mutex::new(false), Condvar::new()))
    }

    fn open_gate(gate: &Gate) {
        let (lock, condvar) = &**gate;
        *lock.lock().unwrap() = true;
        condvar.notify_all();
    }

    fn wait_on_gate(gate: Gate) -> bool {
        let (lock, condvar) = &*gate;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = condvar.wait(released).unwrap();
        }
        true
    }

    fn proof() -> WslRuntimeProof {
        WslRuntimeProof::new(
            "Ubuntu-22.04",
            "12345678-1234-5678-9abc-123456789abc",
            "/home/alice",
            vec![WslDriveMount::new("/mnt/c", 'C').unwrap()],
            true,
        )
        .unwrap()
    }

    #[test]
    fn hung_primary_is_bounded_but_independent_fallback_still_answers() {
        let pool = ProbePool::with_limit(2);
        let hang = gate();
        // Primary times out and its worker remains accounted in the pool.
        let error = pool
            .probe(Duration::from_millis(20), {
                let hang = Arc::clone(&hang);
                move || wait_on_gate(hang)
            })
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::FileBusy);
        assert!(error.message.contains("timed out"));

        // The fallback has its own worker slot and is not blocked behind the
        // still-hung primary worker.
        assert!(pool.probe(Duration::from_millis(200), || true).unwrap());
        open_gate(&hang);
    }

    #[test]
    fn fallback_through_share_root_resolution_is_genuinely_independent() {
        let proof = proof();
        let pool = ProbePool::with_limit(2);
        let hang = gate();
        let mut probed = Vec::new();
        let root = resolve_share_root_with(&proof, |root| {
            probed.push(root.to_owned());
            if root.contains("wsl.localhost") {
                let hang = Arc::clone(&hang);
                pool.probe(Duration::from_millis(20), move || wait_on_gate(hang))
            } else {
                pool.probe(Duration::from_millis(200), || true)
            }
        })
        .unwrap();
        assert_eq!(
            probed,
            vec![
                r"\\wsl.localhost\Ubuntu-22.04".to_owned(),
                r"\\wsl$\Ubuntu-22.04".to_owned(),
            ]
        );
        assert_eq!(root.kind(), WslShareKind::LegacyDollar);
        assert_eq!(root.root_unc(), r"\\wsl$\Ubuntu-22.04");
        open_gate(&hang);
    }

    #[test]
    fn worker_budget_is_bounded_and_reclaimed_after_a_hung_probe_finishes() {
        let pool = ProbePool::with_limit(2);
        let first = gate();
        let second = gate();
        let spawned = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        for hang in [&first, &second] {
            let count = Arc::clone(&spawned);
            let error = pool
                .probe(Duration::from_millis(15), {
                    let hang = Arc::clone(hang);
                    move || {
                        count.fetch_add(1, Ordering::SeqCst);
                        wait_on_gate(hang)
                    }
                })
                .unwrap_err();
            assert_eq!(error.code, ErrorCode::FileBusy);
        }
        assert_eq!(spawned.load(Ordering::SeqCst), 2);

        // Both slots are held by hung workers. A third probe is refused
        // without spawning another thread.
        let error = pool
            .probe(Duration::from_millis(15), {
                let count = Arc::clone(&spawned);
                move || {
                    count.fetch_add(1, Ordering::SeqCst);
                    true
                }
            })
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::FileBusy);
        assert_eq!(spawned.load(Ordering::SeqCst), 2);

        // Once the hung workers return, finished slots are reaped and the
        // budget is available again.
        open_gate(&first);
        open_gate(&second);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match pool.probe(Duration::from_millis(200), || true) {
                Ok(true) => break,
                Ok(false) => panic!("expected a successful probe"),
                Err(_) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("pool did not reclaim finished workers: {error:?}"),
            }
        }
    }

    #[test]
    fn an_aborted_closure_never_touches_the_fallback_root() {
        let proof = proof();
        let mut probed = Vec::new();
        let mut aborted = false;
        let error = resolve_share_root_with(&proof, |root| {
            if aborted {
                return Err(Issue::new(ErrorCode::FileBusy, "aborted fallback"));
            }
            probed.push(root.to_owned());
            // The first root attempt consumes the observation; the next
            // attempt is refused before any second root probe occurs.
            aborted = true;
            Err(Issue::new(ErrorCode::FileBusy, "running observation stale"))
        })
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::FileBusy);
        assert_eq!(probed, vec![r"\\wsl.localhost\Ubuntu-22.04".to_owned()]);
    }

    #[test]
    fn primary_answer_controls_whether_the_fallback_is_probed() {
        let pool = ProbePool::with_limit(2);
        let calls = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let record = |label: &'static str, answer: bool| {
            let calls = Arc::clone(&calls);
            move || {
                calls.lock().unwrap().push(label);
                answer
            }
        };

        // A reachable primary answers true and the fallback is never started.
        assert!(
            pool.probe(Duration::from_millis(200), record("primary", true))
                .unwrap()
        );
        assert_eq!(*calls.lock().unwrap(), vec!["primary"]);

        // A reachable answer of false lets the independent fallback answer.
        calls.lock().unwrap().clear();
        assert!(
            !pool
                .probe(Duration::from_millis(200), record("primary", false))
                .unwrap()
        );
        assert!(
            pool.probe(Duration::from_millis(200), record("fallback", true))
                .unwrap()
        );
        assert_eq!(*calls.lock().unwrap(), vec!["primary", "fallback"]);
    }
}
