//! Real-time priority for the decision thread, and the safeguards that go with it.
//!
//! A real-time thread runs before every normal thread, so one that never sleeps would take
//! its CPU core away from everything else, packet processing included. Two limits prevent it:
//! * [`Pacer`]: the thread rests briefly after every 2 ms of uninterrupted work.
//! * If it does not (a stuck model), the kernel sends SIGXCPU after 0.3 s of CPU time without
//!   a sleep, and the handler returns the thread to normal priority for good.

use super::now_ns;
use std::io::{Error, Result};
use std::sync::atomic::{AtomicI32, AtomicU8, Ordering::SeqCst};
use std::time::Duration;

/// Above normal threads, below the kernel's threaded interrupt handlers (50).
const PRIORITY: i32 = 10;
const STUCK_US: libc::rlim_t = 300_000;
const WORK_NS: u64 = 2_000_000;
const REST: Duration = Duration::from_micros(200);
/// A poll that took longer than this slept, which counts as a rest.
const SLEPT_NS: u64 = 50_000;

const OFF: u8 = 0;
const ON: u8 = 1;
const DEMOTED: u8 = 2;
const DEMOTED_REPORTED: u8 = 3;
static STATE: AtomicU8 = AtomicU8::new(OFF);
static THREAD: AtomicI32 = AtomicI32::new(0);

/// Raw system call: musl's sched_setscheduler() only returns ENOSYS.
fn set_scheduler(thread: i32, policy: i32, priority: i32) -> Result<()> {
    // SAFETY: the kernel reads one int, struct sched_param, from a valid pointer.
    match unsafe { libc::syscall(libc::SYS_sched_setscheduler, thread, policy, &priority) } {
        0 => Ok(()),
        _ => Err(Error::last_os_error()),
    }
}

fn check(result: i32) -> Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(Error::last_os_error())
    }
}

/// Async-signal-safe: atomics and one system call. Preserves errno.
extern "C" fn on_stuck(_: libc::c_int) {
    // SAFETY: errno's location is always valid.
    let errno = unsafe { *libc::__errno_location() };
    if set_scheduler(THREAD.load(SeqCst), libc::SCHED_OTHER, 0).is_ok() {
        STATE.store(DEMOTED, SeqCst);
    }
    // SAFETY: as above.
    unsafe { *libc::__errno_location() = errno };
}

fn mask_signal(how: i32) {
    // SAFETY: `set` is initialised by sigemptyset before use.
    unsafe {
        let mut set = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGXCPU);
        libc::pthread_sigmask(how, &set, std::ptr::null_mut());
    }
}

/// Call in the main thread before starting others. The signal then reaches the decision
/// thread itself: on a single core the others might not get to run.
pub fn prepare() {
    mask_signal(libc::SIG_BLOCK);
}

/// Raises the calling thread. The safeguard is in place before the priority is.
pub fn enable() -> Result<()> {
    // SAFETY: gettid has no preconditions. Thread IDs fit in i32.
    THREAD.store(unsafe { libc::syscall(libc::SYS_gettid) } as i32, SeqCst);
    // SAFETY: all structures are valid; the handler is async-signal-safe.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = on_stuck as extern "C" fn(libc::c_int) as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        check(libc::sigaction(
            libc::SIGXCPU,
            &action,
            std::ptr::null_mut(),
        ))?;
        let mut limit: libc::rlimit = std::mem::zeroed();
        check(libc::getrlimit(libc::RLIMIT_RTTIME, &mut limit))?;
        limit.rlim_cur = STUCK_US.min(limit.rlim_max);
        check(libc::setrlimit(libc::RLIMIT_RTTIME, &limit))?;
    }
    mask_signal(libc::SIG_UNBLOCK);
    STATE.store(ON, SeqCst);
    set_scheduler(0, libc::SCHED_FIFO, PRIORITY).inspect_err(|_| STATE.store(OFF, SeqCst))
}

pub fn is_on() -> bool {
    STATE.load(SeqCst) == ON
}

/// True once after a demotion.
pub fn take_demotion() -> bool {
    STATE
        .compare_exchange(DEMOTED, DEMOTED_REPORTED, SeqCst, SeqCst)
        .is_ok()
}

/// Makes a busy real-time thread leave room for others. Does nothing at normal priority.
pub struct Pacer {
    since: u64,
}

impl Pacer {
    pub fn new() -> Self {
        Self { since: now_ns() }
    }
    /// True when 2 ms of work are done. The caller finishes up and calls [`Self::rest`].
    pub fn is_due(&self, now: u64) -> bool {
        now.saturating_sub(self.since) > WORK_NS
    }
    pub fn rest(&mut self) {
        if is_on() {
            std::thread::sleep(REST);
        }
        self.since = now_ns();
    }
    /// Runs something that may sleep, such as poll.
    pub fn waiting<T>(&mut self, wait: impl FnOnce() -> T) -> T {
        let before = now_ns();
        let result = wait();
        let now = now_ns();
        if now - before > SLEPT_NS {
            self.since = now;
        }
        result
    }
}

impl Default for Pacer {
    fn default() -> Self {
        Self::new()
    }
}
