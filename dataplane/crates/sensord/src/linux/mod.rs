pub mod control;
pub mod hot;
pub mod kernel_side;
pub mod realtime;
pub mod socket;

use crate::telemetry::Tracker;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The same clock as `bpf_ktime_get_ns()`.
pub fn now_ns() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `t` is a valid timespec; CLOCK_MONOTONIC always exists.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

/// Collects decisions for the control plane. Runs for ever, at normal priority.
pub fn collect(
    shared: &hot::Shared,
    tracker: &Arc<Mutex<Tracker>>,
    flows: &kernel_side::FlowMap,
) -> ! {
    let mut round = 0u32;
    loop {
        std::thread::sleep(Duration::from_millis(100));
        round = round.wrapping_add(1);
        let mut t = tracker.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(j) = shared.judged.as_ref().and_then(|q| q.pop()) {
            t.judged(&j);
        }
        if round.is_multiple_of(20) {
            t.sweep(now_ns(), |key| flows.get(key, 0).ok());
        }
    }
}

pub use crate::log;
