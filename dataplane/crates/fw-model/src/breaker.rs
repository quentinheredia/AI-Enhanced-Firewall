use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::*};
use std::time::Duration;

const WINDOW: u32 = 1024;
const MAX_SLOW: u32 = 10; // about 1% of the window
const MAX_ERROR_STREAK: u32 = 5;

/// Stops a model that is failing or slow. It never closes itself.
#[derive(Debug, Default)]
pub struct Breaker {
    open: AtomicBool,
    streak: AtomicU32,
    calls: AtomicU32,
    slow: AtomicU32,
}

impl Breaker {
    pub fn is_open(&self) -> bool {
        self.open.load(Acquire)
    }

    /// Returns true exactly once: on the change from closed to open.
    pub fn record(&self, ok: bool, elapsed: Duration, budget: Duration) -> bool {
        if self.calls.fetch_add(1, Relaxed).is_multiple_of(WINDOW) {
            self.slow.store(0, Relaxed);
        }
        let streak = if ok {
            self.streak.store(0, Relaxed);
            0
        } else {
            self.streak.fetch_add(1, Relaxed) + 1
        };
        let slow =
            self.slow.fetch_add(u32::from(elapsed > budget), Relaxed) + u32::from(elapsed > budget);
        (streak >= MAX_ERROR_STREAK || slow > MAX_SLOW) && !self.open.swap(true, AcqRel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const BUDGET: Duration = Duration::from_micros(100);
    const FAST: Duration = Duration::from_micros(1);
    const SLOW: Duration = Duration::from_micros(101);

    #[test]
    fn five_errors_in_a_row_open_it_once() {
        let b = Breaker::default();
        let opened: Vec<bool> = (0..7).map(|_| b.record(false, FAST, BUDGET)).collect();
        assert_eq!(opened, [false, false, false, false, true, false, false]);
        assert!(b.is_open());
    }

    #[test]
    fn a_success_resets_the_streak() {
        let b = Breaker::default();
        for i in 0..100 {
            assert!(!b.record(i % 5 == 4, FAST, BUDGET));
        }
    }

    #[test]
    fn one_percent_slow_is_tolerated_but_not_more() {
        let b = Breaker::default();
        for i in 0..10 * WINDOW {
            assert!(!b.record(true, if i % WINDOW < 10 { SLOW } else { FAST }, BUDGET));
        }
        for _ in 0..10 {
            assert!(!b.record(true, SLOW, BUDGET));
        }
        assert!(b.record(true, SLOW, BUDGET));
    }
}
