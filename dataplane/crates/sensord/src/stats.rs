//! Fixed-size latency histogram: 1 us steps to 100 us, 10 us steps to 10 ms, overflow.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

const FINE: usize = 100;
const COARSE: usize = 990;
const BUCKETS: usize = FINE + COARSE + 1;

pub struct Histogram([AtomicU64; BUCKETS]);

impl Default for Histogram {
    fn default() -> Self {
        Self(std::array::from_fn(|_| AtomicU64::new(0)))
    }
}

impl Histogram {
    pub fn record(&self, ns: u64) {
        let us = ns.div_ceil(1000).max(1);
        let i = match us {
            1..=100 => us as usize - 1,
            101..=10_000 => FINE + (us as usize - 101) / 10,
            _ => BUCKETS - 1,
        };
        self.0[i].fetch_add(1, Relaxed);
    }
    /// Non-empty buckets as `[upper bound in us, count]`.
    pub fn buckets(&self) -> Vec<(u64, u64)> {
        self.0
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let upper = match i {
                    0..FINE => i as u64 + 1,
                    _ if i < BUCKETS - 1 => 110 + 10 * (i - FINE) as u64,
                    _ => u64::from(u32::MAX),
                };
                (upper, c.load(Relaxed))
            })
            .filter(|(_, c)| *c > 0)
            .collect()
    }
    pub fn reset(&self) {
        self.0.iter().for_each(|c| c.store(0, Relaxed));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upper_bounds_contain_the_value() {
        for (ns, upper) in [
            (0, 1),
            (1000, 1),
            (1001, 2),
            (100_000, 100),
            (100_001, 110),
            (110_000, 110),
            (110_001, 120),
            (10_000_000, 10_000),
            (10_000_001, u64::from(u32::MAX)),
        ] {
            let h = Histogram::default();
            h.record(ns);
            assert_eq!(h.buckets(), [(upper, 1)], "{ns} ns");
        }
    }
}
