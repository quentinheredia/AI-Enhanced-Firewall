use crate::SCORE_ONE;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Escalate,
    Drop,
}

/// Both thresholds in one word, so a reader never sees a half-applied change.
#[derive(Debug)]
pub struct Thresholds(AtomicU64);

impl Thresholds {
    pub const NEVER_DROP: u32 = SCORE_ONE + 1;

    /// None unless `0 < escalate <= drop <= NEVER_DROP`.
    pub fn new(escalate: u32, drop: u32) -> Option<Self> {
        pack(escalate, drop).map(|v| Self(AtomicU64::new(v)))
    }
    /// Returns false and changes nothing if the values are invalid.
    pub fn set(&self, escalate: u32, drop: u32) -> bool {
        match pack(escalate, drop) {
            Some(v) => {
                self.0.store(v, Ordering::Release);
                true
            }
            None => false,
        }
    }
    pub fn map(&self, score_q16: u32) -> Verdict {
        let v = self.0.load(Ordering::Acquire);
        if score_q16 >= v as u32 {
            Verdict::Drop
        } else if score_q16 >= (v >> 32) as u32 {
            Verdict::Escalate
        } else {
            Verdict::Allow
        }
    }
}

fn pack(escalate: u32, drop: u32) -> Option<u64> {
    (escalate > 0 && escalate <= drop && drop <= Thresholds::NEVER_DROP)
        .then(|| (u64::from(escalate) << 32) | u64::from(drop))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boundaries_belong_to_the_stricter_verdict() {
        let t = Thresholds::new(26_214, 62_259).unwrap();
        assert_eq!(t.map(26_213), Verdict::Allow);
        assert_eq!(t.map(26_214), Verdict::Escalate);
        assert_eq!(t.map(62_258), Verdict::Escalate);
        assert_eq!(t.map(62_259), Verdict::Drop);
    }

    #[test]
    fn never_drop_only_escalates() {
        let t = Thresholds::new(1, Thresholds::NEVER_DROP).unwrap();
        assert_eq!(t.map(SCORE_ONE), Verdict::Escalate);
    }

    #[test]
    fn invalid_values_leave_the_old_ones() {
        let t = Thresholds::new(100, 200).unwrap();
        for (e, d) in [(0, 200), (201, 200), (1, SCORE_ONE + 2)] {
            assert!(!t.set(e, d));
        }
        assert_eq!(t.map(150), Verdict::Escalate);
    }
}
