//! How well DPI keeps up: 0 = normal, 3 = it misses so much that its silence means nothing.

use crate::eve::Stats;
use std::time::{Duration, Instant};

/// Share of dropped packets from which each level applies.
const LIMITS: [f64; 3] = [0.001, 0.01, 0.05];
/// Fewer packets than this say nothing about a rate.
const ENOUGH: u64 = 100;
const CALM: Duration = Duration::from_secs(60);

pub struct Health {
    last: Option<Stats>,
    heard: Instant,
    down_after: Duration,
    level: i16,
    reason: String,
    /// Since when the drop rate has been below half of the level's limit.
    calm: Option<Instant>,
}

impl Health {
    pub fn new(down_after: Duration, now: Instant) -> Self {
        Self {
            last: None,
            heard: now,
            down_after,
            level: 0,
            reason: "normal".into(),
            calm: None,
        }
    }

    /// Whether rules are loaded, as far as is known.
    pub fn has_rules(&self) -> bool {
        self.last.is_some_and(|s| s.rules > 0)
    }

    pub fn heard(&mut self, s: Stats, now: Instant) {
        self.heard = now;
        let before = self.last.replace(s);
        if before.is_none_or(|b| b.rules != s.rules) && s.rules == 0 {
            control_api::log(
                "warn",
                "no_rules",
                "Suricata has no rules, so it cannot find anything",
            );
        }
        // Smaller totals mean that Suricata restarted.
        let base = before.filter(|b| b.packets <= s.packets && b.drops <= s.drops);
        let (packets, drops) = base.map_or((s.packets, s.drops), |b| {
            (s.packets - b.packets, s.drops - b.drops)
        });
        let rate = if packets < ENOUGH {
            0.0
        } else {
            drops as f64 / packets as f64
        };
        let level = LIMITS.iter().filter(|l| rate >= **l).count() as i16;
        if level > self.level {
            self.level = level;
            self.reason = format!("Suricata dropped {:.1}% of the packets", rate * 100.0);
            self.calm = None;
        } else if self.level > 0 && rate < LIMITS[self.level as usize - 1] / 2.0 {
            let since = *self.calm.get_or_insert(now);
            if now - since >= CALM {
                self.level = level;
                self.reason = "recovered".into();
                self.calm = None;
            }
        } else {
            self.calm = None;
        }
    }

    pub fn level(&self, now: Instant) -> (i16, String) {
        if now - self.heard > self.down_after {
            let s = self.down_after.as_secs();
            return (3, format!("no sign of life from Suricata for {s} s"));
        }
        (self.level, self.reason.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn climbs_at_once_and_comes_down_slowly() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut h = Health::new(Duration::from_secs(120), start);
        let mut total = (0, 0);
        let mut hear = |h: &mut Health, s: u64, drops: u64| {
            total = (total.0 + 1000, total.1 + drops);
            let stats = Stats {
                packets: total.0,
                drops: total.1,
                rules: 1,
            };
            h.heard(stats, at(s));
            h.level(at(s)).0
        };
        assert_eq!(
            [hear(&mut h, 0, 0), hear(&mut h, 10, 1), hear(&mut h, 20, 60)],
            [0, 1, 3]
        );
        assert_eq!(
            [hear(&mut h, 30, 0), hear(&mut h, 80, 0), hear(&mut h, 90, 0)],
            [3, 3, 0]
        );
        assert_eq!((h.level(at(210)).0, h.level(at(211)).0), (0, 3), "silence");
        // A restart: totals begin again.
        h.heard(
            Stats {
                packets: 500,
                drops: 0,
                rules: 0,
            },
            at(220),
        );
        assert_eq!((h.level(at(220)).0, h.has_rules()), (0, false));
        h.heard(
            Stats {
                packets: 510,
                drops: 9,
                rules: 0,
            },
            at(230),
        );
        assert_eq!(h.level(at(230)).0, 0, "too few packets to judge");
    }
}
