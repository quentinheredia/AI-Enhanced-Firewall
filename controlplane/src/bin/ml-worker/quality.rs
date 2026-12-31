//! How good a model is on labelled flows, and which thresholds it may have.

use crate::boost::Vector;
use fw_model::tree::TreeModel;
use fw_model::{FeatureVector, Thresholds, Verdict, SCORE_ONE};
use serde_json::{json, Value};

/// Limits from docs/07-model-harness.md, gate 4.
pub const MAX_BLOCKED: f64 = 1e-4;
pub const MAX_ESCALATED: f64 = 0.02;
pub const MIN_RECALL: f64 = 0.9;
/// However well the test went, blocking needs a score of 0.5, and suspicion one of 0.1.
const DROP_FLOOR: u32 = SCORE_ONE / 2;
const ESCALATE_FLOOR: u32 = SCORE_ONE / 10;

pub struct Flow {
    /// Seconds since 1970.
    pub started: i64,
    pub vectors: Vec<Vector>,
    pub malicious: bool,
    /// For how many flows it stands.
    pub weight: f64,
}

pub struct Model {
    pub tree: TreeModel,
    pub escalate: u32,
    pub drop: u32,
}

pub fn feature_vector(x: &Vector) -> FeatureVector {
    let present = |i: &usize| x[*i] != fw_model::abi::MISSING;
    let valid = (0..x.len()).filter(present).map(|i| 1 << i).sum();
    FeatureVector::from_raw(valid, x)
}

pub fn unpack(stored: &[u8]) -> Vec<Vector> {
    let vector = |b: &[u8; size_of::<Vector>()]| {
        std::array::from_fn(|i| {
            let at = 4 * i;
            i32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
        })
    };
    let vectors = stored.as_chunks::<{ size_of::<Vector>() }>().0;
    vectors.iter().map(vector).collect()
}

/// A flow is blocked or suspected as soon as one of its decisions says so: the highest counts.
pub fn score(tree: &TreeModel, vectors: &[Vector]) -> u32 {
    let scores = vectors.iter().map(|x| tree.eval(&feature_vector(x)).score_q16);
    scores.max().unwrap_or(0)
}

impl Model {
    pub fn verdict(&self, score: u32) -> Verdict {
        Thresholds::new(self.escalate, self.drop).map_or(Verdict::Allow, |t| t.map(score))
    }
}

/// A rate that is measured on flows of different weight.
#[derive(Clone, Copy, Debug)]
pub struct Rate {
    pub rate: f64,
    /// 95% certain to be above the true rate.
    pub bound: f64,
}

/// `squares` is the sum of the squared weights: few heavy flows prove less than many light ones.
fn rate(hit: f64, all: f64, squares: f64) -> Rate {
    if all == 0.0 {
        return Rate {
            rate: 0.0,
            bound: 1.0,
        };
    }
    let (rate, flows) = (hit / all, all * all / squares);
    Rate {
        rate,
        bound: (upper((rate * flows).ceil() as u32) / flows).min(1.0),
    }
}

/// The largest mean at which `k` or fewer events still have a probability of 5% (Poisson).
fn upper(k: u32) -> f64 {
    let at_most_k = |mean: f64| {
        let mut term = -mean;
        let mut sum = term.exp();
        for i in 1..=k {
            term += (mean / f64::from(i)).ln();
            sum += term.exp();
        }
        sum
    };
    let (mut low, mut high) = (f64::from(k), 2.0 * f64::from(k) + 10.0);
    for _ in 0..60 {
        let middle = f64::midpoint(low, high);
        if at_most_k(middle) > 0.05 {
            low = middle;
        } else {
            high = middle;
        }
    }
    high
}

/// The lowest threshold at which the share of harmless flows that reach it is still acceptable.
fn lowest(harmless: &mut [(u32, f64)], acceptable: impl Fn(Rate) -> bool) -> Option<u32> {
    harmless.sort_unstable_by_key(|f| std::cmp::Reverse(f.0));
    let all: f64 = harmless.iter().map(|(_, w)| w).sum();
    let squares: f64 = harmless.iter().map(|(_, w)| w * w).sum();
    if !acceptable(rate(0.0, all, squares)) {
        return None;
    }
    let mut hit = 0.0;
    for same in harmless.chunk_by(|a, b| a.0 == b.0) {
        hit += same.iter().map(|(_, w)| w).sum::<f64>();
        if !acceptable(rate(hit, all, squares)) {
            return Some(same[0].0 + 1);
        }
    }
    Some(1)
}

/// Chooses the thresholds. If there are too few harmless flows to prove that blocking is safe,
/// the model may only suspect.
pub fn with_thresholds(tree: TreeModel, golden: &[Flow]) -> Model {
    let mut harmless: Vec<(u32, f64)> = (golden.iter().filter(|f| !f.malicious))
        .map(|f| (score(&tree, &f.vectors), f.weight))
        .collect();
    let drop = lowest(&mut harmless, |r| r.bound <= MAX_BLOCKED)
        .filter(|d| *d < SCORE_ONE)
        .map_or(Thresholds::NEVER_DROP, |d| d.max(DROP_FLOOR));
    // Half the limit, because live traffic will not be exactly like the test.
    let escalate = lowest(&mut harmless, |r| r.rate <= MAX_ESCALATED / 2.0)
        .unwrap_or(SCORE_ONE)
        .clamp(ESCALATE_FLOOR, SCORE_ONE)
        .min(drop);
    Model { tree, escalate, drop }
}

pub struct Quality {
    pub harmless: usize,
    pub malicious: usize,
    /// Share of malicious flows that were blocked or suspected.
    pub recall: f64,
    pub blocked: Rate,
    pub escalated: Rate,
}

impl Quality {
    pub fn of(model: &Model, flows: &[Flow]) -> Self {
        let (mut harmless, mut malicious, mut found) = (0, 0, 0);
        let (mut all, mut squares, mut blocked, mut escalated) = (0.0, 0.0, 0.0, 0.0);
        for f in flows {
            let verdict = model.verdict(score(&model.tree, &f.vectors));
            if f.malicious {
                malicious += 1;
                found += usize::from(verdict != Verdict::Allow);
                continue;
            }
            harmless += 1;
            all += f.weight;
            squares += f.weight * f.weight;
            match verdict {
                Verdict::Drop => blocked += f.weight,
                Verdict::Escalate => escalated += f.weight,
                Verdict::Allow => {}
            }
        }
        Self {
            harmless,
            malicious,
            recall: f64::from(found as u32) / f64::from(malicious.max(1) as u32),
            blocked: rate(blocked, all, squares),
            escalated: rate(escalated, all, squares),
        }
    }

    pub fn json(&self) -> Value {
        json!({
            "harmless": self.harmless, "malicious": self.malicious, "recall": self.recall,
            "blocked_harmless": self.blocked.rate, "blocked_harmless_upper": self.blocked.bound,
            "escalated_harmless": self.escalated.rate,
        })
    }

    /// Why the model must not be used, given how the active one did on the same flows.
    pub fn faults(&self, model: &Model, active: Option<&Self>) -> Vec<String> {
        let mut faults = Vec::new();
        let percent = |x: f64| format!("{:.2}%", x * 100.0);
        if self.recall < MIN_RECALL {
            faults.push(format!(
                "finds only {} of the malicious flows, below {}",
                percent(self.recall),
                percent(MIN_RECALL)
            ));
        }
        if let Some(a) = active.filter(|a| self.recall < a.recall) {
            faults.push(format!(
                "finds {} of the malicious flows, the active model {}",
                percent(self.recall),
                percent(a.recall)
            ));
        }
        if self.escalated.rate > MAX_ESCALATED {
            faults.push(format!(
                "suspects {} of the harmless flows, above {}",
                percent(self.escalated.rate),
                percent(MAX_ESCALATED)
            ));
        }
        // Below that, but not yet proven, is no fault: the comparison then waits for more flows.
        if self.blocked.rate > MAX_BLOCKED {
            faults.push(format!(
                "blocks {:.4}% of the harmless flows, above {:.4}%",
                self.blocked.rate * 100.0,
                MAX_BLOCKED * 100.0
            ));
        }
        // A model that blocks when it knows nothing would cut all traffic if extraction fails.
        let nothing = [fw_model::abi::MISSING; fw_model::N_FEATURES];
        if model.verdict(score(&model.tree, &[nothing])) == Verdict::Drop {
            faults.push("blocks flows about which nothing is known".into());
        }
        faults
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_match_the_tables() {
        // Exact Poisson limits.
        for (k, limit) in [(0, 2.996), (1, 4.744), (5, 10.513), (100, 118.08)] {
            assert!((upper(k) - limit).abs() < 0.01, "{k}: {}", upper(k));
        }
        assert!(rate(0.0, 30_000.0, 30_000.0).bound <= 1e-4);
        assert!(rate(0.0, 29_000.0, 29_000.0).bound > 1e-4);
        // The same number of flows, but a tenth of them stands for all others.
        assert!(rate(0.0, 30_000.0, 300_000.0).bound > 1e-4);
        assert!(rate(0.0, 0.0, 0.0).bound >= 1.0);
    }

    #[test]
    fn thresholds_are_the_lowest_that_are_safe() {
        let mut flows: Vec<(u32, f64)> = (0..100).map(|i| (i * 10, 1.0)).collect();
        assert_eq!(lowest(&mut flows, |r| r.rate <= 0.02), Some(971));
        assert_eq!(lowest(&mut flows, |r| r.rate <= 1.0), Some(1));
        assert_eq!(lowest(&mut flows, |r| r.bound <= 1e-4), None);
        flows.iter_mut().for_each(|f| f.0 = 7);
        assert_eq!(lowest(&mut flows, |r| r.rate <= 0.02), Some(8));
    }
}
