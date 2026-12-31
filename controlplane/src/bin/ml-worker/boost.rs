//! Gradient-boosted trees for two classes, written directly as `.fwt`. Splits are found on the
//! same integers the sensor compares, so nothing is converted or rounded afterwards, and the
//! same rows in the same order always give the same model.

use fw_model::tree::write::{encode, TreeNode};
use fw_model::{abi::MISSING, SCORE_ONE};

pub type Vector = [i32; fw_model::N_FEATURES];

/// The limits of the smallest device; see `Limits::EDGE`.
const TREES: usize = 64;
const DEPTH: u16 = 6;
const RATE: f64 = 0.2;
const L2: f64 = 1.0;
/// Fewer rows than this prove nothing, whatever they weigh.
const MIN_ROWS: u32 = 20;
const MIN_GAIN: f64 = 1e-6;
/// Margins in the file: 4096 = 1.0.
const ONE: f64 = 4096.0;
/// The score table covers margins from -16 to 16.
const LUT_MIN: i32 = -16 * 4096;
const LUT_SHIFT: u16 = 9;
const BINS: usize = 256;
const NO_VALUE: u8 = 255;
const SETTLED: u16 = u16::MAX;

pub struct Row<'a> {
    pub x: &'a Vector,
    pub malicious: bool,
    pub weight: f64,
}

/// A row goes left if its value is below `cuts[k]`, that is, if its bin is at most `k`.
struct Column {
    feature: u16,
    cuts: Vec<i32>,
    bins: Vec<u8>,
}

impl Column {
    /// None if the feature is the same everywhere.
    fn new(feature: usize, rows: &[Row]) -> Option<Self> {
        let mut values: Vec<i32> = (rows.iter().map(|r| r.x[feature]))
            .filter(|v| *v != MISSING)
            .collect();
        let gaps = values.len() < rows.len();
        values.sort_unstable();
        // At most 253 values that divide the rows evenly, and then the middle between them.
        let step = values.len().div_ceil(253).max(1);
        let all = values.clone();
        values.dedup();
        if values.len() > 253 {
            values = all.into_iter().step_by(step).collect();
            values.dedup();
        }
        let middle = |w: &[i32]| ((i64::from(w[0]) + i64::from(w[1])).div_euclid(2) + 1) as i32;
        let mut cuts: Vec<i32> = values.windows(2).map(middle).collect();
        if gaps && !values.is_empty() {
            cuts.insert(0, MISSING + 1); // tells "missing" from every value
        }
        let bin = |v: i32| match v {
            MISSING => NO_VALUE,
            v => cuts.partition_point(|c| *c <= v) as u8,
        };
        let bins = rows.iter().map(|r| bin(r.x[feature])).collect();
        (!cuts.is_empty()).then_some(Self {
            feature: feature as u16,
            cuts,
            bins,
        })
    }
}

#[derive(Clone, Copy, Default)]
struct Sum {
    gradient: f64,
    hessian: f64,
    rows: u32,
}
impl Sum {
    fn add(&mut self, o: &Self) {
        self.gradient += o.gradient;
        self.hessian += o.hessian;
        self.rows += o.rows;
    }
    fn without(&self, o: &Self) -> Self {
        Self {
            gradient: self.gradient - o.gradient,
            hessian: self.hessian - o.hessian,
            rows: self.rows - o.rows,
        }
    }
    fn quality(&self) -> f64 {
        self.gradient * self.gradient / (self.hessian + L2)
    }
    /// Higher is more malicious.
    fn tendency(&self) -> f64 {
        -self.gradient / (self.hessian + L2)
    }
    fn leaf(&self) -> TreeNode {
        TreeNode::Leaf((self.tendency() * RATE * ONE).round() as i32)
    }
}

#[derive(Clone, Copy)]
struct Split {
    gain: f64,
    column: usize,
    cut: usize,
    missing_left: bool,
}

fn best_split(column: usize, cuts: usize, bins: &[Sum], total: &Sum, best: &mut Option<Split>) {
    let missing = bins[usize::from(NO_VALUE)];
    let mut below = Sum::default();
    for (cut, bin) in bins.iter().enumerate().take(cuts) {
        below.add(bin);
        for missing_left in [false, true] {
            let mut left = below;
            if missing_left {
                left.add(&missing);
            }
            let right = total.without(&left);
            if left.rows < MIN_ROWS || right.rows < MIN_ROWS {
                continue;
            }
            // If no row lacks the value, ignorance must not count against a flow.
            if missing.rows == 0 && missing_left != (left.tendency() < right.tendency()) {
                continue;
            }
            let gain = left.quality() + right.quality() - total.quality();
            if gain > best.map_or(MIN_GAIN, |b| b.gain) {
                *best = Some(Split {
                    gain,
                    column,
                    cut,
                    missing_left,
                });
            }
        }
    }
}

fn sigmoid(margin: f64) -> f64 {
    1.0 / (1.0 + (-margin).exp())
}

/// Both classes weigh the same in total, or the few attacks would hardly count.
pub fn fit(rows: &[Row]) -> Result<Vec<u8>, &'static str> {
    let total = |malicious| -> f64 {
        let class = rows.iter().filter(|r| r.malicious == malicious);
        class.map(|r| r.weight).sum()
    };
    let share = [total(false), total(true)].map(|w| rows.len() as f64 / 2.0 / w);
    if !share.iter().all(|s| s.is_finite()) {
        return Err("both harmless and malicious flows are needed");
    }
    let weights: Vec<f64> = (rows.iter().map(|r| r.weight * share[usize::from(r.malicious)])).collect();
    let columns: Vec<Column> = (0..fw_model::N_FEATURES)
        .filter_map(|f| Column::new(f, rows))
        .collect();

    let mut margins = vec![0i64; rows.len()];
    let (mut roots, mut nodes) = (Vec::new(), Vec::new());
    for _ in 0..TREES {
        let gradients: Vec<Sum> = (rows.iter().zip(&margins).zip(&weights))
            .map(|((r, m), w)| {
                let p = sigmoid(*m as f64 / ONE);
                Sum {
                    gradient: w * (p - f64::from(u8::from(r.malicious))),
                    hessian: w * p * (1.0 - p),
                    rows: 1,
                }
            })
            .collect();
        let first = nodes.len();
        let at = grow(&columns, &gradients, &mut nodes);
        if nodes.len() == first + 1 {
            nodes.truncate(first); // nothing left to learn
            break;
        }
        roots.push(first as u32);
        for (margin, node) in margins.iter_mut().zip(at) {
            if let TreeNode::Leaf(value) = nodes[node as usize] {
                *margin += i64::from(value);
            }
        }
    }
    if roots.is_empty() {
        return Err("no feature tells malicious flows from harmless ones");
    }
    // Below 1.0, so that a threshold of 1.0 means "never".
    let lut = std::array::from_fn(|i| {
        let margin = f64::from(LUT_MIN + ((i as i32) << LUT_SHIFT)) / ONE;
        ((sigmoid(margin) * f64::from(SCORE_ONE)) as u32).min(SCORE_ONE - 1)
    });
    Ok(encode(&roots, &nodes, DEPTH, 0, (LUT_MIN, LUT_SHIFT, &lut)))
}

/// Adds one tree and returns the leaf of each row.
fn grow(columns: &[Column], gradients: &[Sum], nodes: &mut Vec<TreeNode>) -> Vec<u32> {
    let mut at = vec![nodes.len() as u32; gradients.len()];
    // Position of the row's node in `open`.
    let mut place = vec![0u16; gradients.len()];
    let mut open = vec![nodes.len()];
    nodes.push(TreeNode::Leaf(0));
    for depth in 0..=DEPTH {
        let mut totals = vec![Sum::default(); open.len()];
        for (p, g) in place.iter().zip(gradients) {
            if *p != SETTLED {
                totals[usize::from(*p)].add(g);
            }
        }
        let mut best: Vec<Option<Split>> = vec![None; open.len()];
        if depth < DEPTH {
            let mut sums = vec![Sum::default(); open.len() * BINS];
            for (c, column) in columns.iter().enumerate() {
                sums.fill(Sum::default());
                for ((p, bin), g) in place.iter().zip(&column.bins).zip(gradients) {
                    if *p != SETTLED {
                        sums[usize::from(*p) * BINS + usize::from(*bin)].add(g);
                    }
                }
                for (i, bins) in sums.as_chunks::<BINS>().0.iter().enumerate() {
                    best_split(c, column.cuts.len(), bins, &totals[i], &mut best[i]);
                }
            }
        }
        let mut next = Vec::new();
        for (i, node) in open.iter().enumerate() {
            let Some(s) = best[i] else {
                nodes[*node] = totals[i].leaf();
                continue;
            };
            nodes[*node] = TreeNode::Split {
                feature: columns[s.column].feature,
                value: columns[s.column].cuts[s.cut],
                missing_left: s.missing_left,
                left: nodes.len() as u32,
            };
            next.extend([nodes.len(), nodes.len() + 1]);
            nodes.extend([TreeNode::Leaf(0); 2]);
        }
        if next.is_empty() {
            break;
        }
        // Children stand in `next` in the order of their parents.
        let mut children = 0;
        let first: Vec<u16> = (best.iter())
            .map(|s| {
                let here = children;
                children += if s.is_some() { 2 } else { 0 };
                here
            })
            .collect();
        for (row, p) in place.iter_mut().enumerate() {
            if *p == SETTLED {
                continue;
            }
            let i = usize::from(*p);
            let Some(s) = best[i] else {
                *p = SETTLED;
                continue;
            };
            let left = match columns[s.column].bins[row] {
                NO_VALUE => s.missing_left,
                bin => usize::from(bin) <= s.cut,
            };
            *p = first[i] + u16::from(!left);
            at[row] = next[usize::from(*p)] as u32;
        }
        open = next;
    }
    at
}

#[cfg(test)]
mod tests {
    use super::*;
    use fw_model::tree::{Limits, TreeModel};
    use fw_model::FeatureVector;

    /// Repeatable noise.
    pub fn noise(seed: &mut u64) -> u32 {
        *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (*seed >> 33) as u32
    }

    fn train(n: usize, make: impl Fn(&mut u64) -> (Vector, bool)) -> (Vec<(Vector, bool)>, Vec<u8>) {
        let mut seed = 7;
        let data: Vec<_> = (0..n).map(|_| make(&mut seed)).collect();
        let rows: Vec<Row> = (data.iter())
            .map(|(x, malicious)| Row {
                x,
                malicious: *malicious,
                weight: if *malicious { 1.0 } else { 20.0 },
            })
            .collect();
        let model = fit(&rows).unwrap();
        (data, model)
    }
    fn score(model: &[u8], x: &Vector) -> u32 {
        let tree = TreeModel::parse(model, Limits::EDGE).unwrap();
        tree.eval(&FeatureVector::from_raw(all_present(x), x)).score_q16
    }
    fn all_present(x: &Vector) -> u64 {
        (0..x.len()).filter(|i| x[*i] != MISSING).map(|i| 1 << i).sum()
    }

    #[test]
    fn learns_a_rule_of_two_features_with_extreme_values() {
        let (data, model) = train(6000, |seed| {
            let mut x = [MISSING; fw_model::N_FEATURES];
            x[1] = noise(seed) as i32 % 1000;
            x[9] = [i32::MIN + 1, -5, 0, i32::MAX][noise(seed) as usize % 4];
            (x, x[1] < 100 && x[9] == i32::MAX)
        });
        assert!(data.iter().filter(|d| d.1).count() < 300);
        assert!(
            score(&model, &[MISSING; fw_model::N_FEATURES]) < 1000,
            "ignorance is no proof"
        );
        let right = |d: &&(Vector, bool)| (score(&model, &d.0) > 32_768) == d.1;
        assert_eq!(data.iter().filter(right).count(), data.len());
    }

    #[test]
    fn missing_is_a_value_of_its_own() {
        let (_, model) = train(2000, |seed| {
            let mut x = [0; fw_model::N_FEATURES];
            let gap = noise(seed).is_multiple_of(9);
            x[26] = if gap { MISSING } else { noise(seed) as i32 % 50 };
            (x, gap)
        });
        let mut x = [0; fw_model::N_FEATURES];
        assert!(score(&model, &x) < 1000);
        x[26] = MISSING;
        assert!(score(&model, &x) > 60_000);
    }

    #[test]
    fn is_repeatable_and_never_certain() {
        let make = |seed: &mut u64| {
            let mut x = [3; fw_model::N_FEATURES];
            x[7] = noise(seed) as i32;
            (x, x[7] % 3 == 0 && x[7] < 1 << 29)
        };
        let ((data, a), (_, b)) = (train(3000, make), train(3000, make));
        assert_eq!(a, b);
        assert!(data.iter().all(|d| score(&a, &d.0) < SCORE_ONE));
    }

    #[test]
    fn refuses_what_cannot_be_learned() {
        let x = [1; fw_model::N_FEATURES];
        let row = |malicious| Row {
            x: &x,
            malicious,
            weight: 1.0,
        };
        let same: Vec<Row> = (0..99).map(|i| row(i % 2 == 0)).collect();
        assert!(fit(&same).unwrap_err().contains("no feature"));
        assert!(fit(&[row(true)]).unwrap_err().contains("both"));
    }
}
