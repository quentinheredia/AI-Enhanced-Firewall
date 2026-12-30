//! Quantized-tree backend (`.fwt`). Same format and results as `harness/c/tree_eval.c`.
//! Fields are decoded from little-endian, so big-endian MIPS needs no special case.

use crate::{abi, DecisionModel, EvalError, FeatureVector, ModelWorker, RawScore};
use crate::{N_FEATURES, SCORE_ONE};
use std::sync::Arc;

const MAGIC: u32 = u32::from_le_bytes(*b"FWT1");
const LEAF: u16 = 0xFFFF;
const LUT: usize = 257;
const HEADER: usize = 24 + 4 * LUT;
const NODE: usize = 12;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub trees: u16,
    pub depth: u16,
    pub nodes: u32,
}
impl Limits {
    pub const EDGE: Self = Self {
        trees: 64,
        depth: 6,
        nodes: 8_128,
    };
    pub const STANDARD: Self = Self {
        trees: 512,
        depth: 10,
        nodes: 262_144,
    };
}

#[derive(Clone, Copy, Debug)]
struct Node {
    value: i32,
    left: u32,
    feature: u16,
    missing_left: bool,
}

#[derive(Debug)]
pub struct TreeModel {
    base_margin: i32,
    lut_min: i32,
    lut_shift: u16,
    lut: Box<[u32; LUT]>,
    roots: Box<[u32]>,
    nodes: Box<[Node]>,
    features_used: u64,
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

impl TreeModel {
    /// Checks everything evaluation relies on: sizes, limits, known features, monotonic
    /// calibration, and that each node is reached exactly once within the depth limit.
    pub fn parse(b: &[u8], limits: Limits) -> Result<Self, &'static str> {
        if b.len() < HEADER {
            return Err("truncated header");
        }
        if u32_at(b, 0) != MAGIC {
            return Err("bad magic");
        }
        if u16_at(b, 4) != abi::FEATURE_SCHEMA {
            return Err("unsupported feature schema");
        }
        let (n_trees, n_nodes) = (u16_at(b, 6), u32_at(b, 8));
        let (max_depth, lut_shift) = (u16_at(b, 12), u16_at(b, 14));
        if n_trees == 0 || n_trees > limits.trees {
            return Err("tree count over limit");
        }
        if max_depth == 0 || max_depth > limits.depth {
            return Err("declared depth over limit");
        }
        if n_nodes == 0 || n_nodes > limits.nodes {
            return Err("node count over limit");
        }
        if lut_shift > 22 {
            return Err("lut_shift out of range");
        }
        let nodes_at = HEADER + 4 * usize::from(n_trees);
        if b.len() != nodes_at + NODE * n_nodes as usize {
            return Err("size does not match header");
        }

        let mut lut = Box::new([0u32; LUT]);
        for (i, v) in lut.iter_mut().enumerate() {
            *v = u32_at(b, 24 + 4 * i);
        }
        if lut.iter().any(|v| *v > SCORE_ONE) {
            return Err("LUT value above 1.0");
        }
        if lut.windows(2).any(|w| w[1] < w[0]) {
            return Err("LUT not monotonic");
        }

        // Depth 0 = not reached. Children always follow their parent, so one forward pass
        // finds every depth and cycles cannot exist.
        let mut depth = vec![0u16; n_nodes as usize];
        let mut roots = Vec::with_capacity(usize::from(n_trees));
        for t in 0..usize::from(n_trees) {
            let root = u32_at(b, HEADER + 4 * t);
            match depth.get_mut(root as usize) {
                None => return Err("root out of range"),
                Some(d) if *d != 0 => return Err("shared root"),
                Some(d) => *d = 1,
            }
            roots.push(root);
        }
        let mut nodes = Vec::with_capacity(n_nodes as usize);
        let mut features_used = 0;
        for i in 0..n_nodes {
            let at = nodes_at + NODE * i as usize;
            let (value, feature) = (u32_at(b, at) as i32, u16_at(b, at + 4));
            let (missing_left, left) = (u16_at(b, at + 6), u32_at(b, at + 8));
            let d = depth[i as usize];
            if d == 0 {
                return Err("unreachable node");
            }
            nodes.push(Node {
                value,
                left,
                feature,
                missing_left: missing_left == 1,
            });
            if feature == LEAF {
                continue;
            }
            if usize::from(feature) >= N_FEATURES {
                return Err("unknown feature index");
            }
            if missing_left > 1 {
                return Err("bad missing_left flag");
            }
            if value == abi::MISSING {
                return Err("threshold equals missing sentinel");
            }
            if left <= i || left >= n_nodes - 1 {
                return Err("child out of range or not after parent");
            }
            let children = &mut depth[left as usize..left as usize + 2];
            if children != [0, 0] {
                return Err("node has two parents");
            }
            if d > max_depth {
                return Err("tree deeper than declared");
            }
            children.fill(d + 1);
            features_used |= 1 << feature;
        }
        Ok(Self {
            base_margin: u32_at(b, 16) as i32,
            lut_min: u32_at(b, 20) as i32,
            lut_shift,
            lut,
            roots: roots.into(),
            nodes: nodes.into(),
            features_used,
        })
    }

    pub fn eval(&self, x: &FeatureVector) -> RawScore {
        let (valid, q) = (x.valid(), x.ints());
        let mut margin = i64::from(self.base_margin);
        let (mut best, mut reason) = (0, 0);

        for &root in &self.roots {
            let mut n = &self.nodes[root as usize];
            let mut last = LEAF;
            while n.feature != LEAF {
                let left = if valid >> n.feature & 1 != 0 {
                    q[usize::from(n.feature)] < n.value
                } else {
                    n.missing_left
                };
                last = n.feature;
                n = &self.nodes[n.left as usize + usize::from(!left)];
            }
            margin += i64::from(n.value);
            // Last feature tested in the tree that pushed hardest towards malicious.
            if n.value > best && last != LEAF {
                best = n.value;
                reason = last + 1;
            }
        }

        let off = margin - i64::from(self.lut_min);
        let max = (LUT as i64 - 1) << self.lut_shift;
        let score_q16 = if off <= 0 {
            self.lut[0]
        } else if off >= max {
            self.lut[LUT - 1]
        } else {
            let k = (off >> self.lut_shift) as usize;
            let frac = off as u64 & ((1 << self.lut_shift) - 1);
            let rise = u64::from(self.lut[k + 1] - self.lut[k]);
            self.lut[k] + ((rise * frac) >> self.lut_shift) as u32
        };
        RawScore {
            score_q16,
            reason_code: reason,
            reserved: 0,
        }
    }
}

struct Worker(Arc<TreeModel>);

impl ModelWorker for Worker {
    fn evaluate(&mut self, x: &FeatureVector) -> Result<RawScore, EvalError> {
        Ok(self.0.eval(x))
    }
}
impl DecisionModel for TreeModel {
    fn new_worker(self: Arc<Self>) -> Box<dyn ModelWorker> {
        Box::new(Worker(self))
    }
    fn features_used(&self) -> u64 {
        self.features_used
    }
}

/// Writes `.fwt` files. Used by tests and, later, by the converter.
pub mod write {
    use super::*;

    #[derive(Clone, Copy, Debug)]
    pub enum TreeNode {
        /// Go left if `q[feature] < value`. The right child is `left + 1`.
        Split {
            feature: u16,
            value: i32,
            missing_left: bool,
            left: u32,
        },
        Leaf(i32),
    }

    /// `lut` is calibrated over margins `lut_min + (i << lut_shift)`.
    pub fn encode(
        roots: &[u32],
        nodes: &[TreeNode],
        max_depth: u16,
        base_margin: i32,
        (lut_min, lut_shift, lut): (i32, u16, &[u32; LUT]),
    ) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(MAGIC.to_le_bytes());
        b.extend(abi::FEATURE_SCHEMA.to_le_bytes());
        b.extend((roots.len() as u16).to_le_bytes());
        b.extend((nodes.len() as u32).to_le_bytes());
        b.extend(max_depth.to_le_bytes());
        b.extend(lut_shift.to_le_bytes());
        b.extend(base_margin.to_le_bytes());
        b.extend(lut_min.to_le_bytes());
        lut.iter()
            .chain(roots)
            .for_each(|v| b.extend(v.to_le_bytes()));
        for n in nodes {
            let (value, feature, missing, left) = match *n {
                TreeNode::Split {
                    feature,
                    value,
                    missing_left,
                    left,
                } => (value, feature, u16::from(missing_left), left),
                TreeNode::Leaf(v) => (v, LEAF, 0, 0),
            };
            b.extend(value.to_le_bytes());
            b.extend(feature.to_le_bytes());
            b.extend(missing.to_le_bytes());
            b.extend(left.to_le_bytes());
        }
        b
    }

    /// Straight line from 0.0 at margin -2048 to 1.0 at +2048.
    pub fn linear_lut() -> (i32, u16, [u32; LUT]) {
        (-2048, 4, std::array::from_fn(|i| i as u32 * 256))
    }
}
