//! Decision-model harness: feature ABI, backends, thresholds, breaker and hot swap.
#![forbid(unsafe_code)]

pub mod abi;
pub mod breaker;
pub mod slots;
pub mod thresholds;
pub mod tree;

use std::sync::Arc;

pub use abi::{Feature, FeatureVector, RawScore, N_FEATURES, SCORE_ONE};
pub use thresholds::{Thresholds, Verdict};

/// Plain value without heap data, so the error path does not allocate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvalError {
    /// Score outside 0..=1.
    Output,
    /// Nothing loaded, or the breaker is open.
    NoModel,
    /// The backend failed (trap, fuel, deadline).
    Backend,
}

/// A loaded, validated, immutable model.
pub trait DecisionModel: Send + Sync {
    /// Creates the mutable state for one hot thread. May allocate; load time only.
    fn new_worker(self: Arc<Self>) -> Box<dyn ModelWorker>;
    /// Bitmask of the features the model reads.
    fn features_used(&self) -> u64;
}

/// Per-thread evaluator. `evaluate` must not allocate, lock, block, do I/O or panic, and
/// must depend only on `x`.
pub trait ModelWorker: Send {
    fn evaluate(&mut self, x: &FeatureVector) -> Result<RawScore, EvalError>;
}
