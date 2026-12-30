//! Lock-free model hot swap.

use crate::breaker::Breaker;
use crate::{DecisionModel, EvalError, FeatureVector, ModelWorker, RawScore};
use crate::{Thresholds, Verdict, SCORE_ONE};
use arc_swap::ArcSwapOption;
use crossbeam_queue::ArrayQueue;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A model ready to run, with one prepared worker per hot thread.
pub struct Loaded {
    pub sha256: [u8; 32],
    pub thresholds: Thresholds,
    pub budget: Duration,
    pub breaker: Breaker,
    model: Arc<dyn DecisionModel>,
    prepared: Box<[ArrayQueue<Box<dyn ModelWorker>>]>,
}

impl Loaded {
    pub fn new(
        model: Arc<dyn DecisionModel>,
        sha256: [u8; 32],
        thresholds: Thresholds,
        budget: Duration,
        hot_threads: usize,
    ) -> Arc<Self> {
        let prepared = (0..hot_threads)
            .map(|_| {
                let q = ArrayQueue::new(1);
                let _ = q.push(model.clone().new_worker());
                q
            })
            .collect();
        Arc::new(Self {
            sha256,
            thresholds,
            budget,
            breaker: Breaker::default(),
            model,
            prepared,
        })
    }
    pub fn model(&self) -> &Arc<dyn DecisionModel> {
        &self.model
    }
}

type Running = (Arc<Loaded>, Box<dyn ModelWorker>);

pub struct Slots {
    active: ArcSwapOption<Loaded>,
    generation: AtomicU32,
    retired: ArrayQueue<Running>,
}

impl Default for Slots {
    fn default() -> Self {
        Self {
            active: ArcSwapOption::empty(),
            generation: AtomicU32::new(0),
            retired: ArrayQueue::new(64),
        }
    }
}

impl Slots {
    /// Control thread only. Hot threads pick the model up at their next evaluation.
    pub fn activate(&self, next: Option<Arc<Loaded>>) {
        self.active.store(next);
        self.generation.fetch_add(1, Ordering::Release);
    }
    pub fn active(&self) -> Option<Arc<Loaded>> {
        self.active.load_full()
    }
    /// Control thread only: frees what hot threads have let go of.
    pub fn reap(&self) {
        while self.retired.pop().is_some() {}
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    /// None = use the baseline: ACLs plus the zone's fail-open or fail-closed policy.
    pub verdict: Option<Verdict>,
    pub score: RawScore,
    pub error: Option<EvalError>,
    pub breaker_opened: bool,
}

/// Owned by one hot thread.
pub struct HotWorker {
    id: usize,
    seen: u32,
    current: Option<Running>,
}

impl HotWorker {
    pub fn new(id: usize) -> Self {
        Self {
            id,
            seen: 0,
            current: None,
        }
    }

    /// Hash of the model that made the last decision.
    pub fn model(&self) -> Option<[u8; 32]> {
        self.current.as_ref().map(|(loaded, _)| loaded.sha256)
    }

    /// Does not allocate, lock or free memory.
    pub fn decide(&mut self, slots: &Slots, x: &FeatureVector) -> Decision {
        let generation = slots.generation.load(Ordering::Acquire);
        if generation != self.seen {
            self.adopt(slots);
            self.seen = generation;
        }
        let baseline = Decision {
            verdict: None,
            score: RawScore::default(),
            error: Some(EvalError::NoModel),
            breaker_opened: false,
        };
        let Some((loaded, worker)) = self.current.as_mut() else {
            return baseline;
        };
        if loaded.breaker.is_open() {
            return baseline;
        }
        let start = Instant::now();
        let result = worker.evaluate(x).and_then(|s| {
            if s.score_q16 <= SCORE_ONE {
                Ok(s)
            } else {
                Err(EvalError::Output)
            }
        });
        let breaker_opened = loaded
            .breaker
            .record(result.is_ok(), start.elapsed(), loaded.budget);
        Decision {
            verdict: result.ok().map(|s| loaded.thresholds.map(s.score_q16)),
            score: result.unwrap_or_default(),
            error: result.err(),
            breaker_opened,
        }
    }

    #[cold]
    fn adopt(&mut self, slots: &Slots) {
        let next = slots.active.load_full();
        // Two swaps in quick succession can show us the newest model before its generation
        // number. Its prepared worker is then already ours, so keep it.
        if let (Some((current, _)), Some(next)) = (&self.current, &next) {
            if Arc::ptr_eq(current, next) {
                return;
            }
        }
        let next = next.and_then(|l| l.prepared.get(self.id)?.pop().map(|w| (l, w)));
        if let Some(old) = std::mem::replace(&mut self.current, next) {
            // Freeing is the control thread's job. If it is far behind, leak instead.
            if let Err(old) = slots.retired.push(old) {
                std::mem::forget(old);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(u32);
    struct FixedWorker(u32);
    impl ModelWorker for FixedWorker {
        fn evaluate(&mut self, _: &FeatureVector) -> Result<RawScore, EvalError> {
            if self.0 == u32::MAX {
                return Err(EvalError::Backend);
            }
            Ok(RawScore {
                score_q16: self.0,
                ..Default::default()
            })
        }
    }
    impl DecisionModel for Fixed {
        fn new_worker(self: Arc<Self>) -> Box<dyn ModelWorker> {
            Box::new(FixedWorker(self.0))
        }
        fn features_used(&self) -> u64 {
            0
        }
    }
    fn loaded(score: u32) -> Arc<Loaded> {
        let t = Thresholds::new(100, 200).unwrap();
        Loaded::new(
            Arc::new(Fixed(score)),
            [0; 32],
            t,
            Duration::from_secs(1),
            1,
        )
    }

    #[test]
    fn no_model_means_baseline() {
        let d = HotWorker::new(0).decide(&Slots::default(), &FeatureVector::default());
        assert_eq!((d.verdict, d.error), (None, Some(EvalError::NoModel)));
    }

    #[test]
    fn swap_and_unload_take_effect_at_the_next_call() {
        let (slots, x) = (Slots::default(), FeatureVector::default());
        let mut w = HotWorker::new(0);
        slots.activate(Some(loaded(1)));
        assert_eq!(w.decide(&slots, &x).verdict, Some(Verdict::Allow));
        slots.activate(Some(loaded(250)));
        assert_eq!(w.decide(&slots, &x).verdict, Some(Verdict::Drop));
        slots.activate(None);
        assert_eq!(w.decide(&slots, &x).verdict, None);
        assert_eq!(slots.retired.len(), 2);
        slots.reap();
        assert!(slots.retired.is_empty());
    }

    #[test]
    fn seeing_a_model_before_its_generation_does_not_lose_it() {
        let (slots, x) = (Slots::default(), FeatureVector::default());
        let mut w = HotWorker::new(0);
        slots.activate(Some(loaded(1)));
        slots.active.store(Some(loaded(150))); // second swap, generation not yet raised
        assert_eq!(w.decide(&slots, &x).verdict, Some(Verdict::Escalate));
        slots.generation.fetch_add(1, Ordering::Release);
        assert_eq!(w.decide(&slots, &x).verdict, Some(Verdict::Escalate));
    }

    #[test]
    fn out_of_range_score_is_an_error_not_a_drop() {
        let (slots, x) = (Slots::default(), FeatureVector::default());
        slots.activate(Some(loaded(SCORE_ONE + 1)));
        let d = HotWorker::new(0).decide(&slots, &x);
        assert_eq!((d.verdict, d.error), (None, Some(EvalError::Output)));
    }

    #[test]
    fn failing_model_is_bypassed_after_the_breaker_opens() {
        let (slots, x) = (Slots::default(), FeatureVector::default());
        slots.activate(Some(loaded(u32::MAX)));
        let mut w = HotWorker::new(0);
        let opened = (0..10)
            .filter(|_| w.decide(&slots, &x).breaker_opened)
            .count();
        assert_eq!(opened, 1);
        assert_eq!(w.decide(&slots, &x).error, Some(EvalError::NoModel));
    }

    #[test]
    fn concurrent_swaps_never_leave_a_thread_without_a_model() {
        let (slots, x) = (Slots::default(), FeatureVector::default());
        slots.activate(Some(loaded(1)));
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                let mut w = HotWorker::new(0);
                while !done.load(Ordering::Relaxed) {
                    assert!(w.decide(&slots, &x).verdict.is_some());
                }
            });
            for i in 0..20_000 {
                slots.activate(Some(loaded(i % 300)));
                slots.reap();
            }
            done.store(true, Ordering::Relaxed);
        });
    }
}
