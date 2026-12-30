use fw_model::slots::{HotWorker, Loaded, Slots};
use fw_model::tree::{write::*, Limits, TreeModel};
use fw_model::{Feature, FeatureVector, Thresholds, SCORE_ONE};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;
use std::time::Duration;

thread_local!(static ALLOCS: Cell<u64> = const { Cell::new(0) });
struct Counting;
// SAFETY: forwards to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let _ = ALLOCS.try_with(|c| c.set(c.get() + 1));
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let _ = ALLOCS.try_with(|c| c.set(c.get() + 1));
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static A: Counting = Counting;

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

fn full(rng: &mut Rng, trees: u32, depth: u16) -> Vec<u8> {
    let per = (1u32 << (depth + 1)) - 1;
    let mut nodes = Vec::new();
    for t in 0..trees {
        for i in 0..per {
            nodes.push(if i < per / 2 {
                TreeNode::Split {
                    feature: rng.below(32) as u16,
                    value: rng.below(2000) as i32,
                    missing_left: rng.below(2) == 1,
                    left: t * per + 2 * i + 1,
                }
            } else {
                TreeNode::Leaf(rng.below(257) as i32 - 128)
            });
        }
    }
    let roots: Vec<u32> = (0..trees).map(|t| t * per).collect();
    let (min, shift, lut) = linear_lut();
    encode(&roots, &nodes, depth, 0, (min, shift, &lut))
}
fn random_vector(rng: &mut Rng) -> FeatureVector {
    let mut x = FeatureVector::default();
    for f in Feature::ALL {
        if rng.below(8) != 0 {
            x.set(f, rng.below(2000) as i64);
        }
    }
    x
}

#[test]
fn stump_scores_and_missing_direction() {
    let (min, shift, lut) = linear_lut();
    let build = |missing_left| {
        let split = TreeNode::Split {
            feature: Feature::DstPort as u16,
            value: 1024,
            missing_left,
            left: 1,
        };
        let b = encode(
            &[0],
            &[split, TreeNode::Leaf(-1024), TreeNode::Leaf(1024)],
            1,
            0,
            (min, shift, &lut),
        );
        TreeModel::parse(&b, Limits::EDGE).unwrap()
    };
    let mut x = FeatureVector::default();
    assert_eq!(build(false).eval(&x).score_q16, 49_152);
    assert_eq!(build(true).eval(&x).score_q16, 16_384);
    x.set(Feature::DstPort, 1023);
    assert_eq!(build(false).eval(&x).score_q16, 16_384);
    x.set(Feature::DstPort, 1024);
    let s = build(false).eval(&x);
    assert_eq!(
        (s.score_q16, s.reason_code),
        (49_152, Feature::DstPort as u16 + 1)
    );
}

#[test]
fn edge_limits_are_enforced() {
    let mut rng = Rng(1);
    assert!(TreeModel::parse(&full(&mut rng, 64, 6), Limits::EDGE).is_ok());
    assert_eq!(
        TreeModel::parse(&full(&mut rng, 65, 6), Limits::EDGE).unwrap_err(),
        "tree count over limit"
    );
    assert_eq!(
        TreeModel::parse(&full(&mut rng, 4, 7), Limits::EDGE).unwrap_err(),
        "declared depth over limit"
    );
}

#[test]
fn corrupted_files_are_rejected_or_safe() {
    let (mut rng, mut accepted) = (Rng(7), 0);
    for _ in 0..20_000 {
        let mut b = full(&mut rng, 4, 4);
        for _ in 0..3 {
            let i = rng.below(b.len() as u64) as usize;
            b[i] ^= 1 << rng.below(8);
        }
        if let Ok(m) = TreeModel::parse(&b, Limits::STANDARD) {
            accepted += 1;
            assert!(m.eval(&random_vector(&mut rng)).score_q16 <= SCORE_ONE);
        }
    }
    assert!((1..20_000).contains(&accepted));
}

#[test]
fn hot_path_never_touches_the_allocator() {
    let mut rng = Rng(3);
    let slots = Slots::default();
    let mut w = HotWorker::new(0);
    let xs: Vec<_> = (0..64).map(|_| random_vector(&mut rng)).collect();
    let load = |rng: &mut Rng| {
        let m = TreeModel::parse(&full(rng, 64, 6), Limits::EDGE).unwrap();
        let t = Thresholds::new(26_214, 62_259).unwrap();
        slots.activate(Some(Loaded::new(
            Arc::new(m),
            [0; 32],
            t,
            Duration::from_secs(1),
            1,
        )));
    };
    load(&mut rng);
    w.decide(&slots, &xs[0]); // arc-swap sets up its per-thread state on first use
    load(&mut rng);
    let before = ALLOCS.get();
    for i in 0..10_000 {
        w.decide(&slots, &xs[i % 64]); // the first call also adopts the second model
    }
    assert_eq!(ALLOCS.get() - before, 0);
}

#[cfg(feature = "c-reference")]
mod parity {
    use super::*;
    use fw_model::RawScore;
    use std::ffi::{c_char, c_void};

    #[repr(C)]
    struct CModel([*const c_void; 3]);
    #[repr(C)]
    struct CLimits([u32; 3]);
    extern "C" {
        fn fwt_validate(
            b: *const u8,
            n: usize,
            l: *const CLimits,
            d: *mut u8,
            dn: usize,
            o: *mut CModel,
        ) -> *const c_char;
        fn fwt_eval(m: *const CModel, x: *const FeatureVector, o: *mut RawScore);
    }

    /// The Rust and C versions accept the same files and give identical scores.
    #[test]
    fn rust_and_c_agree() {
        let mut rng = Rng(11);
        let limits = CLimits([512, 10, 262_144]);
        let mut compared = 0;
        for round in 0..5_000 {
            let mut b = full(&mut rng, 8, 5);
            if round % 2 == 1 {
                let i = rng.below(b.len() as u64) as usize;
                b[i] ^= 1 << rng.below(8);
            }
            let aligned: Vec<u32> = b
                .chunks(4)
                .map(|c| u32::from_ne_bytes(c.try_into().unwrap()))
                .collect();
            let mut depth = vec![0u8; 1 << 18];
            let mut cm = CModel([std::ptr::null(); 3]);
            // SAFETY: buffers outlive the calls and lengths match.
            let c_ok = unsafe {
                fwt_validate(
                    aligned.as_ptr().cast(),
                    b.len(),
                    &limits,
                    depth.as_mut_ptr(),
                    depth.len(),
                    &mut cm,
                )
                .is_null()
            };
            let rust = TreeModel::parse(&b, Limits::STANDARD);
            assert_eq!(rust.is_ok(), c_ok, "round {round}");
            let Ok(m) = rust else { continue };
            for _ in 0..20 {
                let x = random_vector(&mut rng);
                let mut c = RawScore::default();
                // SAFETY: `cm` was filled by a successful validation of a live buffer.
                unsafe { fwt_eval(&cm, &x, &mut c) };
                assert_eq!(m.eval(&x), c);
                compared += 1;
            }
        }
        assert!(compared > 50_000);
    }
}
