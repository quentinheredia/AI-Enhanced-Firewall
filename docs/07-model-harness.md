# Pass 3: Pluggable Decision-Model Harness

Files: [C ABI](../harness/include/fw_model_abi.h) · [Rust crate](../dataplane/crates/fw-model/src/lib.rs) · [tree evaluator](../harness/c/tree_eval.c) and [tests](../harness/c/test_tree_eval.c) · [manifest schema](../harness/manifest.schema.json) · [example](../harness/example_manifest.json) · [SQL](../db/model_harness.sql)

## Decisions, and three requirements I adjusted

| Topic | Decision |
|---|---|
| Recommended format | **Quantized tree** for any XGBoost, LightGBM or scikit-learn tree model, on every platform |
| Custom logic | WASM, interpreted by the same engine everywhere, so that fuel means the same thing in CI and on a router |
| Everything else | ONNX, in a **separate process**, x86_64/ARM64 only |
| Native plugins | Never. There is no `dlopen` and no user-supplied `.so` |

1. **Zero allocation cannot be promised for ONNX Runtime.** With pre-bound buffers and a warmed arena its memory stops growing, but the library may still make small internal allocations. The guarantee is therefore: *no allocation on a data-plane thread, for any backend*. ONNX runs elsewhere, and pre-flight reports its allocation count. If you need strict zero allocation, convert to the tree format.
2. **A circuit breaker alone does not contain ONNX.** It acts only after a call returns, so it cannot help with a hang or a C++ memory error. Threads cannot be killed safely, but **processes can**. That is why ONNX gets its own process and a deadline.
3. **Models do not report `latency_us`; the harness measures it.** A faulty model could report any number.

The budget is also tighter than requested: **p99 ≤ 1,000 µs for inference**. The 2 ms SLA covers the whole path including scheduling, so a model that used all 2 ms would break it.

---

# Deliverable 1: Contract

## 1.1 Feature vector, schema 1

A fixed 320-byte, 64-byte-aligned struct with 32 features. The layout is checked at compile time in both C and Rust.

| Field | Purpose |
|---|---|
| `schema`, `count` | Version check |
| `valid` (u64) | Bitmask of present features. **Authoritative** |
| `flow_hash` | 5-tuple hash for sampling and logs |
| `q[32]` (i32) | Canonical integers: used by trees, no FPU needed on MIPS |
| `f[32]` (f32) | `(float)q[i]`: used by ONNX |

| Index | Features |
|---|---|
| 0–5 | `PROTO`, `DST_PORT`, `SRC_PORT_CLASS`, `DIRECTION`, `DST_NET_BUCKET`, `DST_REPUTATION` |
| 6–10 | `DURATION_MS`, `PKTS_OUT`, `PKTS_IN`, `BYTES_OUT`, `BYTES_IN` |
| 11–14 | `LEN_MEAN_OUT`, `LEN_MEAN_IN`, `LEN_STD_OUT`, `LEN_STD_IN` |
| 15–18 | `IAT_MEAN_US`, `IAT_STD_US`, `IAT_MIN_US`, `IAT_MAX_US` |
| 19–24 | `TCP_SYN`, `TCP_RST`, `TCP_FIN`, `TCP_INIT_WINDOW`, `SYN_SYNACK_US`, `TTL` |
| 25–28 | `TLS_FLAGS`, `JA4_BUCKET`, `SNI_LEN`, `SNI_ENTROPY_Q8` |
| 29–31 | `DNS_AGE_MS`, `PAYLOAD_ENTROPY_Q8`, `CHECKPOINT` |

The full 5-tuple hash is **not** a model input. A model given it would memorise the training flows and score well in tests but not in use. Models get the coarser `DST_NET_BUCKET`, using a fixed public hash so that a model works in any deployment.

### Missing values

A missing feature is marked in three ways that always agree: bit cleared in `valid`, `q[i] = INT32_MIN`, `f[i] = NaN`. Only `fw_set()` and `fw_set_missing()` write features, and `fw_set()` clamps so that a real value can never equal the sentinel.

**Zero is a value, never "missing".** A UDP flow has `TCP_SYN` missing, not 0.

### Preprocessing

The data plane applies **none**. The manifest states either:

* `in_artifact`: scaling and imputation are inside the ONNX graph or WASM code.
* `none`: the model uses raw values (normal for trees).

There is no option for the harness to scale values. A declared mean and variance would be a second implementation of preprocessing that could drift from training.

`f32` holds integers exactly only up to 16,777,216. Larger byte counts round, so an ONNX tree and an FWT tree can disagree when a split falls inside that rounding. The self-test tolerance covers this.

### Versioning

Any change of meaning, unit or order creates a new schema number. The sensor lists the schemas it can produce, and a bundle that needs another one is rejected at load with `FeatureSchema { wants, has }`. A sensor may support two schemas during a migration.

## 1.2 Score and thresholds

A model returns `score_q16` (0 to 65,536 = 0.0 to 1.0) and `reason_code`. The adapter converts class probabilities by taking the malicious class. NaN or a value outside the range is an error, never clamped.

```text
score >= drop      -> Drop
score >= escalate  -> Escalate
otherwise          -> Allow
```

Integer comparison gives the same verdict on every CPU.

**Changing thresholds at runtime.** `ngfw.set_thresholds()` stores new values and queues a *policy* bundle. The model is not retrained, re-approved or re-signed. The policy itself is still signed automatically, because an unsigned threshold would let an attacker set "never drop". Both thresholds change in one atomic 64-bit write.

Pre-flight finds the lowest thresholds that still pass the false-positive gate and writes them to `thresholds.bounds`. Going below them needs a written reason, which is stored. A policy names the model it was made for; after a model change, the sensor uses the new model's defaults until a matching policy arrives.

## 1.3 Trait

The complete interface is in [fw-model](../dataplane/crates/fw-model/src/lib.rs). The core:

```rust
pub trait DecisionModel: Send + Sync {
    fn new_worker(self: Arc<Self>) -> Box<dyn ModelWorker>;   // may allocate; load time only
    fn features_used(&self) -> u64;
}

pub trait ModelWorker: Send {
    fn evaluate(&mut self, x: &FeatureVector) -> Result<RawScore, EvalError>;  // hot path
}
```

Splitting the shared model from per-thread workers gives each thread its own scratch memory without locks. Workers are created before the swap, and old ones are freed by a separate reaper thread, so neither creation nor destruction happens on the hot path.

---

# Deliverable 2: Backend compatibility and safety

Only the tree figures marked † were measured: Apple M2 Pro, reference C evaluator, random full trees. Everything else is a planning estimate that `fw-model-verify` must replace with a measurement on your device.

| | Quantized tree (`.fwt`) | WASM (`.wasm`) | ONNX (`.onnx`) |
|---|---|---|---|
| **Runs in** | `sensord` | `sensord`, interpreter sandbox | `modeld`, separate process |
| **Engine** | Own evaluator | `wasmi` (pure Rust interpreter with fuel) | ONNX Runtime through `ort` |
| **OpenWRT ARM** | Yes | Yes, small modules | **No** |
| **OpenWRT MIPS** | Yes, no FPU needed | Yes, very small modules | **No** |
| **Docker x86_64/ARM64** | Yes | Yes | Yes |
| **Enterprise** | Yes | Yes | Yes, one `modeld` per sensor host |
| **RAM per model** | 0.1 MB edge, up to 4 MB standard | 1–16 MB | 30–256 MB |
| **p99, x86/ARM64 host** | 2 µs (64×6)†, 26 µs (512×8)† | 20–500 µs | 30–800 µs including hand-over |
| **p99, router** | 10–100 µs | 200–1,000 µs | n/a |
| **Heap allocation per call** | None (evaluator imports no allocator) | None on our side; memory growth refused | None in `sensord`; see adjustment 1 |
| **Threads** | Caller's | Caller's | One; intra-op and inter-op set to 1, spinning off |
| **Can it run forever?** | No: at most trees × depth steps | No: fuel | Loops banned; deadline + process kill |
| **Abort method** | Not needed | Fuel trap in mid-execution | `sensord` stops waiting; supervisor kills the process |
| **Memory corruption** | Prevented by validation | Contained by the sandbox | Contained by the process |
| **Deterministic across CPUs** | Bit-exact | Bit-exact, NaN payloads aside | Within tolerance |
| **Good for** | XGBoost, LightGBM, scikit-learn trees and forests | Heuristics, rules, small linear models | Neural nets, SVMs, scikit-learn pipelines |

**Choosing a WASM engine.** WAMR also supports instruction metering and suits a pure C data plane. For the Rust one, `wasmi` avoids adding C code to the process that enforces policy. Use one engine on all platforms, because fuel units are not comparable between engines. A JIT would be faster but adds a large attack surface.

## 2.1 Capability detection

At start-up `sensord` measures CPU architecture, free RAM and `wasm_fuel_per_ms` (slowest of five runs), and checks whether `modeld` answers. A bundle is refused at load, with a reason, when:

| Check | Example message |
|---|---|
| Device class not in the manifest | `built for host-x86_64; this is edge-mips` |
| Backend unavailable | `onnx needs modeld; not available on this device` |
| Memory: declared > cap, or > 25% of free RAM | `needs 24 MB; cap is 16 MB` |
| Fuel: `wasm_fuel / fuel_per_ms` > 1.0 ms | `fuel budget is 3.1 ms on this CPU; limit 1.0 ms` |
| Warm-up p99 on this device > declared budget | `p99 1840 us; budget 1000 us` |

Per-model caps: **16 MB on OpenWRT, 256 MB on Docker**.

The fuel check matters most. Fuel makes execution *deterministic*, but only this calibration turns it into *time* on a given CPU.

## 2.2 Static validation

**Tree.** Implemented in `fwt_validate()`: magic, size, schema, tree, node and depth limits; every child index after its parent (so cycles cannot exist); every node reached exactly once; known features; monotonic calibration table.

| Limit | Edge | Standard |
|---|---|---|
| Trees | 64 | 512 |
| Depth | 6 | 10 |
| Nodes | 8,128 | 262,144 |

**WASM**

* **No imports at all.** The module has no way to reach files, network, clock, randomness or the host.
* Required exports: `memory`, `fw_abi_version() -> i32`, `fw_input_ptr() -> i32`, `fw_score() -> i64`. The harness copies the feature vector in, in little-endian order, and calls `fw_score`. The low 32 bits of the result are the score and the next 16 are the reason code.
* Threads, SIMD, 64-bit memory and `memory.grow` after start are refused. The start function also runs on fuel.
* Module at most 1 MB on edge devices, 8 MB on standard.

**ONNX**

* Fixed input `[1, 32]` float. No dynamic shapes, external data files, custom operators, functions or string tensors.
* At most 500 nodes, 5 M multiply-adds and a 32 MB file.
* Operator allow-list:
  * `ai.onnx.ml`: `TreeEnsemble`, `TreeEnsembleClassifier`, `TreeEnsembleRegressor`, `LinearClassifier`, `LinearRegressor`, `SVMClassifier`, `SVMRegressor`, `Scaler`, `Imputer`, `Normalizer`, `ArrayFeatureExtractor`
  * `ai.onnx`: `Gemm`, `MatMul`, `Add`, `Sub`, `Mul`, `Div`, `Relu`, `LeakyRelu`, `Sigmoid`, `Tanh`, `Softmax`, `Clip`, `BatchNormalization`, `Concat`, `Reshape`, `Flatten`, `Squeeze`, `Unsqueeze`, `Gather`, `Slice`, `Cast`, `IsNaN`, `Where`, `Identity`, `Constant`
* Rejected by omission: `Loop`, `Scan`, `If`, `ZipMap` and everything else. For scikit-learn exports, turn ZipMap off (`options={"zipmap": False}`).

## 2.3 Runtime isolation

**ONNX path.** `sensord` verifies the bundle, then passes the artifact to `modeld` as a sealed memory file descriptor. `modeld` starts one child per slot. Each child loads the model, then locks itself down: seccomp filter without `open`, `socket`, `clone` or `execve`; no capabilities; no network; read-only root.

```text
sensord thread                       modeld child
  write features to shared memory
  signal ------------------------->  Run() on pre-bound buffers
  wait, deadline 1,000 us
  <------------------------- signal  write score + sequence number
```

If the deadline passes, that flow gets the baseline decision and `sensord` moves on. The sequence number makes a late answer impossible to confuse with the next one. A child silent for 50 ms is killed and restarted. `sensord` treats the returned score as untrusted input and checks its range.

**Packets never wait on any of this** in an `open` zone. Undecided packets are already being forwarded (see [architecture §3.2](01-architecture.md)).

## 2.4 Circuit breaker

| Trigger | Threshold |
|---|---|
| Slow calls | More than 10 in a window of 1,024 over the model's declared budget (about p99) |
| Errors in a row | 5 (fuel, trap, deadline, bad output) |
| Worker process died | 3 times in 10 minutes |

When it opens:

1. The model is bypassed at once. The **baseline** applies: signed ACLs, existing blocks, and the zone's fail-open or fail-closed policy.
2. `sensord` sends a `breaker_open` event, which raises the critical alert `SYS-002`.
3. The model stays loaded for diagnosis but cannot enforce.
4. If only slowness caused it, the sensor tests the model on copied traffic after 60 s, without enforcing. After 10,000 good calls it closes the breaker, at most twice a day. Errors and crashes always wait for a human.

The previous model is **not** started automatically by default, because the cause might be the traffic or the host rather than the model. Set `auto_rollback: true` in the policy to allow it.

---

# Deliverable 3: Model bundle

## 3.1 Container

`.fwmodel` is an uncompressed tar with exactly these regular files, in this order:

```text
manifest.json     at most 64 KB
manifest.sig      64 bytes, Ed25519 by the publisher
model.fwt | model.wasm | model.onnx
selftest.bin      32 to 1,024 feature vectors with expected scores
```

Any other name, duplicate, link, path separator or extra entry is rejected. No compression means no decompression bombs. Files are read into memory and never extracted to disk.

## 3.2 Manifest

The exact schema is [manifest.schema.json](../harness/manifest.schema.json), with a complete [example](../harness/example_manifest.json). Unknown fields are errors. The parts that affect decisions:

```json
{
  "backend": { "type": "tree", "format_version": 1, "device_classes": ["edge-mips", "edge-arm", "host-x86_64", "host-arm64"] },
  "features": { "schema": 1, "used": ["DST_PORT", "DST_REPUTATION", "IAT_MEAN_US", "JA4_BUCKET"] },
  "preprocessing": { "location": "none", "input": "q_i32", "missing": "bitmask" },
  "thresholds": {
    "default": { "escalate": 0.4, "drop": 0.95 },
    "bounds": { "escalate_min": 0.15, "drop_min": 0.92 }
  },
  "budgets": { "p99_latency_us": 200, "memory_bytes": 1048576 },
  "artifact": { "file": "model.fwt", "bytes": 98844, "sha256": "3f2a..." }
}
```

`budgets.wasm_fuel` is required when the backend is `wasm`. The loader also checks that the artifact name matches the backend and that the features used by the artifact equal `features.used`.

## 3.3 Two signatures

| | Publisher signature | Release signature |
|---|---|---|
| Says | "I built this and it passed the tests" | "This may run on these sensors" |
| Key held by | Model author or CI | `signer` container only |
| Made by | `fw-model-verify --sign` | `signer`, after human approval |
| Covers | `"fwmodel-v1\0"` + `manifest.json` bytes | Release manifest: hash of the whole `.fwmodel`, group, sequence, stage |

The two cannot be merged. The CLI runs on a user's machine, where a modified copy could skip every check. **Its result is helpful feedback, not a security control.** The control plane runs the same checks again before asking for a release signature.

```text
author:   verify --sign  -> model.fwmodel (publisher signature)
upload:   control plane re-runs all checks -> candidate
signer:   stage=shadow bundle -> shadow comparison
human:    approve -> signer: stage=enforce bundle, next sequence
sensor:   1 release signature   2 sequence        3 group and stage
          4 .fwmodel hash       5 publisher signature against the allowed-publisher list
          6 artifact hash       7 static checks   8 self-test   9 warm-up
```

The sensor parses nothing from the `.fwmodel` until steps 1 to 4 pass, so unauthenticated data reaches only the signature check. A failure at any step keeps the current model and sends `bundle_rejected`.

A homelab operator may hold both keys. Keep them separate anyway: losing a laptop then does not give an attacker the release key.

---

# Deliverable 4: Hot reload and shadow mode

```mermaid
stateDiagram-v2
    [*] --> Received: bundle arrives by long-poll

    state "Loading, control thread only" as Loading {
        Received --> VerifySignature
        VerifySignature --> StaticCheck: signatures, sequence, hash valid
        StaticCheck --> SelfTest: graph, limits, backend, memory valid
        SelfTest --> Warmup: all expected scores match
    }

    VerifySignature --> Rejected: bad signature or replay
    StaticCheck --> Rejected: forbidden op, limit, unknown feature
    SelfTest --> Rejected: wrong score
    Warmup --> Rejected: p99 or memory over budget

    Warmup --> Shadow: stage is shadow
    Warmup --> Ready: stage is enforce

    Shadow --> Discarded: gate failed or breaker opened
    Shadow --> AwaitApproval: gate passed
    AwaitApproval --> Discarded: human rejects
    AwaitApproval --> Received: approved, re-signed as enforce

    Ready --> Active: atomic pointer swap
    Active --> Previous: newer model promoted
    Previous --> Active: one-click rollback, new sequence

    Active --> Baseline: circuit breaker opens
    Baseline --> Active: slowness only, 10000 good probes
    Baseline --> Previous: rollback, faulty model unloaded

    Rejected --> [*]: current model unchanged, alert sent
    Discarded --> [*]

    note right of Shadow
        Scores copied vectors.
        Cannot enforce.
    end note
    note right of Baseline
        Signed ACLs and existing blocks,
        plus fail-open or fail-closed.
    end note
```

`Baseline --> Previous` means the operator chose rollback: the faulty model leaves and the previous one goes back to `Active`.

### The swap

1. A control thread loads, validates and warms up the model with 10,000 self-test evaluations. This touches all memory and measures p99 **on this device**.
2. One worker per hot thread is created in advance.
3. `ArcSwap` replaces the pointer and the generation counter goes up.
4. Each hot thread notices the new generation at its **next** evaluation, takes its prepared worker and hands the old one to the reaper.

No packet is delayed, because forwarding does not depend on this thread. During the swap, some threads use the old model for one more evaluation. Every decision records its `model_gen`, so metrics stay attributable.

On a 256 MB router two full models may not fit. There the previous model stays on flash (slot B) and rollback means load plus warm-up, typically under a second. On Docker it stays in memory.

### Shadow mode

* The active model decides first. The vector is then **copied** to a bounded queue read by a low-priority thread. If the queue is full, the sample is skipped and counted.
* The shadow thread has no write access to the verdict map, by construction: its type has no method for it.
* On OpenWRT, shadow evaluation runs in the control plane on uploaded feature vectors, using the same evaluator.
* Results are aggregated per minute into `ngfw.shadow_comparisons`: a 3×3 verdict matrix, score histograms, mean score difference, both p99 values and errors.

| Promotion gate | Limit |
|---|---|
| Duration and volume | ≥ 7 days and ≥ 1 M flows |
| Verdict disagreement | ≤ 2% |
| `new_drops` (candidate drops what active does not) | Each reviewed, or a random sample of 200 |
| Score drift (population stability index) | ≤ 0.2 |
| Candidate p99 | ≤ its budget, and ≤ active + 200 µs |
| Errors | 0 |
| Skipped samples | ≤ 1%, or the p99 result is not representative |

`ml-worker` does not check score drift: two models can agree on every verdict and still use different scales. It reports skipped samples and p99 but does not judge them; the sensor measures p99 itself when it loads the model.

These add to the accuracy gates in [architecture §9.3](01-architecture.md). Low disagreement alone proves nothing: a candidate identical to a bad model would pass it.

---

# Deliverable 5: `fw-model-verify`

A single static binary that links the **same** loader and evaluator crates as `sensord`. A separate implementation would test something other than what runs.

```text
fw-model-verify convert  --from lightgbm|xgboost|sklearn model.txt --out model.fwt
fw-model-verify check    DIR --golden golden.parquet --device edge-arm [--report out.json]
fw-model-verify pack     DIR --golden golden.parquet --sign publisher.key --out m.fwmodel
fw-model-verify inspect  m.fwmodel
```

`pack` always runs every check itself. It does not accept an earlier report, and there is no `--force`.

| Exit code | Meaning |
|---|---|
| 0 | All gates passed |
| 1 | A gate failed; nothing signed |
| 2 | Bad input or usage |
| 3 | Environment unsuitable (e.g. CPU too noisy to measure) |

## 5.1 Gates

| # | Gate | Pass condition |
|---|---|---|
| 1 | **Manifest** | Valid against the schema; no unknown fields; hashes and sizes match |
| 2 | **Compatibility** | Feature schema known; backend allowed on every declared device class |
| 3 | **Static safety** | Section 2.2 limits; features used equal features declared |
| 4 | **Golden accuracy** | Block FPR 95% upper bound ≤ 1 in 10,000; escalation rate ≤ 2% of benign flows; recall (drop or escalate) ≥ 90%, and not below the reference model if `--reference` is given |
| 5 | **Threshold bounds** | Computes `escalate_min` and `drop_min`; defaults must lie inside |
| 6 | **Missing values** | See below |
| 7 | **Determinism** | Same vectors in two different orders, on two instances: identical scores (ONNX: within tolerance) |
| 8 | **Hostile input** | 100,000 random vectors, plus all-minimum, all-maximum and all-missing: no error, score always in range |
| 9 | **Latency** | p99 ≤ declared budget ≤ 1,000 µs over 100,000 calls; p99.9 ≤ 2,000 µs |
| 10 | **Memory** | Peak ≤ declared ≤ device cap; no growth between call 1,000 and call 100,000 |
| 11 | **Allocations** | Tree and WASM: exactly 0 per call. ONNX: 0 in the harness; count in the worker reported |
| 12 | **Fuel** (WASM) | Highest use ≤ 50% of the declared budget; budget ≤ 1.0 ms on the device class |

**Gate 6 cases:** all features missing; each feature missing on its own; all TLS features missing (UDP or plaintext); all inbound features missing (one-way flow); SNI missing with JA4 present (ECH). Requirements:

* The score is valid in every case.
* An all-missing vector must **not** give Drop. A model that blocks when it knows nothing would cut connectivity as soon as extraction fails.
* Replacing "missing" with 0 must be reported if it changes more than 1% of verdicts, because this often reveals a training pipeline that filled gaps with zeros.

**Gate 7 catches hidden state.** WASM memory persists between calls, so a module could otherwise behave well during tests and differently later. Order changes make this visible, though a deliberately hostile module could still hide a trigger. Publisher allow-lists and shadow mode are the defence there.

**Latency on other devices.** A laptop cannot prove p99 on a router. For a foreign device class the CLI estimates from instruction counts and prints `ESTIMATE`. The binding measurement is the warm-up on the device, which rejects a model that is too slow.

## 5.2 Sample output

Illustrative; the tool is not built yet.

```text
$ fw-model-verify pack ./home-gbdt --golden golden-7.parquet --device edge-arm \
      --sign publisher.key --out home-gbdt-1.4.0.fwmodel

fw-model-verify 1.0.0   home-gbdt 1.4.0   backend=tree   schema=1
golden-7: 412,300 benign, 18,240 malicious flows

 1 manifest           PASS  schema valid, 2 hashes match
 2 compatibility      PASS  edge-mips edge-arm host-x86_64 host-arm64
 3 static safety      PASS  64 trees, depth 6, 8,128 nodes; 11 features used = declared
 4 golden accuracy    PASS  block FPR 1.9e-5 (upper 3.4e-5, limit 1.0e-4)
                            escalated benign 0.84% (limit 2%), recall 96.1% (limit 90%)
 5 threshold bounds   PASS  escalate_min 0.15, drop_min 0.92; defaults 0.40 / 0.95 inside
 6 missing values     PASS  36 cases; all-missing scores 0.21 -> Allow
                      WARN  missing-as-zero changes 1.7% of verdicts; check training imputation
 7 determinism        PASS  bit-exact, 2 orders x 2 instances
 8 hostile input      PASS  100,003 vectors, scores 0.003 to 0.998
 9 latency            PASS  this host p99 2 us (budget 200 us)
                            edge-arm p99 about 40 us  ESTIMATE, confirmed at load
10 memory             PASS  peak 0.4 MB (declared 1.0 MB, cap 16 MB), growth 0
11 allocations        PASS  0 per call
12 fuel               SKIP  not a wasm model

12 gates: 11 passed, 0 failed, 1 skipped, 1 warning
signed by pub-homelab-1 -> home-gbdt-1.4.0.fwmodel
Next: upload for control-plane re-verification and shadow mode.
```

```text
$ fw-model-verify check ./custom-mlp --golden golden-7.parquet --device edge-mips

 1 manifest           PASS
 2 compatibility      FAIL  onnx is not available on edge-mips
                            -> remove edge-mips from device_classes, or convert to a tree model
 3 static safety      FAIL  operator Loop is not allowed (node "decoder/Loop_3")
 4..12                SKIP  not run on an unsafe model

RESULT: FAIL (exit 1). Nothing was signed.
```

A model that fails gate 2 or 3 is never executed.

## 5.3 Converting tree models

`convert` turns float splits into integer ones without changing any decision, using the fact that inputs are integers:

| Framework | Original test for "left" | Integer test `q < value` |
|---|---|---|
| XGBoost | `x < t` | `value = ceil(t)` |
| LightGBM, scikit-learn | `x <= t` | `value = floor(t) + 1` |

This is exact only if the model was trained on the harness's raw integer units. Leaf values are rounded to fixed point, so scores can change very slightly; the converter compares both versions on the golden set and fails if any verdict differs at the default thresholds. If training applied scaling, retrain without it, since trees do not need it. LightGBM categorical splits are not supported by format version 1.

---

# What is tested and what is not

| Part | Status |
|---|---|
| C ABI, tree validator and evaluator | Compiled and tested, including 20,000 corrupted models under address and undefined-behaviour sanitizers |
| Tree latency | Measured on one Apple M2 Pro core only |
| SQL for thresholds and shadow comparison | Tested on PostgreSQL 16 |
| Manifest schema | Example accepted; malformed variants rejected |
| Rust interface, tree backend, breaker, hot swap | Built and tested; matches the C evaluator, no allocation on the hot path |
| Two-signature bundles, self-test, on-device warm-up | Built and tested, including tampering and replay |
| Shadow stage | Built in `ml-worker`, on uploaded feature vectors. Not in `sensord`, which refuses shadow bundles |
| WASM backend, ONNX backend, `modeld`, `fw-model-verify` | Design only |
