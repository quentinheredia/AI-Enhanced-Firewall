# Deliverable 1: Decoupled 3-Phase Architecture and Docker Topology

To run it: [deploy/README.md](../deploy/README.md). Companion files: [docker-compose.yml](../deploy/docker-compose.yml), [host-setup.sh](../deploy/host-setup.sh), [ngfw4.nft](../deploy/openwrt/ngfw4.nft), [schema.sql](../db/schema.sql).

Numbers marked **(target)** are design budgets to be proven by the [benchmark harness](06-benchmark.md). They are not measurements.

## 1. Decisions at a glance

| Question | Decision | Why |
|---|---|---|
| Where does Tier 1 run? | Kernel (eBPF) does tracking and enforcement; the GBDT runs in the `sensord` userspace process | Model swaps never go through the eBPF verifier, and the same Rust inference crate runs on every architecture and in shadow evaluation |
| What if a flow has no verdict yet? | Its packets pass, after signed ACLs have been applied | Benign traffic never waits on inference or DPI |
| Linux hook | XDP + TC on the **LAN-side NIC**, plus a small XDP ACL program on the WAN NIC | The LAN side sees both directions with pre-NAT addresses, so flow tracking and EDR correlation work |
| OpenWRT hook | nftables + NFQUEUE by default; eBPF where the kernel supports it | Many OpenWRT builds, MIPS especially, lack usable XDP/BTF support |
| DPI | Suricata, passive, on a mirror veth | It is physically unable to block or delay forwarded packets |
| Queue | PostgreSQL with `SKIP LOCKED` | Enough for the expected event rate; no Redis or Kafka to operate |
| Sensor API | Protobuf over HTTPS long-poll with mTLS; same `.proto` served as gRPC in Phase 3 | Avoids an HTTP/2 + gRPC runtime on a 256 MB router |

## 2. The boundary

The two planes share only a versioned contract. Neither may bypass it.

```text
DATA PLANE                                  CONTROL / INTELLIGENCE PLANE
sensord (Rust, static musl)                 control-api, signer, postgres,
 + eBPF objects or nftables rules           suricata, dpi-worker, ml-worker,
                                            dashboard, alert-engine, summarizer
        |                                              |
        |-- POST /v1/enroll        (one-time token) -->|
        |-- POST /v1/renew         (current cert) ---->|
        |-- POST /v1/telemetry     (batched, idempotent)>|
        |-- POST /v1/events        (bundle results) --->|
        |<- GET  /v1/bundles?acl_after=&model_after= ---|  signed ACL + model bundles
        |<- GET  /v1/flow-verdicts (long-poll) ---------|  signed, short-TTL flow blocks
        |== mirrored packets (veth or VXLAN) ==========>|  one-way, no return path
```

Rules that keep it decoupled:

1. `sensord` has no database client and no knowledge of PostgreSQL, Suricata or the dashboard.
2. The control plane never edits sensor state directly. It publishes a signed bundle; the sensor verifies and applies it.
3. A sensor keeps enforcing its last-known-good bundles indefinitely with the control plane offline.
4. Telemetry is lossy by design. Enforcement never waits for telemetry.

## 3. Data plane: `sensord`

The first version is in [dataplane](../dataplane/README.md), which lists what is still missing.

### 3.1 Hooks on a Linux host (Phases 2 and 3)

`lan0` is the inside NIC and `wan0` the outside NIC. The host either routes between them or bridges them (section 6).

| Hook | Direction seen | Job |
|---|---|---|
| `lan0` XDP | inside → outside | Verdict lookup and drop, ACLs, per-flow accounting, emit feature events |
| `lan0` TC ingress | inside → outside | Clone packets to the DPI veth (XDP cannot clone) |
| `lan0` TC egress | outside → inside | Same as the two above for return traffic; uses `gso_segs` and `wire_len` so GSO batches count correctly |
| `wan0` XDP | unsolicited inbound, traffic to the firewall itself | Signed ACLs and IP blocklist only, no flow model |

Why not simply XDP on both NICs: on a NAT router, `wan0` ingress sees the public address, not the inside host. The two halves of a flow would not match, and no EDR alert could be joined to them.

### 3.2 Per-packet path

```text
parse L2-L4 -> blocked_flows hit? ---------------------------> DROP
            -> flow_state hit, same policy_epoch? -> cached verdict -> PASS / DROP
            -> miss or stale epoch: walk ACLs (<= 1,023 rules, priority order)
                  deny    -> DROP
                  allow   -> PASS, skip the model
                  inspect -> mark SUSPICIOUS, PASS, mirror
                  none    -> UNDECIDED, PASS
            -> update counters; at a checkpoint, emit a feature event to the ring buffer
```

* **Checkpoints:** packets 1, 4, 8, 16 and 64, then every 10 s. A long-lived connection is therefore re-scored, not trusted forever.
* **`policy_epoch`:** every bundle activation increments it, so toggling an ACL affects existing connections immediately.
* **`blocked_flows`** is a separate TTL hash. `flow_state` is an LRU, and an attacker able to force LRU eviction must not be able to clear a block.
* Maps and links are pinned in `/sys/fs/bpf/ngfw`, so enforcement survives a `sensord` restart.

### 3.3 Tier 1 model

This is the default model. Other models can be dropped in through the [model harness](07-model-harness.md), which defines the feature list, score scale and limits precisely.

* Integer GBDT, at most 64 trees of depth 6, 32 `i32` features, fixed-point leaf values. A flat node array of about 8,100 nodes is roughly 100 KB.
* Shipped as **data**, not code. `sensord` validates bounds (feature index, child index, acyclic, depth) before activation, then swaps an `Arc` pointer atomically.
* The summed margin is calibrated to a score from 0 to 1 (stored as Q16). Two runtime thresholds, delivered in the signed policy bundle, map it to three classes:

| Score | Class | Action |
|---|---|---|
| `< t_low` | Benign | Allow, stop mirroring |
| `t_low .. t_high` | Suspicious | Allow, mirror to DPI |
| `>= t_high` | Known Malicious | Drop, add to `blocked_flows` |

`t_high` is set from the golden dataset so that the 95% upper confidence bound on block false-positive rate stays under 1 in 10,000 flows **(target)**. Uncertain flows belong in the Suspicious band, not in Drop.

**Features:** 32 values from headers, timing, TLS metadata and DNS correlation, listed in [fw_model_abi.h](../harness/include/fw_model_abi.h). Payload is used only for one entropy value on non-TLS flows.

### 3.4 What "< 2 ms" measures

From the kernel timestamp of the checkpoint packet to the verdict being visible in the kernel.

| Stage | Budget (target, p99) |
|---|---|
| XDP program, per packet | 5 µs |
| Ring buffer wake-up and scheduling | 500 µs |
| Feature assembly + GBDT | 100 µs |
| Map write | 10 µs |
| Headroom | about 1.4 ms |

Scheduling dominates, not the model. `sensord` therefore runs its inference thread at `SCHED_FIFO`, with [safeguards](../dataplane/README.md#real-time-priority) against a stuck model. In Phase 2 the Compose file also reserves cores for `sensord`.

### 3.5 OpenWRT profile (Phase 1)

| Item | Setting |
|---|---|
| Targets | `aarch64`, `armv7`, `x86_64` musl on stable Rust. `mips`/`mipsel` musl are Tier 3 Rust targets: build with a pinned nightly and `-Z build-std` |
| TLS library | Compile-time feature: `rustls` on ARM/x86, `mbedTLS` (already in OpenWRT) on MIPS |
| Memory | 24 MB RSS **(target)**: 8,192 flows, 4 MB telemetry ring, two model slots |
| Flash | Bundles kept in A/B slots, written only on change to limit wear. No database, no local PCAP |
| Classification | First 8 packets of a flow go to NFQUEUE. The verdict is saved in the conntrack mark and later packets never leave the kernel |
| Mirror | nftables `dup` (the TEE equivalent) into a VXLAN interface |
| Offload | Software flow offload may be enabled for Benign flows only. Offloaded flows skip re-scoring, so hardware offload stays off by default |

See [ngfw4.nft](../deploy/openwrt/ngfw4.nft). Three details that commonly go wrong:

* `queue flags bypass` fails open only when **no listener exists**. A full queue still drops, so `sensord` must also set `NFQA_CFG_F_FAIL_OPEN`.
* VXLAN adds 50 bytes. Give the mirror network an MTU of at least 1550, or let the outer packet fragment. Otherwise full-size packets vanish from DPI and nobody notices.
* VXLAN is neither encrypted nor authenticated. Use a dedicated VLAN or carry it inside WireGuard. mTLS covers the API, **not** this mirror.

The 1 Gbps SLA applies to the Phase 2 x86_64/ARM64 host. A 256 MB MIPS router may not route 1 Gbps even without a firewall, so qualify each model separately.

## 4. Control plane: services

| Service | Network | Privilege | Responsibility | If it dies |
|---|---|---|---|---|
| `sensord` | host | `NET_ADMIN`, `NET_RAW`, `BPF`, `PERFMON` | Tier 1, enforcement, telemetry | Pinned eBPF keeps enforcing (section 8) |
| `modeld` (only for ONNX) | **none** (Unix socket + shared memory) | none | Runs ONNX models outside `sensord` | Breaker opens; baseline policy applies |
| `suricata` | host, reads `dpi1` only | `NET_RAW`, `NET_ADMIN`, `SYS_NICE`; four more only while starting | Tier 2 DPI, writes EVE JSON | Suspicious flows marked `shed` |
| `dpi-worker` | **none** (PostgreSQL over a Unix socket) | `DAC_OVERRIDE`, to manage Suricata's files | EVE → findings, DPI health | Suricata's files wait until it is back |
| `control-api` | backplane + `mgmt`, publishes 8443 | none | Sensor API, webhooks, dashboard API, correlation | Sensors run on last-known-good |
| `signer` | **none** (PostgreSQL over a Unix socket) | none, sole holder of the signing key | Signs ACLs and approved models | No new bundles; nothing else changes |
| `postgres` | backplane | none | State, queue, metrics | Telemetry buffered, then drop-oldest |
| `ml-worker` | **none** (PostgreSQL over a Unix socket) | none | Sample for review, quality metrics, training on request, test on later days, shadow comparison | Metrics are late |
| `dashboard` | `mgmt`, bound to the management IP; talks to `control-api` only | none | UI | No enforcement impact |
| `alert-engine` | backplane + egress | none | Deterministic alerting and delivery | Alerts wait in the outbox |
| `summarizer` (optional) | `llm`, its own | API key only, no DB, no tools | LLM text only | Template text used instead |

Not included on purpose: Kafka, Kubernetes, Redis, Prometheus, a service mesh. At about 200 new flows/s (1,000 concurrent, 5 s mean lifetime, by Little's law) batched inserts are comfortably within one PostgreSQL instance.

**Storage estimate:** 200 flows/s is 17.3 M rows/day. At roughly 300 bytes with indexes, that is about 5 GB/day, or 36 GB for the 7-day `flow_decisions` retention. If your mean flow lifetime is 0.5 s, multiply by ten and reduce retention first.

## 5. mTLS and signed bundles

They answer different questions. **mTLS** proves who is on the connection. **Signatures** prove who approved the content, even if `control-api` is compromised.

### 5.1 mTLS

The [bundle delivery client](../dataplane/README.md#bundle-delivery), the sensor side of [control-api](../controlplane/README.md) and the signer are built, including [enrolment and renewal](../controlplane/README.md#certificates).

* A private CA: offline root; the intermediate that issues sensor certificates is held by `signer`, not by `control-api`. TLS 1.3 only.
* Enrolment: the sensor generates its own key and proves that it knows a single-use, 15-minute token, without sending the token. The private key never leaves the sensor.
* `control-api` only carries certificate requests. Each one is authenticated from the sensor to the signer, so a compromised `control-api` cannot obtain a certificate.
* Identity is the SAN URI `spiffe://ngfw/sensor/<uuid>`. `control-api` takes the sensor ID **from the certificate**, never from the request body.
* Certificates last 30 days and renew at day 20, with a new key. The old one stays valid until the new one is first used. Revocation is an allow-list check against `sensors.revoked_at`.

### 5.2 Bundle format

```text
bundle.tar
  manifest.json   exact bytes are signed; no JSON canonicalisation needed
  manifest.sig    Ed25519("ngfw-bundle-v1\0" || manifest bytes)
  payload.bin     ACL table or model
```

```json
{
  "kind": "model",
  "stage": "enforce",
  "sensor_group": "edge",
  "sequence": 418,
  "payload_sha256": "9f2c...",
  "payload_bytes": 98304,
  "feature_schema": 1,
  "min_sensor_abi": 5,
  "issued_at": "2026-12-29T15:00:00Z",
  "key_id": "rel-2026-a"
}
```

The sensor checks, in order: size limit → known `key_id` → signature → `sensor_group` → `sequence` greater than the stored one → ABI and feature schema → payload hash → structural validation → self-test vectors. Then it swaps atomically. **Any failure keeps the current bundle** and reports `bundle_rejected`.

* **Replay protection vs. rollback:** the sequence only moves forward, so rolling back means re-signing the *old model* with a *new, higher sequence*. Both properties hold.
* **Routers without a clock:** OpenWRT devices often boot with the wrong time. Freshness depends on `sequence`, not on expiry. For certificate checks the sensor uses the later of the system clock and the last persisted good time.
* **Key rotation:** sensors pin a small key ring. A ring update must be signed by the offline root key.
* **Signer policy:** `signer` accepts no requests. It compares the tables with what it signed last and signs the difference, after running a sensor's checks itself. A model needs an approval record, and its file must match the manifest that was approved.
* **What a signature proves:** that the rule or approval was in the database. The network-facing `control-api serve` uses a role that cannot write either. Whoever takes over the role `ngfw_api` (dashboard API, operators) can write rules and approvals, and the signer will sign them; `acl_audit` records rule changes. In Phase 3 the key moves to an HSM or KMS.
* **DPI flow blocks** are signed by a separate key that can only block one 5-tuple for at most one hour. It cannot alter ACLs or models.

## 6. Docker packet interception

### 6.1 Topology

```text
           wan0 (physical)                         lan0 (physical)
  ISP ----[XDP: ACL/blocklist]---- kernel ----[XDP + TC: Tier 1]---- LAN
                               route or br0           |
                                                      | TC clone (UNDECIDED + SUSPICIOUS)
                                                      v
                                              dpi0 ===veth=== dpi1
                                                               |
  HOST NETWORK NAMESPACE:  sensord        suricata
  ---------------------------------------------------------------------------
  DOCKER BRIDGES:  backplane (internal)  postgres, control-api, alert-engine
                   mgmt                  control-api, dashboard
                   llm                   summarizer (alert-engine asks it over a Unix socket)
                   egress                alert-engine
  NO NETWORK:      signer, dpi-worker, ml-worker (Unix socket of postgres)
```

Forwarded packets never enter a container or a Docker bridge. `sensord` in a container is only a package for a process that loads programs into the **host** kernel, so there is no veth hop, no bridge NAT and no `docker-proxy` in the path.

### 6.2 Inline or passive

| Mode | Placement | Can block | Use |
|---|---|---|---|
| **Inline routed** (default) | Host is the gateway | Yes | Homelab router |
| **Inline bridge** | `wan0` and `lan0` in `br0`, no IP on the path | Yes | Drop-in behind an existing router; benchmarks |
| **Passive** | SPAN port or TAP into one NIC | No | First-week observation, shadow validation |

Start passive, compare verdicts for a week, then go inline.

### 6.3 Docker conflicts to handle

| Problem | Fix |
|---|---|
| Docker sets the `FORWARD` policy to `DROP` when it enables forwarding, which kills routed LAN traffic | Set `"ip-forward-no-drop": true` in `daemon.json`, or accept `lan0`↔`wan0` in `DOCKER-USER` |
| An `accept` in our own nftables table does not override Docker's `drop`, because every base chain on a hook must accept | Fix it on Docker's side as above; do not try to out-prioritise it |
| `br_netfilter` sends bridged frames through iptables, breaking bridge mode | Set `net.bridge.bridge-nf-call-iptables=0` (and the `ip6tables` one). This weakens inter-container isolation that relies on it, so dedicate the host |
| Published ports can bypass host `INPUT` rules | Publish only on the management IP or loopback. `wan0` XDP runs before Docker's rules anyway |
| GRO merges packets before TC ingress, so Suricata sees oversized frames | Turn GRO/LRO off on `lan0`; about 81 kpps at 1 Gbps with full-size frames is affordable |
| Docker Desktop on macOS/Windows runs containers in a VM | Not supported for the data plane. Use a Linux host |

`privileged: true` is not needed. Kernel 6.6 or later is needed for restart-safe TC links.

## 7. Tier 2 and backpressure

**Status:** `dpi-worker` stores [findings and the level](../controlplane/README.md#deep-packet-inspection). Not built: PCAP snippets, blocks by DPI, and what L1 to L3 do to the mirror; the level only raises an alert. The `dpi` queue is not needed, because Suricata's files are the queue.

### 7.1 How DPI sees the start of a flow

If mirroring began only at escalation, Suricata would miss the handshake and the first request. So packets of **UNDECIDED** flows (normally the first 8) are mirrored too, and mirroring stops when the flow becomes Benign. A DPI alert on a flow that Tier 1 later calls Benign is stored as a likely false negative, which is valuable training data.

This is a deliberate extension of "DPI receives Suspicious flows": a brief prefix of other flows is also inspected.

### 7.2 Bounded at every stage

| Stage | Bound | When full |
|---|---|---|
| Feature ring buffer | 8 MB | Event lost; flow stays UNDECIDED until its next checkpoint |
| Mirror token bucket | 300 Mbps, 100 reserved for SUSPICIOUS | UNDECIDED prefixes shed first |
| Per-flow mirror | First 256 KB, then 1 packet in 16 | Head sampling: early bytes carry most evidence |
| Suricata AF_PACKET ring | 64 MB | Kernel drops the **newest** packets |
| `job_queue` topic `dpi` | 50,000 jobs | **Drop oldest within the lowest priority**; event becomes `shed` |
| Sensor telemetry spool | 4 MB OpenWRT, 256 MB Linux | Drop oldest; send a `dropped_count` |
| PCAP volume | 20 GB and 72 h | Delete oldest first |

Kernel packet rings cannot drop the oldest entry, so drop-oldest is applied to flow jobs and sampling is applied to packets. Do not claim drop-oldest for the packet path.

### 7.3 Degradation ladder

Triggered by Suricata kernel-drop rate and queue depth. Step up after 5 s over the limit; step down after 60 s below half of it.

| Level | Trigger | Behaviour |
|---|---|---|
| L0 | drops < 0.1% | Normal |
| L1 | drops ≥ 0.1% or queue > 50% | Stop mirroring UNDECIDED prefixes |
| L2 | drops ≥ 1% or queue > 80% | Mirror only the top half of the Suspicious band; per-flow cap 64 KB |
| L3 | drops ≥ 5% or DPI down | Stop mirroring; mark events `shed`; page on-call |

**No level delays or drops a forwarded packet.** Shed events are recorded, so loss of coverage is visible.

## 8. Fail-open and fail-closed

Explicit signed `deny` ACLs and existing blocks are **always** enforced while the kernel runs. The policy only concerns undecided traffic, and is set per zone in the signed ACL bundle.

| Failure | `open` zone (default) | `closed` zone (e.g. management, OT) |
|---|---|---|
| `sensord` crashed, eBPF pinned | ACLs and blocks hold; new flows pass | Only explicit `allow` ACLs pass |
| `sensord` crashed, nftables mode | `bypass` lets new flows through; kernel ACLs hold | `queue` without `bypass`: new flows drop |
| Verdict late (> 2 ms) | Pass; retry at next checkpoint | Drop until decided; TCP retransmits |
| DPI down or shedding | Suspicious passes, flagged `shed` | Suspicious is dropped |
| Control plane unreachable | Last-known-good, no time limit | Same |
| Bad signature, replayed or malformed bundle | Rejected; keep current; critical alert | Same |
| No valid bundle at first boot | Built-in bootstrap policy: outbound allowed, inbound denied | Deny all except management and control-plane traffic |
| Host or kernel failure | Link down unless a bypass NIC is fitted | Link down |

The eBPF side detects a dead `sensord` through a heartbeat map updated every 100 ms and considered stale after 1 s.

`open` is the default because a homelab that loses connectivity when a model process crashes will have its firewall removed. Choose `closed` where a breach costs more than an outage.

## 9. Ground truth and model lifecycle

### 9.1 Labels arrive late

1. A flow is recorded in `flow_decisions` with its verdict. No TP/FP/TN/FN is assigned.
2. EDR/SIEM webhooks arrive over hours or days, or seconds before the flow is reported; matching is then repeated for an hour. Each has a unique `(source, idempotency_key)`; duplicates insert nothing.
3. Confirmed alerts that match a flow by 5-tuple label it. Weaker matches (host and remote IP only) go to human review, not straight to labels.
4. After **72 h**, an unlabelled Benign flow from an EDR-covered host counts as a **presumed** TN. Flows from uncovered hosts are excluded: silence from a host nobody watches is not evidence.
5. Metrics are **recomputed** from labels per hour bucket, never incremented. Replays cannot skew them.

**Bias to know about:** a blocked flow never reaches the endpoint, so EDR can never confirm it. Without correction, precision for blocks is unmeasurable. The system sends a random sample of blocked flows to human review and extrapolates from that sample. Metrics store both observed and estimated counts.

**Status:** alerts from [Wazuh](../controlplane/README.md#wazuh) are received, matched and used as labels; other products are not supported. A Wazuh alert counts as confirmed from a set level on, because Wazuh has no verdicts by people. [ml-worker](../controlplane/README.md#model-quality) picks the sample and computes the metrics. Which hosts are covered is declared by people, not detected. It also keeps training data and [trains](../controlplane/README.md#train-a-model).

### 9.2 Three metric scopes

| Scope | "Positive" means | Question answered |
|---|---|---|
| `tier1_block` | Tier 1 said Malicious | Is auto-blocking safe? |
| `tier1_detect` | Tier 1 said Malicious or Suspicious | Does Tier 1 miss attacks? |
| `system` | Final verdict was Malicious | How good is the whole pipeline? |

### 9.3 Promotion gate

`candidate → shadow → approved → canary → active → retired`, with `rejected` and `rolled_back` as exits. No online learning exists anywhere.

The candidate is evaluated centrally on live feature vectors using the **same Rust inference crate** as the sensors. An x86_64/ARM64 sensor may also score a candidate locally, using a bundle signed with `stage: shadow`. The sensor refuses to enforce the output of such a bundle, so an unapproved model never affects traffic.

| Gate | Requirement |
|---|---|
| Golden dataset | Recall ≥ champion; no attack family loses more than 2 points |
| Block FPR | 95% upper bound ≤ 1 in 10,000 |
| Live shadow | ≥ 7 days, ≥ 1 M flows, ≥ 200 labelled positives |
| Disagreement with champion | ≤ 2% of flows, and a human reviews a sample |
| Inference cost | p99 within budget on every supported architecture |
| Approval | Named human, recorded; the signer verifies it |

**Status:** [built](../controlplane/README.md#train-a-model) for models that `ml-worker` trains, with three differences. The golden dataset is the latest days of this network's own labelled flows. Attack families are not told apart, because labels do not name them. A sensor cannot score candidates itself.

A small homelab may never collect 200 real positives. In that case supplement with replayed attack PCAPs and label the evaluation as synthetic. Do not quietly lower the bar.

Golden data is split by **time and source capture**, never randomly by flow. Random splits leak near-identical flows into the test set and inflate every score.

**Canary:** one sensor or 10% of a group for 24 h, with automatic rollback if the block rate exceeds twice the champion's. **Rollback:** one click calls `ngfw.rollback_model()`, which reactivates the previous model; the signer then releases it in a new bundle. Canary delivery to part of a group is not built: a model reaches the whole group when it becomes active.

## 10. Scaling seams (Phase 2 → Phase 3)

```rust
#[async_trait]
pub trait EventBus {
    async fn publish(&self, topic: Topic, key: &str, dedup_id: Uuid, body: Bytes) -> Result<()>;
    async fn lease(&self, topic: Topic, group: &str, max: u32, ttl: Duration) -> Result<Vec<Delivery>>;
    async fn ack(&self, d: &Delivery) -> Result<()>;
    async fn nack(&self, d: &Delivery, retry_after: Duration) -> Result<()>;
}

#[async_trait]
pub trait MetricsStore {
    async fn write_decisions(&self, batch: &[FlowDecision]) -> Result<()>;
    async fn classification(&self, q: MetricsQuery) -> Result<Vec<ClassificationBucket>>;
}

#[async_trait]
pub trait PcapStore {
    async fn put(&self, id: Uuid, body: Bytes, ttl: Duration) -> Result<PcapRef>;
    async fn open(&self, r: &PcapRef) -> Result<Bytes>;
}
```

The interface promises only what **both** backends can provide: at-least-once delivery, ordering per key, no global order, consumers idempotent on `dedup_id`. Priority is modelled as separate topics, because Kafka has no message priority.

| Concern | Phase 1 | Phase 2 | Phase 3 | Code that changes |
|---|---|---|---|---|
| Sensor | OpenWRT, nftables | Linux, eBPF | Both, many | None |
| Event bus | n/a (off-box) | PostgreSQL | Kafka/Redpanda | One `EventBus` adapter |
| Flow history, metrics | off-box | PostgreSQL | ClickHouse | One `MetricsStore` adapter |
| ACLs, models, approvals, labels | off-box | PostgreSQL | PostgreSQL (HA) | None; these need transactions |
| PCAP | none | Local volume | Object storage | One `PcapStore` adapter |
| DPI | Remote host | One Suricata | N workers, hashed by Community ID | Deployment only |
| Signing key | n/a | `signer` container | HSM/KMS | Signer backend |

**When to move:** sustained inserts above about 10,000 rows/s, more than one DPI host, or dashboard queries over 2 s after tuning. Until one of these happens, stay on Phase 2.

Phase 1 still needs a control plane somewhere. It is the Phase 2 stack without the local `sensord`, running on any small Linux machine.

## 11. Residual risks

* Compromise of the firewall host's root account defeats everything local, including the pinned eBPF programs.
* An attacker shaping traffic to look benign can evade a metadata model. Tier 1 reduces load and catches known patterns; it does not replace endpoint security.
* PCAP snippets hold sensitive data. Encrypt the volume, limit dashboard access and log every download.
* Mirrored traffic is parsed by Suricata, a large attack surface. Keep it patched and isolated from the signing key.
