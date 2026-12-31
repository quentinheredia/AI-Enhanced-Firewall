# sensord: the data plane

Rust daemon plus eBPF program that enforces signed ACLs and the Tier 1 model on a Linux router.

| Path | Contents |
|---|---|
| [crates/fw-model](crates/fw-model/src/lib.rs) | Model interface, tree evaluator, circuit breaker, hot swap |
| [crates/fw-bundle](crates/fw-bundle/src/lib.rs) | Ed25519 bundle verification, policy parser, `.fwmodel` loader; `fw-dev` makes **test** keys and bundles |
| [bpf/sensor.bpf.c](bpf/sensor.bpf.c) | In-kernel enforcement, flow counters, DPI mirror |
| [crates/sensord](crates/sensord/src/main.rs) | Loader, decision thread, control thread, `ngfwctl` |
| [tests/e2e.py](tests/e2e.py) | End-to-end test with real packets. `control_plane.py` is a stand-in server that can misbehave; the real one is in [controlplane](../controlplane/README.md) |

## Build and test

Portable parts, on any host:

```bash
cargo test --workspace --features fw-bundle/dev-tools,fw-model/c-reference
```

Everything, in Docker. The test container is privileged but has its own network:

```bash
./run-linux.sh
```

Container image: `docker build -f dataplane/Dockerfile .` in the repository root; to run it, see [deploy](../deploy/README.md).

Static binary for a router (add the target with `rustup target add` first):

```bash
CC=clang AR=llvm-ar cargo build --release -p sensord --target aarch64-unknown-linux-musl
```

## Run

Needs root and **Linux 6.6 or later** with BTF (restart-safe TC links need 6.6).

```text
sensord --lan IF [--mirror IF] [--group NAME] [--keys DIR] [--state DIR] [--pins DIR] [--socket PATH] [--edge] [--no-realtime]
        [--control-url https://HOST:PORT] [--tls DIR]
sensord enroll --control-url https://HOST:PORT --token-file FILE [--tls DIR] [--state DIR]
sensord detach          # stops enforcement and removes everything from the kernel
ngfwctl stats --json | stats --reset | flows --csv | features --json
```

* Public keys: `<keys>/release/<key_id>.pub` and `<keys>/publisher/<key_id>.pub`, 64 hex digits each. Without publisher keys, every model is refused.
* New bundles come from the control plane (below), or by hand: write to a temporary name in `<state>/inbox`, then rename to `*.bundle`. Refused ones become `*.rejected`. Both ways get the same checks.
* Before the first signed policy: outbound allowed, inbound denied.
* Stopping `sensord` does **not** stop enforcement. ACLs and blocks stay in the kernel; use `sensord detach` to remove them.

## Behaviour to know about

* A model's block lasts 10 minutes and is lifted when the model changes.
* A **closed** zone drops flows that have no verdict after 2 ms, or whenever `sensord` is dead or hung for 1 s, unless an ACL allows them. With no healthy model, that means only explicit allows pass.
* An update that changes the kernel map layout replaces the running programs without a gap, but judges existing connections from scratch.
* A later IP fragment follows its first fragment. If it arrives before the first one, it is dropped.
* ICMP errors pass if they concern a known flow.

## Bundle delivery

With `--control-url`, `sensord` fetches bundles over mutual TLS 1.3. `--tls` (default `/etc/ngfw/tls`) holds:

| File | Contents |
|---|---|
| `ca.pem` | The private CA. Public CAs are never trusted |
| `sensor.pem` | Sensor certificate, SAN `spiffe://ngfw/sensor/<uuid>`, usage `clientAuth` |
| `sensor.key` | Its private key; refused unless only the owner can read it (mode 0600) |

`ca.pem` is copied by hand. `sensord enroll` makes the other two with a [one-time token](../controlplane/README.md#certificates); afterwards `sensord` renews them itself, so the directory must be writable. They are read again for every new connection. The server certificate must name the host in the URL and allow `serverAuth`, so a stolen sensor certificate cannot act as a control plane.

| Request | Answer |
|---|---|
| `GET /v1/bundles?acl_after=N&model_after=M&wait=50[&refused=sha256,...]` | 200 with one bundle newer than N or M, or 204 after at most `wait` seconds. Skip the hashes in `refused` |
| `POST /v1/events`, a JSON array | 2xx. Entries have `sensor_event_id`, `kind` (`bundle_applied`, `bundle_rejected` or `breaker_open`), `occurred_at_unix` and `detail`. IDs may repeat after a lost answer |
| `POST /v1/telemetry`, a JSON array | 2xx. One entry per flow, defined in [telemetry.rs](crates/sensord/src/telemetry.rs). A repeated `uid` updates the flow. After 404 or 429 the sensor pauses for 10 minutes |
| `POST /v1/enroll`, without a client certificate | 200 with a certificate chain (PEM). The request is defined in [enroll.rs](crates/fw-bundle/src/enroll.rs) |
| `POST /v1/renew` | The same, for a sensor that has a certificate |

* The server must take the sensor's identity from the certificate, never from the request.
* Responses need a `Content-Length`; chunked ones are refused. Bundles are limited to 48 MB.
* **Outages:** enforcement continues. Retries start at 1 s and grow to 5 minutes, with random jitter.
* **A hostile control plane** can withhold bundles, but not forge, alter or replay them. A refused bundle is not tried again for an hour.
* **Own connection:** `sensord` adds one rule in front of the policy, from its own address to exactly the control plane's address and port. Without it, a control plane on the LAN side could be locked out by a "deny inbound" policy. For this reason a policy can hold 1,023 rules, not 1,024.
* **Wrong clock:** certificates are checked against the later of the system clock and the last time that worked. A brand-new device with a wrong clock cannot connect until its clock is set.
* **Renewal** starts when a third of the lifetime is left, and is tried again about every hour. The new key and certificate wait as `*.new` until the control plane has accepted them; if it refuses them, the old ones stay. An expired certificate cannot be renewed: enrol again.
* `ngfwctl stats` shows `control_plane`: `connected`, `last_contact_s`, `error` and `certificate_expires_unix`.

The TLS library is rustls with `ring`, which has no post-quantum key exchange. The bundles are signed separately and are not secret.

## Flow reports

With `--control-url`, `sensord` reports flows to the control plane: addresses, ports, sizes, times, the verdict with its score and model, and the features the model saw at the first five decisions and the latest one. **No names, no payload.** Flows that an ACL allows or denies are not reported.

* Suspicious and blocked flows are reported within about 7 s, harmless ones when they end or after 10 s, and open ones again every 1 to 5 minutes.
* Enforcement never waits for this. While the control plane is away, up to 65,536 flows (8,192 with `--edge`) are kept in memory; more are lost and counted.
* `ngfwctl stats` shows `telemetry`: `tracked_flows`, `reported` and `lost`.

## Real-time priority

The decision thread runs at `SCHED_FIFO` priority 10, so decisions stay fast when every CPU core is busy: in two Docker tests on four fully loaded cores, p99 was 1.0 and 2.7 ms at normal priority and 0.13 and 0.18 ms at real-time priority. Single decisions can still be late, for example when a virtual machine itself is paused. This needs `CAP_SYS_NICE`; without it, `sensord` logs `no_realtime_priority` and runs at normal priority. `--no-realtime` turns it off.

* The thread rests 0.2 ms after every 2 ms of uninterrupted work, so packet processing on the same core is never starved.
* If it uses the CPU for 0.3 s without a pause, the kernel signals it and it drops to normal priority until `sensord` restarts. The log says `decision_thread_stuck`.
* `ngfwctl stats` shows the state as `realtime`.

## TLS and DNS inputs

The kernel copies only the client's first packets (8 for TCP, 6 for QUIC) and DNS answers to `sensord`. Server names are reduced to length and entropy; neither names nor payloads are logged or stored.

| Input | Source | Missing when |
|---|---|---|
| `TLS_FLAGS` | First client bytes; 0 = known not to be TLS | No client data yet, or the connection is older than `sensord` |
| `JA4_BUCKET` | FNV-1a of the JA4 text, modulo 4096 | No complete ClientHello in 8 KB |
| `SNI_LEN`, `SNI_ENTROPY_Q8` | ClientHello, ignoring case | No server name |
| `DNS_AGE_MS` | Newest A or AAAA answer containing the destination | None seen; always for inbound connections |

* **A split hello is scored at the next checkpoint.** Post-quantum hellos take two packets, so checkpoint 4 usually still lacks them and checkpoint 8 has them.
* **QUIC** versions 1 and 2 are read. Other versions leave the inputs missing.
* **Not seen:** DNS over TCP, TLS or HTTPS; TLS that starts after a plaintext exchange (STARTTLS), which counts as not TLS.
* **ECH:** the flag means the extension is present. Browsers also send it as a decoy, and the server name is then the outer one.
* **DNS answers can be forged** by the resolver or on the local network. Treat a DNS age as a hint, never as proof.
* `ngfwctl features --json` prints what a model would see for each connection.

## Not built yet

* DPI flow blocks, rule hit counts and key-ring updates over the same connection.
* Destination reputation (needs a signed list from the control plane) and payload entropy. A model that needs them is refused at load. The example manifest in `harness/` uses reputation, so it is still refused.
* Shadow stage (refused), WASM and ONNX backends, thresholds bounds from the model manifest.
* nftables backend for routers without eBPF, ACLs on the WAN interface.
