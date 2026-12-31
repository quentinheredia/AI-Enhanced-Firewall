# AI-Enhanced Next-Generation Firewall: Design Package

| Deliverable | Document | Supporting files |
|---|---|---|
| 1. Architecture and Docker topology | [01-architecture](docs/01-architecture.md) | [how to run it](deploy/README.md), [Compose](deploy/docker-compose.yml), [host setup](deploy/host-setup.sh), [OpenWRT nftables](deploy/openwrt/ngfw4.nft) |
| 2. Sequence diagram | [02-sequence](docs/02-sequence.md) | |
| 3. PostgreSQL DDL | [schema.sql](db/schema.sql) | [tests](db/test_schema.sql) |
| 4. TLS 1.3 analysis | [04-tls13](docs/04-tls13.md) | |
| 5. Reporting agent | [05-reporting-agent](docs/05-reporting-agent.md) | [prompt](agent/system_prompt.md), [rules](agent/rules.yaml), [payload schema](agent/notification.schema.json), [SQL](db/alerting.sql) |
| 6. Benchmark harness | [06-benchmark](docs/06-benchmark.md) | [scripts](bench/) |
| Pass 3. Pluggable models | [07-model-harness](docs/07-model-harness.md) | [ABI](harness/include/fw_model_abi.h), [Rust](dataplane/crates/fw-model/src/lib.rs), [evaluator](harness/c/tree_eval.c), [manifest schema](harness/manifest.schema.json), [SQL](db/model_harness.sql) |
| Control plane | [controlplane/README](controlplane/README.md) | [control-api](controlplane/src/server.rs), [signer](controlplane/src/bin/signer.rs), SQL for [signing](db/signing.sql) and [enrolment](db/enrolment.sql), [end-to-end test](controlplane/tests/e2e.py) |
| Data plane | [dataplane/README](dataplane/README.md) | [eBPF](dataplane/bpf/sensor.bpf.c), [sensord](dataplane/crates/sensord/src/main.rs), [end-to-end test](dataplane/tests/e2e.py) |

The data plane works in a lab but is incomplete; its README lists what is missing. Of the control plane, these parts exist: the sensor side of `control-api`, the signer, `alert-engine`, `dpi-worker` and `ml-worker`, which measures models and trains new ones on request. A change to the `acls` table or an activated model reaches the sensors, which enrol with a one-time token and renew their certificates themselves. What sensors and Suricata find is stored, and people are told by mail, Slack or Teams. Alerts from Wazuh show what Tier 1 missed. The other `ngfw/*` services in the Compose file still have to be built.

## Run the tests

SQL, on an empty scratch database (PostgreSQL 16+). The tests roll back, but the schema files create roles for the whole server:

```bash
createdb ngfw_test && psql -v ON_ERROR_STOP=1 -d ngfw_test -f db/schema.sql -f db/alerting.sql -f db/model_harness.sql -f db/signing.sql -f db/enrolment.sql -f db/alert_engine.sql -f db/telemetry.sql -f db/wazuh.sql -f db/ml.sql -f db/training.sql -f db/summaries.sql -f db/test_schema.sql -f db/test_alerting.sql -f db/test_model_harness.sql
```

Tree evaluator:

```bash
cc -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined harness/c/*.c -lm -o /tmp/fwt && /tmp/fwt
```

Data plane, in Docker:

```bash
./dataplane/run-linux.sh
```

Control plane, in Docker:

```bash
./controlplane/run-linux.sh
```

Benchmark gate:

```bash
cd bench && python3 -m unittest
```
