#!/usr/bin/env bash
# Builds and tests control-api in Docker, with PostgreSQL and the real sensord. The container
# is privileged because sensord loads eBPF programs; it has its own network.
set -euo pipefail
cd "$(dirname "$0")"
image=ngfw-dev:3   # the same as in dataplane/run-linux.sh
docker image inspect $image >/dev/null 2>&1 || docker build -t $image -f ../dataplane/Dockerfile.dev ../dataplane
mounts=(-v "$PWD/..:/src" -v ngfw-cargo:/usr/local/cargo/registry -v ngfw-target2:/target)
docker run --rm "${mounts[@]}" $image bash -ec '
  cd /src/dataplane && CARGO_TARGET_DIR=/target cargo build -q --workspace --features fw-bundle/dev-tools
  cd /src/controlplane && CARGO_TARGET_DIR=/target/controlplane cargo build -q
  cd /src/agent/summarizer && CARGO_TARGET_DIR=/target/summarizer cargo build -q'
# Independent of each other, so they run at the same time.
docker run --rm "${mounts[@]}" $image timeout 150 python3 /src/controlplane/tests/alerts.py /target/controlplane/debug &
alerts=$!
docker run --rm "${mounts[@]}" $image timeout 170 python3 /src/controlplane/tests/dpi.py /target/controlplane/debug &
dpi=$!
docker run --rm "${mounts[@]}" $image timeout 170 python3 /src/controlplane/tests/summaries.py /target/controlplane/debug /target/summarizer/debug/summarizer &
summaries=$!
docker run --rm "${mounts[@]}" $image timeout 150 python3 /src/controlplane/tests/ml.py /target/controlplane/debug &
ml=$!
docker run --rm "${mounts[@]}" $image timeout 170 python3 /src/controlplane/tests/train.py /target/controlplane/debug &
train=$!
docker run --rm "${mounts[@]}" --privileged $image \
  timeout 200 python3 /src/controlplane/tests/e2e.py /target/controlplane/debug /target/debug || { wait; exit 1; }
wait $train || { wait; exit 1; }
wait $ml || { wait; exit 1; }
wait $summaries || { wait; exit 1; }
wait $dpi || { wait; exit 1; }
wait $alerts
