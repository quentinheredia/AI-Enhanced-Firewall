#!/usr/bin/env bash
# Builds and tests the Linux parts in Docker. The test container is privileged because it
# loads eBPF programs and creates network namespaces; it has its own network and does not
# touch the host's.
set -euo pipefail
cd "$(dirname "$0")"
image=ngfw-dev:3   # raise with every change to Dockerfile.dev
docker image inspect $image >/dev/null 2>&1 || docker build -t $image -f Dockerfile.dev .
run() {
  docker run --rm "$@"
}
mounts=(-v "$PWD/..:/src" -v ngfw-cargo:/usr/local/cargo/registry -v ngfw-target2:/target
        -e CARGO_TARGET_DIR=/target -w /src/dataplane)
run "${mounts[@]}" $image cargo build --workspace --features fw-bundle/dev-tools "$@"
run "${mounts[@]}" --privileged $image cargo test -q -p sensord --test realtime -- --ignored --nocapture
run "${mounts[@]}" --privileged $image timeout 200 python3 tests/e2e.py /target/debug
