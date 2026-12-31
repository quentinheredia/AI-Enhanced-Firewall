#!/usr/bin/env bash
# Runs the Compose stack in a Docker host of its own (privileged container, own network).
set -euo pipefail
cd "$(dirname "$0")/.."
host=ngfw-stack-test
export LAN_IF=x WAN_IF=x MGMT_IP=127.0.0.1 SIGNING_KEY_ID=x   # only to satisfy Compose
docker compose --profile ai build -q
docker build -q -t $host test >/dev/null
# KEEP=1 leaves the test host running, for a look inside with: docker exec -it ngfw-stack-test bash
trap '[[ -n ${KEEP:-} ]] || docker rm -f $host >/dev/null 2>&1 || true' EXIT
# The volume keeps the big images between runs.
docker run -d --privileged --name $host -v $host:/var/lib/docker -v "$PWD/..:/src:ro" \
  -v ngfw-target2:/dev-tools:ro $host >/dev/null
for _ in $(seq 60); do docker exec $host docker info >/dev/null 2>&1 && break; sleep 0.5; done
docker save ngfw/sensord:dev ngfw/control-api:dev ngfw/signer:dev ngfw/alert-engine:dev ngfw/dpi-worker:dev ngfw/ml-worker:dev ngfw/summarizer:dev | docker exec -i $host docker load -q
for image in postgres:17 jasonish/suricata:8.0; do
  docker exec $host docker image inspect $image >/dev/null 2>&1 || docker save $image | docker exec -i $host docker load -q
done
docker exec $host python3 /src/deploy/test/stack.py
