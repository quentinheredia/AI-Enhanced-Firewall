# Build from the repository root: docker build -f controlplane/Dockerfile --target control-api .
# The other targets are signer, alert-engine, dpi-worker and ml-worker.
FROM rust:1-trixie AS build
WORKDIR /src
COPY dataplane/Cargo.toml dataplane/
COPY dataplane/crates dataplane/crates
COPY controlplane controlplane
RUN cd controlplane && cargo build --release --locked

FROM debian:trixie-slim AS signer
COPY --from=build /src/controlplane/target/release/signer /usr/local/bin/
ENTRYPOINT ["signer"]

FROM debian:trixie-slim AS alert-engine
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/controlplane/target/release/alert-engine /usr/local/bin/
ENTRYPOINT ["alert-engine"]

FROM debian:trixie-slim AS dpi-worker
# The volume for Suricata's log gets this owner (user suricata in its image) if it is new.
RUN install -d -o 998 -g 998 /var/log/suricata
COPY --from=build /src/controlplane/target/release/dpi-worker /usr/local/bin/
ENTRYPOINT ["dpi-worker"]

FROM debian:trixie-slim AS ml-worker
COPY --from=build /src/controlplane/target/release/ml-worker /usr/local/bin/
ENTRYPOINT ["ml-worker"]

FROM debian:trixie-slim AS control-api
COPY --from=build /src/controlplane/target/release/control-api /usr/local/bin/
ENTRYPOINT ["control-api"]
