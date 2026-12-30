# Build from the repository root: docker build -f controlplane/Dockerfile --target control-api .
# The other target is signer.
FROM rust:1-trixie AS build
WORKDIR /src
COPY dataplane/Cargo.toml dataplane/
COPY dataplane/crates dataplane/crates
COPY controlplane controlplane
RUN cd controlplane && cargo build --release --locked

FROM debian:trixie-slim AS signer
COPY --from=build /src/controlplane/target/release/signer /usr/local/bin/
ENTRYPOINT ["signer"]

FROM debian:trixie-slim AS control-api
COPY --from=build /src/controlplane/target/release/control-api /usr/local/bin/
ENTRYPOINT ["control-api"]
