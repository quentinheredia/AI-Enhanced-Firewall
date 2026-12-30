# Build from the repository root: docker build -f dataplane/Dockerfile .
# The image holds two static binaries and nothing else.
FROM rust:1-trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends clang llvm libbpf-dev \
 && rustup target add "$(uname -m)-unknown-linux-musl"
WORKDIR /src/dataplane
COPY dataplane/Cargo.toml dataplane/Cargo.lock ./
COPY dataplane/bpf bpf
COPY dataplane/crates crates
RUN export CC=clang AR=llvm-ar && target="$(uname -m)-unknown-linux-musl" \
 && cargo build --release --locked -p sensord --target "$target" \
 && mkdir /out && cp "target/$target/release/sensord" "target/$target/release/ngfwctl" /out/

FROM scratch
COPY --from=build /out/ /usr/local/bin/
ENV PATH=/usr/local/bin
ENTRYPOINT ["sensord"]
