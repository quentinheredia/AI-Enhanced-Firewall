# Build from the directory agent/: docker build -f summarizer/Dockerfile .
FROM rust:1-trixie AS build
WORKDIR /src
COPY system_prompt.md llm_output.schema.json ./
COPY summarizer summarizer
RUN cd summarizer && cargo build --release --locked

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/summarizer/target/release/summarizer /usr/local/bin/
ENTRYPOINT ["summarizer"]
