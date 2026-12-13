# Container image for signal-server-rs.
#
# The image keeps its configuration file and data in the /data volume. See
# docs/deploy.md for how to create the configuration and run the server.

FROM docker.io/library/rust:1-bookworm AS build
# libsignal generates code from protobuf definitions with protoc.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --package signal-server-rs \
    && cp target/release/signal-server-rs /usr/local/bin/signal-server-rs

FROM docker.io/library/debian:bookworm-slim
RUN useradd --system --uid 10001 --home-dir /data signal \
    && mkdir /data \
    && chown signal:signal /data
COPY --from=build /usr/local/bin/signal-server-rs /usr/local/bin/signal-server-rs
USER signal
WORKDIR /data
ENV SIGNAL_SERVER_CONFIG=/data/config.toml
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["signal-server-rs"]
CMD ["serve"]
