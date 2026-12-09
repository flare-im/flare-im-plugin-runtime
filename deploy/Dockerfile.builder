# syntax=docker/dockerfile:1
# flare-plugin-builder: compiles plugin programs and the runner for flare-plugin-base (same Debian
# release, so the glibc and libssl the program links against are the ones it runs with).
ARG RUST_IMAGE=rust:1.94.1-slim-bookworm
FROM ${RUST_IMAGE}
ARG APT_MIRROR=deb.debian.org
RUN if [ "$APT_MIRROR" != "deb.debian.org" ]; then \
        for f in /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list; do \
            [ -f "$f" ] && sed -i "s|deb.debian.org|$APT_MIRROR|g" "$f"; \
        done; \
        grep -rq "$APT_MIRROR" /etc/apt/ || { echo "APT_MIRROR not applied; apt source layout changed" >&2; exit 1; }; \
    fi \
    && apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libssl-dev libprotobuf-dev protobuf-compiler clang cmake && rm -rf /var/lib/apt/lists/*
ARG CARGO_REGISTRY_MIRROR=
RUN if [ -n "$CARGO_REGISTRY_MIRROR" ]; then \
        mkdir -p "${CARGO_HOME:-/usr/local/cargo}" \
        && printf '[source.crates-io]\nreplace-with = "mirror"\n\n[source.mirror]\nregistry = "sparse+%s"\n' \
            "$CARGO_REGISTRY_MIRROR" > "${CARGO_HOME:-/usr/local/cargo}/config.toml"; \
    fi
ARG CARGO_BUILD_JOBS=2
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}
# Cross-architecture builds may need a larger rustc thread stack under QEMU.
ENV RUST_MIN_STACK=16777216
WORKDIR /build
