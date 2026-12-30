####################################################################################################
# This is a multi-stage Dockerfile.
# Build with `docker buildx build -t <image-tag> --target <stage> .`
# For example, to build the Alpine-based image while naming it tun2proxy, run:
# `docker buildx build -t tun2proxy --target tun2proxy-alpine .`
####################################################################################################

####################################################################################################
## glibc builder
####################################################################################################
FROM rust:1.100.1-bookworm AS glibc-builder

    WORKDIR /worker
    COPY ./ .
    RUN cargo build --locked --release

####################################################################################################
## musl builder
####################################################################################################
FROM rust:1.100.1-bookworm AS musl-builder

    WORKDIR /worker
    COPY ./ .
    RUN ARCH=$(rustc -vV | sed -nE 's/host:\s*([^-]+).*/\1/p') \
        && rustup target add "$ARCH-unknown-linux-musl" \
        && cargo build --locked --release --target "$ARCH-unknown-linux-musl"

    RUN mkdir -p etc tmp \
        && touch etc/resolv.conf \
        && chmod 777 tmp \
        && chmod +t tmp

####################################################################################################
## Alpine image
####################################################################################################
FROM alpine:3.21 AS tun2proxy-alpine

    RUN apk add --no-cache iproute2 ca-certificates

    COPY --from=musl-builder /worker/target/*/release/tun2proxy-bin /usr/bin/tun2proxy-bin

    ENTRYPOINT ["/usr/bin/tun2proxy-bin", "--setup"]

####################################################################################################
## Ubuntu image
####################################################################################################
FROM ubuntu:24.04 AS tun2proxy-ubuntu

    RUN apt-get update && apt-get install -y --no-install-recommends iproute2 ca-certificates && rm -rf /var/lib/apt/lists/*

    COPY --from=glibc-builder /worker/target/release/tun2proxy-bin /usr/bin/tun2proxy-bin

    ENTRYPOINT ["/usr/bin/tun2proxy-bin", "--setup"]

####################################################################################################
## Default image. Keep the historical target name for publishing scripts.
## Multi-proxy --setup needs iproute2, so this target now inherits Alpine.
####################################################################################################
FROM tun2proxy-alpine AS tun2proxy-scratch
