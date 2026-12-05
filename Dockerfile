# syntax=docker/dockerfile:1
# traefik-modsec service image: binary + the pinned CRS release, tested together.
# Run scripts/fetch-crs.sh first: rules/crs is not committed.
#
# Base images are pinned by digest (bump the tag and digest together:
# docker buildx imagetools inspect <image:tag>). The runtime stays on glibc
# distroless rather than a static musl binary on scratch: musl's default
# allocator is slow for multi-threaded, allocation-heavy work (the engine
# allocates per transaction) and would need a replacement allocator, for
# little gain: distroless already has no shell or package manager.

FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS build
WORKDIR /src
# rust-toolchain.toml is left out on purpose: the image already is that version,
# and rustup would download clippy/rustfmt for nothing.
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin traefik-modsec \
 && cp target/release/traefik-modsec /traefik-modsec

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="traefik-modsec" \
      org.opencontainers.image.description="OWASP CRS checks for the Traefik plugin (zentinel-modsec)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.base.name="gcr.io/distroless/cc-debian12:nonroot"
COPY --from=build /traefik-modsec /usr/local/bin/traefik-modsec
COPY rules/base /rules/base
COPY rules/crs /rules/crs
COPY rules/custom /rules/custom
COPY rules/crs.lock /rules/crs.lock
ENV WAF_RULES_DIR=/rules
EXPOSE 8080 9090
# distroless "nonroot", numeric so Kubernetes can verify runAsNonRoot.
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/traefik-modsec"]
