# Red Hat UBI, build and runtime both — see `crates/updatec/Dockerfile` for why the two stages
# cannot be split across distributions: UBI 9 is glibc 2.34, and a bookworm-built binary will not
# start on it.
FROM registry.access.redhat.com/ubi9/ubi@sha256:2d21cd0f4df65ece0483d3c4469887d09070077ebef20efb9f3da67016718096 AS build

# `aws-lc-sys` builds its C sources with cmake; `zstd-sys` and `ring` need a C compiler.
COPY --chmod=0755 scripts/install-ubi-build-dependencies.sh /usr/local/bin/install-ubi-build-dependencies
RUN /usr/local/bin/install-ubi-build-dependencies

# The toolchain comes from the workspace's `rust-toolchain.toml`, never from a version named here.
ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo PATH=/usr/local/cargo/bin:$PATH
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --no-modify-path --default-toolchain none --profile minimal

WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release -p updated-healthproxy && \
    cp /src/target/release/updated-healthproxy /tmp/updated-healthproxy

FROM registry.access.redhat.com/ubi9/ubi-minimal@sha256:66d1fdeeb28ccb47a769750494fddba2b23ddbca7dc3958f67ede3ff1d501b3d
# No package installs: `ubi-minimal` already carries the system trust store. The health documents
# this reconciler reads live on an HTTPS CDN, and the TLS backend loads the platform verifier when
# the client is CONSTRUCTED — so without it the process fails at startup rather than on a request,
# with an error naming neither certificates nor this image. Asserted, not assumed.
RUN test -e /etc/pki/tls/certs/ca-bundle.crt && \
    useradd --uid 65532 --create-home updated
COPY --from=build /tmp/updated-healthproxy /usr/local/bin/updated-healthproxy
USER 65532
ENTRYPOINT ["/usr/local/bin/updated-healthproxy"]
