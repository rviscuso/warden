# Rust through rustup (docs/phase-1b.md, "Runtimes"). Appended by Warden
# after the reference Dockerfile; @BASE@ becomes the stage this one builds
# on.
#
# rustup-init 1.29.3 from static.rust-lang.org. The checksums are the ones
# the Rust project publishes next to each binary:
#   https://static.rust-lang.org/rustup/archive/1.29.3/<target>/rustup-init.sha256
# rustup-init then installs Rust 1.100.1, the current stable release, and
# checks each component against the SHA-256 in the Rust release manifest,
# which it fetches over HTTPS from static.rust-lang.org.
# To update: change the rustup version in both URLs and both checksums
# together; the Rust version on its own.

FROM @BASE@ AS rust-amd64
USER 0
ADD --checksum=sha256:b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55 --chmod=0755 \
    https://static.rust-lang.org/rustup/archive/1.29.3/x86_64-unknown-linux-gnu/rustup-init /tmp/rustup-init

FROM @BASE@ AS rust-arm64
USER 0
ADD --checksum=sha256:9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282 --chmod=0755 \
    https://static.rust-lang.org/rustup/archive/1.29.3/aarch64-unknown-linux-gnu/rustup-init /tmp/rustup-init

FROM rust-${TARGETARCH} AS rust
USER 0
RUN RUSTUP_HOME=/opt/rust/rustup CARGO_HOME=/opt/rust/cargo \
    /tmp/rustup-init -y --no-modify-path --profile minimal \
      --component rustfmt,clippy --default-toolchain 1.100.1 \
 && rm /tmp/rustup-init \
 && chmod -R a+rX,go-w /opt/rust
# The toolchain stays in /opt (read-only to the agent). Cargo's registry
# cache and cargo install go to the agent home. A rust-toolchain.toml that
# names another version fails clearly instead of starting a download.
ENV RUSTUP_HOME=/opt/rust/rustup \
    CARGO_HOME=/home/agent/.cargo \
    PATH=/opt/rust/cargo/bin:${PATH} \
    RUSTUP_AUTO_INSTALL=0
