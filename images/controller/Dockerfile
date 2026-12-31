# Warden's reference controller image: Claude Code on Debian, for the image
# contract in DESIGN.md section 6. See docs/phase-1.md, "Reference controller
# image". images/images_test.go checks the rules below.
#
# warden init and warden build build it. To build it yourself, give the
# Claude Code version (https://downloads.claude.ai/claude-code-releases/stable
# names the current stable one), then put the image ID in controller.image:
#   docker buildx build --build-arg CLAUDE_VERSION=<version> \
#     --iidfile iid images/controller
#
# The base is pinned by digest and Anthropic's signing key by checksum and
# fingerprint; Claude Code is whatever release the build is given, verified
# against that key (below). Self-updating is off.
#
# No "# syntax=" line: that would pull a Dockerfile frontend image.
# Building needs BuildKit, which docker build uses only with the buildx plugin
# installed (docker buildx version): ADD --checksum, ADD --chmod and
# TARGETARCH don't exist in the legacy builder. Install docker-buildx (Debian
# and Ubuntu's docker.io) or docker-buildx-plugin (Docker's docker-ce).
# Warden itself doesn't need buildx.

# Debian 13 (trixie), the current stable release, pinned by the digest the
# operator's host recorded for debian:trixie-slim on 2026-11-02. To update it:
#   docker pull debian:trixie-slim
#   docker image inspect --format '{{index .RepoDigests 0}}' debian:trixie-slim
FROM debian:trixie-slim@sha256:f6b08b09a05725f9431502d3b5714f5c4576e82c1a84fa1debe0c24a7e0c3ec4 AS base

ARG DEBIAN_FRONTEND=noninteractive
# libatomic1 is a C runtime library that the official Node.js builds need
# (docs/phase-1b.md); without it node fails to start. It is installed here
# because runtime fragments may not use apt.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git ripgrep less procps libatomic1 \
 && rm -rf /var/lib/apt/lists/*

# Claude Code: the newest release of a channel, looked up by Warden before
# the build and passed as --build-arg CLAUDE_VERSION=<version>. Its checksum
# can't be a literal, so the build proves the binary is Anthropic's instead:
# Anthropic's release signing key, pinned by checksum here and by
# fingerprint below, signs each release's manifest.json, which holds the
# binary's SHA-256 (docs/phase-1.md, "Reference controller image"). The
# downloads and the check run in stages the final image never builds on:
# it takes only the verified binary. One download stage per architecture;
# BuildKit builds only the one TARGETARCH selects.
FROM base AS claude-download-amd64
ARG CLAUDE_VERSION
ADD https://downloads.claude.ai/claude-code-releases/${CLAUDE_VERSION}/linux-x64/claude /verify/claude

FROM base AS claude-download-arm64
ARG CLAUDE_VERSION
ADD https://downloads.claude.ai/claude-code-releases/${CLAUDE_VERSION}/linux-arm64/claude /verify/claude

FROM claude-download-${TARGETARCH} AS claude-verify
ARG CLAUDE_VERSION
ARG TARGETARCH
# Anthropic Claude Code Release Signing <security@anthropic.com>, as
# published at https://downloads.claude.ai/keys/claude-code.asc; Claude
# Code's documentation gives its fingerprint, required below. To rotate
# it: download the new key, check its fingerprint against the
# documentation, and change the checksum and the fingerprint together.
ADD --checksum=sha256:bd70a5e4a268002704024ceba7f8446024114e94f3f0bdd11c23a9e592be81c6 \
    https://downloads.claude.ai/keys/claude-code.asc /verify/claude-code.asc
ADD https://downloads.claude.ai/claude-code-releases/${CLAUDE_VERSION}/manifest.json /verify/manifest.json
ADD https://downloads.claude.ai/claude-code-releases/${CLAUDE_VERSION}/manifest.json.sig /verify/manifest.json.sig
# gpgv checks a signature against the given keyring only, and reads keys
# in binary form: sed and base64 turn the armored key into that. The
# VALIDSIG status line names the signing key's full fingerprint, so a
# signature by any other key fails even if the keyring held one. Then the
# manifest must be for the version asked for, and the binary must have the
# manifest's checksum for this platform.
RUN apt-get update \
 && apt-get install -y --no-install-recommends gpgv jq \
 && rm -rf /var/lib/apt/lists/* \
 && cd /verify \
 && echo "$CLAUDE_VERSION" | grep -Eqx '[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}' \
 && case "$TARGETARCH" in amd64) platform=linux-x64 ;; arm64) platform=linux-arm64 ;; *) exit 1 ;; esac \
 && sed -e '1,/^$/d' -e '/^=/d' -e '/^-----/d' claude-code.asc | base64 -d > claude-code.gpg \
 && gpgv --status-fd 1 --keyring ./claude-code.gpg manifest.json.sig manifest.json > gpgv.status \
 && grep -Eq '^\[GNUPG:\] VALIDSIG 31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE ' gpgv.status \
 && test "$(jq -er .version manifest.json)" = "$CLAUDE_VERSION" \
 && sum="$(jq -er --arg p "$platform" '.platforms[$p].checksum' manifest.json)" \
 && echo "$sum  claude" | sha256sum -c -

# Named so that runtime stages (docs/phase-1b.md) can build on it in the same
# file; built alone, the name changes nothing. It builds on base, never on a
# claude-* stage, and copies only the verified binary, owned by root.
FROM base AS reference
COPY --from=claude-verify --chmod=0755 /verify/claude /usr/local/bin/claude

# Warden mounts the agent home over /home/agent and the workspace over
# /workspace, and sets DISABLE_AUTOUPDATER itself too.
ENV HOME=/home/agent \
    DISABLE_AUTOUPDATER=1
RUN mkdir -m 0755 /home/agent
WORKDIR /workspace

# Never root, even for a plain docker run. Warden passes the user's UID:GID.
# No ENTRYPOINT or CMD: Warden sets the entrypoint of every service.
USER 65534:65534
