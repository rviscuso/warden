# Node.js (docs/phase-1b.md, "Runtimes"). Appended by Warden after the
# reference Dockerfile; @BASE@ becomes the stage this one builds on.
#
# Node.js 26.15.0, the current LTS line ("Lithium"), the official archive
# from nodejs.org. The checksums are the ones the Node.js project publishes:
#   https://nodejs.org/dist/v26.15.0/SHASUMS256.txt
# To update: change the version in both URLs and both checksums together.

FROM @BASE@ AS node-amd64
USER 0
ADD --checksum=sha256:a531f5c08156828506cb0db029ef0ed4c4411482a2961763bcb1408ff2dbc0c0 \
    https://nodejs.org/dist/v26.15.0/node-v26.15.0-linux-x64.tar.gz /tmp/node.tar.gz

FROM @BASE@ AS node-arm64
USER 0
ADD --checksum=sha256:7fee839b2ac4e5f1ed4cf56c2e484b317e9ca8e06b7829fa10ba465a98251e67 \
    https://nodejs.org/dist/v26.15.0/node-v26.15.0-linux-arm64.tar.gz /tmp/node.tar.gz

FROM node-${TARGETARCH} AS node
USER 0
RUN mkdir -p /opt/node \
 && tar -xzf /tmp/node.tar.gz -C /opt/node --strip-components=1 --no-same-owner \
 && rm /tmp/node.tar.gz \
 && ln -s /opt/node/bin/node /opt/node/bin/npm /opt/node/bin/npx /usr/local/bin/ \
 && chmod -R a+rX,go-w /opt/node \
 && /usr/local/bin/node --version
# Global installs go to the agent home, since /opt is read-only to the
# agent; their commands come last on PATH, so `npm install -g pnpm` works
# but can't shadow the image's own tools. No update checks, and no Next.js
# telemetry.
ENV NPM_CONFIG_PREFIX=/home/agent/.npm-global \
    PATH=${PATH}:/home/agent/.npm-global/bin \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NEXT_TELEMETRY_DISABLED=1
