# Python through uv (docs/phase-1b.md, "Runtimes"). Appended by Warden after
# the reference Dockerfile; @BASE@ becomes the stage this one builds on.
#
# uv 0.13.15, the release binary from GitHub (astral-sh/uv). The checksums
# are the SHA-256 GitHub records for each release asset:
#   https://api.github.com/repos/astral-sh/uv/releases/tags/0.13.15
# Python 3.15.3 is the newest CPython this uv version lists in
# crates/uv-python-managed/download-metadata.json; uv downloads it from
# python-build-standalone and checks it against the SHA-256 in that file.
# To update: change the uv version and both checksums, and the Python
# version, together.

FROM @BASE@ AS python-amd64
USER 0
ADD --checksum=sha256:0bfe1e1319fcf977189b2cae1e39de6525f9412714a580b5c6d209d03e7dceab \
    https://github.com/astral-sh/uv/releases/download/0.13.15/uv-x86_64-unknown-linux-gnu.tar.gz /tmp/uv.tar.gz

FROM @BASE@ AS python-arm64
USER 0
ADD --checksum=sha256:9c7ffc5ef480251577f6388ef1c09b5d717a61df5b23bdbd03ebf63ee9102767 \
    https://github.com/astral-sh/uv/releases/download/0.13.15/uv-aarch64-unknown-linux-gnu.tar.gz /tmp/uv.tar.gz

FROM python-${TARGETARCH} AS python
USER 0
# The build installs Python into /opt/uv/python and puts python and python3
# in /usr/local/bin. At run time uv finds that Python, never downloads
# another, and copies instead of hard-linking across mounts.
ENV UV_PYTHON_INSTALL_DIR=/opt/uv/python \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy
RUN mkdir -p /opt/uv/bin \
 && tar -xzf /tmp/uv.tar.gz -C /opt/uv/bin --strip-components=1 --no-same-owner \
 && rm /tmp/uv.tar.gz \
 && ln -s /opt/uv/bin/uv /opt/uv/bin/uvx /usr/local/bin/ \
 && UV_PYTHON_DOWNLOADS=automatic UV_NO_CACHE=1 UV_PYTHON_BIN_DIR=/usr/local/bin \
    uv python install --default 3.15.3 \
 && chmod -R a+rX,go-w /opt/uv
