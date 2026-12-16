# Go (docs/phase-1b.md, "Runtimes"). Appended by Warden after the reference
# Dockerfile; @BASE@ becomes the stage this one builds on.
#
# Go 1.27.5, the newest release, the official archive from go.dev. The
# checksums are the ones go.dev publishes for each file:
#   https://go.dev/dl/?mode=json&include=all
# To update: change the version in both URLs and both checksums together.

FROM @BASE@ AS go-amd64
USER 0
ADD --checksum=sha256:174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 \
    https://go.dev/dl/go1.27.5.linux-amd64.tar.gz /tmp/go.tar.gz

FROM @BASE@ AS go-arm64
USER 0
ADD --checksum=sha256:6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb \
    https://go.dev/dl/go1.27.5.linux-arm64.tar.gz /tmp/go.tar.gz

FROM go-${TARGETARCH} AS go
USER 0
RUN tar -xzf /tmp/go.tar.gz -C /opt --no-same-owner \
 && rm /tmp/go.tar.gz \
 && ln -s /opt/go/bin/go /opt/go/bin/gofmt /usr/local/bin/ \
 && chmod -R a+rX,go-w /opt/go
# Never download another toolchain (a go.mod asking for a newer Go fails
# clearly instead), and no telemetry.
ENV GOTOOLCHAIN=local \
    GOTELEMETRY=off
