# jwt-gate, published to ghcr.io/devsecninja/jwt-gate by
# .github/workflows/build.yml.
#
# The binary is not UPX-packed: packing hides the Go build info, so Trivy and
# the SBOM would see no Go modules and the scan gate would pass without
# checking them.

# Runtime base image, declared once for both the runtime FROM and its
# base-image label. Docker Hardened Image static (Alpine 3.23): base layout
# data, CA certificates and time zone data, with no shell or package manager.
# alpine3.23, not 3.24: Trivy 0.77.0 detects no OS in alpine3.24, so the scan
# gate would pass without scanning the base.
ARG RUNTIME_IMAGE=dhi.io/static:20261020-alpine3.23@sha256:c262b6bf548a9adeb9fdc24fc7b845cd52010b8a47d3515abb5dddb4d172184b

FROM docker.io/library/golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -ldflags "-s -w" -trimpath -o /out/jwt-gate ./cmd/jwt-gate

# checkov:skip=CKV_DOCKER_7: RUNTIME_IMAGE above pins the tag and digest; checkov cannot resolve the ARG.
FROM ${RUNTIME_IMAGE}
ARG RUNTIME_IMAGE
ARG REVISION=unknown
ARG VERSION=dev

LABEL org.opencontainers.image.title="jwt-gate" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.description="Traefik ForwardAuth server that validates bearer JWTs per route and serves RFC 9728 metadata" \
      org.opencontainers.image.source="https://github.com/DevSecNinja/jwt-gate" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="MIT AND BSD-3-Clause AND Apache-2.0" \
      org.opencontainers.image.base.name="${RUNTIME_IMAGE}"

COPY --from=builder /out/jwt-gate /jwt-gate

USER 65532:65532
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/jwt-gate", "healthcheck"]

ENTRYPOINT ["/jwt-gate"]
