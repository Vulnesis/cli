# nosec TRIVY-DS-0031,TRIVY-DS-0026,KICS-DOCKER-MISSING-HEALTHCHECK,KICS-DOCKER-COPY-FROM-SELF,KICS-DOCKER-COPY-ARGS-SLASH -- FEED_PUBLIC_KEY is a public verification key, not a secret; distroless has no shell for a HEALTHCHECK, Kubernetes probes --health-path instead; COPY --from=build runs in the final stage and copies one file to a file path (KICS false positives)
# The Vulnesis runtime sensor image. Build from the repository root:
#
#   docker build -f deploy/sensor/Dockerfile --build-arg VERSION=v3.130.0 -t vulnesis-sensor .
#
# The binary is static (no CGO), so the final image is distroless with no
# shell, and it runs as a non-root user.
FROM golang:1.26-alpine AS build
ARG VERSION=dev
# The feed signing public key to pin; empty means sensors need --feed-key.
ARG FEED_PUBLIC_KEY=
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# -buildvcs=false: the build reads no git metadata, so the image needs no git.
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=${VERSION} -X main.pinnedFeedKey=${FEED_PUBLIC_KEY}" \
    -o /out/vulnesis-sensor ./cmd/vulnesis-sensor

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/vulnesis-sensor /usr/local/bin/vulnesis-sensor
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/vulnesis-sensor"]
