# nosec TRIVY-DS-0026,KICS-DOCKER-MISSING-HEALTHCHECK,KICS-DOCKER-COPY-FROM-SELF,KICS-DOCKER-COPY-ARGS-SLASH -- one-shot CLI image, not a long-running service, so there is nothing for a HEALTHCHECK to probe; COPY --from=builder runs in the final stage, not the builder, and copies one file to a file path (KICS false positives)
# The Vulnesis CLI image. Build from the repository root:
#
#   docker build -t vulnesis .
#
# The CLI links the tree-sitter grammars through CGO, so it is built against
# glibc in the Debian golang image (which ships the C toolchain) and runs on
# distroless cc: no shell, CA certificates included, and a non-root user.
FROM golang:1.26-bookworm AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# -buildvcs=false: the build reads no git metadata from the context.
RUN CGO_ENABLED=1 CGO_CFLAGS="-w" GOOS=linux go build -trimpath -buildvcs=false \
    -ldflags "-s -w -X github.com/vulnesis/cli/cmd.version=docker" \
    -o /out/vulnesis .

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /out/vulnesis /usr/local/bin/vulnesis
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/vulnesis"]
