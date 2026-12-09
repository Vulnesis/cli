#!/bin/sh
# Build the Lambda layer zip for one architecture, from the repository root:
#
#   deploy/sensor/lambda/build-layer.sh arm64 v3.130.0 dist/
#
# Layout inside the layer (mounted at /opt):
#   extensions/vulnesis-sensor   the launcher Lambda starts as an extension
#   vulnesis/vulnesis-sensor     the binary
#   vulnesis/wrapper             set AWS_LAMBDA_EXEC_WRAPPER=/opt/vulnesis/wrapper
set -eu

ARCH="${1:?amd64 or arm64}"
VERSION="${2:-dev}"
OUT="${3:-dist}"
HERE="$(cd "$(dirname "$0")" && pwd)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/extensions" "$STAGE/vulnesis" "$OUT"
CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath \
  -ldflags "-s -w -X main.version=${VERSION} -X main.pinnedFeedKey=${VULNESIS_FEED_PUBLIC_KEY:-}" -o "$STAGE/vulnesis/vulnesis-sensor" ./cmd/vulnesis-sensor
cp "$HERE/extensions/vulnesis-sensor" "$STAGE/extensions/vulnesis-sensor"
cp "$HERE/wrapper" "$STAGE/vulnesis/wrapper"
chmod 0755 "$STAGE/extensions/vulnesis-sensor" "$STAGE/vulnesis/wrapper" "$STAGE/vulnesis/vulnesis-sensor"

OUT_ABS="$(cd "$OUT" && pwd)"
(cd "$STAGE" && zip -qr -X "$OUT_ABS/vulnesis-sensor-lambda-layer-${ARCH}.zip" extensions vulnesis)
echo "$OUT_ABS/vulnesis-sensor-lambda-layer-${ARCH}.zip"
