#!/bin/sh
# Install the Vulnesis runtime sensor as a systemd service on EC2 or an EMR
# node. Run as root, from the SSM document or as an EMR bootstrap action.
#
#   install.sh <version> <feed-url> <feed-key> [mode] [listen] [upstream]
#   install.sh --enroll [enroll flags...]
#
# With --enroll, the binary is downloaded and checked the same way, then
# `vulnesis-sensor enroll` takes over with the remaining arguments: the host
# gets its credential and config from a provisioning profile, and enroll
# writes the units for the profile's protection level. The version is
# VULNESIS_SENSOR_VERSION, else the latest release. For example, from an MDM:
#
#   install.sh --enroll --mdm-key /etc/vulnesis/mdm.key --integration <uuid> --kid k1
#
# The binary is checked against the release's checksums.txt before it is
# installed; a mismatch stops the install. Credentials are not taken as
# arguments (they would land in the process list and the SSM history): put
# VULNESIS_ORG_ID and VULNESIS_API_KEY in /etc/vulnesis-sensor.env first, for
# example from Secrets Manager in the same SSM run.
set -eu

ENROLL=""
if [ "${1:-}" = "--enroll" ]; then
  ENROLL=1
  shift
  # The name from before the rename still works.
  if [ -n "${VULNETIX_SENSOR_VERSION:-}" ]; then
    if [ -z "${VULNESIS_SENSOR_VERSION:-}" ]; then
      VULNESIS_SENSOR_VERSION="$VULNETIX_SENSOR_VERSION"
      echo "warning: VULNETIX_SENSOR_VERSION is deprecated: it is read as VULNESIS_SENSOR_VERSION. Rename it" >&2
    elif [ "$VULNESIS_SENSOR_VERSION" != "$VULNETIX_SENSOR_VERSION" ]; then
      echo "warning: VULNETIX_SENSOR_VERSION is deprecated and not used, because VULNESIS_SENSOR_VERSION is set. Unset it" >&2
    fi
  fi
  VERSION="${VULNESIS_SENSOR_VERSION:-latest}"
else
  VERSION="${1:?version, e.g. v0.7.0}"
  FEED="${2:?published feed URL}"
  FEED_KEY="${3:?feed public key, base64}"
  MODE="${4:-monitor}"
  LISTEN="${5:-}"
  UPSTREAM="${6:-}"
fi

case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

if [ "$VERSION" = "latest" ]; then
  BASE="https://github.com/Vulnesis/cli/releases/latest/download"
else
  BASE="https://github.com/Vulnesis/cli/releases/download/${VERSION}"
fi
NAME="vulnesis-sensor-linux-${ARCH}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

curl -fsSL "${BASE}/${NAME}" -o "${TMP}/${NAME}"
curl -fsSL "${BASE}/checksums.txt" -o "${TMP}/checksums.txt"
WANT="$(grep " \*\?${NAME}\$" "${TMP}/checksums.txt" | awk '{print $1}')"
GOT="$(sha256sum "${TMP}/${NAME}" | awk '{print $1}')"
if [ -z "$WANT" ] || [ "$WANT" != "$GOT" ]; then
  echo "checksum mismatch for ${NAME}: refusing to install" >&2
  exit 1
fi
install -m 0755 "${TMP}/${NAME}" /usr/local/bin/vulnesis-sensor

if [ -n "$ENROLL" ]; then
  rm -rf "$TMP"
  trap - EXIT
  exec /usr/local/bin/vulnesis-sensor enroll "$@"
fi

if [ ! -f /etc/vulnesis-sensor.env ]; then
  umask 077
  cat > /etc/vulnesis-sensor.env <<'EOF'
# VULNESIS_ORG_ID=
# VULNESIS_API_KEY=
EOF
  echo "wrote /etc/vulnesis-sensor.env; set the credentials before the sensor can report" >&2
fi

ARGS="--mode ${MODE} --feed ${FEED} --feed-key ${FEED_KEY} --egress-listen 127.0.0.1:3128"
if [ -n "$LISTEN" ] && [ -n "$UPSTREAM" ]; then
  ARGS="${ARGS} --listen ${LISTEN} --upstream ${UPSTREAM}"
fi

cat > /etc/systemd/system/vulnesis-sensor.service <<EOF
[Unit]
Description=Vulnesis runtime sensor
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/vulnesis-sensor.env
ExecStart=/usr/local/bin/vulnesis-sensor ${ARGS}
Restart=always
RestartSec=5
StateDirectory=vulnesis-sensor
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
MemoryMax=256M

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now vulnesis-sensor
echo "vulnesis-sensor ${VERSION} installed in ${MODE} mode"
