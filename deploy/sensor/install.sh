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

# BEGIN old names: they are not read. Say so for each one that is set, by name only.
env | sed -n 's/^\(VULNETIX_[A-Za-z0-9_]*\)=..*/\1/p' | sort -u | while read -r old; do
  case "$old" in
    VULNETIX_REQUIRE_PROVENANCE | VULNETIX_NO_ANALYTICS) ;; # handled where they apply
    VULNETIX_INSECURE_SKIP_VERIFY) echo "warning: $old is an old name and is not read. The download is verified" >&2 ;;
    *) echo "warning: $old is an old name and is not read. Current names begin with VULNESIS_" >&2 ;;
  esac
done
# END old names

ENROLL=""
if [ "${1:-}" = "--enroll" ]; then
  ENROLL=1
  shift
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
