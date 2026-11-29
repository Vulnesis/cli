#!/usr/bin/env bash
# Installs the Vulnesis CLI for the composite actions in this repository.
#
# Inputs arrive as environment variables, never as ${{ }} expressions:
#   VX_VERSION      release tag (v0.0.1), major channel (v0) or latest. Empty
#                   installs the release this action ref was cut from, read
#                   from action-lib/cli-release, so a commit pinned by a lock
#                   file or a SHA always runs the same binary
#   VX_BINARY_PATH  an already-built binary to use instead of a download
#   VX_VERIFY_PROVENANCE  true (the default) requires the release's signed
#                   provenance to verify with cosign, which the action installs
#
# The binary is a release download, not a build from source: building needs
# private Go modules, which a runner in another repository cannot read.
# A second Vulnesis action in the same job finds the first one's install
# (VULNETIX_CLI_INSTALLED) and skips the download.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bindir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/vulnesis-bin"
# Every release tag carries the stamp. A ref with none (a branch) follows latest.
if [ -z "${VX_VERSION:-}" ]; then
  VX_VERSION="$(tr -d '[:space:]' <"$root/action-lib/cli-release" 2>/dev/null || true)"
  VX_VERSION="${VX_VERSION:-latest}"
fi
want="${VX_BINARY_PATH:-$VX_VERSION}"

if [ "${VULNETIX_CLI_INSTALLED:-}" = "$want" ] && [ -x "$bindir/vulnesis" ]; then
  echo "Vulnesis CLI already installed in this job ($want)"
  "$bindir/vulnesis" version
  exit 0
fi

mkdir -p "$bindir"

if [ -n "${VX_BINARY_PATH:-}" ]; then
  if [ ! -f "$VX_BINARY_PATH" ]; then
    echo "::error::binary-path $VX_BINARY_PATH does not exist"
    exit 1
  fi
  cp "$VX_BINARY_PATH" "$bindir/vulnesis"
  chmod +x "$bindir/vulnesis"
  echo "Using the Vulnesis CLI at $VX_BINARY_PATH"
else
  version="${VX_VERSION:-latest}"
  args=(--install-dir "$bindir")
  # install.sh takes a release tag or a major channel, both starting with v;
  # accept 3.59.4 and 3 as well.
  case "$version" in
    "" | latest) ;;
    v*) args+=(--version "$version") ;;
    *) args+=(--version "v$version") ;;
  esac
  if [ "${VX_VERIFY_PROVENANCE:-true}" = "true" ]; then
    args+=(--require-provenance)
  fi
  # The installer shipped with this action ref, so the channel logic always
  # matches the ref the workflow pinned.
  sh "$root/install.sh" "${args[@]}"
fi

if [ -n "${GITHUB_PATH:-}" ]; then
  echo "$bindir" >>"$GITHUB_PATH"
fi
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "VULNETIX_CLI_INSTALLED=$want" >>"$GITHUB_ENV"
fi
"$bindir/vulnesis" version
