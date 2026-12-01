#!/bin/sh
# RealmSpec binary installer for Linux & macOS.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/Plawn/realmspec/master/install.sh | sh
#   REALMSPEC_VERSION=v0.1.0 REALMSPEC_INSTALL_DIR=/usr/local/bin sh install.sh

set -eu

REPO="Plawn/realmspec"
INSTALL_DIR="${REALMSPEC_INSTALL_DIR:-$HOME/.local/bin}"

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command '$1' not found" >&2
    exit 1
  fi
}

need_cmd curl
need_cmd tar

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}" in
  Linux)
    case "${ARCH}" in
      x86_64|amd64)
        # Prefer static musl binary on x86_64 Linux for maximum portability
        TARGET="x86_64-unknown-linux-musl"
        ;;
      aarch64|arm64)
        TARGET="aarch64-unknown-linux-gnu"
        ;;
      *)
        echo "error: unsupported Linux architecture: ${ARCH}" >&2
        exit 1
        ;;
    esac
    ;;
  Darwin)
    case "${ARCH}" in
      arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
      x86_64)        TARGET="x86_64-apple-darwin" ;;
      *)
        echo "error: unsupported macOS architecture: ${ARCH}" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "error: unsupported OS: ${OS} (download the Windows .zip from https://github.com/${REPO}/releases)" >&2
    exit 1
    ;;
esac

if [ -n "${REALMSPEC_VERSION:-}" ]; then
  TAG="${REALMSPEC_VERSION}"
else
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  if [ -z "${TAG}" ]; then
    echo "error: could not determine latest release tag from GitHub (set REALMSPEC_VERSION=vX.Y.Z)" >&2
    exit 1
  fi
fi

ARCHIVE="realmspec-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "${TMPDIR}"' EXIT

echo "Downloading realmspec ${TAG} (${TARGET})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMPDIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMPDIR}/SHA256SUMS.txt"

EXPECTED_SUM="$(grep "  ${ARCHIVE}\$" "${TMPDIR}/SHA256SUMS.txt" | awk '{print $1}')"
if [ -n "${EXPECTED_SUM}" ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SUM="$(sha256sum "${TMPDIR}/${ARCHIVE}" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    ACTUAL_SUM="$(shasum -a 256 "${TMPDIR}/${ARCHIVE}" | awk '{print $1}')"
  else
    ACTUAL_SUM=""
  fi
  if [ -n "${ACTUAL_SUM}" ] && [ "${ACTUAL_SUM}" != "${EXPECTED_SUM}" ]; then
    echo "error: SHA-256 checksum mismatch for ${ARCHIVE}" >&2
    exit 1
  fi
fi

tar -C "${TMPDIR}" -xzf "${TMPDIR}/${ARCHIVE}"
mkdir -p "${INSTALL_DIR}"
install -m 755 "${TMPDIR}/realmspec-${TAG}-${TARGET}/realmspec" "${INSTALL_DIR}/realmspec"

echo "Installed realmspec ${TAG} to ${INSTALL_DIR}/realmspec"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Note: add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
