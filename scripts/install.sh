#!/usr/bin/env sh
# Installs the latest (or specified) release of portus-protocol on macOS or Linux,
# verifies its SHA-256 checksum, and installs it into ~/.local/bin (or PORTUS_INSTALL_DIR).
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/PerceivingAI/portus-protocol/main/scripts/install.sh | sh
set -eu

REPO="PerceivingAI/portus-protocol"
INSTALL_DIR="${PORTUS_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${PORTUS_VERSION:-}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux)
    case "$ARCH" in
      x86_64|amd64) TARGET="x86_64-unknown-linux-gnu" ;;
      aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
      *) echo "Unsupported Linux architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  Darwin)
    case "$ARCH" in
      arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
      *) echo "Unsupported macOS architecture: $ARCH (Apple Silicon aarch64 supported)" >&2; exit 1 ;;
    esac
    ;;
  *)
    echo "Unsupported OS: $OS (use scripts/install.ps1 or the .msi installer on Windows)" >&2
    exit 1
    ;;
esac

ARCHIVE="portus-protocol-${TARGET}.tar.gz"

if [ -z "$VERSION" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  case "$VERSION" in
    v*) TAG="$VERSION" ;;
    *) TAG="v$VERSION" ;;
  esac
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

echo "Downloading ${BASE_URL}/${ARCHIVE} ..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/${ARCHIVE}.sha256" -o "${TMP_DIR}/${ARCHIVE}.sha256"

EXPECTED_HASH="$(awk '{print $1}' "${TMP_DIR}/${ARCHIVE}.sha256")"
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_HASH="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_HASH="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  echo "Neither sha256sum nor shasum found; cannot verify archive checksum." >&2
  exit 1
fi

if [ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]; then
  echo "SHA-256 mismatch! Expected ${EXPECTED_HASH}, got ${ACTUAL_HASH}" >&2
  exit 1
fi
echo "Verified SHA-256: ${ACTUAL_HASH}"

mkdir -p "$INSTALL_DIR"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
install -m 755 "${TMP_DIR}/portus-protocol" "${INSTALL_DIR}/portus-protocol"

echo ""
echo "Installed portus-protocol to ${INSTALL_DIR}/portus-protocol"
"${INSTALL_DIR}/portus-protocol" version

if [ "${PORTUS_NO_SKILL:-0}" != "1" ]; then
  echo "Installing bundled agent skill (set PORTUS_NO_SKILL=1 to skip) ..."
  "${INSTALL_DIR}/portus-protocol" skill install || true
fi

case ":$PATH:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo ""
    echo "Add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
