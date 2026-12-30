#!/usr/bin/env bash
set -euo pipefail

# Mote checksum-verified installer for Linux (x86_64 / aarch64), Android Termux (aarch64),
# and macOS (arm64 / x86_64). Always verifies SHA-256 against SHA256SUMS.txt before installing.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/conreo/mote/main/packaging/install.sh | bash
#   ./packaging/install.sh [--version v0.6.3-beta.1] [--dir /usr/local/bin] [--static]

REPO="conreo/mote"
VERSION="v0.6.3-beta.1"
INSTALL_DIR=""
USE_STATIC=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      VERSION="${2:?missing value for --version}"
      shift 2
      ;;
    --dir)
      INSTALL_DIR="${2:?missing value for --dir}"
      shift 2
      ;;
    --static)
      USE_STATIC=1
      shift
      ;;
    -h|--help)
      echo "usage: $0 [--version vX.Y.Z] [--dir PATH] [--static]"
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

OS="$(uname -s)"
ARCH="$(uname -m)"
IS_TERMUX=0
if [ -n "${TERMUX_VERSION:-}" ] || [ -d "/data/data/com.termux/files/usr" ]; then
  IS_TERMUX=1
fi

case "$OS" in
  Linux)
    if [ "$IS_TERMUX" -eq 1 ]; then
      case "$ARCH" in
        aarch64|arm64)
          # Native Android bionic binary (native Android DNS + Termux $PREFIX/bin/sh + seccomp-bpf)
          ASSET="mote-android-aarch64"
          [ "$USE_STATIC" -eq 1 ] && ASSET="mote-linux-aarch64-static"
          ;;
        x86_64|amd64)
          ASSET="mote-linux-x86_64-static"
          ;;
        *)
          echo "error: unsupported Termux architecture: $ARCH" >&2
          exit 1
          ;;
      esac
    else
      case "$ARCH" in
        x86_64|amd64)
          ASSET="mote-linux-x86_64"
          [ "$USE_STATIC" -eq 1 ] && ASSET="mote-linux-x86_64-static"
          ;;
        aarch64|arm64)
          ASSET="mote-linux-aarch64"
          [ "$USE_STATIC" -eq 1 ] && ASSET="mote-linux-aarch64-static"
          ;;
        *)
          echo "error: unsupported Linux architecture: $ARCH" >&2
          exit 1
          ;;
      esac
    fi
    ;;
  Darwin)
    case "$ARCH" in
      arm64|aarch64) ASSET="mote-macos-arm64" ;;
      x86_64)        ASSET="mote-macos-x86_64" ;;
      *)
        echo "error: unsupported macOS architecture: $ARCH" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "error: unsupported OS: $OS (download mote-windows-x86_64.exe from GitHub Releases on Windows)" >&2
    exit 1
    ;;
esac

if [ -z "$INSTALL_DIR" ]; then
  if [ "$IS_TERMUX" -eq 1 ]; then
    INSTALL_DIR="${PREFIX:-/data/data/com.termux/files/usr}/bin"
  elif [ -w "/usr/local/bin" ]; then
    INSTALL_DIR="/usr/local/bin"
  else
    INSTALL_DIR="${HOME}/.local/bin"
  fi
fi

BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "Downloading ${ASSET} (${VERSION})..."
curl -fsSL --proto '=https' --tlsv1.2 "${BASE_URL}/${ASSET}" -o "${TMPDIR}/${ASSET}"
curl -fsSL --proto '=https' --tlsv1.2 "${BASE_URL}/SHA256SUMS.txt" -o "${TMPDIR}/SHA256SUMS.txt"

EXPECTED_SHA="$(awk -v f="$ASSET" '$2 == f || $2 == ("*" f) { print $1; exit }' "${TMPDIR}/SHA256SUMS.txt")"
if [ -z "$EXPECTED_SHA" ]; then
  echo "error: checksum entry for ${ASSET} not found in SHA256SUMS.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMPDIR}/${ASSET}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMPDIR}/${ASSET}" | awk '{print $1}')"
else
  echo "error: neither sha256sum nor shasum found; refusing unverified install" >&2
  exit 1
fi

if [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
  echo "error: SHA-256 mismatch for ${ASSET}!" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
install -m 0755 "${TMPDIR}/${ASSET}" "${INSTALL_DIR}/mote"
echo "Verified SHA-256 (${ACTUAL_SHA}) and installed to ${INSTALL_DIR}/mote"
"${INSTALL_DIR}/mote" --help | sed -n '1,3p' || true
