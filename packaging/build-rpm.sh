#!/usr/bin/env bash
set -euo pipefail

# Build a RHEL/Fedora/Rocky/Alma .rpm package for Mote.
# Usage: ./packaging/build-rpm.sh <version> <x86_64|aarch64> <binary_path> <out_dir>
# Example: ./packaging/build-rpm.sh 0.4.1-beta.1 x86_64 rust/target/release/mote dist

if [ "$#" -ne 4 ]; then
  echo "usage: $0 <version> <x86_64|aarch64> <binary_path> <out_dir>" >&2
  exit 2
fi

RAW_VER="$1"
RPM_ARCH="$2"
BIN_PATH="$(cd "$(dirname "$3")" && pwd)/$(basename "$3")"
OUT_DIR="$4"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if [ ! -f "$BIN_PATH" ]; then
  echo "error: binary not found: $BIN_PATH" >&2
  exit 1
fi

# RPM version convention: pre-release uses '~' (e.g. 0.4.1~beta.1) so it sorts before 0.4.1
RPM_VER="${RAW_VER//-/\~}"
RPM_REL="1"

TOPDIR="$(mktemp -d)"
trap 'rm -rf "$TOPDIR"' EXIT
mkdir -p "$TOPDIR"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}

rpmbuild \
  --target "$RPM_ARCH" \
  --define "_topdir $TOPDIR" \
  --define "mote_rpm_ver $RPM_VER" \
  --define "mote_rpm_rel $RPM_REL" \
  --define "mote_bin_path $BIN_PATH" \
  --define "mote_repo_root $REPO_ROOT" \
  -bb "$REPO_ROOT/packaging/mote.spec"

mkdir -p "$OUT_DIR"
BUILT_RPM="$(find "$TOPDIR/RPMS" -name '*.rpm' | head -n 1)"
if [ -z "$BUILT_RPM" ] || [ ! -f "$BUILT_RPM" ]; then
  echo "error: rpmbuild produced no rpm" >&2
  exit 1
fi

OUT_RPM="$OUT_DIR/mote-${RAW_VER}-1.${RPM_ARCH}.rpm"
cp "$BUILT_RPM" "$OUT_RPM"
ls -lh "$OUT_RPM"
