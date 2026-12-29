#!/usr/bin/env bash
set -euo pipefail

# Build a Debian/Ubuntu .deb package for Mote without external packaging bloat.
# Usage: ./packaging/build-deb.sh <version> <deb_arch: amd64|arm64> <binary_path> <out_dir>
# Example: ./packaging/build-deb.sh 0.4.1-beta.1 amd64 rust/target/release/mote dist

if [ "$#" -ne 4 ]; then
  echo "usage: $0 <version> <amd64|arm64> <binary_path> <out_dir>" >&2
  exit 2
fi

RAW_VER="$1"
DEB_ARCH="$2"
BIN_PATH="$3"
OUT_DIR="$4"

# Debian version convention: pre-release uses '~' so 0.4.1~beta.1 sorts BEFORE 0.4.1
DEB_VER="${RAW_VER//-/\~}"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if [ ! -f "$BIN_PATH" ]; then
  echo "error: binary not found: $BIN_PATH" >&2
  exit 1
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

PKG_ROOT="$STAGE/mote_${DEB_VER}_${DEB_ARCH}"
mkdir -p \
  "$PKG_ROOT/DEBIAN" \
  "$PKG_ROOT/usr/bin" \
  "$PKG_ROOT/lib/systemd/system" \
  "$PKG_ROOT/usr/lib/sysusers.d" \
  "$PKG_ROOT/usr/lib/tmpfiles.d" \
  "$PKG_ROOT/etc/mote" \
  "$PKG_ROOT/usr/share/man/man1" \
  "$PKG_ROOT/usr/share/doc/mote"

install -m 0755 "$BIN_PATH" "$PKG_ROOT/usr/bin/mote"
install -m 0644 "$REPO_ROOT/packaging/moted.service" "$PKG_ROOT/lib/systemd/system/moted.service"
install -m 0644 "$REPO_ROOT/packaging/systemd/mote.sysusers" "$PKG_ROOT/usr/lib/sysusers.d/mote.conf"
install -m 0644 "$REPO_ROOT/packaging/systemd/mote.tmpfiles" "$PKG_ROOT/usr/lib/tmpfiles.d/mote.conf"
gzip -n -9 -c "$REPO_ROOT/packaging/mote.1" > "$PKG_ROOT/usr/share/man/man1/mote.1.gz"
chmod 0644 "$PKG_ROOT/usr/share/man/man1/mote.1.gz"
install -m 0644 "$REPO_ROOT/LICENSE" "$PKG_ROOT/usr/share/doc/mote/copyright"

cat > "$PKG_ROOT/etc/mote/authorized_keys" <<'EOF'
# Add authorized Ed25519 client public keys (one per line), e.g.:
#   ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... alice@laptop
# Reload live without dropping active sessions:
#   sudo systemctl reload moted
EOF
chmod 0640 "$PKG_ROOT/etc/mote/authorized_keys"

INSTALLED_KB="$(du -sk "$PKG_ROOT" | awk '{print $1}')"

cat > "$PKG_ROOT/DEBIAN/control" <<EOF
Package: mote
Version: ${DEB_VER}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_KB}
Maintainer: Mote Contributors <https://github.com/conreo/mote>
Homepage: https://github.com/conreo/mote
Description: Post-quantum, ultra-low-bandwidth roaming remote shell
 Mote is a pure-Rust remote shell secured by ML-KEM-768 + X25519 + Ed25519 +
 ChaCha20-Poly1305 with zero C dependencies. It synchronizes terminal viewports
 over roaming UDP with automatic TCP fallback, supports -L/-R/-D/Unix/ProxyJump
 forwarding, SHA-256 verified file/directory copy, --privsep seccomp sandboxing,
 and live Human <-> AI Agent co-pilot handoff.
EOF

cat > "$PKG_ROOT/DEBIAN/conffiles" <<'EOF'
/etc/mote/authorized_keys
EOF

cat > "$PKG_ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  if ! getent group mote >/dev/null 2>&1; then
    if command -v addgroup >/dev/null 2>&1; then
      addgroup --system mote >/dev/null 2>&1 || true
    elif command -v groupadd >/dev/null 2>&1; then
      groupadd -r mote >/dev/null 2>&1 || true
    fi
  fi
  if ! getent passwd mote >/dev/null 2>&1; then
    if command -v adduser >/dev/null 2>&1; then
      adduser --system --ingroup mote --home /var/lib/mote --shell /usr/sbin/nologin --no-create-home mote >/dev/null 2>&1 || true
    elif command -v useradd >/dev/null 2>&1; then
      useradd -r -g mote -d /var/lib/mote -s /usr/sbin/nologin -M mote >/dev/null 2>&1 || true
    fi
  fi

  install -d -m 0750 -o root -g mote /etc/mote
  install -d -m 0750 -o mote -g mote /var/log/mote
  install -d -m 0750 -o mote -g mote /var/lib/mote
  if [ -f /etc/mote/authorized_keys ]; then
    chown root:mote /etc/mote/authorized_keys
    chmod 0640 /etc/mote/authorized_keys
  fi

  if [ ! -e /etc/mote/host_ed25519 ]; then
    /usr/bin/mote keygen /etc/mote/host_ed25519 >/dev/null
    chown mote:mote /etc/mote/host_ed25519
    chmod 0600 /etc/mote/host_ed25519
  fi

  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
fi
exit 0
EOF
chmod 0755 "$PKG_ROOT/DEBIAN/postinst"

cat > "$PKG_ROOT/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl stop moted.service >/dev/null 2>&1 || true
  systemctl disable moted.service >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 0755 "$PKG_ROOT/DEBIAN/prerm"

cat > "$PKG_ROOT/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
if [ "$1" = "purge" ]; then
  rm -rf /var/log/mote /var/lib/mote
  rm -f /etc/mote/host_ed25519
  rmdir /etc/mote 2>/dev/null || true
fi
exit 0
EOF
chmod 0755 "$PKG_ROOT/DEBIAN/postrm"

mkdir -p "$OUT_DIR"
OUT_DEB="$OUT_DIR/mote_${RAW_VER}_${DEB_ARCH}.deb"
dpkg-deb --root-owner-group --build "$PKG_ROOT" "$OUT_DEB"
ls -lh "$OUT_DEB"
