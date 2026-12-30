#!/usr/bin/env bash
# Refresh the checked-in formula from a published tag, then review the diff
# before copying packaging/homebrew/mote.rb to homebrew-tap/Formula/mote.rb.
set -euo pipefail
cd "$(dirname "$0")"
version=${1:-$(sed -n 's/^version = "\([^"]*\)"/\1/p' ../rust/Cargo.toml | head -1)}
version=${version#v}
if [[ $# -gt 1 || ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$ ]]; then
  echo "usage: $0 [vX.Y.Z[-beta.N]]" >&2
  exit 2
fi
tmp=$(mktemp -d homebrew/.update.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
fetch() { curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 "$1" -o "$2"; }
fetch "https://github.com/conreo/mote/releases/download/v$version/SHA256SUMS.txt" "$tmp/sums"
fetch "https://raw.githubusercontent.com/conreo/mote/v$version/packaging/mote.1" "$tmp/mote.1"
if command -v sha256sum >/dev/null; then
  man_sha=$(sha256sum "$tmp/mote.1")
else
  man_sha=$(shasum -a 256 "$tmp/mote.1")
fi
printf '%s  mote.1\n' "${man_sha%% *}" >> "$tmp/sums"
# Bind hashes to the actual download names, independent of manifest order.
awk -v version="$version" '
  NR == FNR { sub(/^\*/, "", $2); count[$2]++; hash[$2] = $1; next }
  /^  version / { $0 = "  version \"" version "\""; versions++ }
  /url "/ { asset = $0; sub(/^.*\//, "", asset); sub(/".*$/, "", asset) }
  /sha256 "/ {
    if (count[asset] != 1 || length(hash[asset]) != 64 || hash[asset] ~ /[^a-f0-9]/ || seen[asset]++) {
      print "Missing, duplicate or invalid checksum for " asset > "/dev/stderr"
      exit 1
    }
    sub(/"[^"]*"/, "\"" hash[asset] "\""); hashes++
  }
  { print }
  END { if (hashes != 5 || versions != 1) exit 1 }
' "$tmp/sums" homebrew/mote.rb > "$tmp/mote.rb"
mv "$tmp/mote.rb" homebrew/mote.rb
