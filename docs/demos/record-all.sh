#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
target="$here/../../rust/target"
out=${MOTE_DEMO_OUT:-"$target/demos"}
if [[ -x "$target/release/mote" ]]; then
  export PATH="$target/release:$PATH"
fi
for cmd in mote python3 vhs ttyd ffmpeg; do
  command -v "$cmd" >/dev/null || { echo "Missing $cmd" >&2; exit 1; }
done
if ! NO_COLOR=1 mote help auth | grep -Fq "mote auth list"; then
  echo "Build this checkout first with cargo build --release --locked in rust/" >&2
  exit 1
fi
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$here"/*.tape "$here/loopback.py" "$work/"
cd "$work"
export HOME="$work" HISTFILE=/dev/null
unset MOTE_GRANT MOTE_AUTH_KEYS MOTE_KNOWN_HOSTS SSH_AUTH_SOCK BASH_ENV
for tape in *.tape; do
  export MOTE_DEMO_STATUS="$work/$tape.ok"
  vhs "$tape"
  gif=${tape%.tape}.gif
  if [[ ! -f "$MOTE_DEMO_STATUS" || ! -s "$gif" ]]; then
    echo "The loopback session or recording failed for $tape" >&2
    exit 1
  fi
  mv "$gif" "$out/"
done
printf 'Recordings saved in %s\n' "$out"
