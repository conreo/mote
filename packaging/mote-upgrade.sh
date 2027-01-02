#!/usr/bin/env bash
set -euo pipefail
umask 022

# Mote atomic upgrade & automatic rollback script.
#
# Usage:
#   packaging/mote-upgrade.sh --binary <new_mote_bin> [options]
#
# Options:
#   --binary <path>           Path to new mote binary (required)
#   --sha256 <hex>            Expected 64-hex SHA-256 digest of --binary (optional)
#   --target <path>           Target binary path (default: /usr/bin/mote, or <stage-dir>/mote)
#   --service <name>          Systemd unit name (default: moted)
#   --check-port <tcp_port>   TCP port to verify accepting connections after restart
#   --check-host <host>       Host for --check-port probe (default: 127.0.0.1)
#   --timeout <secs>          Healthcheck timeout in seconds (default: 15)
#   --stage-dir <dir>         Staging/testing directory (allows rootless testing)
#   --restart-cmd <cmd>       Custom service restart hook (receives target & service as $1 $2)
#   --healthcheck-cmd <cmd>   Custom healthcheck hook (receives target & service as $1 $2)
#   --dry-run                 Verify candidate binary and print plan without modifying target
#   -h, --help                Show usage

NEW_BIN=""
EXPECTED_SHA=""
TARGET=""
TARGET_EXPLICIT=0
SERVICE="moted"
CHECK_PORT=""
CHECK_HOST="127.0.0.1"
TIMEOUT_SECS=15
STAGE_DIR=""
RESTART_CMD=""
HEALTHCHECK_CMD=""
DRY_RUN=0

usage() {
  cat <<'EOF'
usage: mote-upgrade.sh --binary <new_mote_bin> [options]

Options:
  --binary <path>           New mote binary to install (required)
  --sha256 <hex>            Expected 64-hex SHA-256 checksum (optional)
  --target <path>           Installed binary path (default: /usr/bin/mote)
  --service <name>          Service unit name (default: moted)
  --check-port <port>       TCP port to probe during healthcheck (optional)
  --check-host <host>       Host for TCP probe (default: 127.0.0.1)
  --timeout <secs>          Healthcheck timeout in seconds (default: 15)
  --stage-dir <dir>         Staging/test directory (defaults --target to <dir>/mote if unset)
  --restart-cmd <cmd>       Custom service restart command (for rootless/non-systemd setups)
  --healthcheck-cmd <cmd>   Custom healthcheck command (must exit 0 when healthy)
  --dry-run                 Verify checksum/--version/bench only; make no filesystem changes
  -h, --help                Show this help
EOF
}

log_info() {
  printf '[mote-upgrade] %s\n' "$*"
}

log_err() {
  printf '[mote-upgrade] ERROR: %s\n' "$*" >&2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --binary)
      NEW_BIN="${2:?missing value for --binary}"
      shift 2
      ;;
    --sha256)
      EXPECTED_SHA="${2:?missing value for --sha256}"
      shift 2
      ;;
    --target)
      TARGET="${2:?missing value for --target}"
      TARGET_EXPLICIT=1
      shift 2
      ;;
    --service)
      SERVICE="${2:?missing value for --service}"
      shift 2
      ;;
    --check-port)
      CHECK_PORT="${2:?missing value for --check-port}"
      shift 2
      ;;
    --check-host)
      CHECK_HOST="${2:?missing value for --check-host}"
      shift 2
      ;;
    --timeout)
      TIMEOUT_SECS="${2:?missing value for --timeout}"
      shift 2
      ;;
    --stage-dir)
      STAGE_DIR="${2:?missing value for --stage-dir}"
      shift 2
      ;;
    --restart-cmd)
      RESTART_CMD="${2:?missing value for --restart-cmd}"
      shift 2
      ;;
    --healthcheck-cmd)
      HEALTHCHECK_CMD="${2:?missing value for --healthcheck-cmd}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      log_err "unknown option: $1"
      usage >&2
      exit 2
      ;;
  esac
done

if [ -z "$NEW_BIN" ]; then
  log_err "--binary is required"
  usage >&2
  exit 2
fi

if [ "$TARGET_EXPLICIT" -eq 0 ]; then
  if [ -n "$STAGE_DIR" ]; then
    TARGET="${STAGE_DIR%/}/mote"
  else
    TARGET="/usr/bin/mote"
  fi
fi

if [ -n "$CHECK_PORT" ]; then
  case "$CHECK_PORT" in
    *[!0-9]*|"")
      log_err "invalid --check-port: $CHECK_PORT"
      exit 2
      ;;
  esac
  if [ "$CHECK_PORT" -lt 1 ] || [ "$CHECK_PORT" -gt 65535 ]; then
    log_err "--check-port out of range (1..65535): $CHECK_PORT"
    exit 2
  fi
fi

case "$TIMEOUT_SECS" in
  *[!0-9]*|"")
    log_err "invalid --timeout: $TIMEOUT_SECS"
    exit 2
    ;;
esac
if [ "$TIMEOUT_SECS" -lt 1 ]; then
  log_err "--timeout must be >= 1 second"
  exit 2
fi

compute_sha256() {
  local path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$path" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$path" | awk '{print tolower($1)}'
  else
    log_err "neither sha256sum nor shasum found; refusing unverified upgrade"
    return 1
  fi
}

check_tcp_port() {
  local host="$1"
  local port="$2"
  if command -v timeout >/dev/null 2>&1; then
    timeout 1 bash -c 'exec 3<>"/dev/tcp/$1/$2" && exec 3>&- 3<&-' _ "$host" "$port" 2>/dev/null
  else
    bash -c 'exec 3<>"/dev/tcp/$1/$2" && exec 3>&- 3<&-' _ "$host" "$port" 2>/dev/null
  fi
}

restart_service() {
  if [ -n "$RESTART_CMD" ]; then
    bash -c "$RESTART_CMD" _ "$TARGET" "$SERVICE"
  elif command -v systemctl >/dev/null 2>&1; then
    systemctl restart "$SERVICE"
  else
    log_err "systemctl not available and no --restart-cmd provided"
    return 1
  fi
}

single_healthcheck_probe() {
  if [ -n "$HEALTHCHECK_CMD" ]; then
    bash -c "$HEALTHCHECK_CMD" _ "$TARGET" "$SERVICE" || return 1
  elif [ -z "$RESTART_CMD" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl is-active --quiet "$SERVICE" || return 1
  fi
  if [ -n "$CHECK_PORT" ]; then
    check_tcp_port "$CHECK_HOST" "$CHECK_PORT" || return 1
  fi
  return 0
}

wait_for_healthcheck() {
  local deadline=$(( $(date +%s) + TIMEOUT_SECS ))
  while true; do
    if single_healthcheck_probe; then
      return 0
    fi
    if [ "$(date +%s)" -ge "$deadline" ]; then
      return 1
    fi
    sleep 0.25 2>/dev/null || sleep 1
  done
}

# ---------------------------------------------------------------------------
# Step 1: Verify candidate binary (exists, SHA-256, --version, bench)
# ---------------------------------------------------------------------------
if [ ! -f "$NEW_BIN" ] || [ ! -r "$NEW_BIN" ]; then
  log_err "candidate binary is missing or unreadable: $NEW_BIN"
  exit 1
fi

ACTUAL_SHA="$(compute_sha256 "$NEW_BIN")"
if [ -n "$EXPECTED_SHA" ]; then
  NORM_EXPECTED="$(printf '%s' "$EXPECTED_SHA" | tr '[:upper:]' '[:lower:]')"
  if ! printf '%s' "$NORM_EXPECTED" | grep -Eq '^[0-9a-f]{64}$'; then
    log_err "invalid --sha256 format (expected 64 hex chars): $EXPECTED_SHA"
    exit 2
  fi
  if [ "$ACTUAL_SHA" != "$NORM_EXPECTED" ]; then
    log_err "SHA-256 mismatch for $NEW_BIN"
    log_err "  expected: $NORM_EXPECTED"
    log_err "  actual:   $ACTUAL_SHA"
    exit 1
  fi
  log_info "SHA-256 verified: $ACTUAL_SHA"
else
  log_info "SHA-256 computed: $ACTUAL_SHA"
fi

if [ ! -x "$NEW_BIN" ]; then
  log_err "candidate binary is not executable: $NEW_BIN"
  exit 1
fi

NEW_VERSION="$("$NEW_BIN" --version 2>&1)" || {
  log_err "candidate binary failed --version check: $NEW_BIN"
  exit 1
}
log_info "Candidate --version OK: $(printf '%s' "$NEW_VERSION" | head -n 1)"

if ! "$NEW_BIN" bench >/dev/null 2>&1; then
  log_err "candidate binary failed built-in 'bench' self-test: $NEW_BIN"
  exit 1
fi
log_info "Candidate bench self-test OK"

if [ "$DRY_RUN" -eq 1 ]; then
  log_info "DRY-RUN complete (no files modified, service not restarted)"
  log_info "  binary:  $NEW_BIN ($ACTUAL_SHA)"
  log_info "  target:  $TARGET"
  log_info "  backup:  ${TARGET}.prev"
  log_info "  service: $SERVICE"
  exit 0
fi

# ---------------------------------------------------------------------------
# Step 2 & 3: Atomic backup (<target>.prev) and same-dir atomic swap
# ---------------------------------------------------------------------------
TARGET_DIR="$(dirname "$TARGET")"
mkdir -p "$TARGET_DIR"
if [ -n "$STAGE_DIR" ]; then
  mkdir -p "$STAGE_DIR"
fi

BACKUP_PATH="${TARGET}.prev"
BACKUP_TMP="${TARGET}.prev.tmp.$$"
STAGED_NEW="${TARGET}.new.$$"
HAD_PREVIOUS=0

cleanup_temps() {
  rm -f "$STAGED_NEW" "$BACKUP_TMP"
}
trap cleanup_temps EXIT

if [ -e "$TARGET" ]; then
  if [ -d "$TARGET" ]; then
    log_err "target path is a directory: $TARGET"
    exit 1
  fi
  cp -p "$TARGET" "$BACKUP_TMP"
  mv -f "$BACKUP_TMP" "$BACKUP_PATH"
  HAD_PREVIOUS=1
  log_info "Backed up previous binary atomically to $BACKUP_PATH"
fi

cp "$NEW_BIN" "$STAGED_NEW"
chmod 0755 "$STAGED_NEW"
mv -f "$STAGED_NEW" "$TARGET"
log_info "Atomically replaced $TARGET with new binary"

# ---------------------------------------------------------------------------
# Step 4: Restart service and verify healthcheck within timeout
# ---------------------------------------------------------------------------
UPGRADE_OK=0
FAIL_REASON=""

if restart_service; then
  log_info "Service restart succeeded; running healthcheck (timeout=${TIMEOUT_SECS}s)"
  if wait_for_healthcheck; then
    UPGRADE_OK=1
  else
    FAIL_REASON="healthcheck timed out after ${TIMEOUT_SECS}s"
  fi
else
  FAIL_REASON="service restart command returned non-zero"
fi

if [ "$UPGRADE_OK" -eq 1 ]; then
  log_info "Upgrade SUCCEEDED: $TARGET is healthy (sha256=$ACTUAL_SHA, backup=$BACKUP_PATH)"
  exit 0
fi

# ---------------------------------------------------------------------------
# Step 5: Automatic Rollback on failure
# ---------------------------------------------------------------------------
log_err "Upgrade FAILED ($FAIL_REASON); initiating automatic rollback"

ROLLBACK_RESTART_STATUS="not-run"
if [ "$HAD_PREVIOUS" -eq 1 ] && [ -f "$BACKUP_PATH" ]; then
  mv -f "$BACKUP_PATH" "$TARGET"
  log_err "Restored previous binary atomically: $BACKUP_PATH -> $TARGET"
  if restart_service; then
    ROLLBACK_RESTART_STATUS="ok"
  else
    ROLLBACK_RESTART_STATUS="failed"
  fi
  PREV_VERSION="$("$TARGET" --version 2>&1 | head -n 1 || echo "unknown")"
  log_err "ROLLBACK REPORT: restored=$TARGET version=\"$PREV_VERSION\" service=$SERVICE restart=$ROLLBACK_RESTART_STATUS reason=\"$FAIL_REASON\""
else
  rm -f "$TARGET"
  log_err "ROLLBACK REPORT: removed broken $TARGET (no previous binary existed) reason=\"$FAIL_REASON\""
fi

exit 1
