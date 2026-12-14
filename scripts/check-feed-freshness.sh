#!/usr/bin/env bash
set -euo pipefail

# Check freshness of a TUF release feed (live HTTP(S) URL or local directory).
# Exits non-zero if timestamp.json, snapshot.json, or revocations.json expires
# within MIN_HOURS (default: 72 hours / 3 days).

FEED_URL=""
FEED_DIR=""
MIN_HOURS=72
NOW_RFC3339=""

usage() {
  cat <<'EOF' >&2
usage: check-feed-freshness.sh (--feed-url <url> | --feed-dir <dir>) [--min-hours <n>] [--now <rfc3339>]
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --feed-url) FEED_URL="${2%/}"; shift 2 ;;
    --feed-dir) FEED_DIR="${2%/}"; shift 2 ;;
    --min-hours) MIN_HOURS="$2"; shift 2 ;;
    --now) NOW_RFC3339="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

if [[ -n "$FEED_URL" && -n "$FEED_DIR" ]] || [[ -z "$FEED_URL" && -z "$FEED_DIR" ]]; then
  usage
fi

fetch_file() {
  local rel="$1"
  if [[ -n "$FEED_DIR" ]]; then
    cat "${FEED_DIR}/${rel}"
  else
    curl -fsSL --max-time 20 "${FEED_URL}/${rel}"
  fi
}

TS_JSON="$(fetch_file "metadata/timestamp.json")"
SNAP_VER="$(printf '%s' "$TS_JSON" | jq -r '.signed.meta["snapshot.json"].version // empty')"
if [[ -z "$SNAP_VER" || ! "$SNAP_VER" =~ ^[0-9]+$ ]]; then
  echo "ALARM: timestamp.json missing valid snapshot.json version" >&2
  exit 1
fi

SNAP_JSON="$(fetch_file "metadata/${SNAP_VER}.snapshot.json")"
REV_JSON="$(fetch_file "revocations.json")"

python3 - "$MIN_HOURS" "$NOW_RFC3339" "$TS_JSON" "$SNAP_JSON" "$REV_JSON" <<'PY'
import datetime as dt
import json
import sys

min_hours = float(sys.argv[1])
now_arg = sys.argv[2]
ts_doc = json.loads(sys.argv[3])
snap_doc = json.loads(sys.argv[4])
rev_doc = json.loads(sys.argv[5])

if now_arg:
    now = dt.datetime.fromisoformat(now_arg.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
else:
    now = dt.datetime.now(dt.timezone.utc)

min_remaining = dt.timedelta(hours=min_hours)

checks = [
    ("timestamp", ts_doc["signed"]["version"], ts_doc["signed"]["expires"]),
    ("snapshot", snap_doc["signed"]["version"], snap_doc["signed"]["expires"]),
    ("revocations", rev_doc["signed"]["version"], rev_doc["signed"]["expires"]),
]

failed = False
for role, version, expires_raw in checks:
    exp = dt.datetime.fromisoformat(expires_raw.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
    rem = exp - now
    rem_hours = rem.total_seconds() / 3600.0
    if rem < min_remaining:
        print(
            f"ALARM: {role} v{version} expires at {expires_raw} "
            f"({rem_hours:.1f}h remaining < {min_hours:.1f}h threshold)",
            file=sys.stderr,
        )
        failed = True
    else:
        print(
            f"OK: {role} v{version} expires at {expires_raw} "
            f"({rem_hours:.1f}h remaining >= {min_hours:.1f}h threshold)"
        )

if failed:
    sys.exit(1)
PY
