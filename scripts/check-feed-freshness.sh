#!/usr/bin/env bash
set -euo pipefail

# Check freshness of all TUF roles on a release feed (live HTTP(S) URL or local
# directory):
#   - timestamp: must have >= TIMESTAMP_MIN_HOURS remaining (default: 12 hours)
#     and at most TIMESTAMP_MAX_HOURS remaining (default: 48 hours, plus 5
#     minutes of clock skew). The upper bound refuses a timestamp signed with a
#     longer expiry than the feed allows: a replayed old-but-valid timestamp
#     can hide a newly published hold for at most that long. With a 2-day
#     timestamp re-signed twice daily, an on-time feed always has ~36h or more
#     left, so the 12h alarm trips only after two missed scheduled runs.
#   - snapshot: must have >= MIN_HOURS remaining (default: 72 hours / 3 days).
#   - Offline roles (targets, revocations, root): must have >= OFFLINE_MIN_DAYS
#     remaining (default: 14 days).
# Exits non-zero if any role is inside its alarm window or already expired.

FEED_URL=""
FEED_DIR=""
MIN_HOURS=72
TIMESTAMP_MIN_HOURS=12
TIMESTAMP_MAX_HOURS=48
OFFLINE_MIN_DAYS=14
NOW_RFC3339=""

usage() {
  cat <<'EOF' >&2
usage: check-feed-freshness.sh (--feed-url <url> | --feed-dir <dir>) [options]
  --min-hours <n>             minimum hours remaining on snapshot (default: 72)
  --timestamp-min-hours <n>   minimum hours remaining on timestamp (default: 12)
  --timestamp-max-hours <n>   maximum hours remaining on timestamp, i.e. the
                              longest timestamp expiry the feed allows
                              (default: 48; 5 minutes of clock skew allowed)
  --offline-min-days <n>      minimum days remaining on targets, revocations, root (default: 14)
  --now <rfc3339>             evaluate as of this time instead of the current time
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --feed-url) FEED_URL="${2%/}"; shift 2 ;;
    --feed-dir) FEED_DIR="${2%/}"; shift 2 ;;
    --min-hours) MIN_HOURS="$2"; shift 2 ;;
    --timestamp-min-hours) TIMESTAMP_MIN_HOURS="$2"; shift 2 ;;
    --timestamp-max-hours) TIMESTAMP_MAX_HOURS="$2"; shift 2 ;;
    --offline-min-days) OFFLINE_MIN_DAYS="$2"; shift 2 ;;
    --now) NOW_RFC3339="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

if [[ -n "$FEED_URL" && -n "$FEED_DIR" ]] || [[ -z "$FEED_URL" && -z "$FEED_DIR" ]]; then
  usage
fi

CACHE_BUST="$(date -u +%s)-$$"

fetch_file() {
  local rel="$1"
  if [[ -n "$FEED_DIR" ]]; then
    cat "${FEED_DIR}/${rel}"
  else
    curl -fsSL --max-time 20 \
      -H 'Cache-Control: no-cache' \
      -H 'Pragma: no-cache' \
      "${FEED_URL}/${rel}?_cb=${CACHE_BUST}"
  fi
}

fetch_latest_root() {
  local ver=1
  local latest=""
  local tmp_file
  tmp_file="$(mktemp)"
  while true; do
    local rel="metadata/${ver}.root.json"
    if [[ -n "$FEED_DIR" ]]; then
      if [[ -f "${FEED_DIR}/${rel}" ]]; then
        latest="$(cat "${FEED_DIR}/${rel}")"
        ver=$((ver + 1))
        continue
      fi
      break
    else
      local code
      code="$(curl -sSL --max-time 20 \
        -H 'Cache-Control: no-cache' \
        -H 'Pragma: no-cache' \
        -o "$tmp_file" \
        -w '%{http_code}' \
        "${FEED_URL}/${rel}?_cb=${CACHE_BUST}")"
      if [[ "$code" == "200" ]]; then
        latest="$(cat "$tmp_file")"
        ver=$((ver + 1))
        continue
      elif [[ "$code" == "404" ]]; then
        break
      else
        rm -f "$tmp_file"
        echo "ALARM: failed to fetch ${rel} (HTTP ${code})" >&2
        exit 1
      fi
    fi
  done
  rm -f "$tmp_file"
  if [[ -z "$latest" ]]; then
    echo "ALARM: metadata/1.root.json not found" >&2
    exit 1
  fi
  printf '%s' "$latest"
}

TS_JSON="$(fetch_file "metadata/timestamp.json")"
SNAP_VER="$(printf '%s' "$TS_JSON" | jq -r '.signed.meta["snapshot.json"].version // empty')"
if [[ -z "$SNAP_VER" || ! "$SNAP_VER" =~ ^[0-9]+$ ]]; then
  echo "ALARM: timestamp.json missing valid snapshot.json version" >&2
  exit 1
fi

SNAP_JSON="$(fetch_file "metadata/${SNAP_VER}.snapshot.json")"
TARGETS_VER="$(printf '%s' "$SNAP_JSON" | jq -r '.signed.meta["targets.json"].version // empty')"
if [[ -z "$TARGETS_VER" || ! "$TARGETS_VER" =~ ^[0-9]+$ ]]; then
  echo "ALARM: ${SNAP_VER}.snapshot.json missing valid targets.json version" >&2
  exit 1
fi

TARGETS_JSON="$(fetch_file "metadata/${TARGETS_VER}.targets.json")"
REV_JSON="$(fetch_file "revocations.json")"
ROOT_JSON="$(fetch_latest_root)"

python3 - "$MIN_HOURS" "$OFFLINE_MIN_DAYS" "$NOW_RFC3339" "$TS_JSON" "$SNAP_JSON" "$TARGETS_JSON" "$REV_JSON" "$ROOT_JSON" "$TIMESTAMP_MIN_HOURS" "$TIMESTAMP_MAX_HOURS" <<'PY'
import datetime as dt
import json
import sys

online_min_hours = float(sys.argv[1])
offline_min_days = float(sys.argv[2])
now_arg = sys.argv[3]
ts_doc = json.loads(sys.argv[4])
snap_doc = json.loads(sys.argv[5])
targets_doc = json.loads(sys.argv[6])
rev_doc = json.loads(sys.argv[7])
root_doc = json.loads(sys.argv[8])
ts_min_hours = float(sys.argv[9])
ts_max_hours = float(sys.argv[10])
max_skew = dt.timedelta(minutes=5)

if now_arg:
    now = dt.datetime.fromisoformat(now_arg.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
else:
    now = dt.datetime.now(dt.timezone.utc)

online_min = dt.timedelta(hours=online_min_hours)
ts_min = dt.timedelta(hours=ts_min_hours)
ts_max = dt.timedelta(hours=ts_max_hours)
offline_min = dt.timedelta(days=offline_min_days)

checks = [
    ("timestamp", "online", ts_doc["signed"]["version"], ts_doc["signed"]["expires"], ts_min, f"{ts_min_hours:.1f}h"),
    ("snapshot", "online", snap_doc["signed"]["version"], snap_doc["signed"]["expires"], online_min, f"{online_min_hours:.1f}h"),
    ("targets", "offline", targets_doc["signed"]["version"], targets_doc["signed"]["expires"], offline_min, f"{offline_min_days:.0f}d"),
    ("revocations", "offline", rev_doc["signed"]["version"], rev_doc["signed"]["expires"], offline_min, f"{offline_min_days:.0f}d"),
    ("root", "offline", root_doc["signed"]["version"], root_doc["signed"]["expires"], offline_min, f"{offline_min_days:.0f}d"),
]

failed = False

ts_exp_raw = ts_doc["signed"]["expires"]
ts_exp = dt.datetime.fromisoformat(ts_exp_raw.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
ts_rem = ts_exp - now
if ts_rem > ts_max + max_skew:
    print(
        f"ALARM: timestamp v{ts_doc['signed']['version']} expires at {ts_exp_raw} "
        f"({ts_rem.total_seconds() / 3600.0:.1f}h remaining > {ts_max_hours:.1f}h maximum timestamp expiry); "
        f"refusing a timestamp that outlives the feed's freeze window",
        file=sys.stderr,
    )
    failed = True
else:
    print(
        f"OK: timestamp v{ts_doc['signed']['version']} expires at {ts_exp_raw} "
        f"({ts_rem.total_seconds() / 3600.0:.1f}h remaining <= {ts_max_hours:.1f}h maximum timestamp expiry)"
    )

for role, kind, version, expires_raw, threshold, threshold_label in checks:
    exp = dt.datetime.fromisoformat(expires_raw.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
    rem = exp - now
    if kind == "online":
        rem_label = f"{rem.total_seconds() / 3600.0:.1f}h"
    else:
        rem_label = f"{rem.total_seconds() / 86400.0:.1f}d"
    if rem < threshold:
        print(
            f"ALARM: {role} v{version} ({kind}) expires at {expires_raw} "
            f"({rem_label} remaining < {threshold_label} threshold)",
            file=sys.stderr,
        )
        failed = True
    else:
        print(
            f"OK: {role} v{version} ({kind}) expires at {expires_raw} "
            f"({rem_label} remaining >= {threshold_label} threshold)"
        )

if failed:
    sys.exit(1)
PY
