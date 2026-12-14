#!/usr/bin/env bash
set -euo pipefail

# Assemble the GitHub Pages staging feed artifact by combining committed
# root/targets/revocations/manifests from main with verified active holds
# ((live holds U holds branch) - main lifts) and freshly signed snapshot and
# timestamp metadata. Never creates git commits.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

STAGING_DIR="${REPO_ROOT}/staging"
MAIN_DIR="${REPO_ROOT}"
HOLDS_DIR=""
ALLOWED_TRIGGER_WORKFLOW=".github/workflows/holds-publish.yml"
SKIP_INVALID_HOLDS=0
OUT_DIR=""
DATAPLANE_DIR=""
ONLINE_KEY=""
LIVE_FEED_URL="https://allodium-co.github.io/releases/staging"
SNAPSHOT_EXPIRES_DAYS=30
TIMESTAMP_EXPIRES_DAYS=7
MIN_FRESHNESS_HOURS=72
OFFLINE_MIN_DAYS=14
ALLOW_INITIAL_404=0
OUT_VERSION_FILE=""

usage() {
  cat <<'EOF' >&2
usage: resign-staging.sh --out-dir <dir> --dataplane-dir <dir> --online-key <pem> [options]
  --staging-dir <dir>               source staging TUF directory (default: <repo>/staging)
  --main-dir <dir>                  main repository directory for hold validation (default: <repo>)
  --holds-dir <dir>                 optional holds branch directory to validate and union with live holds
  --allowed-trigger-workflow <rel>  trigger workflow path allowed in --holds-dir if matching main
                                    (default: .github/workflows/holds-publish.yml; empty disallows)
  --skip-invalid-holds              skip invalid entries in --holds-dir with ::error:: annotations
  --live-feed-url <url>             live Pages feed URL to preserve monotonic versions and live holds (empty disables fetch)
  --snapshot-expires-days <n>       snapshot expiry in days (default: 30)
  --timestamp-expires-days <n>      timestamp expiry in days (default: 7)
  --min-freshness-hours <n>         online freshness assertion threshold in hours (default: 72)
  --offline-min-days <n>            offline freshness assertion threshold in days (default: 14)
  --require-existing-live           fail if live feed returns 404 (default)
  --allow-initial-404               allow HTTP 404 from live feed (one-time bootstrap publish only)
  --out-version-file <path>         optional file to write newly signed timestamp version number
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --staging-dir) STAGING_DIR="$2"; shift 2 ;;
    --main-dir) MAIN_DIR="$2"; shift 2 ;;
    --holds-dir) HOLDS_DIR="$2"; shift 2 ;;
    --allowed-trigger-workflow) ALLOWED_TRIGGER_WORKFLOW="$2"; shift 2 ;;
    --skip-invalid-holds) SKIP_INVALID_HOLDS=1; shift 1 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --dataplane-dir) DATAPLANE_DIR="$2"; shift 2 ;;
    --online-key) ONLINE_KEY="$2"; shift 2 ;;
    --live-feed-url) LIVE_FEED_URL="${2%/}"; shift 2 ;;
    --snapshot-expires-days) SNAPSHOT_EXPIRES_DAYS="$2"; shift 2 ;;
    --timestamp-expires-days) TIMESTAMP_EXPIRES_DAYS="$2"; shift 2 ;;
    --min-freshness-hours) MIN_FRESHNESS_HOURS="$2"; shift 2 ;;
    --offline-min-days) OFFLINE_MIN_DAYS="$2"; shift 2 ;;
    --require-existing-live) ALLOW_INITIAL_404=0; shift 1 ;;
    --allow-initial-404) ALLOW_INITIAL_404=1; shift 1 ;;
    --out-version-file) OUT_VERSION_FILE="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

if [[ -z "$OUT_DIR" || -z "$DATAPLANE_DIR" || -z "$ONLINE_KEY" ]]; then
  usage
fi
STAGING_DIR="$(cd "$STAGING_DIR" && pwd)"
MAIN_DIR="$(cd "$MAIN_DIR" && pwd)"
DATAPLANE_DIR="$(cd "$DATAPLANE_DIR" && pwd)"
ONLINE_KEY="$(cd "$(dirname "$ONLINE_KEY")" && pwd)/$(basename "$ONLINE_KEY")"
if [[ -n "$HOLDS_DIR" ]]; then
  HOLDS_DIR="$(cd "$HOLDS_DIR" && pwd)"
fi

WORK_TMP="$(mktemp -d)"
VERIFY_TMP=""
cleanup() {
  rm -rf "$WORK_TMP" "${VERIFY_TMP:-}"
}
trap cleanup EXIT

LIVE_HOLDS_DIR="${WORK_TMP}/live-holds"
mkdir -p "$LIVE_HOLDS_DIR"

OLD_SNAP_VER=""
PREV_PREV_VER=""
HAS_LIVE_FEED=0
HAS_PREV_PREV_SNAP=0
CACHE_BUST="$(date -u +%s)-$$"

if [[ -n "$LIVE_FEED_URL" ]]; then
  echo "==> Checking live feed ${LIVE_FEED_URL}/metadata/timestamp.json for monotonic version seeding (cache-busted)"
  HTTP_CODE="$(curl -sSL \
    -H 'Cache-Control: no-cache' \
    -H 'Pragma: no-cache' \
    -o "${WORK_TMP}/live-timestamp.json" \
    -w '%{http_code}' \
    --max-time 20 \
    "${LIVE_FEED_URL}/metadata/timestamp.json?_cb=${CACHE_BUST}")"
  if [[ "$HTTP_CODE" == "200" ]]; then
    HAS_LIVE_FEED=1
    LIVE_TS_VER="$(jq -r '.signed.version // empty' "${WORK_TMP}/live-timestamp.json")"
    OLD_SNAP_VER="$(jq -r '.signed.meta["snapshot.json"].version // empty' "${WORK_TMP}/live-timestamp.json")"
    if [[ -z "$LIVE_TS_VER" || -z "$OLD_SNAP_VER" || ! "$OLD_SNAP_VER" =~ ^[0-9]+$ ]]; then
      echo "ERROR: live timestamp.json is malformed" >&2
      exit 1
    fi
    echo "    Found live timestamp v${LIVE_TS_VER}, snapshot v${OLD_SNAP_VER}"
    curl -fsSL --max-time 20 \
      -H 'Cache-Control: no-cache' \
      -H 'Pragma: no-cache' \
      -o "${WORK_TMP}/live-snapshot.json" \
      "${LIVE_FEED_URL}/metadata/${OLD_SNAP_VER}.snapshot.json?_cb=${CACHE_BUST}"

    # Also retain one earlier snapshot (N-2) when available so clients reading a
    # briefly CDN-cached timestamp.json do not hit a transient 404 on snapshot.
    if (( OLD_SNAP_VER > 1 )); then
      PREV_PREV_VER=$((OLD_SNAP_VER - 1))
      PREV_PREV_CODE="$(curl -sSL --max-time 20 \
        -H 'Cache-Control: no-cache' \
        -H 'Pragma: no-cache' \
        -o "${WORK_TMP}/prev-prev-snapshot.json" \
        -w '%{http_code}' \
        "${LIVE_FEED_URL}/metadata/${PREV_PREV_VER}.snapshot.json?_cb=${CACHE_BUST}" || true)"
      if [[ "$PREV_PREV_CODE" == "200" ]]; then
        HAS_PREV_PREV_SNAP=1
      fi
    fi

    # Probe live holds for every known target digest (and any digest referenced
    # by holds/hold-lifts) so active unlifted live holds are carried forward even
    # if deleted from the holds branch.
    CANDIDATE_HEXES="$(python3 - "$STAGING_DIR" "${HOLDS_DIR:-}" <<'PY'
import glob, json, os, re, sys

staging_dir, holds_dir = sys.argv[1], sys.argv[2]
hex_re = re.compile(r'^[0-9a-f]{64}$')
digests = set()

for path in glob.glob(os.path.join(staging_dir, "metadata", "*.targets.json")):
    try:
        doc = json.load(open(path, "r", encoding="utf-8"))
        targets = doc.get("signed", {}).get("targets", {}) or {}
        for info in targets.values():
            h = (info or {}).get("hashes", {}).get("sha256", "")
            if isinstance(h, str) and hex_re.match(h):
                digests.add(h)
    except Exception:
        pass

for d in (
    os.path.join(staging_dir, "hold-lifts"),
    os.path.join(holds_dir, "staging", "holds") if holds_dir else "",
):
    if d and os.path.isdir(d):
        for name in os.listdir(d):
            if name.endswith(".json"):
                stem = name[:-5]
                if hex_re.match(stem):
                    digests.add(stem)

for h in sorted(digests):
    print(h)
PY
)"
    LIVE_HOLD_FETCHED=0
    while IFS= read -r hex; do
      [[ -z "$hex" ]] && continue
      HOLD_CODE="$(curl -sSL --max-time 20 \
        -H 'Cache-Control: no-cache' \
        -H 'Pragma: no-cache' \
        -o "${WORK_TMP}/live-hold-probe.json" \
        -w '%{http_code}' \
        "${LIVE_FEED_URL}/holds/${hex}.json?_cb=${CACHE_BUST}")"
      if [[ "$HOLD_CODE" == "200" ]]; then
        mv "${WORK_TMP}/live-hold-probe.json" "${LIVE_HOLDS_DIR}/${hex}.json"
        LIVE_HOLD_FETCHED=$((LIVE_HOLD_FETCHED + 1))
      elif [[ "$HOLD_CODE" == "404" ]]; then
        rm -f "${WORK_TMP}/live-hold-probe.json"
      else
        echo "ERROR: failed to fetch live hold holds/${hex}.json (HTTP ${HOLD_CODE}); refusing to drop potential live hold" >&2
        exit 1
      fi
    done <<< "$CANDIDATE_HEXES"
    echo "    Fetched ${LIVE_HOLD_FETCHED} live hold file(s) from ${LIVE_FEED_URL}/holds/"
  elif [[ "$HTTP_CODE" == "404" && "$ALLOW_INITIAL_404" == "1" ]]; then
    echo "    Live feed returned HTTP 404 with --allow-initial-404; starting snapshot/timestamp at v1"
  elif [[ "$HTTP_CODE" == "404" ]]; then
    echo "ERROR: live feed returned HTTP 404 and --require-existing-live is set (refusing to reset TUF version to v1)." >&2
    echo "       For the one-time initial bootstrap only, run with --allow-initial-404 (or workflow_dispatch initial_publish=true)." >&2
    exit 1
  else
    echo "ERROR: failed to fetch live timestamp.json (HTTP ${HTTP_CODE}); refusing to reset version counter" >&2
    exit 1
  fi
fi

ACTIVE_HOLDS_DIR="${WORK_TMP}/active-staging-holds"
mkdir -p "$ACTIVE_HOLDS_DIR"
EFFECTIVE_HOLDS_DIR="$HOLDS_DIR"
EFFECTIVE_TRIGGER_WORKFLOW="$ALLOWED_TRIGGER_WORKFLOW"
if [[ -z "$EFFECTIVE_HOLDS_DIR" ]]; then
  EFFECTIVE_HOLDS_DIR="${WORK_TMP}/empty-holds"
  mkdir -p "$EFFECTIVE_HOLDS_DIR"
  EFFECTIVE_TRIGGER_WORKFLOW=""
fi

LIVE_HOLD_COUNT="$(find "$LIVE_HOLDS_DIR" -maxdepth 1 -type f -name '*.json' | wc -l | tr -d ' ')"
if [[ -n "$HOLDS_DIR" || "$LIVE_HOLD_COUNT" -gt 0 ]]; then
  echo "==> Validating and merging holds ((live U holds branch) - main lifts)"
  VERIFY_HOLDS_ARGS=(
    --holds-dir "$EFFECTIVE_HOLDS_DIR"
    --live-holds-dir "$LIVE_HOLDS_DIR"
    --main-dir "$MAIN_DIR"
    --staging-dir "$STAGING_DIR"
    --dataplane-dir "$DATAPLANE_DIR"
    --allowed-trigger-workflow "$EFFECTIVE_TRIGGER_WORKFLOW"
    --out-active-staging-holds "$ACTIVE_HOLDS_DIR"
  )
  if [[ "$SKIP_INVALID_HOLDS" == "1" ]]; then
    VERIFY_HOLDS_ARGS+=(--skip-invalid)
  fi
  "${SCRIPT_DIR}/verify-holds.sh" "${VERIFY_HOLDS_ARGS[@]}"
fi

CLI_BIN="${WORK_TMP}/allodium-release"
VERIFIER_BIN="${WORK_TMP}/release-verifier"

echo "==> Building allodium-release and release-verifier from ${DATAPLANE_DIR}"
(
  cd "$DATAPLANE_DIR"
  CGO_ENABLED=0 go build -o "$CLI_BIN" ./cmd/allodium-release
  CGO_ENABLED=0 go build -o "$VERIFIER_BIN" ./cmd/release-verifier
)

rm -rf "$OUT_DIR"
mkdir -p "${OUT_DIR}/staging"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
cp -R "${STAGING_DIR}/." "${OUT_DIR}/staging/"
rm -f "${OUT_DIR}/staging/metadata/timestamp.json" \
      "${OUT_DIR}/staging/metadata/snapshot.json" \
      "${OUT_DIR}/staging/metadata/"*.snapshot.json
rm -rf "${OUT_DIR}/staging/holds" "${OUT_DIR}/staging/hold-lifts"

# Disable Jekyll so GitHub Pages serves static JSON and hashed filenames verbatim.
touch "${OUT_DIR}/.nojekyll"
cat > "${OUT_DIR}/index.html" <<'EOF'
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Allodium Release Metadata</title></head>
<body>
  <h1>Allodium Release Metadata</h1>
  <p>Public TUF release metadata feed for Allodium data planes.</p>
  <ul>
    <li>Staging feed: <code>/releases/staging/metadata/timestamp.json</code></li>
    <li>Production feed: reserved until key ceremony</li>
  </ul>
</body>
</html>
EOF

PREV_FEED_DIR=""
if [[ "$HAS_LIVE_FEED" == "1" ]]; then
  cp "${WORK_TMP}/live-timestamp.json" "${OUT_DIR}/staging/metadata/timestamp.json"
  cp "${WORK_TMP}/live-snapshot.json" "${OUT_DIR}/staging/metadata/${OLD_SNAP_VER}.snapshot.json"
  if [[ "$HAS_PREV_PREV_SNAP" == "1" ]]; then
    cp "${WORK_TMP}/prev-prev-snapshot.json" "${OUT_DIR}/staging/metadata/${PREV_PREV_VER}.snapshot.json"
  fi

  # Snapshot the currently live feed into PREV_FEED_DIR if its snapshot references
  # a targets version present in our committed staging tree, so we can prove
  # stateful upgrade (or expired-feed recovery) compatibility with releasetrust.Verify.
  LIVE_TARGETS_VER="$(jq -r '.signed.meta["targets.json"].version // empty' "${WORK_TMP}/live-snapshot.json")"
  if [[ -n "$LIVE_TARGETS_VER" && -f "${OUT_DIR}/staging/metadata/${LIVE_TARGETS_VER}.targets.json" ]]; then
    PREV_FEED_DIR="${WORK_TMP}/prev-feed"
    mkdir -p "$PREV_FEED_DIR"
    cp -R "${OUT_DIR}/staging/." "${PREV_FEED_DIR}/"
  fi
fi

ACTIVE_HOLD_COUNT="$(find "$ACTIVE_HOLDS_DIR" -maxdepth 1 -type f -name '*.json' | wc -l | tr -d ' ')"
if (( ACTIVE_HOLD_COUNT > 0 )); then
  mkdir -p "${OUT_DIR}/staging/holds"
  cp "${ACTIVE_HOLDS_DIR}/"*.json "${OUT_DIR}/staging/holds/"
  echo "==> Published ${ACTIVE_HOLD_COUNT} verified active staging hold(s)"
fi

echo "==> Signing snapshot (${SNAPSHOT_EXPIRES_DAYS}d) and timestamp (${TIMESTAMP_EXPIRES_DAYS}d)"
"$CLI_BIN" sign snapshot \
  --repo "${OUT_DIR}/staging" \
  --key "file:${ONLINE_KEY}" \
  --expires-days "$SNAPSHOT_EXPIRES_DAYS"

"$CLI_BIN" sign timestamp \
  --repo "${OUT_DIR}/staging" \
  --key "file:${ONLINE_KEY}" \
  --expires-days "$TIMESTAMP_EXPIRES_DAYS"

NEW_TS_VER="$(jq -r '.signed.version' "${OUT_DIR}/staging/metadata/timestamp.json")"
NEW_SNAP_VER="$(jq -r '.signed.meta["snapshot.json"].version' "${OUT_DIR}/staging/metadata/timestamp.json")"
if [[ -n "$OUT_VERSION_FILE" ]]; then
  printf '%s\n' "$NEW_TS_VER" > "$OUT_VERSION_FILE"
fi
echo "    Retained snapshot files: $(find "${OUT_DIR}/staging/metadata" -maxdepth 1 -name '*.snapshot.json' -exec basename {} \; | sort | tr '\n' ' ')"

echo "==> Verifying assembled staging feed with allodium-release verify"
"$CLI_BIN" verify \
  --repo "${OUT_DIR}/staging" \
  --pinned-root "${OUT_DIR}/staging/metadata/1.root.json" \
  --min-sequence 1

echo "==> Verifying assembled staging feed with release-verifier verify (releasetrust.Verify)"
set +e
VERIFY_JSON="$("$VERIFIER_BIN" verify \
  --feed-dir "${OUT_DIR}/staging" \
  --pinned-root "${OUT_DIR}/staging/metadata/1.root.json" \
  --channel stable \
  --min-sequence 1 \
  --output json)"
VERIFY_RC=$?
set -e
printf '%s\n' "${VERIFY_JSON}"

RENDER_FEED_DIR="${OUT_DIR}/staging"
if [[ "$VERIFY_RC" -ne 0 ]]; then
  VERIFY_REASON="$(printf '%s' "${VERIFY_JSON}" | jq -r '.reason // empty' 2>/dev/null || true)"
  PUBLISHED_HOLD_COUNT=0
  if [[ -d "${OUT_DIR}/staging/holds" ]]; then
    PUBLISHED_HOLD_COUNT="$(find "${OUT_DIR}/staging/holds" -maxdepth 1 -type f -name '*.json' | wc -l | tr -d ' ')"
  fi
  if [[ "$VERIFY_REASON" == "held" && "$PUBLISHED_HOLD_COUNT" -gt 0 ]]; then
    echo "    Latest release is actively held (reason=held); verifying underlying unheld feed and chart render"
    UNHELD_DIR="${WORK_TMP}/staging-unheld"
    rm -rf "$UNHELD_DIR"
    cp -R "${OUT_DIR}/staging" "$UNHELD_DIR"
    rm -rf "${UNHELD_DIR}/holds"
    "$VERIFIER_BIN" verify \
      --feed-dir "$UNHELD_DIR" \
      --pinned-root "${UNHELD_DIR}/metadata/1.root.json" \
      --channel stable \
      --min-sequence 1 \
      --output json
    RENDER_FEED_DIR="$UNHELD_DIR"
  else
    exit "$VERIFY_RC"
  fi
fi

echo "==> Verifying assembled staging feed chart fetch and render with release-verifier render"
RENDERED_YAML="$("$VERIFIER_BIN" render \
  --feed-dir "${RENDER_FEED_DIR}" \
  --pinned-root "${RENDER_FEED_DIR}/metadata/1.root.json" \
  --channel stable \
  --min-sequence 1)"
if [[ -z "${RENDERED_YAML}" ]]; then
  echo "ERROR: release-verifier render produced empty output" >&2
  exit 1
fi

if [[ -n "$PREV_FEED_DIR" ]]; then
  echo "==> Verifying stateful upgrade from previous live feed (snapshot v${OLD_SNAP_VER} -> v${NEW_SNAP_VER})"
  VERIFY_TMP="$(mktemp -d "${DATAPLANE_DIR}/.verify_upgrade.XXXXXX")"
  cp "${SCRIPT_DIR}/verify_committed.go" "${VERIFY_TMP}/main.go"
  (
    cd "$DATAPLANE_DIR"
    CGO_ENABLED=0 go run "./$(basename "$VERIFY_TMP")" \
      -verify-stateful-upgrade \
      -prev-dir "$PREV_FEED_DIR" \
      -next-dir "${OUT_DIR}/staging" \
      -pinned-root "${OUT_DIR}/staging/metadata/1.root.json"
  )
  rm -rf "$VERIFY_TMP"
  VERIFY_TMP=""
fi

echo "==> Verifying assembled feed freshness (online >= ${MIN_FRESHNESS_HOURS}h, offline >= ${OFFLINE_MIN_DAYS}d)"
"${SCRIPT_DIR}/check-feed-freshness.sh" \
  --feed-dir "${OUT_DIR}/staging" \
  --min-hours "$MIN_FRESHNESS_HOURS" \
  --offline-min-days "$OFFLINE_MIN_DAYS"

echo "==> Staging feed artifact ready at ${OUT_DIR} (timestamp v${NEW_TS_VER}, snapshot v${NEW_SNAP_VER})"
