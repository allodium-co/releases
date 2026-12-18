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
# The timestamp expiry bounds the freeze window: a mirror or cache replaying an
# old but still valid timestamp.json can hide a newly published hold for at
# most this long. Holds last up to 7 days, so the timestamp must be much
# shorter. The scheduled workflow re-signs twice daily so the feed never goes
# stale.
MAX_TIMESTAMP_EXPIRES_DAYS=2
TIMESTAMP_EXPIRES_DAYS=2
MIN_FRESHNESS_HOURS=72
# The namespace map every render in this script uses, release-verifier render
# and the check of a release left after a revocation alike.
STAGING_NAMESPACE_MAP="issuer=allodium-dataplane-issuer,storage=allodium-dataplane-storage,compute=allodium-dataplane-compute"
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
  --timestamp-expires-days <n>      timestamp expiry in days (default and maximum: 2)
  --min-freshness-hours <n>         snapshot freshness assertion threshold in hours (default: 72)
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
if [[ ! "$TIMESTAMP_EXPIRES_DAYS" =~ ^[0-9]+$ ]] || (( 10#$TIMESTAMP_EXPIRES_DAYS < 1 || 10#$TIMESTAMP_EXPIRES_DAYS > MAX_TIMESTAMP_EXPIRES_DAYS )); then
  echo "ERROR: --timestamp-expires-days must be an integer between 1 and ${MAX_TIMESTAMP_EXPIRES_DAYS} (got '${TIMESTAMP_EXPIRES_DAYS}'); a longer timestamp widens the window in which a replayed timestamp can hide a hold" >&2
  exit 2
fi
# Post-sign assertion on the freshly signed timestamp: it must have nearly its
# full expiry left (12h of slack for the verification steps in between).
MIN_TIMESTAMP_FRESHNESS_HOURS=$(( 10#$TIMESTAMP_EXPIRES_DAYS * 24 - 12 ))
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
OLD_INDEX_VER=""
OLD_REV_VER=""
PREV_PREV_VER=""
PREV_PREV_INDEX_VER=""
PREV_PREV_REV_VER=""
LIVE_ROOT_VER=0
HAS_LIVE_FEED=0
HAS_LIVE_HOLDS_INDEX=0
HAS_LIVE_REVOCATIONS=0
HAS_PREV_PREV_SNAP=0
HAS_PREV_PREV_HOLDS_INDEX=0
HAS_PREV_PREV_REVOCATIONS=0
CACHE_BUST="$(date -u +%s)-$$"

verify_meta_file_matches_snapshot() {
  local snap_path="$1"
  local file_path="$2"
  local expected_ver="$3"
  local meta_key="$4"
  python3 - "$snap_path" "$file_path" "$expected_ver" "$meta_key" <<'PY'
import hashlib, json, sys

snap_path, file_path, expected_ver, key = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
snap = json.load(open(snap_path, "r", encoding="utf-8"))
meta = (snap.get("signed", {}).get("meta", {}) or {}).get(key)
if not isinstance(meta, dict):
    sys.exit(f"snapshot missing {key} meta entry")
if meta.get("version") != expected_ver:
    sys.exit(f"{key} version mismatch: got {meta.get('version')}, want {expected_ver}")
want_len = meta.get("length")
want_sha = (meta.get("hashes") or {}).get("sha256", "")
raw = open(file_path, "rb").read()
if len(raw) != want_len:
    sys.exit(f"{key} length mismatch: got {len(raw)}, want {want_len}")
got_sha = hashlib.sha256(raw).hexdigest()
if got_sha != want_sha:
    sys.exit(f"{key} sha256 mismatch: got {got_sha}, want {want_sha}")
doc = json.loads(raw.decode("utf-8"))
if key == "holds-index.json" and (not isinstance(doc, dict) or doc.get("schema") != 1 or not isinstance(doc.get("holds"), dict)):
    sys.exit("holds-index.json has invalid schema or holds map")
PY
}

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

    # Probe and verify all live root versions against the committed tree so a
    # root rollback on main (or a junk/mismatched live root response) fails
    # closed, and so PREV_FEED_DIR reflects the actual live root during rotation.
    LIVE_ROOTS_DIR="${WORK_TMP}/live-roots"
    mkdir -p "$LIVE_ROOTS_DIR"
    NEXT_ROOT_VER=1
    while true; do
      LIVE_ROOT_FILE="${LIVE_ROOTS_DIR}/${NEXT_ROOT_VER}.root.json"
      ROOT_CODE="$(curl -sSL --max-time 20 \
        -H 'Cache-Control: no-cache' \
        -H 'Pragma: no-cache' \
        -o "$LIVE_ROOT_FILE" \
        -w '%{http_code}' \
        "${LIVE_FEED_URL}/metadata/${NEXT_ROOT_VER}.root.json?_cb=${CACHE_BUST}")"
      if [[ "$ROOT_CODE" == "200" ]]; then
        COMMITTED_ROOT_FILE="${STAGING_DIR}/metadata/${NEXT_ROOT_VER}.root.json"
        if [[ ! -f "$COMMITTED_ROOT_FILE" ]]; then
          echo "ERROR: live feed has metadata/${NEXT_ROOT_VER}.root.json, which is missing from committed ${STAGING_DIR}/metadata/; refusing root rollback" >&2
          exit 1
        fi
        if ! cmp -s "$LIVE_ROOT_FILE" "$COMMITTED_ROOT_FILE"; then
          echo "ERROR: live metadata/${NEXT_ROOT_VER}.root.json differs from committed ${STAGING_DIR}/metadata/${NEXT_ROOT_VER}.root.json; refusing mismatched or corrupt live root" >&2
          exit 1
        fi
        LIVE_ROOT_VER="$NEXT_ROOT_VER"
        NEXT_ROOT_VER=$((NEXT_ROOT_VER + 1))
      elif [[ "$ROOT_CODE" == "404" ]]; then
        rm -f "$LIVE_ROOT_FILE"
        break
      else
        echo "ERROR: failed to probe live metadata/${NEXT_ROOT_VER}.root.json (HTTP ${ROOT_CODE})" >&2
        exit 1
      fi
    done
    if (( LIVE_ROOT_VER < 1 )); then
      echo "ERROR: live feed is missing metadata/1.root.json; refusing to publish" >&2
      exit 1
    fi

    OLD_INDEX_VER="$(jq -r '.signed.meta["holds-index.json"].version // empty' "${WORK_TMP}/live-snapshot.json")"
    if [[ -n "$OLD_INDEX_VER" ]]; then
      if [[ ! "$OLD_INDEX_VER" =~ ^[0-9]+$ || "$OLD_INDEX_VER" != "$OLD_SNAP_VER" ]]; then
        echo "ERROR: live snapshot v${OLD_SNAP_VER} has invalid holds-index.json version '${OLD_INDEX_VER}'" >&2
        exit 1
      fi
      IDX_CODE="$(curl -sSL --max-time 20 \
        -H 'Cache-Control: no-cache' \
        -H 'Pragma: no-cache' \
        -o "${WORK_TMP}/live-holds-index.json" \
        -w '%{http_code}' \
        "${LIVE_FEED_URL}/metadata/${OLD_INDEX_VER}.holds-index.json?_cb=${CACHE_BUST}")"
      if [[ "$IDX_CODE" != "200" ]]; then
        echo "ERROR: live snapshot v${OLD_SNAP_VER} lists holds-index.json v${OLD_INDEX_VER}, but fetching metadata/${OLD_INDEX_VER}.holds-index.json returned HTTP ${IDX_CODE}" >&2
        exit 1
      fi
      verify_meta_file_matches_snapshot "${WORK_TMP}/live-snapshot.json" "${WORK_TMP}/live-holds-index.json" "$OLD_INDEX_VER" holds-index.json
      HAS_LIVE_HOLDS_INDEX=1
      echo "    Found live holds-index v${OLD_INDEX_VER}"
    fi

    # Keep the revocation list copy that the live snapshot lists: clients with a
    # cached timestamp still need it, and `sign snapshot` compares against it.
    OLD_REV_VER="$(jq -r '.signed.meta["revocations.json"].version // empty' "${WORK_TMP}/live-snapshot.json")"
    if [[ -n "$OLD_REV_VER" ]]; then
      if [[ ! "$OLD_REV_VER" =~ ^[0-9]+$ ]]; then
        echo "ERROR: live snapshot v${OLD_SNAP_VER} has invalid revocations.json version '${OLD_REV_VER}'" >&2
        exit 1
      fi
      REV_CODE="$(curl -sSL --max-time 20 \
        -H 'Cache-Control: no-cache' \
        -H 'Pragma: no-cache' \
        -o "${WORK_TMP}/live-revocations.json" \
        -w '%{http_code}' \
        "${LIVE_FEED_URL}/metadata/${OLD_REV_VER}.revocations.json?_cb=${CACHE_BUST}")"
      if [[ "$REV_CODE" != "200" ]]; then
        echo "ERROR: live snapshot v${OLD_SNAP_VER} lists revocations.json v${OLD_REV_VER}, but fetching metadata/${OLD_REV_VER}.revocations.json returned HTTP ${REV_CODE}" >&2
        exit 1
      fi
      verify_meta_file_matches_snapshot "${WORK_TMP}/live-snapshot.json" "${WORK_TMP}/live-revocations.json" "$OLD_REV_VER" revocations.json
      HAS_LIVE_REVOCATIONS=1
      echo "    Found live revocations v${OLD_REV_VER}"
    fi

    # Also retain one earlier snapshot and matching holds-index (N-2) when
    # available so clients reading a briefly CDN-cached timestamp.json do not
    # hit a transient 404 on snapshot or holds-index.
    if (( OLD_SNAP_VER > 1 )); then
      PREV_PREV_VER=$((OLD_SNAP_VER - 1))
      PREV_PREV_CODE="$(curl -sSL --max-time 20 \
        -H 'Cache-Control: no-cache' \
        -H 'Pragma: no-cache' \
        -o "${WORK_TMP}/prev-prev-snapshot.json" \
        -w '%{http_code}' \
        "${LIVE_FEED_URL}/metadata/${PREV_PREV_VER}.snapshot.json?_cb=${CACHE_BUST}" || true)"
      if [[ "$PREV_PREV_CODE" == "200" ]]; then
        PREV_PREV_INDEX_VER="$(jq -r '.signed.meta["holds-index.json"].version // empty' "${WORK_TMP}/prev-prev-snapshot.json")"
        if [[ -z "$PREV_PREV_INDEX_VER" ]]; then
          HAS_PREV_PREV_SNAP=1
        elif [[ ! "$PREV_PREV_INDEX_VER" =~ ^[0-9]+$ || "$PREV_PREV_INDEX_VER" != "$PREV_PREV_VER" ]]; then
          echo "ERROR: live N-2 snapshot v${PREV_PREV_VER} has invalid holds-index.json version '${PREV_PREV_INDEX_VER}'" >&2
          exit 1
        else
          PREV_PREV_IDX_CODE="$(curl -sSL --max-time 20 \
            -H 'Cache-Control: no-cache' \
            -H 'Pragma: no-cache' \
            -o "${WORK_TMP}/prev-prev-holds-index.json" \
            -w '%{http_code}' \
            "${LIVE_FEED_URL}/metadata/${PREV_PREV_INDEX_VER}.holds-index.json?_cb=${CACHE_BUST}" || true)"
          if [[ "$PREV_PREV_IDX_CODE" == "200" ]]; then
            verify_meta_file_matches_snapshot "${WORK_TMP}/prev-prev-snapshot.json" "${WORK_TMP}/prev-prev-holds-index.json" "$PREV_PREV_INDEX_VER" holds-index.json
            HAS_PREV_PREV_SNAP=1
            HAS_PREV_PREV_HOLDS_INDEX=1
          elif [[ "$PREV_PREV_IDX_CODE" == "404" ]]; then
            echo "::warning::Skipping N-2 snapshot v${PREV_PREV_VER} retention because metadata/${PREV_PREV_INDEX_VER}.holds-index.json returned HTTP 404" >&2
          else
            echo "ERROR: failed to fetch N-2 metadata/${PREV_PREV_INDEX_VER}.holds-index.json (HTTP ${PREV_PREV_IDX_CODE}); refusing to drop N-2 retention" >&2
            exit 1
          fi
        fi
      elif [[ "$PREV_PREV_CODE" != "404" ]]; then
        echo "ERROR: failed to fetch N-2 metadata/${PREV_PREV_VER}.snapshot.json (HTTP ${PREV_PREV_CODE}); refusing to drop N-2 retention" >&2
        exit 1
      fi

      # The N-2 snapshot may list an older revocation list than the live one.
      if [[ "$HAS_PREV_PREV_SNAP" == "1" ]]; then
        PREV_PREV_REV_VER="$(jq -r '.signed.meta["revocations.json"].version // empty' "${WORK_TMP}/prev-prev-snapshot.json")"
        if [[ -n "$PREV_PREV_REV_VER" && ! "$PREV_PREV_REV_VER" =~ ^[0-9]+$ ]]; then
          echo "ERROR: live N-2 snapshot v${PREV_PREV_VER} has invalid revocations.json version '${PREV_PREV_REV_VER}'" >&2
          exit 1
        fi
        if [[ -n "$PREV_PREV_REV_VER" && "$PREV_PREV_REV_VER" != "$OLD_REV_VER" ]]; then
          PREV_PREV_REV_CODE="$(curl -sSL --max-time 20 \
            -H 'Cache-Control: no-cache' \
            -H 'Pragma: no-cache' \
            -o "${WORK_TMP}/prev-prev-revocations.json" \
            -w '%{http_code}' \
            "${LIVE_FEED_URL}/metadata/${PREV_PREV_REV_VER}.revocations.json?_cb=${CACHE_BUST}" || true)"
          if [[ "$PREV_PREV_REV_CODE" == "200" ]]; then
            verify_meta_file_matches_snapshot "${WORK_TMP}/prev-prev-snapshot.json" "${WORK_TMP}/prev-prev-revocations.json" "$PREV_PREV_REV_VER" revocations.json
            HAS_PREV_PREV_REVOCATIONS=1
          elif [[ "$PREV_PREV_REV_CODE" == "404" ]]; then
            echo "::warning::Skipping N-2 snapshot v${PREV_PREV_VER} retention because metadata/${PREV_PREV_REV_VER}.revocations.json returned HTTP 404" >&2
            HAS_PREV_PREV_SNAP=0
            HAS_PREV_PREV_HOLDS_INDEX=0
          else
            echo "ERROR: failed to fetch N-2 metadata/${PREV_PREV_REV_VER}.revocations.json (HTTP ${PREV_PREV_REV_CODE}); refusing to drop N-2 retention" >&2
            exit 1
          fi
        fi
      fi
    fi

    # Probe live holds for every digest listed in the live holds index plus
    # every known target, holds-branch, and hold-lift digest so active unlifted
    # live holds are carried forward even if deleted from the holds branch.
    LIVE_HOLDS_INDEX_PATH=""
    if [[ "$HAS_LIVE_HOLDS_INDEX" == "1" ]]; then
      LIVE_HOLDS_INDEX_PATH="${WORK_TMP}/live-holds-index.json"
    fi
    PROBE_LIST="$(python3 - "$STAGING_DIR" "${HOLDS_DIR:-}" "$LIVE_HOLDS_INDEX_PATH" <<'PY'
import glob, json, os, re, sys

staging_dir, holds_dir, live_index_path = sys.argv[1], sys.argv[2], sys.argv[3]
hex_re = re.compile(r'^[0-9a-f]{64}$')
digest_re = re.compile(r'^sha256:([0-9a-f]{64})$')
digests = set()
indexed = {}

if live_index_path and os.path.isfile(live_index_path):
    doc = json.load(open(live_index_path, "r", encoding="utf-8"))
    for k, v in (doc.get("holds") or {}).items():
        mk = digest_re.match(k) if isinstance(k, str) else None
        mv = digest_re.match(v) if isinstance(v, str) else None
        if not mk or not mv:
            sys.exit(f"invalid entry in live holds-index.json: {k!r} -> {v!r}")
        digests.add(mk.group(1))
        indexed[mk.group(1)] = mv.group(1)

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
    if h in indexed:
        print(f"{h} indexed {indexed[h]}")
    else:
        print(f"{h} probe -")
PY
)"
    LIVE_HOLD_FETCHED=0
    while IFS=' ' read -r hex kind expected_sha; do
      [[ -z "$hex" ]] && continue
      HOLD_CODE="$(curl -sSL --max-time 20 \
        -H 'Cache-Control: no-cache' \
        -H 'Pragma: no-cache' \
        -o "${WORK_TMP}/live-hold-probe.json" \
        -w '%{http_code}' \
        "${LIVE_FEED_URL}/holds/${hex}.json?_cb=${CACHE_BUST}")"
      if [[ "$HOLD_CODE" == "200" ]]; then
        if [[ "$kind" == "indexed" ]]; then
          GOT_SHA="$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "${WORK_TMP}/live-hold-probe.json")"
          if [[ "$GOT_SHA" != "$expected_sha" ]]; then
            echo "ERROR: live holds-index expects holds/${hex}.json sha256=${expected_sha}, got ${GOT_SHA}; refusing to carry forward mismatched hold" >&2
            exit 1
          fi
        fi
        mv "${WORK_TMP}/live-hold-probe.json" "${LIVE_HOLDS_DIR}/${hex}.json"
        LIVE_HOLD_FETCHED=$((LIVE_HOLD_FETCHED + 1))
      elif [[ "$HOLD_CODE" == "404" && "$kind" == "probe" ]]; then
        rm -f "${WORK_TMP}/live-hold-probe.json"
      elif [[ "$HOLD_CODE" == "404" && "$kind" == "indexed" ]]; then
        echo "ERROR: live holds-index lists sha256:${hex}, but holds/${hex}.json returned HTTP 404; refusing to drop indexed live hold" >&2
        exit 1
      else
        echo "ERROR: failed to fetch live hold holds/${hex}.json (HTTP ${HOLD_CODE}); refusing to drop potential live hold" >&2
        exit 1
      fi
    done <<< "$PROBE_LIST"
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

CLI_BIN="${WORK_TMP}/allodium-release"
VERIFIER_BIN="${WORK_TMP}/release-verifier"

echo "==> Building allodium-release and release-verifier from ${DATAPLANE_DIR}"
(
  cd "$DATAPLANE_DIR"
  CGO_ENABLED=0 go build -o "$CLI_BIN" ./cmd/allodium-release
  CGO_ENABLED=0 go build -o "$VERIFIER_BIN" ./cmd/release-verifier
)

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

rm -rf "$OUT_DIR"
mkdir -p "${OUT_DIR}/staging"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
cp -R "${STAGING_DIR}/." "${OUT_DIR}/staging/"
rm -f "${OUT_DIR}/staging/metadata/timestamp.json" \
      "${OUT_DIR}/staging/metadata/snapshot.json" \
      "${OUT_DIR}/staging/metadata/"*.snapshot.json \
      "${OUT_DIR}/staging/metadata/holds-index.json" \
      "${OUT_DIR}/staging/metadata/"*.holds-index.json \
      "${OUT_DIR}/staging/metadata/"*.revocations.json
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
  if [[ "$HAS_LIVE_HOLDS_INDEX" == "1" ]]; then
    cp "${WORK_TMP}/live-holds-index.json" "${OUT_DIR}/staging/metadata/${OLD_INDEX_VER}.holds-index.json"
  fi
  if [[ "$HAS_LIVE_REVOCATIONS" == "1" ]]; then
    cp "${WORK_TMP}/live-revocations.json" "${OUT_DIR}/staging/metadata/${OLD_REV_VER}.revocations.json"
  fi
  if [[ "$HAS_PREV_PREV_SNAP" == "1" ]]; then
    cp "${WORK_TMP}/prev-prev-snapshot.json" "${OUT_DIR}/staging/metadata/${PREV_PREV_VER}.snapshot.json"
    if [[ "$HAS_PREV_PREV_HOLDS_INDEX" == "1" ]]; then
      cp "${WORK_TMP}/prev-prev-holds-index.json" "${OUT_DIR}/staging/metadata/${PREV_PREV_INDEX_VER}.holds-index.json"
    fi
    if [[ "$HAS_PREV_PREV_REVOCATIONS" == "1" ]]; then
      cp "${WORK_TMP}/prev-prev-revocations.json" "${OUT_DIR}/staging/metadata/${PREV_PREV_REV_VER}.revocations.json"
    fi
  fi

  # Snapshot the currently live feed into PREV_FEED_DIR if its snapshot references
  # a targets version present in our committed staging tree, so we can prove
  # stateful upgrade (or expired-feed recovery) compatibility with releasetrust.Verify.
  LIVE_TARGETS_VER="$(jq -r '.signed.meta["targets.json"].version // empty' "${WORK_TMP}/live-snapshot.json")"
  if [[ -n "$LIVE_TARGETS_VER" && -f "${OUT_DIR}/staging/metadata/${LIVE_TARGETS_VER}.targets.json" ]]; then
    PREV_FEED_DIR="${WORK_TMP}/prev-feed"
    mkdir -p "$PREV_FEED_DIR"
    cp -R "${OUT_DIR}/staging/." "${PREV_FEED_DIR}/"
    if [[ "$HAS_LIVE_REVOCATIONS" == "1" ]]; then
      cp "${WORK_TMP}/live-revocations.json" "${PREV_FEED_DIR}/revocations.json"
    fi
    # A listed hold without its file counts as held with no way to tell why, so
    # the copy needs the live hold files too.
    if (( LIVE_HOLD_COUNT > 0 )); then
      mkdir -p "${PREV_FEED_DIR}/holds"
      cp "${LIVE_HOLDS_DIR}/"*.json "${PREV_FEED_DIR}/holds/"
    fi
    if (( LIVE_ROOT_VER > 0 )); then
      for rf in "${PREV_FEED_DIR}/metadata/"*.root.json; do
        [[ -e "$rf" ]] || continue
        rbase="$(basename "$rf")"
        rver="${rbase%.root.json}"
        if [[ "$rver" =~ ^[0-9]+$ ]] && (( 10#${rver} > 10#${LIVE_ROOT_VER} )); then
          rm -f "$rf"
        fi
      done
      if [[ -f "${PREV_FEED_DIR}/metadata/${LIVE_ROOT_VER}.root.json" ]]; then
        cp "${PREV_FEED_DIR}/metadata/${LIVE_ROOT_VER}.root.json" "${PREV_FEED_DIR}/metadata/root.json"
      fi
    fi
  fi
fi

ACTIVE_HOLD_COUNT="$(find "$ACTIVE_HOLDS_DIR" -maxdepth 1 -type f -name '*.json' | wc -l | tr -d ' ')"
if (( ACTIVE_HOLD_COUNT > 0 )); then
  mkdir -p "${OUT_DIR}/staging/holds"
  cp "${ACTIVE_HOLDS_DIR}/"*.json "${OUT_DIR}/staging/holds/"
  if [[ -n "${RESIGN_PRE_SIGN_SLEEP_SEC:-}" && "${RESIGN_PRE_SIGN_SLEEP_SEC}" =~ ^[0-9]+$ && "${RESIGN_PRE_SIGN_SLEEP_SEC}" -gt 0 ]]; then
    sleep "${RESIGN_PRE_SIGN_SLEEP_SEC}"
  fi
  # Drop any hold that expired between verify-holds and snapshot signing so no
  # expired file is left behind in holds/ out of sync with the snapshot index.
  DROPPED_EXPIRED="$(python3 - "${OUT_DIR}/staging/holds" <<'PY'
import datetime as dt, json, os, sys

holds_dir = sys.argv[1]
now = dt.datetime.now(dt.timezone.utc)
dropped = 0
for name in sorted(os.listdir(holds_dir)):
    if not name.endswith(".json"):
        continue
    p = os.path.join(holds_dir, name)
    doc = json.load(open(p, "r", encoding="utf-8"))
    exp_raw = (doc.get("signed") or {}).get("expires", "")
    exp = dt.datetime.fromisoformat(exp_raw.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
    if now >= exp:
        os.remove(p)
        dropped += 1
print(dropped)
PY
)"
  if (( DROPPED_EXPIRED > 0 )); then
    echo "==> Dropped ${DROPPED_EXPIRED} expired hold(s) prior to snapshot signing"
  fi
  ACTIVE_HOLD_COUNT="$(find "${OUT_DIR}/staging/holds" -maxdepth 1 -type f -name '*.json' | wc -l | tr -d ' ')"
  if (( ACTIVE_HOLD_COUNT == 0 )); then
    rmdir "${OUT_DIR}/staging/holds"
  else
    echo "==> Published ${ACTIVE_HOLD_COUNT} verified active staging hold(s)"
  fi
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
echo "    Retained revocation list files: $(find "${OUT_DIR}/staging/metadata" -maxdepth 1 -name '*.revocations.json' -exec basename {} \; | sort | tr '\n' ' ')"
echo "    Retained holds-index files: $(find "${OUT_DIR}/staging/metadata" -maxdepth 1 -name '*.holds-index.json' -exec basename {} \; | sort | tr '\n' ' ')"

echo "==> Verifying assembled staging feed with allodium-release verify"
"$CLI_BIN" verify \
  --repo "${OUT_DIR}/staging" \
  --pinned-root "${OUT_DIR}/staging/metadata/1.root.json" \
  --min-sequence 1

echo "==> Verifying published holds index, revocation list, and retained snapshot alignment"
VERIFY_TMP="$(mktemp -d "${DATAPLANE_DIR}/.verify_holds_index.XXXXXX")"
cp "${SCRIPT_DIR}/verify_committed.go" "${VERIFY_TMP}/main.go"
(
  cd "$DATAPLANE_DIR"
  CGO_ENABLED=0 go run "./$(basename "$VERIFY_TMP")" \
    -verify-holds-index "${OUT_DIR}/staging" \
    -pinned-root "${OUT_DIR}/staging/metadata/1.root.json"
)
rm -rf "$VERIFY_TMP"
VERIFY_TMP=""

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

# stable_releases <feed-dir>: the feed's stable releases as JSON objects with
# version, sequence, digest and revoked.
stable_releases() {
  jq -c --slurpfile rev "$1/revocations.json" '
    [$rev[0].signed.revoked[]?.digest] as $revoked
    | [.signed.targets | to_entries[]
        | select(.key | startswith("releases/stable/"))
        | {version: .value.custom.version, sequence: .value.custom.sequence, digest: ("sha256:" + .value.hashes.sha256)}
        | .revoked = (.digest as $d | $revoked | index($d) != null)]' "$1/metadata/targets.json"
}
# all_releases_revoked <feed-dir>: succeeds when the feed lists stable releases
# and its revocation list revokes every one of them.
all_releases_revoked() {
  stable_releases "$1" | jq -e 'length > 0 and all(.[]; .revoked)' >/dev/null
}
# newest_release_revoked <feed-dir>: prints the newest stable release when the
# feed's revocation list revokes it, and nothing otherwise.
newest_release_revoked() {
  stable_releases "$1" | jq -r 'max_by(.sequence) // empty | select(.revoked) | .version'
}

RENDER_FEED_DIR="${OUT_DIR}/staging"
VERIFY_REASON=""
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
    # The verifier treats a hold that the snapshot lists but the feed lacks as
    # held. Sign this throwaway copy again so its snapshot lists no holds. It is
    # never published.
    "$CLI_BIN" sign snapshot \
      --repo "$UNHELD_DIR" \
      --key "file:${ONLINE_KEY}" \
      --expires-days "$SNAPSHOT_EXPIRES_DAYS" >/dev/null
    "$CLI_BIN" sign timestamp \
      --repo "$UNHELD_DIR" \
      --key "file:${ONLINE_KEY}" \
      --expires-days "$TIMESTAMP_EXPIRES_DAYS" >/dev/null
    set +e
    VERIFY_JSON="$("$VERIFIER_BIN" verify \
      --feed-dir "$UNHELD_DIR" \
      --pinned-root "${UNHELD_DIR}/metadata/1.root.json" \
      --channel stable \
      --min-sequence 1 \
      --output json)"
    VERIFY_RC=$?
    set -e
    printf '%s\n' "${VERIFY_JSON}"
    VERIFY_REASON=""
    if [[ "$VERIFY_RC" -ne 0 ]]; then
      VERIFY_REASON="$(printf '%s' "${VERIFY_JSON}" | jq -r '.reason // empty' 2>/dev/null || true)"
    fi
    RENDER_FEED_DIR="$UNHELD_DIR"
  fi
  # Every release on the channel revoked is refused with the reason revoked, after
  # the signature, rollback and freshness checks passed. Publishing that feed is
  # how the revocation reaches installs, so it is reported, not stopped.
  if [[ "$VERIFY_RC" -ne 0 && "$VERIFY_REASON" == "revoked" ]] && all_releases_revoked "${OUT_DIR}/staging"; then
    echo "::error::Every release on channel stable is revoked. Publishing the revocation anyway; installs refuse the feed with the reason revoked until a newer release is published."
    RENDER_FEED_DIR=""
  elif [[ "$VERIFY_RC" -ne 0 ]]; then
    exit "$VERIFY_RC"
  fi
fi

if [[ -n "$RENDER_FEED_DIR" ]]; then
  echo "==> Verifying assembled staging feed chart fetch and render with release-verifier render"
  set +e
  RENDERED_YAML="$("$VERIFIER_BIN" render \
    --feed-dir "${RENDER_FEED_DIR}" \
    --pinned-root "${RENDER_FEED_DIR}/metadata/1.root.json" \
    --channel stable \
    --min-sequence 1 \
    --namespace-map "$STAGING_NAMESPACE_MAP")"
  RENDER_RC=$?
  set -e
  if [[ "$RENDER_RC" -eq 0 && -z "${RENDERED_YAML}" ]]; then
    echo "ERROR: release-verifier render produced empty output" >&2
    RENDER_RC=1
  fi
  if [[ "$RENDER_RC" -ne 0 ]]; then
    # A revocation must always be publishable. When the newest release is
    # revoked, the release installs fall back to may be one that cannot render
    # here; that is reported and the revocation published anyway. A chart that
    # is missing or does not match its digest still stops the publish.
    # Exit code 2 is a usage or configuration error, never the release's fault.
    if [[ "$RENDER_RC" -ne 1 || -z "$(newest_release_revoked "${OUT_DIR}/staging")" ]]; then
      exit "$RENDER_RC"
    fi
    echo "==> Newest release is revoked; checking why the release left does not render"
    VERIFY_TMP="$(mktemp -d "${DATAPLANE_DIR}/.render_release_left.XXXXXX")"
    cp "${SCRIPT_DIR}/verify_committed.go" "${VERIFY_TMP}/main.go"
    (
      cd "$DATAPLANE_DIR"
      CGO_ENABLED=0 go run "./$(basename "$VERIFY_TMP")" \
        -render-release-left "${RENDER_FEED_DIR}" \
        -namespace-map "$STAGING_NAMESPACE_MAP" \
        -pinned-root "${RENDER_FEED_DIR}/metadata/1.root.json"
    )
    rm -rf "$VERIFY_TMP"
    VERIFY_TMP=""
  fi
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

echo "==> Verifying assembled feed freshness (timestamp ${MIN_TIMESTAMP_FRESHNESS_HOURS}h..$((MAX_TIMESTAMP_EXPIRES_DAYS * 24))h, snapshot >= ${MIN_FRESHNESS_HOURS}h, offline >= ${OFFLINE_MIN_DAYS}d)"
"${SCRIPT_DIR}/check-feed-freshness.sh" \
  --feed-dir "${OUT_DIR}/staging" \
  --min-hours "$MIN_FRESHNESS_HOURS" \
  --timestamp-min-hours "$MIN_TIMESTAMP_FRESHNESS_HOURS" \
  --timestamp-max-hours "$((MAX_TIMESTAMP_EXPIRES_DAYS * 24))" \
  --offline-min-days "$OFFLINE_MIN_DAYS"

echo "==> Staging feed artifact ready at ${OUT_DIR} (timestamp v${NEW_TS_VER}, snapshot v${NEW_SNAP_VER})"
