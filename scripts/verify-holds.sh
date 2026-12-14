#!/usr/bin/env bash
set -euo pipefail

# Validate the holds branch checkout against main's committed TUF roots:
#   - Only <env>/holds/<64-hex>.json files (and an optional byte-identical
#     trigger workflow matching main) may exist in --holds-dir.
#   - Every hold must parse strictly, match its filename digest, and carry a
#     valid signature from a current root or targets key.
#   - Optionally copies verified active staging holds to --out-active-staging-holds.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

HOLDS_DIR=""
LIVE_HOLDS_DIR=""
MAIN_DIR="${REPO_ROOT}"
STAGING_DIR=""
DATAPLANE_DIR=""
ALLOWED_TRIGGER_WORKFLOW=".github/workflows/holds-publish.yml"
OUT_ACTIVE_STAGING_HOLDS=""
SKIP_INVALID=0

usage() {
  cat <<'EOF' >&2
usage: verify-holds.sh --holds-dir <dir> --dataplane-dir <dir> [options]
  --live-holds-dir <dir>            optional directory of live published staging holds (<sha256>.json)
  --main-dir <dir>                  main repository directory (default: <repo>)
  --staging-dir <dir>               optional staging TUF directory override (default: <main-dir>/staging)
  --allowed-trigger-workflow <rel>  trigger workflow path allowed if byte-identical to main
                                    (default: .github/workflows/holds-publish.yml; empty disallows)
  --out-active-staging-holds <dir>  optional directory to write verified active staging holds
  --skip-invalid                    skip invalid entries with ::error:: annotations instead of failing
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --holds-dir) HOLDS_DIR="$2"; shift 2 ;;
    --live-holds-dir) LIVE_HOLDS_DIR="$2"; shift 2 ;;
    --main-dir) MAIN_DIR="$2"; shift 2 ;;
    --staging-dir) STAGING_DIR="$2"; shift 2 ;;
    --dataplane-dir) DATAPLANE_DIR="$2"; shift 2 ;;
    --allowed-trigger-workflow) ALLOWED_TRIGGER_WORKFLOW="$2"; shift 2 ;;
    --out-active-staging-holds) OUT_ACTIVE_STAGING_HOLDS="$2"; shift 2 ;;
    --skip-invalid) SKIP_INVALID=1; shift 1 ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

if [[ -z "$HOLDS_DIR" || -z "$DATAPLANE_DIR" ]]; then
  usage
fi

HOLDS_DIR="$(cd "$HOLDS_DIR" && pwd)"
MAIN_DIR="$(cd "$MAIN_DIR" && pwd)"
DATAPLANE_DIR="$(cd "$DATAPLANE_DIR" && pwd)"
if [[ -n "$LIVE_HOLDS_DIR" ]]; then
  LIVE_HOLDS_DIR="$(cd "$LIVE_HOLDS_DIR" && pwd)"
fi
if [[ -n "$STAGING_DIR" ]]; then
  STAGING_DIR="$(cd "$STAGING_DIR" && pwd)"
fi
if [[ -n "$OUT_ACTIVE_STAGING_HOLDS" ]]; then
  mkdir -p "$OUT_ACTIVE_STAGING_HOLDS"
  OUT_ACTIVE_STAGING_HOLDS="$(cd "$OUT_ACTIVE_STAGING_HOLDS" && pwd)"
fi

VERIFY_TMP=""
cleanup() {
  rm -rf "${VERIFY_TMP:-}"
}
trap cleanup EXIT

VERIFY_TMP="$(mktemp -d "${DATAPLANE_DIR}/.verify_holds.XXXXXX")"
cp "${SCRIPT_DIR}/verify_committed.go" "${VERIFY_TMP}/main.go"

ARGS=(
  -verify-holds-dir "$HOLDS_DIR"
  -main-dir "$MAIN_DIR"
  -allowed-trigger-workflow "$ALLOWED_TRIGGER_WORKFLOW"
)
if [[ -n "$LIVE_HOLDS_DIR" ]]; then
  ARGS+=(-live-holds-dir "$LIVE_HOLDS_DIR")
fi
if [[ -n "$STAGING_DIR" ]]; then
  ARGS+=(-staging-dir "$STAGING_DIR")
fi
if [[ -n "$OUT_ACTIVE_STAGING_HOLDS" ]]; then
  ARGS+=(-out-active-staging-holds "$OUT_ACTIVE_STAGING_HOLDS")
fi
if [[ "$SKIP_INVALID" == "1" ]]; then
  ARGS+=(-skip-invalid)
fi

(
  cd "$DATAPLANE_DIR"
  CGO_ENABLED=0 go run "./$(basename "$VERIFY_TMP")" "${ARGS[@]}"
)
