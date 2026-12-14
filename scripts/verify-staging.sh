#!/usr/bin/env bash
set -euo pipefail

# Verify committed staging metadata and repository hygiene using dataplane's
# releasetrust verification package. Requires no secrets.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DATAPLANE_DIR=""
RUN_EPHEMERAL_E2E=1

usage() {
  cat <<'EOF' >&2
usage: verify-staging.sh --dataplane-dir <dir> [--skip-ephemeral-e2e]
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dataplane-dir) DATAPLANE_DIR="$2"; shift 2 ;;
    --skip-ephemeral-e2e) RUN_EPHEMERAL_E2E=0; shift 1 ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

if [[ -z "$DATAPLANE_DIR" ]]; then
  usage
fi
DATAPLANE_DIR="$(cd "$DATAPLANE_DIR" && pwd)"

echo "==> Checking repository hygiene"
if [[ -e "${REPO_ROOT}/.claude" || -e "${REPO_ROOT}/CLAUDE.md" ]]; then
  echo "ERROR: agent files (.claude/ or CLAUDE.md) must not exist in public releases repo" >&2
  exit 1
fi

if find "${REPO_ROOT}/staging/metadata" -maxdepth 1 \( -name 'timestamp.json' -o -name 'snapshot.json' -o -name '*.snapshot.json' \) | grep -q .; then
  echo "ERROR: online metadata (timestamp.json / snapshot.json) must not be committed in staging/metadata/" >&2
  exit 1
fi

if grep -rn --exclude-dir=.git --exclude-dir=_dataplane -E -e '-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----' "$REPO_ROOT"; then
  echo "ERROR: private key material detected in repository" >&2
  exit 1
fi

PROD_FILES="$(find "${REPO_ROOT}/production" -mindepth 1 -maxdepth 2 | sort)"
if [[ "$PROD_FILES" != "${REPO_ROOT}/production/README.md" ]]; then
  echo "ERROR: production/ must remain reserved with only README.md until key ceremony (found: ${PROD_FILES})" >&2
  exit 1
fi

python3 - "${REPO_ROOT}/staging/egress-cidrs.json" <<'PY'
import ipaddress, json, sys
doc = json.load(open(sys.argv[1]))
cidrs = doc.get("cidrs", [])
assert isinstance(cidrs, list) and len(cidrs) > 0, "egress-cidrs.json must contain non-empty cidrs list"
for c in cidrs:
    ipaddress.ip_network(c, strict=True)
print(f"OK: validated {len(cidrs)} CIDR entries in staging/egress-cidrs.json")
PY

echo "==> Verifying committed staging TUF metadata with dataplane releasetrust package"
VERIFY_TMP=""
TMP_DIR=""
HTTP_PID=""
cleanup_verify() {
  if [[ -n "${HTTP_PID:-}" ]]; then
    kill "$HTTP_PID" 2>/dev/null || true
    wait "$HTTP_PID" 2>/dev/null || true
  fi
  rm -rf "${VERIFY_TMP:-}" "${TMP_DIR:-}"
}
trap cleanup_verify EXIT

VERIFY_TMP="$(mktemp -d "${DATAPLANE_DIR}/.verify_committed.XXXXXX")"
cp "${SCRIPT_DIR}/verify_committed.go" "${VERIFY_TMP}/main.go"
(
  cd "$DATAPLANE_DIR"
  go run "./$(basename "$VERIFY_TMP")" \
    -repo "${REPO_ROOT}/staging" \
    -channel stable \
    -min-sequence 1
)
rm -rf "$VERIFY_TMP"
VERIFY_TMP=""

if [[ "$RUN_EPHEMERAL_E2E" == "1" ]]; then
  echo "==> Running ephemeral end-to-end re-sign, 404 fail-closed, expired-feed recovery, and alarm tests"
  TMP_DIR="$(mktemp -d)"

  CLI_BIN="${TMP_DIR}/allodium-release"
  VERIFIER_BIN="${TMP_DIR}/release-verifier"
  (
    cd "$DATAPLANE_DIR"
    CGO_ENABLED=0 go build -o "$CLI_BIN" ./cmd/allodium-release
    CGO_ENABLED=0 go build -o "$VERIFIER_BIN" ./cmd/release-verifier
  )

  KEYS_DIR="${TMP_DIR}/keys"
  mkdir -p "$KEYS_DIR"
  for name in r1 r2 r3 t1 t2 t3 online; do
    "$CLI_BIN" key generate-software --out "${KEYS_DIR}/${name}.pem" --out-pub "${KEYS_DIR}/${name}.pub.pem" >/dev/null
  done

  EPH_REPO="${TMP_DIR}/repo"
  "$CLI_BIN" root init \
    --repo "$EPH_REPO" \
    --root-key "pub:${KEYS_DIR}/r1.pub.pem" \
    --root-key "pub:${KEYS_DIR}/r2.pub.pem" \
    --root-key "pub:${KEYS_DIR}/r3.pub.pem" \
    --targets-key "pub:${KEYS_DIR}/t1.pub.pem" \
    --targets-key "pub:${KEYS_DIR}/t2.pub.pem" \
    --targets-key "pub:${KEYS_DIR}/t3.pub.pem" \
    --snapshot-key "pub:${KEYS_DIR}/online.pub.pem" \
    --timestamp-key "pub:${KEYS_DIR}/online.pub.pem" \
    --sigsum-mode warn \
    --sign-key "file:${KEYS_DIR}/r1.pem" \
    --sign-key "file:${KEYS_DIR}/r2.pem" >/dev/null

  cp -R "${REPO_ROOT}/staging/charts" "${EPH_REPO}/charts"

  "$CLI_BIN" add-release \
    --repo "$EPH_REPO" \
    --manifest "${REPO_ROOT}/staging/targets/releases/stable/0.0.1-staging.1.json" >/dev/null

  "$CLI_BIN" add-release \
    --repo "$EPH_REPO" \
    --manifest "${REPO_ROOT}/staging/targets/releases/stable/0.0.1-staging.2.json" >/dev/null

  "$CLI_BIN" add-release \
    --repo "$EPH_REPO" \
    --manifest "${REPO_ROOT}/staging/targets/releases/stable/0.0.1-staging.3.json" >/dev/null

  cat > "${TMP_DIR}/sign_targets.go" <<'GOEOF'
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func loadSigner(path string) signature.Signer {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	blk, _ := pem.Decode(raw)
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		panic(err)
	}
	s, err := signature.LoadECDSASigner(k.(*ecdsa.PrivateKey), crypto.SHA256)
	if err != nil {
		panic(err)
	}
	return s
}

func main() {
	mode := os.Args[1]
	switch mode {
	case "targets":
		t, err := metadata.Targets().FromFile(os.Args[2])
		if err != nil {
			panic(err)
		}
		t.ClearSignatures()
		for _, p := range os.Args[3:] {
			if _, err := t.Sign(loadSigner(p)); err != nil {
				panic(err)
			}
		}
		out, err := t.ToBytes(true)
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(os.Args[2], out, 0o600); err != nil {
			panic(err)
		}
	case "expire-timestamp":
		ts, err := metadata.Timestamp().FromFile(os.Args[2])
		if err != nil {
			panic(err)
		}
		ts.Signed.Expires = time.Now().UTC().Add(-24 * time.Hour).Truncate(time.Second)
		ts.ClearSignatures()
		if _, err := ts.Sign(loadSigner(os.Args[3])); err != nil {
			panic(err)
		}
		out, err := ts.ToBytes(true)
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(os.Args[2], out, 0o600); err != nil {
			panic(err)
		}
	default:
		panic("unknown mode: " + mode)
	}
}
GOEOF

  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" \
      targets \
      "${EPH_REPO}/metadata/3.targets.json" \
      "${KEYS_DIR}/t1.pem" \
      "${KEYS_DIR}/t2.pem"
  )
  cp "${EPH_REPO}/metadata/3.targets.json" "${EPH_REPO}/metadata/targets.json"

  # 1. Verify HTTP 404 fails closed when --require-existing-live is set (default).
  mkdir -p "${TMP_DIR}/empty-site"
  PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "${TMP_DIR}/empty-site" >/dev/null 2>&1 &
  HTTP_PID=$!
  sleep 1

  if "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO" \
    --out-dir "${TMP_DIR}/out-404" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online.pem" \
    --live-feed-url "http://127.0.0.1:${PORT}/staging" \
    --require-existing-live >/dev/null 2>&1; then
    echo "ERROR: resign-staging.sh must fail closed on HTTP 404 when --require-existing-live is set" >&2
    exit 1
  fi
  echo "OK: HTTP 404 failed closed under --require-existing-live"

  # 2. Initial bootstrap publish succeeds with explicit --allow-initial-404.
  "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO" \
    --out-dir "${TMP_DIR}/out-v1" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online.pem" \
    --live-feed-url "http://127.0.0.1:${PORT}/staging" \
    --allow-initial-404 \
    --snapshot-expires-days 30 \
    --timestamp-expires-days 7

  kill "$HTTP_PID" 2>/dev/null || true
  wait "$HTTP_PID" 2>/dev/null || true
  HTTP_PID=""

  # 3. Expired-feed recovery: backdate live timestamp to 24h in the past, serve over HTTP,
  #    and verify resign-staging.sh recovers to v2 (retaining 1.snapshot.json) without failing.
  cp -R "${TMP_DIR}/out-v1" "${TMP_DIR}/out-expired-live"
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" \
      expire-timestamp \
      "${TMP_DIR}/out-expired-live/staging/metadata/timestamp.json" \
      "${KEYS_DIR}/online.pem"
  )

  PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "${TMP_DIR}/out-expired-live" >/dev/null 2>&1 &
  HTTP_PID=$!
  sleep 1

  (
    cd "$TMP_DIR"
    "${SCRIPT_DIR}/resign-staging.sh" \
      --staging-dir "$EPH_REPO" \
      --out-dir out-recovered \
      --dataplane-dir "$DATAPLANE_DIR" \
      --online-key "${KEYS_DIR}/online.pem" \
      --live-feed-url "http://127.0.0.1:${PORT}/staging" \
      --require-existing-live \
      --out-version-file "${TMP_DIR}/recovered-ver.txt"
  )

  RECOVERED_VER="$(cat "${TMP_DIR}/recovered-ver.txt")"
  if [[ "$RECOVERED_VER" != "2" ]]; then
    echo "ERROR: expected recovered timestamp version 2, got ${RECOVERED_VER}" >&2
    exit 1
  fi
  if [[ ! -f "${TMP_DIR}/out-recovered/staging/metadata/1.snapshot.json" || ! -f "${TMP_DIR}/out-recovered/staging/metadata/2.snapshot.json" ]]; then
    echo "ERROR: expected both 1.snapshot.json and 2.snapshot.json to be retained" >&2
    exit 1
  fi
  echo "OK: expired live feed recovered cleanly to v2 with previous snapshot retained"

  kill "$HTTP_PID" 2>/dev/null || true
  wait "$HTTP_PID" 2>/dev/null || true
  HTTP_PID=""

  # 4. Short-expiry online metadata (2 days < 72h alarm threshold) MUST trip the freshness alarm.
  cp -R "${TMP_DIR}/out-recovered/staging" "${TMP_DIR}/short-expiry"
  "$CLI_BIN" sign timestamp \
    --repo "${TMP_DIR}/short-expiry" \
    --key "file:${KEYS_DIR}/online.pem" \
    --expires-days 2 >/dev/null

  if "${SCRIPT_DIR}/check-feed-freshness.sh" --feed-dir "${TMP_DIR}/short-expiry" --min-hours 72 --offline-min-days 14 >/dev/null 2>&1; then
    echo "ERROR: short-expiry timestamp (2d) failed to trip 72h freshness alarm" >&2
    exit 1
  fi
  echo "OK: 2-day timestamp tripped 72h online freshness alarm as expected"

  # 5. Offline role expiry within --offline-min-days MUST trip the offline alarm.
  if "${SCRIPT_DIR}/check-feed-freshness.sh" --feed-dir "${TMP_DIR}/out-recovered/staging" --min-hours 72 --offline-min-days 35 >/dev/null 2>&1; then
    echo "ERROR: 30-day revocations.json failed to trip 35-day offline freshness alarm" >&2
    exit 1
  fi
  echo "OK: offline role threshold tripped offline freshness alarm as expected"
fi
