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
  CGO_ENABLED=0 go run "./$(basename "$VERIFY_TMP")" \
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
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"time"

	"github.com/secure-systems-lab/go-securesystemslib/cjson"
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
	case "sign-raw-hold", "sign-expired-hold":
		// Args: <out-path> <digest> <reason> <key-pem>
		s := loadSigner(os.Args[5])
		pub, err := s.PublicKey()
		if err != nil {
			panic(err)
		}
		metaKey, err := metadata.KeyFromPublicKey(pub)
		if err != nil {
			panic(err)
		}
		keyID, err := metaKey.ID()
		if err != nil {
			panic(err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		issuedAt := now
		expiresAt := now.Add(7 * 24 * time.Hour)
		if mode == "sign-expired-hold" {
			issuedAt = now.Add(-8 * 24 * time.Hour)
			expiresAt = now.Add(-24 * time.Hour)
		}
		signed := map[string]any{
			"schema":    1,
			"digest":    os.Args[3],
			"reason":    os.Args[4],
			"issued_at": issuedAt.Format(time.RFC3339),
			"expires":   expiresAt.Format(time.RFC3339),
		}
		payload, err := cjson.EncodeCanonical(signed)
		if err != nil {
			panic(err)
		}
		sigBytes, err := s.SignMessage(bytes.NewReader(payload))
		if err != nil {
			panic(err)
		}
		raw, err := json.MarshalIndent(map[string]any{
			"signed": signed,
			"signatures": []metadata.Signature{{
				KeyID:     keyID,
				Signature: metadata.HexBytes(sigBytes),
			}},
		}, "", "  ")
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(os.Args[2], append(raw, '\n'), 0o644); err != nil {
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

  # 6. Single-signer hold (1 targets key) published via holds branch overlay is served
  #    and reported as held by both release-verifier CLI and Verifier.PollOnce Release status.
  LATEST_MANIFEST="${EPH_REPO}/targets/releases/stable/0.0.1-staging.3.json"
  LATEST_HEX="$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$LATEST_MANIFEST")"
  LATEST_DIGEST="sha256:${LATEST_HEX}"

  HOLD_SIGN_REPO="${TMP_DIR}/hold-sign-repo"
  cp -R "$EPH_REPO" "$HOLD_SIGN_REPO"
  "$CLI_BIN" hold \
    --repo "$HOLD_SIGN_REPO" \
    --digest "$LATEST_DIGEST" \
    --reason "soak hold test by single targets signer" \
    --key "file:${KEYS_DIR}/t1.pem" \
    --expires-days 7 >/dev/null

  EPH_HOLDS="${TMP_DIR}/holds-valid-targets"
  mkdir -p "${EPH_HOLDS}/.github/workflows" "${EPH_HOLDS}/staging/holds"
  cp "${REPO_ROOT}/.github/workflows/holds-publish.yml" "${EPH_HOLDS}/.github/workflows/holds-publish.yml"
  cp "${HOLD_SIGN_REPO}/holds/${LATEST_HEX}.json" "${EPH_HOLDS}/staging/holds/${LATEST_HEX}.json"

  PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "${TMP_DIR}/out-recovered" >/dev/null 2>&1 &
  HTTP_PID=$!
  sleep 1

  "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO" \
    --main-dir "$REPO_ROOT" \
    --holds-dir "$EPH_HOLDS" \
    --out-dir "${TMP_DIR}/out-held" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online.pem" \
    --live-feed-url "http://127.0.0.1:${PORT}/staging" \
    --require-existing-live \
    --out-version-file "${TMP_DIR}/held-ver.txt"

  kill "$HTTP_PID" 2>/dev/null || true
  wait "$HTTP_PID" 2>/dev/null || true
  HTTP_PID=""

  if [[ ! -f "${TMP_DIR}/out-held/staging/holds/${LATEST_HEX}.json" ]]; then
    echo "ERROR: expected verified active hold to be published in assembled feed" >&2
    exit 1
  fi
  set +e
  HELD_VERIFY_JSON="$("$VERIFIER_BIN" verify \
    --feed-dir "${TMP_DIR}/out-held/staging" \
    --pinned-root "${TMP_DIR}/out-held/staging/metadata/1.root.json" \
    --channel stable \
    --min-sequence 1 \
    --output json)"
  HELD_VERIFY_RC=$?
  set -e
  if [[ "$HELD_VERIFY_RC" -eq 0 ]] || [[ "$(printf '%s' "$HELD_VERIFY_JSON" | jq -r '.reason // empty')" != "held" ]]; then
    echo "ERROR: expected release-verifier verify to report reason=held (rc=${HELD_VERIFY_RC}, json=${HELD_VERIFY_JSON})" >&2
    exit 1
  fi

  VERIFY_TMP="$(mktemp -d "${DATAPLANE_DIR}/.verify_held.XXXXXX")"
  cp "${SCRIPT_DIR}/verify_committed.go" "${VERIFY_TMP}/main.go"
  (
    cd "$DATAPLANE_DIR"
    CGO_ENABLED=0 go run "./$(basename "$VERIFY_TMP")" \
      -verify-release-held "${TMP_DIR}/out-held/staging" \
      -pinned-root "${TMP_DIR}/out-held/staging/metadata/1.root.json" \
      -channel stable \
      -min-sequence 1 \
      -expected-held-digest "$LATEST_DIGEST"
  )
  rm -rf "$VERIFY_TMP"
  VERIFY_TMP=""
  echo "OK: single-signer targets key hold published and verifier Release status reported held"

  # 7. Subsequent re-sign (e.g. daily cron) preserves the active hold and increments version.
  PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "${TMP_DIR}/out-held" >/dev/null 2>&1 &
  HTTP_PID=$!
  sleep 1

  "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO" \
    --main-dir "$REPO_ROOT" \
    --holds-dir "$EPH_HOLDS" \
    --out-dir "${TMP_DIR}/out-held-resigned" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online.pem" \
    --live-feed-url "http://127.0.0.1:${PORT}/staging" \
    --require-existing-live \
    --out-version-file "${TMP_DIR}/held-resigned-ver.txt"

  kill "$HTTP_PID" 2>/dev/null || true
  wait "$HTTP_PID" 2>/dev/null || true
  HTTP_PID=""

  if [[ "$(cat "${TMP_DIR}/held-resigned-ver.txt")" != "4" ]] || [[ ! -f "${TMP_DIR}/out-held-resigned/staging/holds/${LATEST_HEX}.json" ]]; then
    echo "ERROR: subsequent re-sign did not preserve active hold or bump timestamp to v4" >&2
    exit 1
  fi
  echo "OK: subsequent re-sign preserved active hold and bumped version to v4"

  # 8. Single-signer root key hold is also accepted.
  HOLD_ROOT_REPO="${TMP_DIR}/hold-root-repo"
  cp -R "$EPH_REPO" "$HOLD_ROOT_REPO"
  "$CLI_BIN" hold \
    --repo "$HOLD_ROOT_REPO" \
    --digest "$LATEST_DIGEST" \
    --reason "soak hold test by single root signer" \
    --key "file:${KEYS_DIR}/r1.pem" \
    --expires-days 7 >/dev/null

  EPH_HOLDS_ROOT="${TMP_DIR}/holds-valid-root"
  mkdir -p "${EPH_HOLDS_ROOT}/.github/workflows" "${EPH_HOLDS_ROOT}/staging/holds"
  cp "${REPO_ROOT}/.github/workflows/holds-publish.yml" "${EPH_HOLDS_ROOT}/.github/workflows/holds-publish.yml"
  cp "${HOLD_ROOT_REPO}/holds/${LATEST_HEX}.json" "${EPH_HOLDS_ROOT}/staging/holds/${LATEST_HEX}.json"

  "${SCRIPT_DIR}/verify-holds.sh" \
    --holds-dir "$EPH_HOLDS_ROOT" \
    --main-dir "$REPO_ROOT" \
    --staging-dir "$EPH_REPO" \
    --dataplane-dir "$DATAPLANE_DIR"
  echo "OK: single-signer root key hold accepted"

  # 9. Hold signed by an unknown key MUST be refused and not published.
  "$CLI_BIN" key generate-software --out "${KEYS_DIR}/unknown.pem" --out-pub "${KEYS_DIR}/unknown.pub.pem" >/dev/null
  EPH_HOLDS_UNKNOWN="${TMP_DIR}/holds-unknown-key"
  mkdir -p "${EPH_HOLDS_UNKNOWN}/.github/workflows" "${EPH_HOLDS_UNKNOWN}/staging/holds"
  cp "${REPO_ROOT}/.github/workflows/holds-publish.yml" "${EPH_HOLDS_UNKNOWN}/.github/workflows/holds-publish.yml"
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" \
      sign-raw-hold \
      "${EPH_HOLDS_UNKNOWN}/staging/holds/${LATEST_HEX}.json" \
      "$LATEST_DIGEST" \
      "unauthorized hold" \
      "${KEYS_DIR}/unknown.pem"
  )
  if "${SCRIPT_DIR}/verify-holds.sh" \
    --holds-dir "$EPH_HOLDS_UNKNOWN" \
    --main-dir "$REPO_ROOT" \
    --staging-dir "$EPH_REPO" \
    --dataplane-dir "$DATAPLANE_DIR" >/dev/null 2>&1; then
    echo "ERROR: hold signed by unknown key must be refused" >&2
    exit 1
  fi
  if "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO" \
    --main-dir "$REPO_ROOT" \
    --holds-dir "$EPH_HOLDS_UNKNOWN" \
    --out-dir "${TMP_DIR}/out-unknown-hold" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online.pem" \
    --live-feed-url "" >/dev/null 2>&1; then
    echo "ERROR: resign-staging.sh must refuse hold signed by unknown key" >&2
    exit 1
  fi
  if [[ -e "${TMP_DIR}/out-unknown-hold" ]]; then
    echo "ERROR: refused unknown-key hold must not produce an output feed" >&2
    exit 1
  fi
  echo "OK: hold signed by unknown key refused and not published"

  # 10. Hold signed by online (snapshot/timestamp) key MUST be refused.
  EPH_HOLDS_ONLINE="${TMP_DIR}/holds-online-key"
  mkdir -p "${EPH_HOLDS_ONLINE}/.github/workflows" "${EPH_HOLDS_ONLINE}/staging/holds"
  cp "${REPO_ROOT}/.github/workflows/holds-publish.yml" "${EPH_HOLDS_ONLINE}/.github/workflows/holds-publish.yml"
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" \
      sign-raw-hold \
      "${EPH_HOLDS_ONLINE}/staging/holds/${LATEST_HEX}.json" \
      "$LATEST_DIGEST" \
      "online key should not sign holds" \
      "${KEYS_DIR}/online.pem"
  )
  if "${SCRIPT_DIR}/verify-holds.sh" \
    --holds-dir "$EPH_HOLDS_ONLINE" \
    --main-dir "$REPO_ROOT" \
    --staging-dir "$EPH_REPO" \
    --dataplane-dir "$DATAPLANE_DIR" >/dev/null 2>&1; then
    echo "ERROR: hold signed by online key must be refused" >&2
    exit 1
  fi
  echo "OK: hold signed by online key refused"

  # 11. Hold with mismatched filename MUST be refused.
  EPH_HOLDS_BADNAME="${TMP_DIR}/holds-bad-filename"
  mkdir -p "${EPH_HOLDS_BADNAME}/.github/workflows" "${EPH_HOLDS_BADNAME}/staging/holds"
  cp "${REPO_ROOT}/.github/workflows/holds-publish.yml" "${EPH_HOLDS_BADNAME}/.github/workflows/holds-publish.yml"
  cp "${HOLD_SIGN_REPO}/holds/${LATEST_HEX}.json" "${EPH_HOLDS_BADNAME}/staging/holds/0000000000000000000000000000000000000000000000000000000000000000.json"
  if "${SCRIPT_DIR}/verify-holds.sh" \
    --holds-dir "$EPH_HOLDS_BADNAME" \
    --main-dir "$REPO_ROOT" \
    --staging-dir "$EPH_REPO" \
    --dataplane-dir "$DATAPLANE_DIR" >/dev/null 2>&1; then
    echo "ERROR: hold with filename not matching digest must be refused" >&2
    exit 1
  fi
  echo "OK: hold with mismatched filename refused"

  # 12. Pushes to holds touching targets, root, revocations.json, modified workflow,
  #     symlinks, or uninitialized production/holds MUST be refused.
  for bad_case in targets root revocations workflow symlink prod; do
    BAD_DIR="${TMP_DIR}/holds-bad-${bad_case}"
    cp -R "$EPH_HOLDS" "$BAD_DIR"
    case "$bad_case" in
      targets)
        mkdir -p "${BAD_DIR}/staging/metadata"
        cp "${EPH_REPO}/metadata/3.targets.json" "${BAD_DIR}/staging/metadata/3.targets.json"
        ;;
      root)
        mkdir -p "${BAD_DIR}/staging/metadata"
        cp "${EPH_REPO}/metadata/1.root.json" "${BAD_DIR}/staging/metadata/1.root.json"
        ;;
      revocations)
        cp "${EPH_REPO}/revocations.json" "${BAD_DIR}/staging/revocations.json"
        ;;
      workflow)
        printf '\n# tampered\n' >> "${BAD_DIR}/.github/workflows/holds-publish.yml"
        ;;
      symlink)
        ln -s "${HOLD_SIGN_REPO}/holds/${LATEST_HEX}.json" "${BAD_DIR}/staging/holds/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json"
        ;;
      prod)
        mkdir -p "${BAD_DIR}/production/holds"
        cp "${HOLD_SIGN_REPO}/holds/${LATEST_HEX}.json" "${BAD_DIR}/production/holds/${LATEST_HEX}.json"
        ;;
    esac
    if "${SCRIPT_DIR}/verify-holds.sh" \
      --holds-dir "$BAD_DIR" \
      --main-dir "$REPO_ROOT" \
      --staging-dir "$EPH_REPO" \
      --dataplane-dir "$DATAPLANE_DIR" >/dev/null 2>&1; then
      echo "ERROR: holds branch touching ${bad_case} must be refused" >&2
      exit 1
    fi
  done
  echo "OK: holds branch refused targets, root, revocations.json, modified workflow, symlink, and uninitialized production/holds"

  # 13. Expired holds: unknown-key expired hold MUST be refused; valid-key expired hold
  #     MUST pass validation without being copied into active staging holds.
  EPH_HOLDS_EXP_UNKNOWN="${TMP_DIR}/holds-expired-unknown"
  mkdir -p "${EPH_HOLDS_EXP_UNKNOWN}/.github/workflows" "${EPH_HOLDS_EXP_UNKNOWN}/staging/holds"
  cp "${REPO_ROOT}/.github/workflows/holds-publish.yml" "${EPH_HOLDS_EXP_UNKNOWN}/.github/workflows/holds-publish.yml"
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" \
      sign-expired-hold \
      "${EPH_HOLDS_EXP_UNKNOWN}/staging/holds/${LATEST_HEX}.json" \
      "$LATEST_DIGEST" \
      "expired unauthorized hold" \
      "${KEYS_DIR}/unknown.pem"
  )
  if "${SCRIPT_DIR}/verify-holds.sh" \
    --holds-dir "$EPH_HOLDS_EXP_UNKNOWN" \
    --main-dir "$REPO_ROOT" \
    --staging-dir "$EPH_REPO" \
    --dataplane-dir "$DATAPLANE_DIR" >/dev/null 2>&1; then
    echo "ERROR: expired hold signed by unknown key must be refused" >&2
    exit 1
  fi

  EPH_HOLDS_EXP_VALID="${TMP_DIR}/holds-expired-valid"
  mkdir -p "${EPH_HOLDS_EXP_VALID}/.github/workflows" "${EPH_HOLDS_EXP_VALID}/staging/holds"
  cp "${REPO_ROOT}/.github/workflows/holds-publish.yml" "${EPH_HOLDS_EXP_VALID}/.github/workflows/holds-publish.yml"
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" \
      sign-expired-hold \
      "${EPH_HOLDS_EXP_VALID}/staging/holds/${LATEST_HEX}.json" \
      "$LATEST_DIGEST" \
      "expired valid hold" \
      "${KEYS_DIR}/t1.pem"
  )
  EXP_ACTIVE_OUT="${TMP_DIR}/expired-active-out"
  "${SCRIPT_DIR}/verify-holds.sh" \
    --holds-dir "$EPH_HOLDS_EXP_VALID" \
    --main-dir "$REPO_ROOT" \
    --staging-dir "$EPH_REPO" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --out-active-staging-holds "$EXP_ACTIVE_OUT"
  if find "$EXP_ACTIVE_OUT" -maxdepth 1 -type f -name '*.json' | grep -q .; then
    echo "ERROR: expired valid hold must not be copied into active staging holds" >&2
    exit 1
  fi
  echo "OK: expired unknown-key hold refused; expired valid-key hold verified without publishing"
fi
