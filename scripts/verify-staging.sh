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

if [[ -e "${REPO_ROOT}/staging/holds" || -L "${REPO_ROOT}/staging/holds" ]]; then
  echo "ERROR: staging/holds/ must not be committed on main; publish holds via the holds branch" >&2
  exit 1
fi

if find "${REPO_ROOT}/staging/metadata" -maxdepth 1 \( -name 'timestamp.json' -o -name 'snapshot.json' -o -name '*.snapshot.json' -o -name 'holds-index.json' -o -name '*.holds-index.json' -o -name '*revocations.json' \) | grep -q .; then
  echo "ERROR: online metadata (timestamp.json / snapshot.json / holds-index.json / <N>.revocations.json) must not be committed in staging/metadata/" >&2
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
    --environment staging \
    --sign-key "file:${KEYS_DIR}/r1.pem" \
    --sign-key "file:${KEYS_DIR}/r2.pem" >/dev/null

  cp -R "${REPO_ROOT}/staging/charts" "${EPH_REPO}/charts"
  rm -rf "${EPH_REPO}/holds"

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
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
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
	case "set-timestamp-expiry":
		// set-timestamp-expiry: <timestamp-path> <key-pem> <duration-from-now, e.g. 48h10m>
		d, err := time.ParseDuration(os.Args[4])
		if err != nil {
			panic(err)
		}
		ts, err := metadata.Timestamp().FromFile(os.Args[2])
		if err != nil {
			panic(err)
		}
		ts.Signed.Expires = time.Now().UTC().Add(d).Truncate(time.Second)
		ts.ClearSignatures()
		if _, err := ts.Sign(loadSigner(os.Args[3])); err != nil {
			panic(err)
		}
		out, err := ts.ToBytes(true)
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(os.Args[2], out, 0o644); err != nil {
			panic(err)
		}
	case "sign-raw-hold", "sign-expired-hold", "sign-custom-hold":
		// sign-raw-hold / sign-expired-hold: <out-path> <digest> <reason> <key-pem>
		// sign-custom-hold: <out-path> <digest> <reason> <key-pem> <issued-offset-sec> <duration-sec>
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
		} else if mode == "sign-custom-hold" {
			var issuedOffsetSec, durSec int64
			if _, err := fmt.Sscanf(os.Args[6], "%d", &issuedOffsetSec); err != nil {
				panic(err)
			}
			if _, err := fmt.Sscanf(os.Args[7], "%d", &durSec); err != nil {
				panic(err)
			}
			issuedAt = now.Add(time.Duration(issuedOffsetSec) * time.Second)
			expiresAt = issuedAt.Add(time.Duration(durSec) * time.Second)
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
	case "reindex-snapshot":
		// reindex-snapshot <feed-staging-dir> <snap-ver> <online-key-pem> <manifest-digest> <hold-file-path>
		feedDir := os.Args[2]
		var snapVer int64
		if _, err := fmt.Sscanf(os.Args[3], "%d", &snapVer); err != nil {
			panic(err)
		}
		onlineSigner := loadSigner(os.Args[4])
		manifestDigest := os.Args[5]
		holdRaw, err := os.ReadFile(os.Args[6])
		if err != nil {
			panic(err)
		}
		holdSum := sha256.Sum256(holdRaw)
		idxBytes, err := json.Marshal(struct {
			Schema int               `json:"schema"`
			Holds  map[string]string `json:"holds"`
		}{
			Schema: 1,
			Holds: map[string]string{
				manifestDigest: "sha256:" + hex.EncodeToString(holdSum[:]),
			},
		})
		if err != nil {
			panic(err)
		}
		idxPath := filepath.Join(feedDir, "metadata", fmt.Sprintf("%d.holds-index.json", snapVer))
		if err := os.WriteFile(idxPath, idxBytes, 0o644); err != nil {
			panic(err)
		}
		snapPath := filepath.Join(feedDir, "metadata", fmt.Sprintf("%d.snapshot.json", snapVer))
		snap, err := metadata.Snapshot().FromFile(snapPath)
		if err != nil {
			panic(err)
		}
		idxSum := sha256.Sum256(idxBytes)
		snap.Signed.Meta["holds-index.json"] = &metadata.MetaFiles{
			Version: snapVer,
			Length:  int64(len(idxBytes)),
			Hashes:  metadata.Hashes{"sha256": metadata.HexBytes(idxSum[:])},
		}
		snap.ClearSignatures()
		if _, err := snap.Sign(onlineSigner); err != nil {
			panic(err)
		}
		snapBytes, err := snap.ToBytes(true)
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(snapPath, snapBytes, 0o644); err != nil {
			panic(err)
		}
		if err := os.WriteFile(filepath.Join(feedDir, "metadata", "snapshot.json"), snapBytes, 0o644); err != nil {
			panic(err)
		}
		tsPath := filepath.Join(feedDir, "metadata", "timestamp.json")
		ts, err := metadata.Timestamp().FromFile(tsPath)
		if err != nil {
			panic(err)
		}
		snapSum := sha256.Sum256(snapBytes)
		ts.Signed.Meta["snapshot.json"] = &metadata.MetaFiles{
			Version: snapVer,
			Length:  int64(len(snapBytes)),
			Hashes:  metadata.Hashes{"sha256": metadata.HexBytes(snapSum[:])},
		}
		ts.ClearSignatures()
		if _, err := ts.Sign(onlineSigner); err != nil {
			panic(err)
		}
		tsBytes, err := ts.ToBytes(true)
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(tsPath, tsBytes, 0o644); err != nil {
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

  # assert_timestamp_window <timestamp.json> <label>: the published timestamp
  # must expire within 2 days (+5m skew) of now and have at least 47h left,
  # i.e. it was freshly signed with the 2-day expiry.
  assert_timestamp_window() {
    python3 - "$1" "$2" <<'PY'
import datetime as dt, json, sys
doc = json.load(open(sys.argv[1], "r", encoding="utf-8"))
exp = dt.datetime.fromisoformat(doc["signed"]["expires"].replace("Z", "+00:00"))
rem = exp - dt.datetime.now(dt.timezone.utc)
hours = rem.total_seconds() / 3600.0
if not (dt.timedelta(hours=47) <= rem <= dt.timedelta(hours=48, minutes=5)):
    sys.exit(f"ERROR: {sys.argv[2]}: timestamp v{doc['signed']['version']} expires at {doc['signed']['expires']} ({hours:.2f}h left), want 47h..48h")
print(f"    {sys.argv[2]}: timestamp v{doc['signed']['version']} expires in {hours:.2f}h (<= 48h)")
PY
  }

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
    --timestamp-expires-days 2

  kill "$HTTP_PID" 2>/dev/null || true
  wait "$HTTP_PID" 2>/dev/null || true
  HTTP_PID=""

  if [[ ! -f "${TMP_DIR}/out-v1/staging/metadata/1.holds-index.json" ]] || [[ -e "${TMP_DIR}/out-v1/staging/metadata/holds-index.json" ]]; then
    echo "ERROR: expected versioned 1.holds-index.json and no unversioned holds-index.json in initial publish" >&2
    exit 1
  fi
  if [[ "$(cat "${TMP_DIR}/out-v1/staging/metadata/1.holds-index.json")" != '{"schema":1,"holds":{}}' ]]; then
    echo "ERROR: expected empty holds index JSON in initial publish, got: $(cat "${TMP_DIR}/out-v1/staging/metadata/1.holds-index.json")" >&2
    exit 1
  fi
  echo "OK: initial empty feed published versioned 1.holds-index.json covered by snapshot v1"

  # 2b. The published timestamp expires within 2 days of signing, and the
  #     re-sign script refuses a longer timestamp expiry before doing anything.
  assert_timestamp_window "${TMP_DIR}/out-v1/staging/metadata/timestamp.json" "initial publish"
  for bad_days in 3 7 0 abc; do
    set +e
    BAD_ERR="$("${SCRIPT_DIR}/resign-staging.sh" \
      --staging-dir "$EPH_REPO" \
      --out-dir "${TMP_DIR}/out-ts-${bad_days}" \
      --dataplane-dir "$DATAPLANE_DIR" \
      --online-key "${KEYS_DIR}/online.pem" \
      --live-feed-url "" \
      --timestamp-expires-days "$bad_days" 2>&1 >/dev/null)"
    BAD_RC=$?
    set -e
    if [[ "$BAD_RC" -eq 0 || -e "${TMP_DIR}/out-ts-${bad_days}" || "$BAD_ERR" != *"--timestamp-expires-days must be an integer between 1 and 2"* ]]; then
      echo "ERROR: resign-staging.sh must refuse --timestamp-expires-days ${bad_days} before assembling a feed (rc=${BAD_RC}): ${BAD_ERR}" >&2
      exit 1
    fi
  done
  echo "OK: published timestamp expires within 2 days; --timestamp-expires-days 3, 7, 0 and non-numeric refused before signing"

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
  if [[ ! -f "${TMP_DIR}/out-recovered/staging/metadata/1.holds-index.json" || ! -f "${TMP_DIR}/out-recovered/staging/metadata/2.holds-index.json" ]]; then
    echo "ERROR: expected both 1.holds-index.json and 2.holds-index.json to be retained" >&2
    exit 1
  fi
  echo "OK: expired live feed recovered cleanly to v2 with previous snapshot and holds-index retained"

  kill "$HTTP_PID" 2>/dev/null || true
  wait "$HTTP_PID" 2>/dev/null || true
  HTTP_PID=""

  # 4. Timestamp freshness window: the freshness check refuses a timestamp
  #    with a longer expiry than 2 days, still accepts the feed after one
  #    missed twice-daily re-sign, and alarms after two missed re-signs.
  assert_timestamp_window "${TMP_DIR}/out-recovered/staging/metadata/timestamp.json" "expired-feed recovery"
  "${SCRIPT_DIR}/check-feed-freshness.sh" --feed-dir "${TMP_DIR}/out-recovered/staging" >/dev/null

  cp -R "${TMP_DIR}/out-recovered/staging" "${TMP_DIR}/long-expiry"
  "$CLI_BIN" sign timestamp \
    --repo "${TMP_DIR}/long-expiry" \
    --key "file:${KEYS_DIR}/online.pem" \
    --expires-days 7 >/dev/null
  if LONG_ERR="$("${SCRIPT_DIR}/check-feed-freshness.sh" --feed-dir "${TMP_DIR}/long-expiry" 2>&1 >/dev/null)"; then
    echo "ERROR: 7-day timestamp was accepted; the freshness check must refuse a timestamp expiry above 48h" >&2
    exit 1
  fi
  if [[ "$LONG_ERR" != *"maximum timestamp expiry"* ]]; then
    echo "ERROR: 7-day timestamp refused for the wrong reason: ${LONG_ERR}" >&2
    exit 1
  fi

  cp -R "${TMP_DIR}/out-recovered/staging" "${TMP_DIR}/edge-expiry"
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" set-timestamp-expiry \
      "${TMP_DIR}/edge-expiry/metadata/timestamp.json" "${KEYS_DIR}/online.pem" 48h10m
  )
  if "${SCRIPT_DIR}/check-feed-freshness.sh" --feed-dir "${TMP_DIR}/edge-expiry" >/dev/null 2>&1; then
    echo "ERROR: timestamp expiring in 48h10m was accepted; the freshness check must refuse it" >&2
    exit 1
  fi
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" set-timestamp-expiry \
      "${TMP_DIR}/edge-expiry/metadata/timestamp.json" "${KEYS_DIR}/online.pem" 47h55m
  )
  "${SCRIPT_DIR}/check-feed-freshness.sh" --feed-dir "${TMP_DIR}/edge-expiry" >/dev/null

  NOW_PLUS_25H="$(python3 -c 'import datetime as dt; print((dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=25)).strftime("%Y-%m-%dT%H:%M:%SZ"))')"
  NOW_PLUS_37H="$(python3 -c 'import datetime as dt; print((dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=37)).strftime("%Y-%m-%dT%H:%M:%SZ"))')"
  if ! "${SCRIPT_DIR}/check-feed-freshness.sh" --feed-dir "${TMP_DIR}/out-recovered/staging" --now "$NOW_PLUS_25H" >/dev/null 2>&1; then
    echo "ERROR: 2-day timestamp 25h after signing (one missed twice-daily re-sign) tripped the 12h freshness alarm" >&2
    exit 1
  fi
  if "${SCRIPT_DIR}/check-feed-freshness.sh" --feed-dir "${TMP_DIR}/out-recovered/staging" --now "$NOW_PLUS_37H" >/dev/null 2>&1; then
    echo "ERROR: 2-day timestamp 37h after signing (two missed twice-daily re-signs) failed to trip the 12h freshness alarm" >&2
    exit 1
  fi
  echo "OK: timestamp expiry above 48h refused (7d and 48h10m), 47h55m accepted; 12h alarm passes at +25h and trips at +37h"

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
  HELD_FILE_SHA="sha256:$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "${TMP_DIR}/out-held/staging/holds/${LATEST_HEX}.json")"
  if [[ "$(jq -r --arg d "$LATEST_DIGEST" '.holds[$d] // empty' "${TMP_DIR}/out-held/staging/metadata/3.holds-index.json")" != "$HELD_FILE_SHA" ]]; then
    echo "ERROR: expected 3.holds-index.json to map ${LATEST_DIGEST} -> ${HELD_FILE_SHA}" >&2
    exit 1
  fi
  if [[ ! -f "${TMP_DIR}/out-held/staging/metadata/1.holds-index.json" || ! -f "${TMP_DIR}/out-held/staging/metadata/2.holds-index.json" || ! -f "${TMP_DIR}/out-held/staging/metadata/3.holds-index.json" ]]; then
    echo "ERROR: expected holds-index files for N, N-1, N-2 (3, 2, 1) to be retained" >&2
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

  # 7. Subsequent re-sign (e.g. scheduled cron) preserves the active hold and increments version.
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
  if [[ ! -f "${TMP_DIR}/out-held-resigned/staging/metadata/4.holds-index.json" || ! -f "${TMP_DIR}/out-held-resigned/staging/metadata/3.holds-index.json" || ! -f "${TMP_DIR}/out-held-resigned/staging/metadata/2.holds-index.json" || -e "${TMP_DIR}/out-held-resigned/staging/metadata/1.holds-index.json" ]]; then
    echo "ERROR: expected holds-index retention window N, N-1, N-2 (4, 3, 2) and pruning of N-3 (1)" >&2
    exit 1
  fi
  if [[ "$(jq -r --arg d "$LATEST_DIGEST" '.holds[$d] // empty' "${TMP_DIR}/out-held-resigned/staging/metadata/4.holds-index.json")" != "$HELD_FILE_SHA" ]]; then
    echo "ERROR: expected 4.holds-index.json to preserve ${LATEST_DIGEST} -> ${HELD_FILE_SHA}" >&2
    exit 1
  fi
  assert_timestamp_window "${TMP_DIR}/out-held-resigned/staging/metadata/timestamp.json" "scheduled re-sign with active hold"
  echo "OK: subsequent re-sign preserved active hold, bumped version to v4, retained N/N-1/N-2 holds-index files, and signed a 2-day timestamp"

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

  # 13. Expired holds MUST never block publishing, whatever their signature,
  #     and MUST not be copied into active staging holds.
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
  EXP_UNK_OUT="${TMP_DIR}/expired-unknown-out"
  "${SCRIPT_DIR}/verify-holds.sh" \
    --holds-dir "$EPH_HOLDS_EXP_UNKNOWN" \
    --main-dir "$REPO_ROOT" \
    --staging-dir "$EPH_REPO" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --out-active-staging-holds "$EXP_UNK_OUT"
  if find "$EXP_UNK_OUT" -maxdepth 1 -type f -name '*.json' | grep -q .; then
    echo "ERROR: expired unknown-key hold must not be copied into active staging holds" >&2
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

  EPH_HOLDS_EXP_LONG="${TMP_DIR}/holds-expired-too-long"
  mkdir -p "${EPH_HOLDS_EXP_LONG}/.github/workflows" "${EPH_HOLDS_EXP_LONG}/staging/holds"
  cp "${REPO_ROOT}/.github/workflows/holds-publish.yml" "${EPH_HOLDS_EXP_LONG}/.github/workflows/holds-publish.yml"
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" \
      sign-custom-hold \
      "${EPH_HOLDS_EXP_LONG}/staging/holds/${LATEST_HEX}.json" \
      "$LATEST_DIGEST" \
      "expired hold over 7 days" \
      "${KEYS_DIR}/t1.pem" \
      -777600 \
      691200
  )
  EXP_LONG_OUT="${TMP_DIR}/expired-long-out"
  "${SCRIPT_DIR}/verify-holds.sh" \
    --holds-dir "$EPH_HOLDS_EXP_LONG" \
    --main-dir "$REPO_ROOT" \
    --staging-dir "$EPH_REPO" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --out-active-staging-holds "$EXP_LONG_OUT"
  if find "$EXP_LONG_OUT" -maxdepth 1 -type f -name '*.json' | grep -q .; then
    echo "ERROR: expired hold over 7 days must not be copied into active staging holds" >&2
    exit 1
  fi
  echo "OK: expired holds (valid or unknown signature, or over 7 days) skipped without blocking publishing"

  # 14. --skip-invalid mode (cron/push/manual) skips invalid entries with ::error::
  #     while still publishing valid holds; strict mode (workflow_run) fails hard.
  EPH_HOLDS_MIXED="${TMP_DIR}/holds-mixed"
  cp -R "$EPH_HOLDS" "$EPH_HOLDS_MIXED"
  mkdir -p "${EPH_HOLDS_MIXED}/staging/metadata"
  cp "${EPH_REPO}/metadata/3.targets.json" "${EPH_HOLDS_MIXED}/staging/metadata/3.targets.json"
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" \
      sign-raw-hold \
      "${EPH_HOLDS_MIXED}/staging/holds/1111111111111111111111111111111111111111111111111111111111111111.json" \
      "sha256:1111111111111111111111111111111111111111111111111111111111111111" \
      "bad unknown hold alongside valid hold" \
      "${KEYS_DIR}/unknown.pem"
  )
  if "${SCRIPT_DIR}/verify-holds.sh" \
    --holds-dir "$EPH_HOLDS_MIXED" \
    --main-dir "$REPO_ROOT" \
    --staging-dir "$EPH_REPO" \
    --dataplane-dir "$DATAPLANE_DIR" >/dev/null 2>&1; then
    echo "ERROR: strict verify-holds.sh must fail on mixed valid+invalid holds branch" >&2
    exit 1
  fi
  MIXED_OUT="${TMP_DIR}/mixed-active-out"
  MIXED_LOG="$("${SCRIPT_DIR}/verify-holds.sh" \
    --holds-dir "$EPH_HOLDS_MIXED" \
    --main-dir "$REPO_ROOT" \
    --staging-dir "$EPH_REPO" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --out-active-staging-holds "$MIXED_OUT" \
    --skip-invalid)"
  if [[ "$MIXED_LOG" != *"::error::"* ]] || [[ ! -f "${MIXED_OUT}/${LATEST_HEX}.json" ]] || [[ -f "${MIXED_OUT}/1111111111111111111111111111111111111111111111111111111111111111.json" ]]; then
    echo "ERROR: --skip-invalid must annotate ::error:: and publish only the valid hold" >&2
    exit 1
  fi
  echo "OK: --skip-invalid skipped bad entries with ::error:: and preserved valid hold"

  # 15. Hold duration > 7 days and future issued_at (> 5m skew) MUST be refused.
  EPH_HOLDS_TOOLONG="${TMP_DIR}/holds-too-long"
  mkdir -p "${EPH_HOLDS_TOOLONG}/.github/workflows" "${EPH_HOLDS_TOOLONG}/staging/holds"
  cp "${REPO_ROOT}/.github/workflows/holds-publish.yml" "${EPH_HOLDS_TOOLONG}/.github/workflows/holds-publish.yml"
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" \
      sign-custom-hold \
      "${EPH_HOLDS_TOOLONG}/staging/holds/${LATEST_HEX}.json" \
      "$LATEST_DIGEST" \
      "hold over 7 days" \
      "${KEYS_DIR}/t1.pem" \
      0 \
      604801
  )
  if "${SCRIPT_DIR}/verify-holds.sh" \
    --holds-dir "$EPH_HOLDS_TOOLONG" \
    --main-dir "$REPO_ROOT" \
    --staging-dir "$EPH_REPO" \
    --dataplane-dir "$DATAPLANE_DIR" >/dev/null 2>&1; then
    echo "ERROR: hold over 7 days must be refused" >&2
    exit 1
  fi

  EPH_HOLDS_FUTURE="${TMP_DIR}/holds-future-issued"
  mkdir -p "${EPH_HOLDS_FUTURE}/.github/workflows" "${EPH_HOLDS_FUTURE}/staging/holds"
  cp "${REPO_ROOT}/.github/workflows/holds-publish.yml" "${EPH_HOLDS_FUTURE}/.github/workflows/holds-publish.yml"
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" \
      sign-custom-hold \
      "${EPH_HOLDS_FUTURE}/staging/holds/${LATEST_HEX}.json" \
      "$LATEST_DIGEST" \
      "future issued_at hold" \
      "${KEYS_DIR}/t1.pem" \
      600 \
      86400
  )
  if "${SCRIPT_DIR}/verify-holds.sh" \
    --holds-dir "$EPH_HOLDS_FUTURE" \
    --main-dir "$REPO_ROOT" \
    --staging-dir "$EPH_REPO" \
    --dataplane-dir "$DATAPLANE_DIR" >/dev/null 2>&1; then
    echo "ERROR: hold with issued_at > now + 5m skew must be refused" >&2
    exit 1
  fi
  echo "OK: hold > 7 days and future issued_at (> 5m skew) refused"

  # 16. Deleting a live hold on the holds branch MUST NOT remove it from the published feed.
  EPH_HOLDS_EMPTY="${TMP_DIR}/holds-empty"
  mkdir -p "${EPH_HOLDS_EMPTY}/.github/workflows"
  cp "${REPO_ROOT}/.github/workflows/holds-publish.yml" "${EPH_HOLDS_EMPTY}/.github/workflows/holds-publish.yml"

  PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "${TMP_DIR}/out-held-resigned" >/dev/null 2>&1 &
  HTTP_PID=$!
  sleep 1

  "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO" \
    --main-dir "$REPO_ROOT" \
    --holds-dir "$EPH_HOLDS_EMPTY" \
    --out-dir "${TMP_DIR}/out-carried-forward" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online.pem" \
    --live-feed-url "http://127.0.0.1:${PORT}/staging" \
    --require-existing-live

  kill "$HTTP_PID" 2>/dev/null || true
  wait "$HTTP_PID" 2>/dev/null || true
  HTTP_PID=""

  if [[ ! -f "${TMP_DIR}/out-carried-forward/staging/holds/${LATEST_HEX}.json" ]]; then
    echo "ERROR: deleting a live hold from holds branch must not remove it from published feed" >&2
    exit 1
  fi
  if [[ "$(jq -r --arg d "$LATEST_DIGEST" '.holds[$d] // empty' "${TMP_DIR}/out-carried-forward/staging/metadata/5.holds-index.json")" != "$HELD_FILE_SHA" ]]; then
    echo "ERROR: carried-forward hold missing from 5.holds-index.json" >&2
    exit 1
  fi
  echo "OK: deleting a live hold on holds branch carried it forward in published feed and holds-index"

  # 16b. Live holds index discovers and carries forward holds even for digests
  #      not present in targets/, holds/, or hold-lifts/.
  EXTRA_HEX="2222222222222222222222222222222222222222222222222222222222222222"
  EXTRA_DIGEST="sha256:${EXTRA_HEX}"
  EPH_HOLDS_EXTRA="${TMP_DIR}/holds-extra-digest"
  mkdir -p "${EPH_HOLDS_EXTRA}/.github/workflows" "${EPH_HOLDS_EXTRA}/staging/holds"
  cp "${REPO_ROOT}/.github/workflows/holds-publish.yml" "${EPH_HOLDS_EXTRA}/.github/workflows/holds-publish.yml"
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" \
      sign-raw-hold \
      "${EPH_HOLDS_EXTRA}/staging/holds/${EXTRA_HEX}.json" \
      "$EXTRA_DIGEST" \
      "hold on non-target digest" \
      "${KEYS_DIR}/t1.pem"
  )
  EXTRA_HOLD_SHA="sha256:$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "${EPH_HOLDS_EXTRA}/staging/holds/${EXTRA_HEX}.json")"

  "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO" \
    --main-dir "$REPO_ROOT" \
    --holds-dir "$EPH_HOLDS_EXTRA" \
    --out-dir "${TMP_DIR}/out-extra-published" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online.pem" \
    --live-feed-url ""

  PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "${TMP_DIR}/out-extra-published" >/dev/null 2>&1 &
  HTTP_PID=$!
  sleep 1

  "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO" \
    --main-dir "$REPO_ROOT" \
    --holds-dir "$EPH_HOLDS_EMPTY" \
    --out-dir "${TMP_DIR}/out-extra-carried" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online.pem" \
    --live-feed-url "http://127.0.0.1:${PORT}/staging" \
    --require-existing-live

  kill "$HTTP_PID" 2>/dev/null || true
  wait "$HTTP_PID" 2>/dev/null || true
  HTTP_PID=""

  if [[ ! -f "${TMP_DIR}/out-extra-carried/staging/holds/${EXTRA_HEX}.json" ]] || [[ "$(jq -r --arg d "$EXTRA_DIGEST" '.holds[$d] // empty' "${TMP_DIR}/out-extra-carried/staging/metadata/2.holds-index.json")" != "$EXTRA_HOLD_SHA" ]]; then
    echo "ERROR: live holds-index failed to carry forward non-target digest hold" >&2
    exit 1
  fi
  echo "OK: live holds-index carried forward non-target digest hold after deletion from holds branch"

  # 17. Two holds for one digest: later expires wins (can extend, cannot shorten).
  EPH_HOLDS_SHORT="${TMP_DIR}/holds-short-3d"
  mkdir -p "${EPH_HOLDS_SHORT}/.github/workflows" "${EPH_HOLDS_SHORT}/staging/holds"
  cp "${REPO_ROOT}/.github/workflows/holds-publish.yml" "${EPH_HOLDS_SHORT}/.github/workflows/holds-publish.yml"
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" \
      sign-custom-hold \
      "${EPH_HOLDS_SHORT}/staging/holds/${LATEST_HEX}.json" \
      "$LATEST_DIGEST" \
      "shorter 3-day hold" \
      "${KEYS_DIR}/t1.pem" \
      0 \
      259200
  )
  EPH_HOLDS_LONG="${TMP_DIR}/holds-long-6d"
  mkdir -p "${EPH_HOLDS_LONG}/.github/workflows" "${EPH_HOLDS_LONG}/staging/holds"
  cp "${REPO_ROOT}/.github/workflows/holds-publish.yml" "${EPH_HOLDS_LONG}/.github/workflows/holds-publish.yml"
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" \
      sign-custom-hold \
      "${EPH_HOLDS_LONG}/staging/holds/${LATEST_HEX}.json" \
      "$LATEST_DIGEST" \
      "longer 6-day hold" \
      "${KEYS_DIR}/t2.pem" \
      0 \
      518400
  )
  LIVE_SHORT_DIR="${TMP_DIR}/live-holds-short"
  LIVE_LONG_DIR="${TMP_DIR}/live-holds-long"
  mkdir -p "$LIVE_SHORT_DIR" "$LIVE_LONG_DIR"
  cp "${EPH_HOLDS_SHORT}/staging/holds/${LATEST_HEX}.json" "${LIVE_SHORT_DIR}/${LATEST_HEX}.json"
  cp "${EPH_HOLDS_LONG}/staging/holds/${LATEST_HEX}.json" "${LIVE_LONG_DIR}/${LATEST_HEX}.json"

  # Live=6d, branch=3d -> 6d wins (cannot shorten).
  WIN_NO_SHORTEN="${TMP_DIR}/win-no-shorten"
  "${SCRIPT_DIR}/verify-holds.sh" \
    --holds-dir "$EPH_HOLDS_SHORT" \
    --live-holds-dir "$LIVE_LONG_DIR" \
    --main-dir "$REPO_ROOT" \
    --staging-dir "$EPH_REPO" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --out-active-staging-holds "$WIN_NO_SHORTEN"
  if [[ "$(jq -r '.signed.reason' "${WIN_NO_SHORTEN}/${LATEST_HEX}.json")" != "longer 6-day hold" ]]; then
    echo "ERROR: shorter hold on branch must not shorten longer live hold" >&2
    exit 1
  fi

  # Live=3d, branch=6d -> 6d wins (extension works).
  WIN_EXTEND="${TMP_DIR}/win-extend"
  "${SCRIPT_DIR}/verify-holds.sh" \
    --holds-dir "$EPH_HOLDS_LONG" \
    --live-holds-dir "$LIVE_SHORT_DIR" \
    --main-dir "$REPO_ROOT" \
    --staging-dir "$EPH_REPO" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --out-active-staging-holds "$WIN_EXTEND"
  if [[ "$(jq -r '.signed.reason' "${WIN_EXTEND}/${LATEST_HEX}.json")" != "longer 6-day hold" ]]; then
    echo "ERROR: longer hold on branch must extend shorter live hold" >&2
    exit 1
  fi
  echo "OK: two holds for one digest keep the later expiry (extend allowed, shorten refused)"

  # 18. Lift file on main removes exact matching hold_sha256 from both holds/ and holds-index;
  #     lift for different hold_sha256 does NOT remove the hold.
  LIVE_HOLD_SHA="sha256:$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "${TMP_DIR}/out-carried-forward/staging/holds/${LATEST_HEX}.json")"

  EPH_REPO_WRONG_LIFT="${TMP_DIR}/repo-wrong-lift"
  cp -R "$EPH_REPO" "$EPH_REPO_WRONG_LIFT"
  mkdir -p "${EPH_REPO_WRONG_LIFT}/hold-lifts"
  cat > "${EPH_REPO_WRONG_LIFT}/hold-lifts/${LATEST_HEX}.json" <<EOF
{
  "schema": 1,
  "digest": "${LATEST_DIGEST}",
  "hold_sha256": [
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  ],
  "reason": "lift for an older hold file"
}
EOF

  PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "${TMP_DIR}/out-carried-forward" >/dev/null 2>&1 &
  HTTP_PID=$!
  sleep 1

  "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO_WRONG_LIFT" \
    --main-dir "$REPO_ROOT" \
    --holds-dir "$EPH_HOLDS" \
    --out-dir "${TMP_DIR}/out-wrong-lift" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online.pem" \
    --live-feed-url "http://127.0.0.1:${PORT}/staging" \
    --require-existing-live

  if [[ ! -f "${TMP_DIR}/out-wrong-lift/staging/holds/${LATEST_HEX}.json" ]]; then
    echo "ERROR: lift for a different hold_sha256 must not remove the hold" >&2
    exit 1
  fi
  if [[ "$(jq -r --arg d "$LATEST_DIGEST" '.holds[$d] // empty' "${TMP_DIR}/out-wrong-lift/staging/metadata/6.holds-index.json")" != "$LIVE_HOLD_SHA" ]]; then
    echo "ERROR: lift for a different hold_sha256 must not remove the hold from holds-index" >&2
    exit 1
  fi

  EPH_REPO_MATCH_LIFT="${TMP_DIR}/repo-match-lift"
  cp -R "$EPH_REPO" "$EPH_REPO_MATCH_LIFT"
  mkdir -p "${EPH_REPO_MATCH_LIFT}/hold-lifts"
  cat > "${EPH_REPO_MATCH_LIFT}/hold-lifts/${LATEST_HEX}.json" <<EOF
{
  "schema": 1,
  "digest": "${LATEST_DIGEST}",
  "hold_sha256": [
    "${LIVE_HOLD_SHA}"
  ],
  "reason": "lift after investigation"
}
EOF

  "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO_MATCH_LIFT" \
    --main-dir "$REPO_ROOT" \
    --holds-dir "$EPH_HOLDS" \
    --out-dir "${TMP_DIR}/out-lifted" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online.pem" \
    --live-feed-url "http://127.0.0.1:${PORT}/staging" \
    --require-existing-live

  kill "$HTTP_PID" 2>/dev/null || true
  wait "$HTTP_PID" 2>/dev/null || true
  HTTP_PID=""

  if [[ -e "${TMP_DIR}/out-lifted/staging/holds/${LATEST_HEX}.json" ]]; then
    echo "ERROR: matching lift on main must remove the hold from published feed" >&2
    exit 1
  fi
  if [[ "$(cat "${TMP_DIR}/out-lifted/staging/metadata/6.holds-index.json")" != '{"schema":1,"holds":{}}' ]]; then
    echo "ERROR: matching lift on main must remove the hold from 6.holds-index.json, got: $(cat "${TMP_DIR}/out-lifted/staging/metadata/6.holds-index.json")" >&2
    exit 1
  fi
  if [[ -e "${TMP_DIR}/out-lifted/staging/hold-lifts" ]]; then
    echo "ERROR: hold-lifts/ control directory must not be copied into published feed" >&2
    exit 1
  fi

  # Two distinct holds on one digest (live=3d, branch=6d) can BOTH be lifted in one hold_sha256 list,
  # while a third unlisted hold on the same digest is not pre-lifted.
  SHORT_HOLD_SHA="sha256:$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "${EPH_HOLDS_SHORT}/staging/holds/${LATEST_HEX}.json")"
  LONG_HOLD_SHA="sha256:$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "${EPH_HOLDS_LONG}/staging/holds/${LATEST_HEX}.json")"

  EPH_REPO_MULTI_LIFT="${TMP_DIR}/repo-multi-lift"
  cp -R "$EPH_REPO" "$EPH_REPO_MULTI_LIFT"
  mkdir -p "${EPH_REPO_MULTI_LIFT}/hold-lifts"
  cat > "${EPH_REPO_MULTI_LIFT}/hold-lifts/${LATEST_HEX}.json" <<EOF
{
  "schema": 1,
  "digest": "${LATEST_DIGEST}",
  "hold_sha256": [
    "${SHORT_HOLD_SHA}",
    "${LONG_HOLD_SHA}"
  ],
  "reason": "lift both holds on this digest"
}
EOF
  MULTI_LIFT_OUT="${TMP_DIR}/multi-lift-out"
  "${SCRIPT_DIR}/verify-holds.sh" \
    --holds-dir "$EPH_HOLDS_LONG" \
    --live-holds-dir "$LIVE_SHORT_DIR" \
    --main-dir "$REPO_ROOT" \
    --staging-dir "$EPH_REPO_MULTI_LIFT" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --out-active-staging-holds "$MULTI_LIFT_OUT"
  if find "$MULTI_LIFT_OUT" -maxdepth 1 -type f -name '*.json' | grep -q .; then
    echo "ERROR: hold_sha256 list containing both holds must lift both" >&2
    exit 1
  fi

  # A third hold (from EPH_HOLDS, different sha256) is NOT pre-lifted by the two-entry lift.
  MULTI_LIFT_NEW_OUT="${TMP_DIR}/multi-lift-new-out"
  "${SCRIPT_DIR}/verify-holds.sh" \
    --holds-dir "$EPH_HOLDS" \
    --live-holds-dir "$LIVE_SHORT_DIR" \
    --main-dir "$REPO_ROOT" \
    --staging-dir "$EPH_REPO_MULTI_LIFT" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --out-active-staging-holds "$MULTI_LIFT_NEW_OUT"
  if [[ ! -f "${MULTI_LIFT_NEW_OUT}/${LATEST_HEX}.json" ]]; then
    echo "ERROR: a new hold not in hold_sha256 list must not be pre-lifted" >&2
    exit 1
  fi
  echo "OK: matching lift on main removed hold(s) (single and multi-entry list); unlisted hold_sha256 not lifted"

  # 19. An expired live hold (including one signed by a rotated-out key) whose
  #     bytes match the live holds index is dropped before sign snapshot and
  #     removed from both holds/ and holds-index on re-sign.
  cp -R "${TMP_DIR}/out-carried-forward" "${TMP_DIR}/out-expired-live-hold"
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" \
      sign-expired-hold \
      "${TMP_DIR}/out-expired-live-hold/staging/holds/${LATEST_HEX}.json" \
      "$LATEST_DIGEST" \
      "expired live hold from rotated key" \
      "${KEYS_DIR}/unknown.pem"
    go run "${TMP_DIR}/sign_targets.go" \
      reindex-snapshot \
      "${TMP_DIR}/out-expired-live-hold/staging" \
      5 \
      "${KEYS_DIR}/online.pem" \
      "$LATEST_DIGEST" \
      "${TMP_DIR}/out-expired-live-hold/staging/holds/${LATEST_HEX}.json"
  )
  PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "${TMP_DIR}/out-expired-live-hold" >/dev/null 2>&1 &
  HTTP_PID=$!
  sleep 1

  "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO" \
    --main-dir "$REPO_ROOT" \
    --holds-dir "$EPH_HOLDS_EXP_UNKNOWN" \
    --out-dir "${TMP_DIR}/out-expired-dropped" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online.pem" \
    --live-feed-url "http://127.0.0.1:${PORT}/staging" \
    --require-existing-live

  kill "$HTTP_PID" 2>/dev/null || true
  wait "$HTTP_PID" 2>/dev/null || true
  HTTP_PID=""

  if [[ -e "${TMP_DIR}/out-expired-dropped/staging/holds/${LATEST_HEX}.json" ]]; then
    echo "ERROR: expired live hold must drop off on re-sign" >&2
    exit 1
  fi
  if [[ "$(cat "${TMP_DIR}/out-expired-dropped/staging/metadata/6.holds-index.json")" != '{"schema":1,"holds":{}}' ]]; then
    echo "ERROR: expired live hold must be removed from 6.holds-index.json, got: $(cat "${TMP_DIR}/out-expired-dropped/staging/metadata/6.holds-index.json")" >&2
    exit 1
  fi
  echo "OK: expired live/branch hold (even from rotated-out key) dropped before signing and cleared from holds-index"

  # 20. verify_committed.go rejects staging/holds/ and online metadata on main and validates staging/hold-lifts/ shape.
  VERIFY_TMP="$(mktemp -d "${DATAPLANE_DIR}/.verify_main_rules.XXXXXX")"
  cp "${SCRIPT_DIR}/verify_committed.go" "${VERIFY_TMP}/main.go"

  EPH_REPO_WITH_HOLDS="${TMP_DIR}/repo-committed-holds"
  cp -R "$EPH_REPO" "$EPH_REPO_WITH_HOLDS"
  mkdir -p "${EPH_REPO_WITH_HOLDS}/holds"
  cp "${HOLD_SIGN_REPO}/holds/${LATEST_HEX}.json" "${EPH_REPO_WITH_HOLDS}/holds/${LATEST_HEX}.json"
  if (cd "$DATAPLANE_DIR" && CGO_ENABLED=0 go run "./$(basename "$VERIFY_TMP")" -repo "$EPH_REPO_WITH_HOLDS" -channel stable -min-sequence 1 >/dev/null 2>&1); then
    echo "ERROR: verify_committed.go must reject committed holds/ on main" >&2
    exit 1
  fi

  EPH_REPO_WITH_INDEX="${TMP_DIR}/repo-committed-holds-index"
  cp -R "$EPH_REPO" "$EPH_REPO_WITH_INDEX"
  printf '{"schema":1,"holds":{}}' > "${EPH_REPO_WITH_INDEX}/metadata/1.holds-index.json"
  if (cd "$DATAPLANE_DIR" && CGO_ENABLED=0 go run "./$(basename "$VERIFY_TMP")" -repo "$EPH_REPO_WITH_INDEX" -channel stable -min-sequence 1 >/dev/null 2>&1); then
    echo "ERROR: verify_committed.go must reject committed <N>.holds-index.json on main" >&2
    exit 1
  fi
  rm -f "${EPH_REPO_WITH_INDEX}/metadata/1.holds-index.json"
  printf '{"schema":1,"holds":{}}' > "${EPH_REPO_WITH_INDEX}/metadata/holds-index.json"
  if (cd "$DATAPLANE_DIR" && CGO_ENABLED=0 go run "./$(basename "$VERIFY_TMP")" -repo "$EPH_REPO_WITH_INDEX" -channel stable -min-sequence 1 >/dev/null 2>&1); then
    echo "ERROR: verify_committed.go must reject committed holds-index.json on main" >&2
    exit 1
  fi

  EPH_REPO_WITH_REV_COPY="${TMP_DIR}/repo-committed-revocations-copy"
  cp -R "$EPH_REPO" "$EPH_REPO_WITH_REV_COPY"
  cp "${EPH_REPO_WITH_REV_COPY}/revocations.json" "${EPH_REPO_WITH_REV_COPY}/metadata/1.revocations.json"
  if (cd "$DATAPLANE_DIR" && CGO_ENABLED=0 go run "./$(basename "$VERIFY_TMP")" -repo "$EPH_REPO_WITH_REV_COPY" -channel stable -min-sequence 1 >/dev/null 2>&1); then
    echo "ERROR: verify_committed.go must reject committed metadata/<N>.revocations.json on main" >&2
    exit 1
  fi

  # Valid lift on main passes verify_committed.go.
  (cd "$DATAPLANE_DIR" && CGO_ENABLED=0 go run "./$(basename "$VERIFY_TMP")" -repo "$EPH_REPO_MATCH_LIFT" -channel stable -min-sequence 1 >/dev/null)

  # Malformed lifts (unknown field, empty hold_sha256, duplicate hold_sha256) on main are rejected.
  EPH_REPO_BAD_LIFT="${TMP_DIR}/repo-bad-lift"
  cp -R "$EPH_REPO_MATCH_LIFT" "$EPH_REPO_BAD_LIFT"
  cat > "${EPH_REPO_BAD_LIFT}/hold-lifts/${LATEST_HEX}.json" <<EOF
{
  "schema": 1,
  "digest": "${LATEST_DIGEST}",
  "hold_sha256": ["${LIVE_HOLD_SHA}"],
  "reason": "bad lift",
  "extra": true
}
EOF
  if (cd "$DATAPLANE_DIR" && CGO_ENABLED=0 go run "./$(basename "$VERIFY_TMP")" -repo "$EPH_REPO_BAD_LIFT" -channel stable -min-sequence 1 >/dev/null 2>&1); then
    echo "ERROR: verify_committed.go must reject malformed hold-lifts/ (unknown field) on main" >&2
    exit 1
  fi

  cat > "${EPH_REPO_BAD_LIFT}/hold-lifts/${LATEST_HEX}.json" <<EOF
{
  "schema": 1,
  "digest": "${LATEST_DIGEST}",
  "hold_sha256": [],
  "reason": "empty list lift"
}
EOF
  if (cd "$DATAPLANE_DIR" && CGO_ENABLED=0 go run "./$(basename "$VERIFY_TMP")" -repo "$EPH_REPO_BAD_LIFT" -channel stable -min-sequence 1 >/dev/null 2>&1); then
    echo "ERROR: verify_committed.go must reject empty hold_sha256 list in hold-lifts/ on main" >&2
    exit 1
  fi

  cat > "${EPH_REPO_BAD_LIFT}/hold-lifts/${LATEST_HEX}.json" <<EOF
{
  "schema": 1,
  "digest": "${LATEST_DIGEST}",
  "hold_sha256": ["${LIVE_HOLD_SHA}", "${LIVE_HOLD_SHA}"],
  "reason": "duplicate list lift"
}
EOF
  if (cd "$DATAPLANE_DIR" && CGO_ENABLED=0 go run "./$(basename "$VERIFY_TMP")" -repo "$EPH_REPO_BAD_LIFT" -channel stable -min-sequence 1 >/dev/null 2>&1); then
    echo "ERROR: verify_committed.go must reject duplicate hold_sha256 entries in hold-lifts/ on main" >&2
    exit 1
  fi
  echo "OK: main verification rejects committed holds/, online metadata, and malformed hold-lifts/"

  # 21. Published holds-index verification catches missing/extra holds, index tampering,
  #     missing retained N-1 index, bad retained snapshot signature, unexpected unversioned index,
  #     and missing/mismatched indexed live holds.
  for tamper_case in missing-hold extra-hold tampered-index missing-prev-index bad-prev-snap-sig unversioned-index missing-revocations-copy tampered-revocations-copy orphan-revocations-copy other-served-revocations; do
    BAD_FEED="${TMP_DIR}/feed-bad-${tamper_case}"
    cp -R "${TMP_DIR}/out-held/staging" "$BAD_FEED"
    case "$tamper_case" in
      missing-hold)
        rm -f "${BAD_FEED}/holds/${LATEST_HEX}.json"
        ;;
      extra-hold)
        cp "${EPH_HOLDS_EXTRA}/staging/holds/${EXTRA_HEX}.json" "${BAD_FEED}/holds/${EXTRA_HEX}.json"
        ;;
      tampered-index)
        printf '{"schema":1,"holds":{}}' > "${BAD_FEED}/metadata/3.holds-index.json"
        ;;
      missing-prev-index)
        rm -f "${BAD_FEED}/metadata/2.holds-index.json"
        ;;
      bad-prev-snap-sig)
        jq '.signatures[0].sig = "0000000000000000000000000000000000000000000000000000000000000000"' "${BAD_FEED}/metadata/2.snapshot.json" > "${BAD_FEED}/metadata/2.snapshot.json.tmp"
        mv "${BAD_FEED}/metadata/2.snapshot.json.tmp" "${BAD_FEED}/metadata/2.snapshot.json"
        ;;
      unversioned-index)
        cp "${BAD_FEED}/metadata/3.holds-index.json" "${BAD_FEED}/metadata/holds-index.json"
        ;;
      missing-revocations-copy)
        rm "${BAD_FEED}/metadata/1.revocations.json"
        ;;
      tampered-revocations-copy)
        printf '\n' >> "${BAD_FEED}/metadata/1.revocations.json"
        ;;
      orphan-revocations-copy)
        cp "${BAD_FEED}/metadata/1.revocations.json" "${BAD_FEED}/metadata/9.revocations.json"
        ;;
      other-served-revocations)
        printf '\n' >> "${BAD_FEED}/revocations.json"
        ;;
    esac
    if (cd "$DATAPLANE_DIR" && CGO_ENABLED=0 go run "./$(basename "$VERIFY_TMP")" -verify-holds-index "$BAD_FEED" -pinned-root "${BAD_FEED}/metadata/1.root.json" >/dev/null 2>&1); then
      echo "ERROR: verify_committed.go -verify-holds-index must fail on ${tamper_case}" >&2
      exit 1
    fi
  done

  # Live feed advertising a hold in its index whose hold file returns 404 MUST fail closed.
  MISSING_LIVE_HOLD_SITE="${TMP_DIR}/site-missing-indexed-hold"
  cp -R "${TMP_DIR}/out-held" "$MISSING_LIVE_HOLD_SITE"
  rm -f "${MISSING_LIVE_HOLD_SITE}/staging/holds/${LATEST_HEX}.json"
  PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$MISSING_LIVE_HOLD_SITE" >/dev/null 2>&1 &
  HTTP_PID=$!
  sleep 1

  if "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO" \
    --main-dir "$REPO_ROOT" \
    --holds-dir "$EPH_HOLDS_EMPTY" \
    --out-dir "${TMP_DIR}/out-should-fail-404-hold" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online.pem" \
    --live-feed-url "http://127.0.0.1:${PORT}/staging" \
    --require-existing-live >/dev/null 2>&1; then
    echo "ERROR: resign-staging.sh must fail closed when an indexed live hold returns HTTP 404" >&2
    exit 1
  fi

  kill "$HTTP_PID" 2>/dev/null || true
  wait "$HTTP_PID" 2>/dev/null || true
  HTTP_PID=""

  # Live feed serving an indexed hold with HTTP 200 whose bytes do NOT match the
  # live holds-index sha256 (e.g., stale shorter hold swapped by CDN) MUST fail closed.
  MISMATCH_LIVE_HOLD_SITE="${TMP_DIR}/site-mismatch-indexed-hold"
  cp -R "${TMP_DIR}/out-held" "$MISMATCH_LIVE_HOLD_SITE"
  cp "${EPH_HOLDS_SHORT}/staging/holds/${LATEST_HEX}.json" "${MISMATCH_LIVE_HOLD_SITE}/staging/holds/${LATEST_HEX}.json"
  PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$MISMATCH_LIVE_HOLD_SITE" >/dev/null 2>&1 &
  HTTP_PID=$!
  sleep 1

  if "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO" \
    --main-dir "$REPO_ROOT" \
    --holds-dir "$EPH_HOLDS_EMPTY" \
    --out-dir "${TMP_DIR}/out-should-fail-mismatch-hold" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online.pem" \
    --live-feed-url "http://127.0.0.1:${PORT}/staging" \
    --require-existing-live >/dev/null 2>&1; then
    echo "ERROR: resign-staging.sh must fail closed when an indexed live hold sha256 mismatches live holds-index" >&2
    exit 1
  fi

  kill "$HTTP_PID" 2>/dev/null || true
  wait "$HTTP_PID" 2>/dev/null || true
  HTTP_PID=""

  # Live feed returning HTTP 500 on N-2 holds-index.json MUST fail closed (not silently drop N-2).
  PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  python3 - "$PORT" "${TMP_DIR}/out-held" <<'PY' >/dev/null 2>&1 &
import functools, http.server, socketserver, sys
port, directory = int(sys.argv[1]), sys.argv[2]
class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path.split("?", 1)[0] == "/staging/metadata/2.holds-index.json":
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"simulated 500")
            return
        super().do_GET()
    def log_message(self, *args):
        pass
h = functools.partial(Handler, directory=directory)
with socketserver.TCPServer(("127.0.0.1", port), h) as httpd:
    httpd.serve_forever()
PY
  HTTP_PID=$!
  sleep 1

  if "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO" \
    --main-dir "$REPO_ROOT" \
    --holds-dir "$EPH_HOLDS_EMPTY" \
    --out-dir "${TMP_DIR}/out-should-fail-500-n2" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online.pem" \
    --live-feed-url "http://127.0.0.1:${PORT}/staging" \
    --require-existing-live >/dev/null 2>&1; then
    echo "ERROR: resign-staging.sh must fail closed on HTTP 500 for N-2 holds-index.json" >&2
    exit 1
  fi

  kill "$HTTP_PID" 2>/dev/null || true
  wait "$HTTP_PID" 2>/dev/null || true
  HTTP_PID=""

  rm -rf "$VERIFY_TMP"
  VERIFY_TMP=""
  echo "OK: holds-index verification caught all tamper/retention/mismatch/5xx failure modes"

  # 22. Online key rotation: kept live snapshots signed with key A, root v2
  #     rotates snapshot/timestamp to throwaway key B -> publish succeeds,
  #     verifies key B on newest snapshot, and retains key-A N-1/N-2 files.
  "$CLI_BIN" key generate-software --out "${KEYS_DIR}/online2.pem" --out-pub "${KEYS_DIR}/online2.pub.pem" >/dev/null
  EPH_REPO_ROTATED="${TMP_DIR}/repo-online-rotated"
  cp -R "$EPH_REPO" "$EPH_REPO_ROTATED"
  OLD_ONLINE_KEY_ID="$(jq -r '.signed.roles.snapshot.keyids[0]' "${EPH_REPO_ROTATED}/metadata/1.root.json")"
  "$CLI_BIN" root rotate \
    --repo "$EPH_REPO_ROTATED" \
    --remove-key "snapshot:${OLD_ONLINE_KEY_ID}" \
    --remove-key "timestamp:${OLD_ONLINE_KEY_ID}" \
    --add-key "snapshot:pub:${KEYS_DIR}/online2.pub.pem" \
    --add-key "timestamp:pub:${KEYS_DIR}/online2.pub.pem" \
    --sign-key "file:${KEYS_DIR}/r1.pem" \
    --sign-key "file:${KEYS_DIR}/r2.pem" >/dev/null

  PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "${TMP_DIR}/out-held-resigned" >/dev/null 2>&1 &
  HTTP_PID=$!
  sleep 1

  "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO_ROTATED" \
    --main-dir "$REPO_ROOT" \
    --holds-dir "$EPH_HOLDS" \
    --out-dir "${TMP_DIR}/out-rotated-online" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online2.pem" \
    --live-feed-url "http://127.0.0.1:${PORT}/staging" \
    --require-existing-live

  kill "$HTTP_PID" 2>/dev/null || true
  wait "$HTTP_PID" 2>/dev/null || true
  HTTP_PID=""

  if [[ ! -f "${TMP_DIR}/out-rotated-online/staging/metadata/5.snapshot.json" ]] || \
     [[ ! -f "${TMP_DIR}/out-rotated-online/staging/metadata/4.snapshot.json" ]] || \
     [[ ! -f "${TMP_DIR}/out-rotated-online/staging/metadata/3.snapshot.json" ]] || \
     [[ ! -f "${TMP_DIR}/out-rotated-online/staging/metadata/5.holds-index.json" ]] || \
     [[ ! -f "${TMP_DIR}/out-rotated-online/staging/metadata/4.holds-index.json" ]] || \
     [[ ! -f "${TMP_DIR}/out-rotated-online/staging/metadata/3.holds-index.json" ]]; then
    echo "ERROR: online key rotation publish did not produce v5 and retain N-1/N-2 snapshots and holds-index files" >&2
    exit 1
  fi
  echo "OK: online key rotation (root v2 key B with retained key-A snapshots/indexes) published and verified cleanly"

  # 23. Root rollback (live has 2.root.json, committed tree reverted to v1 only)
  #     and junk/mismatched live root (HTTP 200) MUST both fail closed.
  PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "${TMP_DIR}/out-rotated-online" >/dev/null 2>&1 &
  HTTP_PID=$!
  sleep 1

  if "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO" \
    --main-dir "$REPO_ROOT" \
    --holds-dir "$EPH_HOLDS" \
    --out-dir "${TMP_DIR}/out-should-fail-root-rollback" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online.pem" \
    --live-feed-url "http://127.0.0.1:${PORT}/staging" \
    --require-existing-live >/dev/null 2>&1; then
    echo "ERROR: resign-staging.sh must fail closed when live feed has a higher root version missing from committed tree" >&2
    exit 1
  fi

  kill "$HTTP_PID" 2>/dev/null || true
  wait "$HTTP_PID" 2>/dev/null || true
  HTTP_PID=""

  JUNK_ROOT_SITE="${TMP_DIR}/site-junk-live-root"
  cp -R "${TMP_DIR}/out-v1" "$JUNK_ROOT_SITE"
  printf '{"junk":true}\n' > "${JUNK_ROOT_SITE}/staging/metadata/1.root.json"
  PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$JUNK_ROOT_SITE" >/dev/null 2>&1 &
  HTTP_PID=$!
  sleep 1

  if "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO" \
    --main-dir "$REPO_ROOT" \
    --holds-dir "$EPH_HOLDS_EMPTY" \
    --out-dir "${TMP_DIR}/out-should-fail-junk-root" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online.pem" \
    --live-feed-url "http://127.0.0.1:${PORT}/staging" \
    --require-existing-live >/dev/null 2>&1; then
    echo "ERROR: resign-staging.sh must fail closed when live root bytes differ from committed root" >&2
    exit 1
  fi

  kill "$HTTP_PID" 2>/dev/null || true
  wait "$HTTP_PID" 2>/dev/null || true
  HTTP_PID=""
  echo "OK: root rollback and mismatched/junk live root both failed closed"

  # 24. Pre-sign prune: a hold accepted by verify-holds that expires before
  #     allodium-release sign snapshot is dropped before signing and publish succeeds.
  EPH_HOLDS_EXPIRING="${TMP_DIR}/holds-expiring-mid-run"
  mkdir -p "${EPH_HOLDS_EXPIRING}/.github/workflows" "${EPH_HOLDS_EXPIRING}/staging/holds"
  cp "${REPO_ROOT}/.github/workflows/holds-publish.yml" "${EPH_HOLDS_EXPIRING}/.github/workflows/holds-publish.yml"
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" \
      sign-custom-hold \
      "${EPH_HOLDS_EXPIRING}/staging/holds/${LATEST_HEX}.json" \
      "$LATEST_DIGEST" \
      "hold expiring between verify-holds and sign snapshot" \
      "${KEYS_DIR}/t1.pem" \
      0 \
      15
  )

  PRESIGN_LOG="$(RESIGN_PRE_SIGN_SLEEP_SEC=16 "${SCRIPT_DIR}/resign-staging.sh" \
    --staging-dir "$EPH_REPO" \
    --main-dir "$REPO_ROOT" \
    --holds-dir "$EPH_HOLDS_EXPIRING" \
    --out-dir "${TMP_DIR}/out-presign-expired" \
    --dataplane-dir "$DATAPLANE_DIR" \
    --online-key "${KEYS_DIR}/online.pem" \
    --live-feed-url "")"
  printf '%s\n' "$PRESIGN_LOG"

  if [[ "$PRESIGN_LOG" != *"published_staging=1"* ]]; then
    echo "ERROR: expected verify-holds to accept short-lived hold before mid-run expiry" >&2
    exit 1
  fi
  if [[ "$PRESIGN_LOG" != *"Dropped 1 expired hold(s) prior to snapshot signing"* ]]; then
    echo "ERROR: expected pre-sign prune to drop the mid-run expired hold" >&2
    exit 1
  fi
  if [[ -e "${TMP_DIR}/out-presign-expired/staging/holds" ]] || [[ "$(cat "${TMP_DIR}/out-presign-expired/staging/metadata/1.holds-index.json")" != '{"schema":1,"holds":{}}' ]]; then
    echo "ERROR: mid-run expired hold must be absent from holds/ and 1.holds-index.json" >&2
    exit 1
  fi
  echo "OK: hold expiring between verify-holds and sign snapshot was pruned cleanly and publish succeeded"

  # 25. The snapshot lists the revocation list, and a list copy stays published
  #     as long as a retained snapshot (N, N-1, N-2) lists it.
  assert_revocations_published() {
    # assert_revocations_published <out-dir> <snapshot-ver> <list-ver> <all published list versions>
    local feed="$1/staging" snap_ver="$2" list_ver="$3" want_copies="$4"
    local got_ver got_copies
    got_ver="$(jq -r '.signed.meta["revocations.json"].version // empty' "${feed}/metadata/${snap_ver}.snapshot.json")"
    if [[ "$got_ver" != "$list_ver" ]]; then
      echo "ERROR: snapshot v${snap_ver} lists revocations.json v'${got_ver}', want v${list_ver}" >&2
      exit 1
    fi
    if ! cmp -s "${feed}/revocations.json" "${feed}/metadata/${list_ver}.revocations.json"; then
      echo "ERROR: metadata/${list_ver}.revocations.json differs from revocations.json" >&2
      exit 1
    fi
    got_copies="$(find "${feed}/metadata" -maxdepth 1 -name '*.revocations.json' -exec basename {} .revocations.json \; | sort -n | tr '\n' ' ')"
    if [[ "$got_copies" != "${want_copies} " ]]; then
      echo "ERROR: snapshot v${snap_ver}: published revocation list copies '${got_copies}', want '${want_copies} '" >&2
      exit 1
    fi
  }
  # resign_on <live-site-dir> <repo> <out-dir> [args...]: re-sign on top of a
  # served feed, with ${RESIGN_SCRIPT} in place of resign-staging.sh when set.
  resign_on() {
    local rc=0
    PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
    python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$1" >/dev/null 2>&1 &
    HTTP_PID=$!
    sleep 1
    "${RESIGN_SCRIPT:-${SCRIPT_DIR}/resign-staging.sh}" \
      --staging-dir "$2" \
      --out-dir "$3" \
      --dataplane-dir "$DATAPLANE_DIR" \
      --online-key "${KEYS_DIR}/online.pem" \
      --live-feed-url "http://127.0.0.1:${PORT}/staging" \
      --require-existing-live \
      "${@:4}" || rc=$?
    kill "$HTTP_PID" 2>/dev/null || true
    wait "$HTTP_PID" 2>/dev/null || true
    HTTP_PID=""
    return "$rc"
  }

  assert_revocations_published "${TMP_DIR}/out-recovered" 2 1 "1"

  EPH_REPO_REVOKED="${TMP_DIR}/repo-newer-revocations"
  cp -R "$EPH_REPO" "$EPH_REPO_REVOKED"
  "$CLI_BIN" root revoke \
    --repo "$EPH_REPO_REVOKED" \
    --refresh \
    --sign-key "file:${KEYS_DIR}/r1.pem" \
    --sign-key "file:${KEYS_DIR}/r2.pem" >/dev/null

  resign_on "${TMP_DIR}/out-recovered" "$EPH_REPO_REVOKED" "${TMP_DIR}/out-revoked-3"
  assert_revocations_published "${TMP_DIR}/out-revoked-3" 3 2 "1 2"
  resign_on "${TMP_DIR}/out-revoked-3" "$EPH_REPO_REVOKED" "${TMP_DIR}/out-revoked-4"
  assert_revocations_published "${TMP_DIR}/out-revoked-4" 4 2 "1 2"
  resign_on "${TMP_DIR}/out-revoked-4" "$EPH_REPO_REVOKED" "${TMP_DIR}/out-revoked-5"
  assert_revocations_published "${TMP_DIR}/out-revoked-5" 5 2 "2"

  # An older list than the live one, and a live feed without the copy its
  # snapshot lists, are both refused.
  if resign_on "${TMP_DIR}/out-revoked-5" "$EPH_REPO" "${TMP_DIR}/out-should-fail-older-list" >/dev/null 2>&1; then
    echo "ERROR: resign-staging.sh must refuse a revocations.json older than the one the live snapshot lists" >&2
    exit 1
  fi
  cp -R "${TMP_DIR}/out-revoked-5" "${TMP_DIR}/site-missing-list-copy"
  rm "${TMP_DIR}/site-missing-list-copy/staging/metadata/2.revocations.json"
  if resign_on "${TMP_DIR}/site-missing-list-copy" "$EPH_REPO_REVOKED" "${TMP_DIR}/out-should-fail-missing-list" >/dev/null 2>&1; then
    echo "ERROR: resign-staging.sh must fail closed when the live feed lacks the revocation list copy its snapshot lists" >&2
    exit 1
  fi
  echo "OK: snapshot lists revocations.json, its versioned copies follow snapshot retention, and older or missing lists are refused"

  # 26. A list signed again under the same version still publishes, and so does
  #     a newer list right after it, while a retained snapshot lists the old bytes.
  EPH_REPO_LIST_RESIGNED="${TMP_DIR}/repo-list-signed-again"
  cp -R "$EPH_REPO" "$EPH_REPO_LIST_RESIGNED"
  "$CLI_BIN" sign revocations \
    --repo "$EPH_REPO_LIST_RESIGNED" \
    --key "file:${KEYS_DIR}/r3.pem" >/dev/null
  if cmp -s "${EPH_REPO}/revocations.json" "${EPH_REPO_LIST_RESIGNED}/revocations.json"; then
    echo "ERROR: expected the list signed again to have other bytes" >&2
    exit 1
  fi
  EPH_REPO_LIST_RESIGNED_NEWER="${TMP_DIR}/repo-list-signed-again-newer"
  cp -R "$EPH_REPO_LIST_RESIGNED" "$EPH_REPO_LIST_RESIGNED_NEWER"
  "$CLI_BIN" root revoke \
    --repo "$EPH_REPO_LIST_RESIGNED_NEWER" \
    --refresh \
    --sign-key "file:${KEYS_DIR}/r1.pem" \
    --sign-key "file:${KEYS_DIR}/r2.pem" >/dev/null

  for step in "out-recovered:${EPH_REPO_LIST_RESIGNED}:out-list-resigned-3:3:1:1" \
              "out-list-resigned-3:${EPH_REPO_LIST_RESIGNED_NEWER}:out-list-resigned-4:4:2:1 2"; do
    IFS=: read -r live_site list_repo out_name snap_ver list_ver copies <<<"$step"
    RESIGNED_LOG="$(resign_on "${TMP_DIR}/${live_site}" "$list_repo" "${TMP_DIR}/${out_name}" 2>&1)" || {
      printf '%s\n' "$RESIGNED_LOG" >&2
      echo "ERROR: ${out_name}: a list signed again under the same version must not stop publishing" >&2
      exit 1
    }
    if [[ "$RESIGNED_LOG" != *"::warning::metadata/1.revocations.json was signed again without a new version"* ]]; then
      echo "ERROR: ${out_name}: expected a warning about the list signed again without a new version" >&2
      exit 1
    fi
    assert_revocations_published "${TMP_DIR}/${out_name}" "$snap_ver" "$list_ver" "$copies"
  done
  echo "OK: a list signed again under the same version, and a newer list right after it, both published with a warning"

  # 27. Dropping the newest release while it is held is a sequence rollback for
  #     clients that saw it before the hold, so it is refused.
  EPH_REPO_FOUR="${TMP_DIR}/repo-four-releases"
  cp -R "$EPH_REPO" "$EPH_REPO_FOUR"
  jq '.version = "0.0.1-staging.4" | .sequence = 4' \
    "${REPO_ROOT}/staging/targets/releases/stable/0.0.1-staging.3.json" > "${TMP_DIR}/0.0.1-staging.4.json"
  "$CLI_BIN" add-release --repo "$EPH_REPO_FOUR" --manifest "${TMP_DIR}/0.0.1-staging.4.json" >/dev/null
  EPH_REPO_DROPPED="${TMP_DIR}/repo-dropped-newest"
  cp -R "$EPH_REPO_FOUR" "$EPH_REPO_DROPPED"
  jq '.signed.version = 5 | del(.signed.targets["releases/stable/0.0.1-staging.4.json"])' \
    "${EPH_REPO_FOUR}/metadata/4.targets.json" > "${EPH_REPO_DROPPED}/metadata/5.targets.json"
  FOUR_HEX="$(jq -r '.signed.targets["releases/stable/0.0.1-staging.4.json"].hashes.sha256' "${EPH_REPO_FOUR}/metadata/4.targets.json")"
  mkdir -p "${TMP_DIR}/holds-four/staging/holds"
  (
    cd "$DATAPLANE_DIR"
    for targets_file in "${EPH_REPO_FOUR}/metadata/4.targets.json" "${EPH_REPO_DROPPED}/metadata/5.targets.json"; do
      go run "${TMP_DIR}/sign_targets.go" targets "$targets_file" "${KEYS_DIR}/t1.pem" "${KEYS_DIR}/t2.pem"
    done
    go run "${TMP_DIR}/sign_targets.go" \
      sign-raw-hold \
      "${TMP_DIR}/holds-four/staging/holds/${FOUR_HEX}.json" \
      "sha256:${FOUR_HEX}" \
      "hold on the newest release" \
      "${KEYS_DIR}/t1.pem"
  )
  cp "${EPH_REPO_FOUR}/metadata/4.targets.json" "${EPH_REPO_FOUR}/metadata/targets.json"
  cp "${EPH_REPO_FOUR}/metadata/4.targets.json" "${EPH_REPO_DROPPED}/metadata/4.targets.json"
  cp "${EPH_REPO_DROPPED}/metadata/5.targets.json" "${EPH_REPO_DROPPED}/metadata/targets.json"
  resign_on "${TMP_DIR}/out-recovered" "$EPH_REPO_FOUR" "${TMP_DIR}/out-four"
  resign_on "${TMP_DIR}/out-four" "$EPH_REPO_FOUR" "${TMP_DIR}/out-four-held" --holds-dir "${TMP_DIR}/holds-four"
  if [[ ! -f "${TMP_DIR}/out-four-held/staging/holds/${FOUR_HEX}.json" ]]; then
    echo "ERROR: expected the hold on the newest release to be published" >&2
    exit 1
  fi
  for live_site in out-four out-four-held; do
    if DROPPED_LOG="$(resign_on "${TMP_DIR}/${live_site}" "$EPH_REPO_DROPPED" "${TMP_DIR}/out-should-fail-dropped" 2>&1)"; then
      echo "ERROR: resign-staging.sh must refuse to drop the newest release (live feed ${live_site})" >&2
      exit 1
    fi
    if [[ "$DROPPED_LOG" != *"channel max sequence 3 is below floor 4"* ]]; then
      printf '%s\n' "$DROPPED_LOG" >&2
      echo "ERROR: dropping the newest release was refused for the wrong reason (live feed ${live_site})" >&2
      exit 1
    fi
  done
  echo "OK: dropping the newest release is refused, held or not"

  # 28. A revocation is always published, whatever release is left. Revoking the
  #     newest release leaves 0.0.1-staging.2, which cannot render with the
  #     staging namespace map, and revoking every release leaves none. Both
  #     publish with an error annotation, the pull request check reports both,
  #     and a poll refuses an all-revoked feed with the reason revoked.
  release_hex() {
    jq -r --arg p "releases/stable/$2.json" '.signed.targets[$p].hashes.sha256' "$1/metadata/targets.json"
  }
  revoke_release() {
    # revoke_release <repo> <version> <sequence> <min-replacement-sequence>
    local out
    out="$("$CLI_BIN" root revoke \
      --repo "$1" \
      --digest "sha256:$(release_hex "$1" "$2")" \
      --version "$2" \
      --sequence "$3" \
      --min-replacement-sequence "$4" \
      --reason "test revocation of $2" \
      --allow-stranded \
      --sign-key "file:${KEYS_DIR}/r1.pem" \
      --sign-key "file:${KEYS_DIR}/r2.pem" 2>&1)" || {
      printf '%s\n' "$out" >&2
      echo "ERROR: revoking $2 failed" >&2
      exit 1
    }
  }
  # add_release_like <repo> <source-version> <new-version> <sequence>: adds a
  # release copied from a staging manifest and signs the new targets metadata.
  add_release_like() {
    jq --arg v "$3" --argjson s "$4" '.version = $v | .sequence = $s' \
      "${REPO_ROOT}/staging/targets/releases/stable/$2.json" > "${TMP_DIR}/$3.json"
    "$CLI_BIN" add-release --repo "$1" --manifest "${TMP_DIR}/$3.json" >/dev/null
    local targets_ver
    targets_ver="$(jq -r '.signed.version' "$1/metadata/targets.json")"
    (
      cd "$DATAPLANE_DIR"
      go run "${TMP_DIR}/sign_targets.go" targets "$1/metadata/${targets_ver}.targets.json" "${KEYS_DIR}/t1.pem" "${KEYS_DIR}/t2.pem"
    )
    cp "$1/metadata/${targets_ver}.targets.json" "$1/metadata/targets.json"
  }
  # verify_committed_log <repo>: the pull request check on a committed tree.
  verify_committed_log() {
    VERIFY_TMP="$(mktemp -d "${DATAPLANE_DIR}/.verify_committed.XXXXXX")"
    cp "${SCRIPT_DIR}/verify_committed.go" "${VERIFY_TMP}/main.go"
    local rc=0
    (
      cd "$DATAPLANE_DIR"
      CGO_ENABLED=0 go run "./$(basename "$VERIFY_TMP")" -repo "$1" -channel stable -min-sequence 1
    ) 2>&1 || rc=$?
    rm -rf "$VERIFY_TMP"
    VERIFY_TMP=""
    return "$rc"
  }
  # run_verify_committed <args...>: another verify_committed.go mode.
  run_verify_committed() {
    VERIFY_TMP="$(mktemp -d "${DATAPLANE_DIR}/.verify_committed.XXXXXX")"
    cp "${SCRIPT_DIR}/verify_committed.go" "${VERIFY_TMP}/main.go"
    local rc=0
    (
      cd "$DATAPLANE_DIR"
      CGO_ENABLED=0 go run "./$(basename "$VERIFY_TMP")" "$@"
    ) 2>&1 || rc=$?
    rm -rf "$VERIFY_TMP"
    VERIFY_TMP=""
    return "$rc"
  }

  EPH_REPO_NEWEST_REVOKED="${TMP_DIR}/repo-newest-revoked"
  cp -R "$EPH_REPO" "$EPH_REPO_NEWEST_REVOKED"
  revoke_release "$EPH_REPO_NEWEST_REVOKED" 0.0.1-staging.3 3 2
  EPH_REPO_ALL_REVOKED="${TMP_DIR}/repo-all-revoked"
  cp -R "$EPH_REPO_NEWEST_REVOKED" "$EPH_REPO_ALL_REVOKED"
  revoke_release "$EPH_REPO_ALL_REVOKED" 0.0.1-staging.2 2 4
  revoke_release "$EPH_REPO_ALL_REVOKED" 0.0.1-staging.1 1 4
  NEWEST_LIST_VER="$(jq -r '.signed.version' "${EPH_REPO_NEWEST_REVOKED}/revocations.json")"
  ALL_LIST_VER="$(jq -r '.signed.version' "${EPH_REPO_ALL_REVOKED}/revocations.json")"

  # The pull request check renders the release installs fall back to, and
  # reports both cases without failing.
  PR_LOG="$(verify_committed_log "$EPH_REPO_NEWEST_REVOKED")" || {
    printf '%s\n' "$PR_LOG" >&2
    echo "ERROR: the pull request check must not fail a tree whose newest release is revoked" >&2
    exit 1
  }
  if [[ "$PR_LOG" != *"::error::"*"0.0.1-staging.3 is revoked"*"0.0.1-staging.2"*"does not render"*"unmapped component namespace"* ]]; then
    printf '%s\n' "$PR_LOG" >&2
    echo "ERROR: the pull request check must report that the release left after the revocation does not render" >&2
    exit 1
  fi
  PR_LOG="$(verify_committed_log "$EPH_REPO_ALL_REVOKED")" || {
    printf '%s\n' "$PR_LOG" >&2
    echo "ERROR: the pull request check must not fail a tree whose releases are all revoked" >&2
    exit 1
  }
  if [[ "$PR_LOG" != *"::error::Every release on channel stable is revoked"* ]]; then
    printf '%s\n' "$PR_LOG" >&2
    echo "ERROR: the pull request check must report that every release is revoked" >&2
    exit 1
  fi
  # The newest release that is left is still rendered when nothing newer is revoked.
  EPH_REPO_OLDEST_REVOKED="${TMP_DIR}/repo-oldest-revoked"
  cp -R "$EPH_REPO" "$EPH_REPO_OLDEST_REVOKED"
  revoke_release "$EPH_REPO_OLDEST_REVOKED" 0.0.1-staging.1 1 2
  PR_LOG="$(verify_committed_log "$EPH_REPO_OLDEST_REVOKED")" || {
    printf '%s\n' "$PR_LOG" >&2
    echo "ERROR: the pull request check must pass when only an older release is revoked" >&2
    exit 1
  }
  if [[ "$PR_LOG" == *"::error::"* || "$PR_LOG" != *"latest=0.0.1-staging.3(seq=3)"* ]]; then
    printf '%s\n' "$PR_LOG" >&2
    echo "ERROR: with only an older release revoked, the pull request check must render the newest release without an error" >&2
    exit 1
  fi
  echo "OK: the pull request check renders the release installs fall back to and reports a revoked newest and an all-revoked channel"

  # Only a revocation excuses a release that does not render. A newest release
  # that is not revoked must render, and a fallback whose chart does not match
  # its digest is a broken feed, in the pull request check and the re-sign job.
  EPH_REPO_BAD_NEWEST="${TMP_DIR}/repo-newest-does-not-render"
  cp -R "$EPH_REPO" "$EPH_REPO_BAD_NEWEST"
  add_release_like "$EPH_REPO_BAD_NEWEST" 0.0.1-staging.2 0.0.1-staging.4 4
  EPH_REPO_BAD_CHART="${TMP_DIR}/repo-fallback-bad-chart"
  cp -R "$EPH_REPO" "$EPH_REPO_BAD_CHART"
  add_release_like "$EPH_REPO_BAD_CHART" 0.0.1-staging.3 0.0.1-staging.4 4
  revoke_release "$EPH_REPO_BAD_CHART" 0.0.1-staging.4 4 3
  printf 'x' >> "${EPH_REPO_BAD_CHART}/charts/allodium-dataplane-compute-0.0.1-staging.3.tgz"
  # The release left names an unmapped namespace and its chart was tampered with:
  # rendering stops at the namespace, so the chart must be checked on its own.
  EPH_REPO_BAD_UNRENDERABLE_CHART="${TMP_DIR}/repo-fallback-unrenderable-bad-chart"
  cp -R "$EPH_REPO_NEWEST_REVOKED" "$EPH_REPO_BAD_UNRENDERABLE_CHART"
  printf 'x' >> "${EPH_REPO_BAD_UNRENDERABLE_CHART}/charts/allodium-dataplane-compute-0.0.1-staging.2.tgz"
  EPH_REPO_MISSING_CHART="${TMP_DIR}/repo-fallback-missing-chart"
  cp -R "$EPH_REPO_NEWEST_REVOKED" "$EPH_REPO_MISSING_CHART"
  rm "${EPH_REPO_MISSING_CHART}/charts/allodium-dataplane-compute-0.0.1-staging.2.tgz"
  for bad_case in "${EPH_REPO_BAD_NEWEST}:unmapped component namespace" \
                  "${EPH_REPO_BAD_CHART}:has a broken chart: component compute: chart archive digest does not match manifest" \
                  "${EPH_REPO_BAD_UNRENDERABLE_CHART}:has a broken chart: component compute: chart archive digest does not match manifest" \
                  "${EPH_REPO_MISSING_CHART}:has a broken chart: component compute: fetch chart archive"; do
    bad_repo="${bad_case%%:*}"
    want_err="${bad_case#*:}"
    if BAD_LOG="$(verify_committed_log "$bad_repo")"; then
      printf '%s\n' "$BAD_LOG" >&2
      echo "ERROR: the pull request check must fail $(basename "$bad_repo")" >&2
      exit 1
    fi
    if [[ "$BAD_LOG" != *"$want_err"* ]]; then
      printf '%s\n' "$BAD_LOG" >&2
      echo "ERROR: the pull request check failed $(basename "$bad_repo") for the wrong reason (want: ${want_err})" >&2
      exit 1
    fi
    if BAD_LOG="$(resign_on "${TMP_DIR}/out-recovered" "$bad_repo" "${TMP_DIR}/out-should-fail-render" 2>&1)"; then
      printf '%s\n' "$BAD_LOG" >&2
      echo "ERROR: resign-staging.sh must refuse $(basename "$bad_repo")" >&2
      exit 1
    fi
    if [[ "$BAD_LOG" != *"$want_err"* ]]; then
      printf '%s\n' "$BAD_LOG" >&2
      echo "ERROR: resign-staging.sh refused $(basename "$bad_repo") for the wrong reason (want: ${want_err})" >&2
      exit 1
    fi
  done
  # A broken namespace map is the job's fault, not the release's, so it is not
  # excused when the newest release is revoked: neither a map release-verifier
  # render rejects, nor the same map handed to the check of the release left.
  BAD_MAP_SCRIPTS="${TMP_DIR}/scripts-bad-namespace-map"
  cp -R "$SCRIPT_DIR" "$BAD_MAP_SCRIPTS"
  sed -i.orig 's/^STAGING_NAMESPACE_MAP="issuer=/STAGING_NAMESPACE_MAP="isuer=/' "${BAD_MAP_SCRIPTS}/resign-staging.sh"
  if ! grep -q '^STAGING_NAMESPACE_MAP="isuer=' "${BAD_MAP_SCRIPTS}/resign-staging.sh"; then
    echo "ERROR: could not break the namespace map in a copy of resign-staging.sh" >&2
    exit 1
  fi
  if BAD_LOG="$(RESIGN_SCRIPT="${BAD_MAP_SCRIPTS}/resign-staging.sh" resign_on "${TMP_DIR}/out-recovered" "$EPH_REPO_NEWEST_REVOKED" "${TMP_DIR}/out-should-fail-bad-map" 2>&1)"; then
    echo "ERROR: resign-staging.sh must refuse to publish with a broken namespace map while the newest release is revoked" >&2
    exit 1
  fi
  if [[ "$BAD_LOG" != *"invalid namespace map"* || "$BAD_LOG" == *"::error::Release"* ]]; then
    printf '%s\n' "$BAD_LOG" >&2
    echo "ERROR: a broken namespace map was excused or refused for the wrong reason" >&2
    exit 1
  fi
  echo "OK: a newest release that is not revoked and does not render, a fallback with a tampered or missing chart, and a broken namespace map are still refused"

  # The re-sign job publishes both revocations, one after the other.
  NEWEST_LOG="$(resign_on "${TMP_DIR}/out-recovered" "$EPH_REPO_NEWEST_REVOKED" "${TMP_DIR}/out-newest-revoked" 2>&1)" || {
    printf '%s\n' "$NEWEST_LOG" >&2
    echo "ERROR: revoking the newest release must publish even though the release left does not render" >&2
    exit 1
  }
  if [[ "$NEWEST_LOG" != *"::error::"*"0.0.1-staging.3 is revoked"*"0.0.1-staging.2"*"does not render"*"unmapped component namespace"* ]]; then
    printf '%s\n' "$NEWEST_LOG" >&2
    echo "ERROR: the re-sign job must report that the release left after the revocation does not render" >&2
    exit 1
  fi
  assert_revocations_published "${TMP_DIR}/out-newest-revoked" 3 "$NEWEST_LIST_VER" "1 ${NEWEST_LIST_VER}"

  # The check of the release left renders with the map it is given, and refuses
  # a broken one instead of excusing the release.
  if BAD_LOG="$(run_verify_committed \
    -render-release-left "${TMP_DIR}/out-newest-revoked/staging" \
    -namespace-map "isuer=allodium-dataplane-issuer,storage=allodium-dataplane-storage,compute=allodium-dataplane-compute")"; then
    printf '%s\n' "$BAD_LOG" >&2
    echo "ERROR: -render-release-left must refuse a broken namespace map" >&2
    exit 1
  fi
  if [[ "$BAD_LOG" != *"invalid namespace map"* || "$BAD_LOG" == *"::error::"* ]]; then
    printf '%s\n' "$BAD_LOG" >&2
    echo "ERROR: -render-release-left excused a broken namespace map or refused it for the wrong reason" >&2
    exit 1
  fi

  # A hold on the release installs fall back to, while the newest release is
  # revoked: the hold and the revocation both publish, and a poll reports held.
  FALLBACK_HEX="$(release_hex "$EPH_REPO_NEWEST_REVOKED" 0.0.1-staging.2)"
  mkdir -p "${TMP_DIR}/holds-fallback/staging/holds"
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" \
      sign-raw-hold \
      "${TMP_DIR}/holds-fallback/staging/holds/${FALLBACK_HEX}.json" \
      "sha256:${FALLBACK_HEX}" \
      "hold on the release left after the revocation" \
      "${KEYS_DIR}/t1.pem"
  )
  HELD_LOG="$(resign_on "${TMP_DIR}/out-recovered" "$EPH_REPO_NEWEST_REVOKED" "${TMP_DIR}/out-newest-revoked-held" --holds-dir "${TMP_DIR}/holds-fallback" 2>&1)" || {
    printf '%s\n' "$HELD_LOG" >&2
    echo "ERROR: a hold on the release left must not stop the revocation of the newest release" >&2
    exit 1
  }
  if [[ "$HELD_LOG" != *"reason=held"* || "$HELD_LOG" != *"::error::Release 0.0.1-staging.3 is revoked, and 0.0.1-staging.2"*"does not render"*"unmapped component namespace"* ]]; then
    printf '%s\n' "$HELD_LOG" >&2
    echo "ERROR: expected the held path and the report on the release left that does not render" >&2
    exit 1
  fi
  if [[ ! -f "${TMP_DIR}/out-newest-revoked-held/staging/holds/${FALLBACK_HEX}.json" ]]; then
    echo "ERROR: expected the hold on the release left to be published" >&2
    exit 1
  fi
  assert_revocations_published "${TMP_DIR}/out-newest-revoked-held" 3 "$NEWEST_LIST_VER" "1 ${NEWEST_LIST_VER}"
  run_verify_committed \
    -verify-release-held "${TMP_DIR}/out-newest-revoked-held/staging" \
    -expected-held-digest "sha256:${FALLBACK_HEX}" \
    -pinned-root "${TMP_DIR}/out-newest-revoked-held/staging/metadata/1.root.json" >/dev/null || {
    echo "ERROR: a poll of the feed must report the release left as held" >&2
    exit 1
  }

  ALL_LOG="$(resign_on "${TMP_DIR}/out-newest-revoked" "$EPH_REPO_ALL_REVOKED" "${TMP_DIR}/out-all-revoked" 2>&1)" || {
    printf '%s\n' "$ALL_LOG" >&2
    echo "ERROR: revoking every release must publish" >&2
    exit 1
  }
  if [[ "$ALL_LOG" != *"::error::Every release on channel stable is revoked"* ]]; then
    printf '%s\n' "$ALL_LOG" >&2
    echo "ERROR: the re-sign job must report that every release is revoked" >&2
    exit 1
  fi
  assert_revocations_published "${TMP_DIR}/out-all-revoked" 4 "$ALL_LIST_VER" "1 ${NEWEST_LIST_VER} ${ALL_LIST_VER}"

  # Once a feed with every release revoked is live, the next run accepts it.
  resign_on "${TMP_DIR}/out-all-revoked" "$EPH_REPO_ALL_REVOKED" "${TMP_DIR}/out-all-revoked-again" >/dev/null 2>&1 || {
    echo "ERROR: re-signing on top of a live feed with every release revoked must publish" >&2
    exit 1
  }
  assert_revocations_published "${TMP_DIR}/out-all-revoked-again" 5 "$ALL_LIST_VER" "${NEWEST_LIST_VER} ${ALL_LIST_VER}"

  # A verifier that polls the published feed refuses with the reason revoked.
  POLL_LOG="$(run_verify_committed \
    -verify-release-refused "${TMP_DIR}/out-all-revoked-again/staging" \
    -expected-reason revoked \
    -pinned-root "${TMP_DIR}/out-all-revoked-again/staging/metadata/1.root.json")" || {
    printf '%s\n' "$POLL_LOG" >&2
    echo "ERROR: a verifier polling the all-revoked feed must refuse with the reason revoked" >&2
    exit 1
  }
  printf '%s\n' "$POLL_LOG"
  echo "OK: revoking the newest release (also with the release left held), then every release, published with an error annotation, and a poll refuses with the reason revoked"

  # The signature, rollback and freshness checks still stop a bad feed.
  # Bad signature: a revocation list whose signature does not verify.
  EPH_REPO_BAD_LIST_SIG="${TMP_DIR}/repo-all-revoked-bad-sig"
  cp -R "$EPH_REPO_ALL_REVOKED" "$EPH_REPO_BAD_LIST_SIG"
  jq '.signatures |= map(.sig |= (if .[0:1] == "0" then "1" else "0" end) + .[1:])' \
    "${EPH_REPO_ALL_REVOKED}/revocations.json" > "${EPH_REPO_BAD_LIST_SIG}/revocations.json"
  if BAD_LOG="$(resign_on "${TMP_DIR}/out-all-revoked" "$EPH_REPO_BAD_LIST_SIG" "${TMP_DIR}/out-should-fail-bad-sig" 2>&1)"; then
    echo "ERROR: resign-staging.sh must refuse a revocation list with a bad signature" >&2
    exit 1
  fi
  if [[ "$BAD_LOG" != *"insufficient valid signatures"* ]]; then
    printf '%s\n' "$BAD_LOG" >&2
    echo "ERROR: a revocation list with a bad signature was refused for the wrong reason" >&2
    exit 1
  fi
  # Rollback: the list from before every release was revoked.
  if BAD_LOG="$(resign_on "${TMP_DIR}/out-all-revoked" "$EPH_REPO_NEWEST_REVOKED" "${TMP_DIR}/out-should-fail-rollback" 2>&1)"; then
    echo "ERROR: resign-staging.sh must refuse to roll back to an older revocation list" >&2
    exit 1
  fi
  if [[ "$BAD_LOG" != *"revocations.json v${NEWEST_LIST_VER} is older than the v${ALL_LIST_VER}"* ]]; then
    printf '%s\n' "$BAD_LOG" >&2
    echo "ERROR: rolling back the revocation list was refused for the wrong reason" >&2
    exit 1
  fi
  # Rollback: dropping the revoked releases after clients saw them. The state
  # kept from the all-revoked live feed holds 0.0.1-staging.3 as last seen, and
  # its revocation lets installs fall back no lower than sequence 2.
  EPH_REPO_DROPPED_REVOKED="${TMP_DIR}/repo-all-revoked-dropped"
  cp -R "$EPH_REPO_ALL_REVOKED" "$EPH_REPO_DROPPED_REVOKED"
  DROP_FROM_VER="$(jq -r '.signed.version' "${EPH_REPO_ALL_REVOKED}/metadata/targets.json")"
  DROP_TO_VER=$((DROP_FROM_VER + 1))
  jq --argjson v "$DROP_TO_VER" '.signed.version = $v
      | del(.signed.targets["releases/stable/0.0.1-staging.2.json"], .signed.targets["releases/stable/0.0.1-staging.3.json"])' \
    "${EPH_REPO_ALL_REVOKED}/metadata/targets.json" > "${EPH_REPO_DROPPED_REVOKED}/metadata/${DROP_TO_VER}.targets.json"
  (
    cd "$DATAPLANE_DIR"
    go run "${TMP_DIR}/sign_targets.go" targets "${EPH_REPO_DROPPED_REVOKED}/metadata/${DROP_TO_VER}.targets.json" "${KEYS_DIR}/t1.pem" "${KEYS_DIR}/t2.pem"
  )
  cp "${EPH_REPO_DROPPED_REVOKED}/metadata/${DROP_TO_VER}.targets.json" "${EPH_REPO_DROPPED_REVOKED}/metadata/targets.json"
  if BAD_LOG="$(resign_on "${TMP_DIR}/out-all-revoked" "$EPH_REPO_DROPPED_REVOKED" "${TMP_DIR}/out-should-fail-dropped-revoked" 2>&1)"; then
    echo "ERROR: resign-staging.sh must refuse to drop releases clients saw on the all-revoked live feed" >&2
    exit 1
  fi
  if [[ "$BAD_LOG" != *"channel max sequence 1 is below floor 2"* ]]; then
    printf '%s\n' "$BAD_LOG" >&2
    echo "ERROR: dropping releases after the all-revoked live feed was refused for the wrong reason" >&2
    exit 1
  fi
  # The same three checks on the stateful upgrade from the all-revoked live feed.
  STATEFUL_BAD_DIR="${TMP_DIR}/stateful-bad"
  for bad_case in bad-signature rollback expired-timestamp; do
    rm -rf "$STATEFUL_BAD_DIR"
    case "$bad_case" in
      bad-signature)
        cp -R "${TMP_DIR}/out-all-revoked-again/staging" "$STATEFUL_BAD_DIR"
        jq '.signatures |= map(.sig |= (if .[0:1] == "0" then "1" else "0" end) + .[1:])' \
          "${TMP_DIR}/out-all-revoked-again/staging/metadata/timestamp.json" > "${STATEFUL_BAD_DIR}/metadata/timestamp.json"
        want_reason="tampered|insufficient_signatures"
        ;;
      rollback)
        # An older snapshot and timestamp than the verifier state holds.
        cp -R "${TMP_DIR}/out-newest-revoked/staging" "$STATEFUL_BAD_DIR"
        want_reason="rollback"
        ;;
      expired-timestamp)
        cp -R "${TMP_DIR}/out-all-revoked-again/staging" "$STATEFUL_BAD_DIR"
        (
          cd "$DATAPLANE_DIR"
          go run "${TMP_DIR}/sign_targets.go" expire-timestamp "${STATEFUL_BAD_DIR}/metadata/timestamp.json" "${KEYS_DIR}/online.pem"
        )
        want_reason="stale"
        ;;
    esac
    if BAD_LOG="$(run_verify_committed \
      -verify-stateful-upgrade \
      -prev-dir "${TMP_DIR}/out-all-revoked/staging" \
      -next-dir "$STATEFUL_BAD_DIR" \
      -pinned-root "${TMP_DIR}/out-all-revoked/staging/metadata/1.root.json")"; then
      printf '%s\n' "$BAD_LOG" >&2
      echo "ERROR: the stateful upgrade check must refuse a feed with a ${bad_case} after every release is revoked" >&2
      exit 1
    fi
    if ! grep -Eq "release refused \((${want_reason})\)" <<<"$BAD_LOG"; then
      printf '%s\n' "$BAD_LOG" >&2
      echo "ERROR: the stateful upgrade check refused a ${bad_case} for the wrong reason (want ${want_reason})" >&2
      exit 1
    fi
    # Without verifier state a rollback is not visible to a single poll.
    if [[ "$bad_case" != "rollback" ]] && POLL_LOG="$(run_verify_committed \
      -verify-release-refused "$STATEFUL_BAD_DIR" \
      -expected-reason revoked \
      -pinned-root "${TMP_DIR}/out-all-revoked/staging/metadata/1.root.json")"; then
      printf '%s\n' "$POLL_LOG" >&2
      echo "ERROR: a poll must not report the reason revoked for a feed with a ${bad_case}" >&2
      exit 1
    fi
  done
  echo "OK: with every release revoked, a bad signature, a rollback and an expired timestamp are still refused"
fi
