# Staging TUF release metadata

Published feed URL: `https://allodium-co.github.io/releases/staging`

This directory holds the reviewed, committed TUF metadata for the staging root.
Online roles (`snapshot`, `timestamp`) and the versioned files that `snapshot`
lists (`metadata/<N>.holds-index.json`, `metadata/<V>.revocations.json`) are **not** committed here; they are re-signed twice daily by
`.github/workflows/resign-staging.yml` and deployed directly to GitHub Pages
from an Actions artifact without creating commits.

## Layout

| Path | Committed | Signed by | Expiry |
| --- | --- | --- | --- |
| `metadata/<N>.root.json` (+ `root.json`) | Yes | 2-of-3 staging root keys | 365 days |
| `metadata/<N>.targets.json` (+ `targets.json`) | Yes | 2-of-3 staging targets keys | 180 days |
| `revocations.json` | Yes | 2-of-3 staging root keys | 180 days (staging; CLI default 30 days) |
| `holds/<sha256>.json` | Yes (on `holds` branch, when active; never on `main`) | 1-of-N root or targets key | <= 7 days |
| `hold-lifts/<sha256>.json` | Yes (on `main`, when lifting a hold early) | Merged on `main` (code-owner review; admin bypass weakens only hold brake, not 2-of-3 release lock) | — |
| `targets/releases/<channel>/<version>.json` (+ `<sha256>.<version>.json`) | Yes | Listed in `targets` | — |
| `charts/<name>-<version>.tgz` | Yes | Digest-pinned in release manifest | — |
| `metadata/<N>.holds-index.json` | No (Actions artifact) | Covered by `snapshot` (`holds-index.json` meta entry; no unversioned copy; retained for `N`, `N-1`, `N-2`) | Bound to `snapshot` |
| `metadata/<V>.revocations.json` | No (Actions artifact) | Same bytes as `revocations.json`, covered by `snapshot` (`revocations.json` meta entry; retained while a published snapshot lists it) | Same as `revocations.json` |
| `metadata/<N>.snapshot.json` | No (Actions artifact) | 1-of-1 online key (`STAGING_ONLINE_SIGNING_KEY` in `staging-signing` env) | 30 days, re-signed twice daily |
| `metadata/timestamp.json` | No (Actions artifact) | 1-of-1 online key (`STAGING_ONLINE_SIGNING_KEY` in `staging-signing` env) | 2 days (maximum, enforced), re-signed twice daily |

## Sigsum mode

`1.root.json` embeds `"x-allodium-sigsum": { "mode": "warn" }` for staging. A
root rotation (`2.root.json`) switches `mode` to `"required"` with pinned
`policy` and `submit_keys` once Sigsum log submission is enabled.

## Adding a platform release

A platform release comes from a dataplane `v*.*.*` tag. The tag's
`publish-charts.yml` run pushes the images and charts to GHCR and uploads the
unsigned manifest and its chart archives as the `release-<version>` workflow
artifact. Staging serves only the `stable` channel, so a prerelease version is
added there too. The tooling would put it on `beta` by default, so write the
manifest again with `CHANNEL=stable` from the same archives, in a dataplane
checkout at the tag:

```bash
gh run download <run-id> -R allodium-co/dataplane -n release-<version> -D /tmp/release-<version>
VERSION=<version> CHANNEL=stable scripts/release-manifest.sh \
  /tmp/release-<version>/charts /tmp/release-<version>-stable
```

The second manifest must differ from the artifact's only in `channel`, and the
chart archives must be the same bytes. Then, in this repository, with the
`allodium-release` CLI built from the dataplane commit that
`verify-staging.yml` pins:

1. Copy the archives to `staging/charts/`, and add the release. This writes
   `targets/releases/stable/<version>.json`, its `<sha256>.<version>.json` copy,
   and the next `metadata/<N>.targets.json` and `targets.json`, unsigned:

   ```bash
   allodium-release add-release --repo staging --manifest /tmp/release-<version>-stable/release-manifest.json
   ```

2. Open a pull request with those files. `Verify staging metadata` fails until
   `targets` carries its threshold of signatures.
3. Each targets signer reviews with `allodium-release diff --repo staging`, then
   signs on the pull request's branch:

   ```bash
   allodium-release sign targets --repo staging --key <key spec>
   ```

   This adds a signature to the newest `metadata/<N>.targets.json` and to
   `targets.json`, and changes nothing else. Push after each signature.
4. Once the check passes, merge. The re-sign job publishes the release.

A fix that goes to two supported minor versions goes in one pull request.

- **Tag the older minor first.** A release's sequence is its tag's date. An
  install without a release picks the highest sequence, so the newer minor
  must get the higher one.
- **Add the releases in sequence order, which is the older minor first.**
  `add-release` refuses a release whose sequence is not higher than every
  release already listed.
- **Sign once, after both are added.** Each `add-release` writes a new targets
  version, so the signers sign only the last one.

## Verifying locally

Verify the published feed with the dataplane verifier:

```bash
release-verifier verify \
  --feed-url https://allodium-co.github.io/releases/staging \
  --pinned-root staging/metadata/1.root.json \
  --channel stable \
  --min-sequence 1 \
  --output json

release-verifier render \
  --feed-url https://allodium-co.github.io/releases/staging \
  --pinned-root staging/metadata/1.root.json \
  --channel stable \
  --min-sequence 1 \
  --namespace-map issuer=allodium-dataplane-issuer,storage=allodium-dataplane-storage,compute=allodium-dataplane-compute
```

Re-derive the deterministic staging probe chart archive and verify its SHA-256:

```bash
go run ./scripts/build_probe_chart.go \
  -name allodium-dataplane-compute \
  -version 0.0.1-staging.3 \
  -out /tmp/allodium-dataplane-compute-0.0.1-staging.3.tgz
```

Check feed freshness across all roles (`timestamp` >= 12h and <= 48h,
`snapshot` >= 72h / 3d; offline roles `targets`, `revocations`, `root` >= 14d):

```bash
./scripts/check-feed-freshness.sh \
  --feed-url https://allodium-co.github.io/releases/staging \
  --timestamp-min-hours 12 \
  --timestamp-max-hours 48 \
  --min-hours 72 \
  --offline-min-days 14
```
