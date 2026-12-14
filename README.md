# releases

Signed TUF release metadata for Allodium data planes: the public feed installed
verifiers poll. Every committed signing change (`root`, `targets`,
`revocations.json`, `holds/`) goes through a reviewed pull request so anyone
can audit the full trust chain.

## Repository layout

- [`staging/`](staging/) — U1 staging TUF repository, signed under a staging
  root (software keys, not production YubiKeys).
  - Live feed URL: `https://allodium-co.github.io/releases/staging`
- [`production/`](production/) — Reserved and empty until the production key
  ceremony (2-of-3 offline hardware tokens for root/targets; online keys in a
  Swedish key service).

## Publishing model (no commits per re-sign)

Offline-signed metadata (`root`, `targets`, `revocations.json`, `holds/`, and
release manifests under `targets/`) is committed and reviewed on `main`.

Online metadata (`snapshot` and `timestamp`) is **never committed** to git.
`.github/workflows/resign-staging.yml` runs on a daily schedule (and on merges
to `main` touching `staging/` or via `workflow_dispatch`), fetches the latest
live `timestamp.json` / `<N>.snapshot.json` to preserve strict TUF version
monotonicity, re-signs `snapshot` and `timestamp` with the
`STAGING_ONLINE_SIGNING_KEY` secret, verifies the complete assembled feed with
`allodium-release verify` and `release-verifier verify` (`releasetrust.Verify`)
including a stateful upgrade check from the previous live feed, and deploys the
assembled static artifact directly to GitHub Pages.

## Expiry windows

| Role | Signed by | Expiry | Refresh cadence |
| --- | --- | --- | --- |
| `root` (`metadata/<N>.root.json`) | 2-of-3 offline root keys | 365 days | Annual |
| `targets` (`metadata/<N>.targets.json`) | 2-of-3 offline targets keys | 180 days | Each release (or <= 180 days) |
| `revocations.json` | 2-of-3 offline root keys | 180 days (staging; CLI default 30 days) | On revocation or prior to expiry |
| `holds/<sha256>.json` | 1-of-N root or targets key | 7 days | Temporary soak hold only |
| `snapshot` (`metadata/<N>.snapshot.json`) | 1-of-1 online key | 30 days | Daily |
| `timestamp` (`metadata/timestamp.json`) | 1-of-1 online key | 7 days | Daily |

## Expiry alarm (independent from re-signing)

The expiry alarm intentionally does **not** run inside the re-signing workflow:
if the re-signing workflow stops running (for example due to a misconfiguration,
expired secret, or GitHub's idle-repo disablement), an alarm inside the same
workflow would go silent too.

- **Staging alarm:** the nightly e2e verifier journey (ALL-816, running outside
  this repository in `allodium-co/e2e`) fetches
  `https://allodium-co.github.io/releases/staging/metadata/timestamp.json` and
  asserts at least **72 hours (3 days)** remain before expiry. With a 7-day
  timestamp re-signed daily, 4 consecutive missed runs trip the alarm while
  leaving 3 full days to recover before verifiers report the feed stale.
- **Standalone check:** [`scripts/check-feed-freshness.sh`](scripts/check-feed-freshness.sh)
  checks `timestamp.json`, `<N>.snapshot.json`, and `revocations.json` against
  the same 72-hour threshold and exits non-zero if any role is inside the alarm
  window or expired.

## Idle public repository behavior (60-day rule)

GitHub automatically disables scheduled (`schedule:`) workflows in a public
repository when there has been no repository activity for **60 days**.

- **Source:** GitHub Docs, *Disable and enable workflows*:
  <https://docs.github.com/en/actions/how-tos/manage-workflow-runs/disable-and-enable-workflows>
  ("In a public repository, scheduled workflows are automatically disabled when
  no repository activity has occurred in 60 days.")
- **Detection:** The external nightly alarm (ALL-816) continues to run even if
  this repository's scheduled workflow is disabled, and alerts 3 days before
  `timestamp.json` expires.
- **Mitigation without per-re-sign commits:**
  1. `resign-staging.yml` supports `workflow_dispatch`, which is not blocked by
     cron inactivity disablement, and a disabled workflow can be re-enabled via
     the GitHub REST API without any git commit:
     ```bash
     gh workflow enable resign-staging.yml -R allodium-co/releases
     gh workflow run resign-staging.yml -R allodium-co/releases
     ```
  2. An external runner (such as the nightly e2e host or a control-plane cron)
     can dispatch `resign-staging.yml` or call the workflow-enable endpoint
     periodically without adding bot commits to `main`.
  3. Before U2 applies releases in production, the online signer moves off
     GitHub Actions to a Swedish key service and control-plane scheduler,
     removing GitHub's 60-day schedule constraint from the production path.

## Egress CIDRs for NetworkPolicy

Data-plane `NetworkPolicy` rules match CIDRs only (`updater_feed_cidrs` in
`allodium-co/dataplane`). GitHub Pages publishes its serving IP ranges at
`https://api.github.com/meta` under the `pages` key.

- The reviewed staging CIDR list is tracked in
  [`staging/egress-cidrs.json`](staging/egress-cidrs.json).
- **Keeping CIDRs current:** `.github/workflows/resign-staging.yml` compares
  `https://api.github.com/meta` (`.pages`) against `staging/egress-cidrs.json`
  on every daily run and emits a workflow warning if GitHub's published Pages
  CIDRs change. Operators review the diff and update `staging/egress-cidrs.json`
  plus cluster `updater_feed_cidrs` Terraform inputs via pull request — egress
  policies are never mutated without review.

## Branch protection and signing reviews

`main` is protected against direct pushes and force pushes, requires the
`Verify staging metadata` PR status check, and requires review from
[`.github/CODEOWNERS`](.github/CODEOWNERS) with `enforce_admins: true` so no
single actor can bypass review once the second signer is added.
