# releases

Signed TUF release metadata for Allodium data planes: the public feed installed
verifiers poll. Every committed signing change on `main` (`root`, `targets`,
`revocations.json`, manifests, and charts) goes through a reviewed pull request
so anyone can audit the full trust chain. Temporary soak holds publish through a
dedicated `holds` branch so any single signer can delay a release during its
soak.

## Repository layout

- [`staging/`](staging/) — staging TUF repository, signed under a staging root
  (software keys, not production YubiKeys).
  - Live feed URL: `https://allodium-co.github.io/releases/staging`
- [`production/`](production/) — Reserved and empty until the production key
  ceremony (2-of-3 offline hardware tokens for root/targets; online keys in a
  Swedish key service).

## Publishing model (no commits per re-sign)

Offline-signed metadata (`root`, `targets`, `revocations.json`, release
manifests under `targets/`, and digest-pinned chart archives under `charts/`) is
committed and reviewed on `main`. Temporary soak holds (`<env>/holds/<sha256>.json`)
live on the separate `holds` branch (see [Publishing a hold](#publishing-a-hold-single-signer)).

Online metadata (`snapshot`, `timestamp`, the versioned holds index
`metadata/<N>.holds-index.json`, and the versioned revocation list copy
`metadata/<V>.revocations.json`) is **never committed** to git.
`.github/workflows/resign-staging.yml` runs on a twice-daily schedule, on merges to
`main` touching `staging/`, via `workflow_dispatch`, and via `workflow_run`
after pushes to the `holds` branch. It validates the `holds` branch against
`main`'s root, overlays verified active `staging/holds/<sha256>.json` files onto
`main`'s `staging/` tree (dropping expired holds before signing), fetches the
live `timestamp.json`, recent `<N>.snapshot.json`, and the
`<N>.holds-index.json` and `<V>.revocations.json` files they list (cache-busted) to preserve strict TUF version
monotonicity and carry forward active live holds, fails closed on HTTP 404
unless an explicit `initial_publish=true` bootstrap dispatch is requested,
re-signs `snapshot` (which writes `metadata/<N>.holds-index.json` and
`metadata/<V>.revocations.json` and records both in `snapshot` meta) and `timestamp` with the
`STAGING_ONLINE_SIGNING_KEY` secret in the `main`-only `staging-signing`
environment, verifies the complete assembled feed with `allodium-release verify`,
holds-index, revocation list, and retention checks, `release-verifier verify` (`releasetrust.Verify`),
and `release-verifier render`, including a stateful upgrade check (with outage
recovery if the live feed already expired), retains the previous 1–2 snapshots
(`N`, `N-1`, `N-2`) with the holds-index and revocation list files they list across CDN cache transitions, and
deploys the static artifact directly to GitHub Pages.

## Publishing a hold (single signer)

A hold stops a release during its soak. **A hold can only delay**: it cannot
ship code, approve a release, alter `root`, `targets`, or `revocations.json`, or
bypass anti-rollback and revocation checks.

Because pull requests on `main` normally require a code-owner review, holds
publish from a dedicated orphan `holds` branch so either signer can land a hold
immediately without opening a pull request or waiting for the other signer:

- **Who can push:** relies on branch protection on `holds` (configured outside
  the repository) that restricts pushes to the two release signers and blocks
  force-pushes and deletion, with no pull-request or second-reviewer
  requirement; the hold file's own key signature is the authority.
- **What may live on `holds`:** only `<env>/holds/<sha256>.json` files and an
  unmodified copy of `.github/workflows/holds-publish.yml`. On pushes to
  `holds`, any file outside `<env>/holds/` (such as `targets`, `root`,
  `revocations.json`, scripts, or a modified workflow), any symlink, or any
  invalid active hold causes a hard failure so the pushing signer sees it. On
  scheduled, `main`-push, and manual re-signs, invalid entries on `holds` emit
  `::error::` annotations and are skipped so one bad file cannot stall
  timestamp re-signing. Expired holds never block publishing.
- **What makes a hold valid:** strict signed envelope, filename matching the
  manifest digest, valid signature from a current `root` or `targets` key
  (threshold 1), unexpired, duration `expires - issued_at <= 7 days`, and
  `issued_at <= now + 5m` clock skew.
- **Invalid live holds are deliberately skipped:** if an existing hold fetched
  from the live feed fails validation (for example, after a root key rotation
  or file corruption), it is skipped with an `::error::` annotation even on
  `workflow_run`, rather than failing the run. An invalid live hold is not a
  valid hold under the carry-forward rule, and failing on it would let a key
  rotation wedge publishing.
- **How it publishes without weakening `main`:** pushing to `holds` runs
  `.github/workflows/holds-publish.yml` with `permissions: {}` and no secrets,
  which triggers `.github/workflows/resign-staging.yml` on `main` via
  `workflow_run`. Because `resign-staging.yml` always executes from `main`, the
  `staging-signing` and `github-pages` environments stay restricted to `main`.
  `resign-staging.yml` requires `refs/heads/holds` to exist (failing closed if
  missing), verifies live `refs/heads/main` and `refs/heads/holds` have not
  moved before signing and again before deploying, refuses to deploy if the
  live `timestamp.json` version is already greater than or equal to the
  artifact's version, and fails the run if the deployed timestamp version does
  not propagate.
- **Published hold rule (carry-forward, extension, and lift on `main`):**
  `published holds = (valid live holds ∪ valid holds on holds) − lifted`.
  - **Deleting a file on `holds` does not lift a live hold:** any active,
    valid hold already on the live feed is carried forward until it expires or
    is lifted on `main`, so deleting a file on `holds` cannot cancel a hold.
  - **Extending / renewing a hold:** when two valid unlifted holds exist for
    the same manifest digest, the one with the later `expires` wins. Any single
    `root` or `targets` key may publish a fresh hold of up to 7 days at any
    time, extending a hold but never shortening or removing it.
  - **No committed holds on `main`:** `staging/holds/` must not be committed on
    `main` (`verify-staging` rejects it).
  - **Live hold discovery via holds index:** when the live feed's snapshot lists
    `holds-index.json`, the re-sign job reads `metadata/<N-1>.holds-index.json`
    (verified against the live snapshot's hash and length) and probes every
    indexed digest alongside known targets, `holds/`, and `hold-lifts/`,
    failing closed if an indexed live hold returns HTTP 404 or its SHA-256
    differs from the live index.

### Holds index (covered by `snapshot`)

To prevent a mirror, CDN, or proxy from stripping `holds/<sha256>.json` files
in transit without forging anything, every publish writes a versioned holds
index covered by `snapshot`:

- **Snapshot meta key:** `holds-index.json` in `snapshot.signed.meta`, with:
  - `version`: equal to `snapshot.signed.version` (`<N>`). Once published, this
    key is permanent (TUF rejects a later snapshot that removes a previously
    listed meta entry or rolls back its version).
  - `length`: exact byte length of `metadata/<N>.holds-index.json`.
  - `hashes.sha256`: lowercase hex SHA-256 of `metadata/<N>.holds-index.json`.
- **Path and retention:** `metadata/<N>.holds-index.json` (versioned for
  consistent snapshots; **no unversioned copy** is written). Retained for `N`,
  `N-1`, and `N-2` alongside `metadata/<N>.snapshot.json` so clients holding a
  CDN-cached `timestamp.json` always find the matching snapshot and holds index
  without skew. Never committed to git.
- **Format:** compact canonical JSON with sorted keys, written on every publish
  even when there are no active holds:
  ```json
  {"schema":1,"holds":{"sha256:<manifest-sha256>":"sha256:<hold-file-bytes-sha256>"}}
  ```
  When no holds are active:
  ```json
  {"schema":1,"holds":{}}
  ```
  - `schema`: integer `1`.
  - `holds`: map from manifest digest (`sha256:<64-lowercase-hex>`) to exact
    SHA-256 of the published `holds/<manifest-sha256>.json` file bytes
    (`sha256:<64-lowercase-hex>`).
  - No `expires` field in the index: the signed hold file carries `expires`
    under a `root` or `targets` key, and the index hash binds its exact bytes.
    Expired holds are dropped before `allodium-release sign snapshot` runs.
  - No separate signature envelope on the index: integrity and freshness come
    from `snapshot` under the online signing key.
- **Accepted residual risk:** a compromised online key can omit a hold from the
  index, though it still cannot forge a hold or cause an unsigned release to be
  applied.

To publish (or extend) a staging hold as a single signer (starting from an
up-to-date `main` checkout so `allodium-release hold` can read
`staging/metadata/<N>.root.json`):

```bash
# 1. Sign the hold with one staging root or targets key (writes staging/holds/<sha256>.json).
allodium-release hold \
  --repo staging \
  --digest sha256:<manifest-sha256> \
  --reason "<why the release is held>" \
  --key <root-or-targets-key-spec>

# 2. Switch to the holds branch (carries the untracked hold file across), commit, and push.
git checkout holds
git add staging/holds/<manifest-sha256>.json
git commit -m "hold(staging): hold <version>"
git push origin holds
```

### Lifting a hold early (via `main`)

Deleting a hold file on the `holds` branch does **not** remove an active hold
from the live feed. Otherwise a hold lasts until its `expires` timestamp (at
most 7 days), when it drops off automatically.

To lift one or more active holds on a manifest digest before they expire, merge
a pull request to `main` that adds `staging/hold-lifts/<manifest-sha256>.json`
listing the exact SHA-256 of each hold file's bytes being lifted:

```json
{
  "schema": 1,
  "digest": "sha256:<manifest-sha256>",
  "hold_sha256": [
    "sha256:<sha256-of-the-hold-file-bytes>"
  ],
  "reason": "<why the hold is being lifted early>"
}
```

The lift file needs no cryptographic signature because merging to `main` is the
authority. Under `main`'s branch protection, a lift normally gets the other
signer's review, though an admin can merge it alone (see
[Branch protection and signing reviews](#branch-protection-and-signing-reviews)).
Binding the lift to exact `hold_sha256` entries allows lifting multiple holds
on one digest while ensuring any subsequent new hold on the same manifest
digest is never pre-lifted.

## Revocation list (covered by `snapshot`)

`snapshot` also says which version of `revocations.json` is current, so a mirror
cannot serve an old list next to a current feed.

- **Snapshot meta key:** `revocations.json` in `snapshot.signed.meta`, with the
  list's own `version` (`<V>`), its exact byte `length`, and `hashes.sha256`.
- **Path and retention:** `metadata/<V>.revocations.json` holds the same bytes as
  `revocations.json`, which stays published for older verifiers. A copy stays
  published as long as a published snapshot (`N`, `N-1`, `N-2`) lists it. Copies
  are written by the re-sign job and never committed to git.
- **A changed list needs a new version.** `allodium-release root revoke` gives it
  one. The re-sign job refuses a list that is older than the published one, or
  that has other content under the same version.
- **The entry is permanent.** Verifiers refuse a snapshot that lost an entry it
  listed before. After the first publish with this entry, the dataplane commit
  pinned in `resign-staging.yml` and `verify-staging.yml` must never go back to
  one whose `allodium-release` does not write it. The re-sign job refuses to
  publish a snapshot without the entry. If a publish fails, fix it with a later
  commit.

## Expiry windows

| Role | Signed by | Expiry | Refresh cadence |
| --- | --- | --- | --- |
| `root` (`metadata/<N>.root.json`) | 2-of-3 offline root keys | 365 days | Annual |
| `targets` (`metadata/<N>.targets.json`) | 2-of-3 offline targets keys | 180 days | Each release (or <= 180 days) |
| `revocations.json` | 2-of-3 offline root keys | 180 days (staging; CLI default 30 days) | On revocation or prior to expiry |
| `holds/<sha256>.json` | 1-of-N root or targets key | 7 days | Temporary soak hold only |
| `holds-index` (`metadata/<N>.holds-index.json`) | Covered by `snapshot` (1-of-1 online key) | Bound to `snapshot` (30 days) | Every publish (retained for `N`, `N-1`, `N-2`) |
| `revocations` copy (`metadata/<V>.revocations.json`) | Same file as `revocations.json`, covered by `snapshot` | Same as `revocations.json` | Every publish (retained while a published snapshot lists it) |
| `snapshot` (`metadata/<N>.snapshot.json`) | 1-of-1 online key | 30 days | Twice daily |
| `timestamp` (`metadata/timestamp.json`) | 1-of-1 online key | 2 days (maximum, enforced) | Twice daily (scheduled) |

### Timestamp freeze window

A mirror, proxy or cache that replays an old but still valid `timestamp.json`
points clients at an old snapshot and an old holds index, so it can hide a hold
published after that timestamp was signed. A hold lasts up to 7 days, so the
timestamp expiry must be much shorter: the staging timestamp is signed with a
**2-day** expiry, which bounds the window in which a replayed timestamp can
hide a hold to 2 days. The scheduled run of
`.github/workflows/resign-staging.yml` re-signs it twice daily (03:17 and
15:17 UTC), so an on-time feed always has roughly 36 to 48 hours left and one
delayed or skipped scheduled run cannot expire it.

The limit is enforced, not only defaulted:

- `scripts/resign-staging.sh` refuses `--timestamp-expires-days` above 2
  before assembling a feed.
- `scripts/check-feed-freshness.sh` refuses any timestamp with more than
  48 hours remaining (`--timestamp-max-hours`, 5 minutes of clock skew
  allowed). It runs on every assembled feed before the Pages artifact is
  uploaded.
- `scripts/verify-staging.sh` tests both refusals on every PR.

## Expiry alarm (independent from re-signing)

The expiry alarm intentionally does **not** run inside the re-signing workflow:
if the re-signing workflow stops running (for example due to a misconfiguration,
expired secret, or GitHub's idle-repo disablement), an alarm inside the same
workflow would go silent too.

- **Staging alarm:** the external nightly e2e verifier journey (running outside
  this repository) checks the published staging feed with
  [`scripts/check-feed-freshness.sh`](scripts/check-feed-freshness.sh),
  asserting at least **12 hours** remaining on `timestamp.json` (and no more
  than 48 hours), at least **72 hours (3 days)** remaining on
  `<N>.snapshot.json`, and **14 days** remaining on offline roles
  (`<N>.targets.json`, `revocations.json`, `<N>.root.json`). With a 2-day
  timestamp re-signed twice daily, an on-time feed has 36 hours or more left.
  One missed run leaves about 24 hours; two missed runs in a row trip the alarm
  about 12 hours before verifiers report the feed stale.

## Idle public repository behavior (60-day rule)

GitHub automatically disables scheduled (`schedule:`) workflows in a public
repository when there has been no repository activity for **60 days**, placing
the workflow in the `disabled_inactivity` state.

- **Source:** GitHub Docs, *Disable and enable workflows*:
  <https://docs.github.com/en/actions/how-tos/manage-workflow-runs/disable-and-enable-workflows>
  ("In a public repository, scheduled workflows are automatically disabled when
  no repository activity has occurred in 60 days.")
- **Important:** While a workflow is in `disabled_inactivity`, `workflow_dispatch`
  also fails until the workflow is re-enabled.
- **Detection:** The external nightly freshness alarm runs outside this
  repository and alerts 3 days before `timestamp.json` expires if scheduled
  re-signing stops.
- **Mitigation without per-re-sign commits:**
  1. Re-enabling a workflow via the GitHub REST API is **idempotent** and makes
     **zero git commits**:
     ```bash
     gh workflow enable resign-staging.yml -R allodium-co/releases
     ```
     The external nightly runner can either check the workflow's `state` for
     `disabled_inactivity` via the GitHub API or run `gh workflow enable` each
     night (and if recovery is needed after disablement, enable first and then
     run `gh workflow run resign-staging.yml -R allodium-co/releases`).
  2. Before production updates apply releases automatically, the production
     online signer moves off GitHub Actions to a Swedish key service and
     control-plane scheduler, removing GitHub's 60-day schedule constraint from
     the production path.

## Egress CIDRs for NetworkPolicy

Data-plane `NetworkPolicy` rules match CIDRs only (`updater_feed_cidrs` in
`allodium-co/dataplane`). GitHub Pages publishes its serving IP ranges at
`https://api.github.com/meta` under the `pages` key.

- The reviewed staging CIDR list is tracked in
  [`staging/egress-cidrs.json`](staging/egress-cidrs.json).
- **Keeping CIDRs current:** a dedicated `check-egress-cidrs` job in
  `.github/workflows/resign-staging.yml` compares the sorted `pages` CIDR array
  from `https://api.github.com/meta` against `staging/egress-cidrs.json` on
  every scheduled run and fails visibly on drift without blocking the Pages deploy.
  Operators review the diff and update `staging/egress-cidrs.json` plus cluster
  `updater_feed_cidrs` Terraform inputs via pull request — egress policies are
  never mutated without review.

## Branch protection and signing reviews

The lift path on `main` and the restriction of `staging-signing` and
`github-pages` to `main` rely on branch protections for `main` and `holds`,
configured in GitHub repository settings outside this repository:

- **`main`:** requires the `Verify staging metadata` PR status check and one
  approving review from a code owner in [`.github/CODEOWNERS`](.github/CODEOWNERS)
  (either release signer); repository admins may bypass review. A hold lift on
  `main` therefore normally gets the other signer's review, but an admin can
  merge it alone. **That admin bypass weakens only the hold brake, not the
  release lock:** publishing a release still requires 2-of-3 offline
  hardware-key signatures on `targets` (and `root` / `revocations.json`), and
  no GitHub setting can grant that.
- **`holds`:** an orphan branch containing only
  `.github/workflows/holds-publish.yml` (plus active `<env>/holds/<sha256>.json`
  files). Pushes are restricted to the two release signers, force-push and
  deletion are blocked, and the hold's own key signature is the authority.
