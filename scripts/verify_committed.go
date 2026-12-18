package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
)

const (
	maxHoldFileBytes  = 64 * 1024
	maxHoldDuration   = 7 * 24 * time.Hour
	maxHoldClockSkew  = 5 * time.Minute
	holdsIndexMetaKey = "holds-index.json"

	revocationsMetaKey = releasetrust.RevocationsPath
)

var (
	holdRelPathRe    = regexp.MustCompile(`^(staging|production)/holds/([0-9a-f]{64})\.json$`)
	digestJSONNameRe = regexp.MustCompile(`^([0-9a-f]{64})\.json$`)
)

func main() {
	repoDir := flag.String("repo", "", "path to committed TUF repository directory (e.g. staging)")
	channelStr := flag.String("channel", string(release.ChannelStable), "required release channel")
	minSeq := flag.Int64("min-sequence", 1, "minimum release sequence required")
	upgradeMode := flag.Bool("verify-stateful-upgrade", false, "verify stateful releasetrust.Verify upgrade from -prev-dir to -next-dir")
	prevDir := flag.String("prev-dir", "", "previous live feed directory (for -verify-stateful-upgrade)")
	nextDir := flag.String("next-dir", "", "newly assembled feed directory (for -verify-stateful-upgrade)")
	pinnedRootPath := flag.String("pinned-root", "", "pinned root path (defaults to <repo>/metadata/1.root.json)")
	holdsDir := flag.String("verify-holds-dir", "", "validate a holds branch directory against main roots")
	liveHoldsDir := flag.String("live-holds-dir", "", "optional directory of live published staging hold files (<sha256>.json) to union with holds branch")
	mainDir := flag.String("main-dir", "", "main repository root directory (for -verify-holds-dir)")
	stagingDirOverride := flag.String("staging-dir", "", "optional staging TUF directory override for -verify-holds-dir (defaults to <main-dir>/staging)")
	allowedTriggerWorkflow := flag.String("allowed-trigger-workflow", "", "optional trigger workflow relpath allowed on holds branch if byte-identical to main")
	outActiveStagingHolds := flag.String("out-active-staging-holds", "", "optional directory to write verified active staging hold files")
	skipInvalidHolds := flag.Bool("skip-invalid", false, "skip invalid entries on holds branch with ::error:: annotations instead of failing the walk")
	verifyHeldFeed := flag.String("verify-release-held", "", "feed directory to verify release-verifier PollOnce reports held")
	expectedHeldDigest := flag.String("expected-held-digest", "", "expected held manifest digest (sha256:...) for -verify-release-held")
	verifyRefusedFeed := flag.String("verify-release-refused", "", "feed directory to verify release-verifier PollOnce refuses with -expected-reason")
	expectedReason := flag.String("expected-reason", "", "expected refusal reason for -verify-release-refused")
	renderReleaseLeftFeed := flag.String("render-release-left", "", "assembled feed directory whose newest release is revoked: render the release installs fall back to")
	namespaceMap := flag.String("namespace-map", "", "release-verifier --namespace-map value (role=namespace,...) for -render-release-left")
	verifyHoldsIndexFeed := flag.String("verify-holds-index", "", "assembled feed directory to verify snapshot holds-index.json and retained snapshot/index versions")
	flag.Parse()

	if strings.TrimSpace(*holdsDir) != "" {
		policy := holdPolicy{
			maxWindow:     maxHoldDuration,
			maxFutureSkew: maxHoldClockSkew,
			skipInvalid:   *skipInvalidHolds,
		}
		if err := verifyHoldsBranch(*holdsDir, *liveHoldsDir, *mainDir, *stagingDirOverride, *allowedTriggerWorkflow, *outActiveStagingHolds, policy); err != nil {
			fmt.Fprintf(os.Stderr, "holds branch verification failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if strings.TrimSpace(*verifyHoldsIndexFeed) != "" {
		if err := verifyPublishedHoldsIndex(*verifyHoldsIndexFeed, *pinnedRootPath); err != nil {
			fmt.Fprintf(os.Stderr, "published holds index verification failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if strings.TrimSpace(*verifyHeldFeed) != "" {
		if err := verifyReleaseStatusHeld(*verifyHeldFeed, *pinnedRootPath, *channelStr, *minSeq, *expectedHeldDigest); err != nil {
			fmt.Fprintf(os.Stderr, "release-verifier held status check failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if strings.TrimSpace(*renderReleaseLeftFeed) != "" {
		if err := renderFeedReleaseLeft(*renderReleaseLeftFeed, *pinnedRootPath, *channelStr, *minSeq, *namespaceMap); err != nil {
			fmt.Fprintf(os.Stderr, "render of the release left failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if strings.TrimSpace(*verifyRefusedFeed) != "" {
		if err := verifyReleaseStatusRefused(*verifyRefusedFeed, *pinnedRootPath, *channelStr, *minSeq, *expectedReason); err != nil {
			fmt.Fprintf(os.Stderr, "release-verifier refusal check failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if *upgradeMode {
		if err := verifyStatefulUpgrade(*prevDir, *nextDir, *pinnedRootPath, *channelStr, *minSeq); err != nil {
			fmt.Fprintf(os.Stderr, "stateful upgrade verification failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if strings.TrimSpace(*repoDir) == "" {
		fmt.Fprintln(os.Stderr, "--repo is required")
		os.Exit(2)
	}
	if err := verifyCommittedRepo(*repoDir, *pinnedRootPath, *channelStr, *minSeq); err != nil {
		fmt.Fprintf(os.Stderr, "committed metadata verification failed: %v\n", err)
		os.Exit(1)
	}
}

func inspectPrevOnlineExpiry(prevDir string) (tsExp time.Time, snapExp time.Time, err error) {
	tsRaw, err := os.ReadFile(filepath.Join(prevDir, "metadata", "timestamp.json"))
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("read previous timestamp.json: %w", err)
	}
	tsMeta, err := metadata.Timestamp().FromBytes(tsRaw)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("parse previous timestamp.json: %w", err)
	}
	snapInfo := tsMeta.Signed.Meta["snapshot.json"]
	if snapInfo == nil {
		return time.Time{}, time.Time{}, errors.New("previous timestamp.json missing snapshot.json meta")
	}
	snapRaw, err := os.ReadFile(filepath.Join(prevDir, "metadata", fmt.Sprintf("%d.snapshot.json", snapInfo.Version)))
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("read previous snapshot v%d: %w", snapInfo.Version, err)
	}
	snapMeta, err := metadata.Snapshot().FromBytes(snapRaw)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("parse previous snapshot v%d: %w", snapInfo.Version, err)
	}
	return tsMeta.Signed.Expires.UTC(), snapMeta.Signed.Expires.UTC(), nil
}

func verifyStatefulUpgrade(prevDir, nextDir, pinnedPath, channelStr string, minSeq int64) error {
	if prevDir == "" || nextDir == "" {
		return errors.New("--prev-dir and --next-dir are required with --verify-stateful-upgrade")
	}
	if pinnedPath == "" {
		pinnedPath = filepath.Join(nextDir, "metadata", "1.root.json")
	}
	pinnedRoot, err := os.ReadFile(pinnedPath)
	if err != nil {
		return fmt.Errorf("read pinned root: %w", err)
	}
	ch, err := release.ParseChannel(channelStr)
	if err != nil {
		return err
	}
	ctx := context.Background()
	now := time.Now().UTC()

	tsExp, snapExp, err := inspectPrevOnlineExpiry(prevDir)
	if err != nil {
		return err
	}
	earliestPrevExp := tsExp
	if snapExp.Before(earliestPrevExp) {
		earliestPrevExp = snapExp
	}

	prevNow := now
	prevExpired := !now.Before(earliestPrevExp)
	if prevExpired {
		prevNow = earliestPrevExp.Add(-time.Second)
		fmt.Printf("::warning::Previous live feed has already expired (timestamp=%s, snapshot=%s); verifying prior verifier state at %s for outage recovery\n",
			tsExp.Format(time.RFC3339), snapExp.Format(time.RFC3339), prevNow.Format(time.RFC3339))
	}

	prevRes, err := releasetrust.Verify(ctx, releasetrust.NewFSRepository(os.DirFS(prevDir)), releasetrust.Request{
		PinnedRoot:     pinnedRoot,
		MinSequence:    minSeq,
		Channel:        ch,
		RunningUpdater: releasetrust.UpdaterVersion,
		Now:            func() time.Time { return prevNow },
	})
	if why, ok := publishableRefusal(err, prevRes, ch); ok {
		// A held latest release, or a channel whose every release is revoked, is
		// a normal live feed, and its metadata verified. The state returned with
		// the refusal lacks the newest release that clients saw before. Without
		// it a sequence rollback would pass here.
		fmt.Printf("Previous live feed verified (%s): %v\n", why, err)
		prevRes.State.LastSeenSequence, prevRes.State.LastSeenDigest, err = newestRelease(prevRes.State.Targets, ch)
	}
	if err != nil {
		if prevExpired {
			fmt.Printf("::warning::Skipping stateful upgrade check during expired-feed recovery because prior live feed could not be verified at %s: %v\n",
				prevNow.Format(time.RFC3339), err)
			return nil
		}
		return fmt.Errorf("verify previous live feed: %w", err)
	}

	nextRes, err := releasetrust.Verify(ctx, releasetrust.NewFSRepository(os.DirFS(nextDir)), releasetrust.Request{
		PinnedRoot:     pinnedRoot,
		MinSequence:    minSeq,
		Channel:        ch,
		RunningUpdater: releasetrust.UpdaterVersion,
		State:          prevRes.State,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		if why, ok := publishableRefusal(err, nextRes, ch); ok {
			mode := "upgrade"
			if prevExpired {
				mode = "expired-feed recovery"
			}
			fmt.Printf("Stateful %s verified (%s): %v\n", mode, why, err)
			return nil
		}
		return fmt.Errorf("verify upgraded feed with prior verifier state: %w", err)
	}

	mode := "upgrade"
	if prevExpired {
		mode = "expired-feed recovery"
	}
	fmt.Printf("Stateful %s verified: channel=%s version=%s seq=%d root=v%d warnings=%d\n",
		mode, nextRes.Manifest.Channel, nextRes.Manifest.Version, nextRes.Manifest.Sequence, nextRes.RootVersion, len(nextRes.Warnings))
	return nil
}

// publishableRefusal reports whether a releasetrust.Verify refusal still leaves
// a feed fit to publish: its metadata verified and only the choice of release
// was refused. A held newest release is one such refusal. A channel whose every
// release is revoked is the other, because publishing that feed is how the
// revocation reaches installs. Signature, rollback and freshness refusals carry
// other reasons and are never publishable.
func publishableRefusal(err error, res releasetrust.Result, channel release.Channel) (string, bool) {
	reason, ok := releasetrust.ReasonOf(err)
	if !ok {
		return "", false
	}
	switch reason {
	case releasetrust.ReasonHeld:
		return "latest release held", true
	case releasetrust.ReasonRevoked:
		if allRevoked(res.State.Targets, res.Revocations, channel) {
			return "every release revoked", true
		}
	}
	return "", false
}

// allRevoked reports whether verified targets metadata lists at least one
// release on a channel and the revocation list revokes all of them.
func allRevoked(targetsRaw []byte, revocations release.RevocationList, channel release.Channel) bool {
	if len(targetsRaw) == 0 {
		return false
	}
	targetsMeta, err := metadata.Targets().FromBytes(targetsRaw)
	if err != nil {
		return false
	}
	var found bool
	for _, tf := range targetsMeta.Signed.Targets {
		if tf == nil || tf.Custom == nil {
			return false
		}
		custom, err := release.ParseTargetCustom(*tf.Custom)
		if err != nil {
			return false
		}
		if custom.Channel != channel {
			continue
		}
		if !revocations.IsRevoked(release.Digest("sha256:" + hex.EncodeToString(tf.Hashes[release.HashSHA256]))) {
			return false
		}
		found = true
	}
	return found
}

// newestRelease returns the highest release sequence on a channel, and its
// manifest digest, from verified targets metadata.
func newestRelease(targetsRaw []byte, channel release.Channel) (int64, release.Digest, error) {
	targetsMeta, err := metadata.Targets().FromBytes(targetsRaw)
	if err != nil {
		return 0, "", fmt.Errorf("parse targets: %w", err)
	}
	var sequence int64
	var digest release.Digest
	for p, tf := range targetsMeta.Signed.Targets {
		if tf == nil || tf.Custom == nil {
			return 0, "", fmt.Errorf("target %s: missing target custom metadata", p)
		}
		custom, err := release.ParseTargetCustom(*tf.Custom)
		if err != nil {
			return 0, "", fmt.Errorf("target %s: %w", p, err)
		}
		if custom.Channel == channel && custom.Sequence > sequence {
			sequence = custom.Sequence
			digest = release.Digest("sha256:" + hex.EncodeToString(tf.Hashes[release.HashSHA256]))
		}
	}
	if sequence == 0 {
		return 0, "", fmt.Errorf("no releases found on channel %q", channel)
	}
	return sequence, digest, nil
}

func verifyCommittedRepo(repoDir, pinnedPath, channelStr string, minSeq int64) error {
	ch, err := release.ParseChannel(channelStr)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	metaDir := filepath.Join(repoDir, "metadata")

	tm, latestRootPath, err := verifyRootChain(metaDir, pinnedPath, now)
	if err != nil {
		return err
	}
	if err := checkUnversionedCopy(latestRootPath, filepath.Join(metaDir, "root.json")); err != nil {
		return err
	}

	sigsumCfg, found, err := releasetrust.ExtractRootSigsumConfig(tm.Root)
	if err != nil {
		return fmt.Errorf("x-allodium-sigsum: %w", err)
	}
	if !found {
		return errors.New("root metadata missing required x-allodium-sigsum field")
	}

	targetsMeta, latestTargetsPath, err := verifyLatestTargets(metaDir, tm.Root, now)
	if err != nil {
		return err
	}
	if err := checkUnversionedCopy(latestTargetsPath, filepath.Join(metaDir, "targets.json")); err != nil {
		return err
	}

	revList, err := verifyRevocations(repoDir, tm.Root, now)
	if err != nil {
		return err
	}

	if err := rejectCommittedOnlineMetadata(metaDir); err != nil {
		return err
	}

	if err := rejectCommittedHolds(repoDir); err != nil {
		return err
	}

	if _, err := loadHoldLifts(repoDir); err != nil {
		return err
	}

	count, latest, err := verifyTargets(repoDir, targetsMeta, *sigsumCfg, ch, minSeq, revList)
	if err != nil {
		return err
	}

	rendered, err := renderReleaseLeft(repoDir, ch, latest)
	if err != nil {
		return err
	}

	fmt.Printf("Verified committed staging metadata: root=v%d targets=v%d revocations=v%d sigsum=%s releases=%d latest=%s(seq=%d) rendered_objects=%d\n",
		tm.Root.Signed.Version, targetsMeta.Signed.Version, revList.Version, sigsumCfg.Mode, count, latest.newest.Version, latest.newest.Sequence, rendered)
	return nil
}

// channelReleases names the newest release on a channel and the newest one
// that is not revoked, the release installs fall back to. left is nil when
// every release on the channel is revoked.
type channelReleases struct {
	newest release.Manifest
	left   *release.Manifest
}

// renderReleaseLeft renders the release installs fall back to. A revocation
// must always be publishable, so when the newest release is revoked a release
// left that does not render, or no release left at all, is reported with an
// error annotation instead of failing the check. A newest release that is not
// revoked must still render.
func renderReleaseLeft(repoDir string, channel release.Channel, rel channelReleases) (int, error) {
	if rel.left == nil {
		fmt.Printf("::error::Every release on channel %s is revoked. Installs refuse the feed with the reason revoked until a newer release is published.\n", channel)
		return 0, nil
	}
	rendered, err := verifyLatestCharts(repoDir, *rel.left)
	if rel.left.Sequence == rel.newest.Sequence {
		return rendered, err
	}
	if err != nil {
		return 0, reportFallbackRenderError(repoDir, rel.newest.Version, *rel.left, err)
	}
	fmt.Printf("Release %s is revoked; installs fall back to %s (seq %d), which renders.\n", rel.newest.Version, rel.left.Version, rel.left.Sequence)
	return rendered, nil
}

// reportFallbackRenderError reports that the release left after revoking the
// newest one does not render, and returns nil when that must not stop the
// revocation. A release that cannot render for this installation, such as one
// naming a namespace the namespace map does not cover, is reported only. A
// chart that is missing or does not match its digest, or a broken namespace
// map, is a fault in the feed itself and still fails. Rendering stops at the
// first error, often before any chart is fetched, so every chart of the release
// left is checked against its digest here.
func reportFallbackRenderError(repoDir, revoked string, left release.Manifest, err error) error {
	if errors.Is(err, releaseverifier.ErrInvalidNamespaceMap) {
		return fmt.Errorf("render %s with the staging namespace map: %w", left.Version, err)
	}
	if chartErr := checkChartsIntact(repoDir, left); chartErr != nil {
		err = chartErr
	}
	if errors.Is(err, releaseverifier.ErrChartDigestMismatch) || errors.Is(err, releaseverifier.ErrChartFetch) {
		return fmt.Errorf("release %s is revoked, and %s, the release installs fall back to, has a broken chart: %w", revoked, left.Version, err)
	}
	fmt.Printf("::error::Release %s is revoked, and %s, the release installs fall back to, does not render: %v\n", revoked, left.Version, err)
	return nil
}

// checkChartsIntact fetches every chart a release names from the repository
// and checks it against the digest in the manifest.
func checkChartsIntact(repoDir string, manifest release.Manifest) error {
	src := releaseverifier.NewRepoChartSource(releasetrust.NewFSRepository(os.DirFS(repoDir)), "charts")
	for _, comp := range manifest.Components {
		if comp.Chart == nil {
			continue
		}
		raw, err := src.FetchChart(context.Background(), *comp.Chart)
		if err != nil {
			return fmt.Errorf("component %s: %w", comp.Name, err)
		}
		if err := releaseverifier.VerifyChartBytes(*comp.Chart, raw); err != nil {
			return fmt.Errorf("component %s: %w", comp.Name, err)
		}
	}
	return nil
}

// renderFeedReleaseLeft renders the release an install without a running
// release picks from an assembled feed, when the feed's newest release is
// revoked. The re-sign job calls it after release-verifier render failed, and
// it succeeds only when that release cannot render here and its charts are
// intact, so the revocation is reported and still published.
func renderFeedReleaseLeft(feedDir, pinnedPath, channelStr string, minSeq int64, rawNamespaceMap string) error {
	// Render with the map the job gave release-verifier render, so a broken map
	// fails here instead of being excused as a release that cannot render.
	nsMap, err := parseNamespaceMap(rawNamespaceMap)
	if err != nil {
		return err
	}
	if pinnedPath == "" {
		pinnedPath = filepath.Join(feedDir, "metadata", "1.root.json")
	}
	pinnedRoot, err := os.ReadFile(pinnedPath)
	if err != nil {
		return fmt.Errorf("read pinned root: %w", err)
	}
	ch, err := release.ParseChannel(channelStr)
	if err != nil {
		return err
	}
	res, err := releasetrust.Verify(context.Background(), releasetrust.NewFSRepository(os.DirFS(feedDir)), releasetrust.Request{
		PinnedRoot:     pinnedRoot,
		MinSequence:    minSeq,
		Channel:        ch,
		RunningUpdater: releasetrust.UpdaterVersion,
		Now:            func() time.Time { return time.Now().UTC() },
	})
	if err != nil {
		return fmt.Errorf("verify feed: %w", err)
	}
	newestSeq, newestDigest, err := newestRelease(res.State.Targets, ch)
	if err != nil {
		return err
	}
	if !res.Revocations.IsRevoked(newestDigest) || res.Manifest.Sequence == newestSeq {
		return fmt.Errorf("the newest release on channel %s (seq %d) is not revoked, so it must render", ch, newestSeq)
	}
	revoked := fmt.Sprintf("seq %d", newestSeq)
	if entry, ok := res.Revocations.Lookup(newestDigest); ok && entry.Version != "" {
		revoked = entry.Version
	}
	rendered, err := renderCharts(feedDir, res.Manifest, nsMap)
	if err != nil {
		return reportFallbackRenderError(feedDir, revoked, res.Manifest, err)
	}
	// Only a release that cannot render excuses a failed release-verifier render.
	return fmt.Errorf("release %s is revoked, and %s, the release installs fall back to, renders %d objects here, so the failed render has another cause", revoked, res.Manifest.Version, rendered)
}

func verifyRootChain(metaDir, pinnedPath string, now time.Time) (*trustedmetadata.TrustedMetadata, string, error) {
	tm, _, latestPath, err := verifyRootChainHistory(metaDir, pinnedPath, now)
	return tm, latestPath, err
}

func verifyRootChainHistory(metaDir, pinnedPath string, now time.Time) (*trustedmetadata.TrustedMetadata, []*metadata.Metadata[metadata.RootType], string, error) {
	if pinnedPath == "" {
		pinnedPath = filepath.Join(metaDir, "1.root.json")
	}
	pinnedBytes, err := os.ReadFile(pinnedPath)
	if err != nil {
		return nil, nil, "", fmt.Errorf("read pinned root %s: %w", pinnedPath, err)
	}
	tm, err := trustedmetadata.New(pinnedBytes)
	if err != nil {
		return nil, nil, "", fmt.Errorf("verify pinned root: %w", err)
	}
	tm.RefTime = now

	pinnedParsed, err := metadata.Root().FromBytes(pinnedBytes)
	if err != nil {
		return nil, nil, "", fmt.Errorf("parse pinned root: %w", err)
	}
	history := []*metadata.Metadata[metadata.RootType]{pinnedParsed}

	latestPath := pinnedPath
	for nextVer := tm.Root.Signed.Version + 1; ; nextVer++ {
		nextPath := filepath.Join(metaDir, fmt.Sprintf("%d.root.json", nextVer))
		raw, err := os.ReadFile(nextPath)
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			return nil, nil, "", fmt.Errorf("read root v%d: %w", nextVer, err)
		}
		if _, err := tm.UpdateRoot(raw); err != nil {
			return nil, nil, "", fmt.Errorf("verify root v%d: %w", nextVer, err)
		}
		parsed, err := metadata.Root().FromBytes(raw)
		if err != nil {
			return nil, nil, "", fmt.Errorf("parse root v%d: %w", nextVer, err)
		}
		history = append(history, parsed)
		latestPath = nextPath
	}
	if tm.Root.Signed.IsExpired(now) {
		return nil, nil, "", fmt.Errorf("root v%d expired at %s", tm.Root.Signed.Version, tm.Root.Signed.Expires.Format(time.RFC3339))
	}
	if !tm.Root.Signed.ConsistentSnapshot {
		return nil, nil, "", errors.New("root must enable consistent_snapshot")
	}
	return tm, history, latestPath, nil
}

func verifyLatestTargets(metaDir string, root *metadata.Metadata[metadata.RootType], now time.Time) (*metadata.Metadata[metadata.TargetsType], string, error) {
	entries, err := os.ReadDir(metaDir)
	if err != nil {
		return nil, "", fmt.Errorf("read metadata dir: %w", err)
	}
	var maxVer int64
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		verStr, ok := strings.CutSuffix(entry.Name(), ".targets.json")
		if !ok {
			continue
		}
		v, err := strconv.ParseInt(verStr, 10, 64)
		if err != nil || v < 1 {
			return nil, "", fmt.Errorf("invalid versioned targets filename %q", entry.Name())
		}
		if v > maxVer {
			maxVer = v
		}
	}
	if maxVer == 0 {
		return nil, "", errors.New("no versioned <N>.targets.json found in metadata/")
	}
	latestPath := filepath.Join(metaDir, fmt.Sprintf("%d.targets.json", maxVer))
	raw, err := os.ReadFile(latestPath)
	if err != nil {
		return nil, "", fmt.Errorf("read %s: %w", latestPath, err)
	}
	targetsMeta, err := metadata.Targets().FromBytes(raw)
	if err != nil {
		return nil, "", fmt.Errorf("parse %s: %w", latestPath, err)
	}
	if targetsMeta.Signed.Version != maxVer {
		return nil, "", fmt.Errorf("%s has signed.version=%d, want %d", latestPath, targetsMeta.Signed.Version, maxVer)
	}
	if err := root.VerifyDelegate(metadata.TARGETS, targetsMeta); err != nil {
		return nil, "", fmt.Errorf("verify targets signatures against root: %w", err)
	}
	if targetsMeta.Signed.IsExpired(now) {
		return nil, "", fmt.Errorf("targets v%d expired at %s", targetsMeta.Signed.Version, targetsMeta.Signed.Expires.Format(time.RFC3339))
	}
	return targetsMeta, latestPath, nil
}

func checkUnversionedCopy(versionedPath, unversionedPath string) error {
	rawVer, err := os.ReadFile(versionedPath)
	if err != nil {
		return err
	}
	rawUnver, err := os.ReadFile(unversionedPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(rawVer, rawUnver) {
		return fmt.Errorf("%s differs from latest versioned metadata %s", unversionedPath, versionedPath)
	}
	return nil
}

func verifyRevocations(repoDir string, root *metadata.Metadata[metadata.RootType], now time.Time) (release.RevocationList, error) {
	raw, err := os.ReadFile(filepath.Join(repoDir, releasetrust.RevocationsPath))
	if err != nil {
		return release.RevocationList{}, fmt.Errorf("read %s: %w", releasetrust.RevocationsPath, err)
	}
	rl, err := releasetrust.ParseAndVerifyRevocationList(raw, root)
	if err != nil {
		return release.RevocationList{}, fmt.Errorf("verify revocations.json: %w", err)
	}
	if err := rl.CheckFresh(now); err != nil {
		return release.RevocationList{}, fmt.Errorf("revocations.json freshness: %w", err)
	}
	return rl, nil
}

type HoldLift struct {
	Schema     int              `json:"schema"`
	Digest     release.Digest   `json:"digest"`
	HoldSHA256 []release.Digest `json:"hold_sha256"`
	Reason     string           `json:"reason"`
}

func parseHoldLift(filename string, raw []byte) (HoldLift, error) {
	var lift HoldLift
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&lift); err != nil {
		return HoldLift{}, fmt.Errorf("parse hold lift %s: %w", filename, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return HoldLift{}, fmt.Errorf("parse hold lift %s: trailing data after JSON object", filename)
	}
	if lift.Schema != release.CurrentSchemaVersion {
		return HoldLift{}, fmt.Errorf("hold lift %s: unsupported schema %d (want %d)", filename, lift.Schema, release.CurrentSchemaVersion)
	}
	if !lift.Digest.Valid() {
		return HoldLift{}, fmt.Errorf("hold lift %s: invalid digest %q", filename, lift.Digest)
	}
	if lift.Digest.Hex()+".json" != filename {
		return HoldLift{}, fmt.Errorf("hold lift filename %q does not match digest %s", filename, lift.Digest)
	}
	if len(lift.HoldSHA256) == 0 {
		return HoldLift{}, fmt.Errorf("hold lift %s: hold_sha256 must contain at least one digest", filename)
	}
	seen := make(map[release.Digest]bool, len(lift.HoldSHA256))
	for _, h := range lift.HoldSHA256 {
		if !h.Valid() {
			return HoldLift{}, fmt.Errorf("hold lift %s: invalid hold_sha256 entry %q", filename, h)
		}
		if seen[h] {
			return HoldLift{}, fmt.Errorf("hold lift %s: duplicate hold_sha256 entry %q", filename, h)
		}
		seen[h] = true
	}
	if strings.TrimSpace(lift.Reason) == "" {
		return HoldLift{}, fmt.Errorf("hold lift %s: reason is required", filename)
	}
	return lift, nil
}

func loadHoldLifts(repoDir string) (map[release.Digest]HoldLift, error) {
	liftsDir := filepath.Join(repoDir, "hold-lifts")
	dirInfo, err := os.Lstat(liftsDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat hold-lifts/: %w", err)
	}
	if dirInfo.Mode()&fs.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, errors.New("hold-lifts/ must be a regular directory")
	}
	entries, err := os.ReadDir(liftsDir)
	if err != nil {
		return nil, fmt.Errorf("read hold-lifts/: %w", err)
	}
	lifts := make(map[release.Digest]HoldLift, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("hold-lifts/%s: symlinks are not allowed", name)
		}
		if entry.IsDir() || !entry.Type().IsRegular() {
			return nil, fmt.Errorf("hold-lifts/%s: only regular <sha256>.json files are allowed", name)
		}
		if !digestJSONNameRe.MatchString(name) {
			return nil, fmt.Errorf("hold-lifts/%s: filename must be <64-lowercase-hex>.json", name)
		}
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("stat hold-lifts/%s: %w", name, err)
		}
		if info.Size() > maxHoldFileBytes {
			return nil, fmt.Errorf("hold-lifts/%s exceeds %d-byte limit", name, maxHoldFileBytes)
		}
		raw, err := os.ReadFile(filepath.Join(liftsDir, name))
		if err != nil {
			return nil, fmt.Errorf("read hold-lifts/%s: %w", name, err)
		}
		lift, err := parseHoldLift(name, raw)
		if err != nil {
			return nil, err
		}
		lifts[lift.Digest] = lift
	}
	return lifts, nil
}

type holdPolicy struct {
	maxWindow     time.Duration // 0 disables upper-bound check until configured
	maxFutureSkew time.Duration // 0 disables issued_at future-skew check until configured
	skipInvalid   bool
}

type verifiedHoldCandidate struct {
	name       string
	digest     release.Digest
	holdSHA256 release.Digest
	expiresAt  time.Time
	raw        []byte
}

func rejectCommittedOnlineMetadata(metaDir string) error {
	entries, err := os.ReadDir(metaDir)
	if err != nil {
		return fmt.Errorf("read metadata dir: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == "timestamp.json" ||
			name == "snapshot.json" ||
			strings.HasSuffix(name, ".snapshot.json") ||
			name == holdsIndexMetaKey ||
			strings.HasSuffix(name, "."+holdsIndexMetaKey) ||
			name == revocationsMetaKey ||
			strings.HasSuffix(name, "."+revocationsMetaKey) {
			return fmt.Errorf("online metadata %q must not be committed on main", name)
		}
	}
	return nil
}

func rejectCommittedHolds(repoDir string) error {
	holdsDir := filepath.Join(repoDir, "holds")
	_, err := os.Lstat(holdsDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat holds/: %w", err)
	}
	return errors.New("holds/ must not be committed on main; publish holds via the holds branch")
}

func holdAllowedKeyIDs(root *metadata.Metadata[metadata.RootType]) []string {
	var ids []string
	for _, roleName := range []string{metadata.TARGETS, metadata.ROOT} {
		role := root.Signed.Roles[roleName]
		if role == nil {
			continue
		}
		for _, id := range role.KeyIDs {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

func validateHoldWindowPolicy(hold releasetrust.Hold, now time.Time, policy holdPolicy) (time.Time, error) {
	issuedAt, err := time.Parse(time.RFC3339, hold.IssuedAt)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse issued_at: %w", err)
	}
	expiresAt, err := time.Parse(time.RFC3339, hold.Expires)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse expires: %w", err)
	}
	if policy.maxFutureSkew > 0 && issuedAt.After(now.Add(policy.maxFutureSkew)) {
		return time.Time{}, fmt.Errorf("hold issued_at %s exceeds allowed clock skew (%s)", hold.IssuedAt, policy.maxFutureSkew)
	}
	if policy.maxWindow > 0 && expiresAt.Sub(issuedAt) > policy.maxWindow {
		return time.Time{}, fmt.Errorf("hold duration %s exceeds maximum allowed window (%s)", expiresAt.Sub(issuedAt), policy.maxWindow)
	}
	return expiresAt, nil
}

// isExpiredOverlongHold reports whether a hold was issued for longer than
// allowed and has expired. releasetrust.ParseHold refuses the long window before
// anyone can see that the hold expired, and an expired hold must never block
// publishing.
func isExpiredOverlongHold(signed []byte, now time.Time) bool {
	var hold releasetrust.Hold
	if err := json.Unmarshal(signed, &hold); err != nil {
		return false
	}
	issuedAt, issuedErr := time.Parse(time.RFC3339, hold.IssuedAt)
	expires, expiresErr := time.Parse(time.RFC3339, hold.Expires)
	return issuedErr == nil && expiresErr == nil && expires.Sub(issuedAt) > maxHoldDuration && !now.Before(expires)
}

func verifySignedHoldFile(filename string, raw []byte, root *metadata.Metadata[metadata.RootType], now time.Time, policy holdPolicy) (*verifiedHoldCandidate, bool, error) {
	env, err := releasetrust.ParseSignedEnvelope(raw)
	if err != nil {
		return nil, false, fmt.Errorf("parse hold envelope %s: %w", filename, err)
	}
	hold, err := releasetrust.ParseHold(env.Signed)
	if err != nil && isExpiredOverlongHold(env.Signed, now) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("parse hold %s: %w", filename, err)
	}
	expectedPath, err := releasetrust.HoldPath(hold.Digest)
	if err != nil {
		return nil, false, fmt.Errorf("hold %s digest: %w", filename, err)
	}
	if filepath.Base(expectedPath) != filename {
		return nil, false, fmt.Errorf("hold filename %q does not match digest %s", filename, hold.Digest)
	}
	expires, err := time.Parse(time.RFC3339, hold.Expires)
	if err != nil {
		return nil, false, fmt.Errorf("hold %s expires: %w", filename, err)
	}
	// An expired hold must never block publishing, regardless of its signature.
	// hold.IsActive is not used here: it also reports a hold issued in the future
	// as inactive, and that one must be refused below, not skipped.
	if !now.Before(expires) {
		return nil, false, nil
	}
	expiresAt, err := validateHoldWindowPolicy(hold, now, policy)
	if err != nil {
		return nil, false, fmt.Errorf("hold %s policy: %w", filename, err)
	}
	allowed := holdAllowedKeyIDs(root)
	if err := releasetrust.VerifyEnvelopeSignatures(env.Signed, env.Signatures, root.Signed.Keys, allowed, 1); err != nil {
		return nil, false, fmt.Errorf("verify hold %s signature: %w", filename, err)
	}
	if _, ok := releasetrust.VerifyHold(raw, hold.Digest, root, now); !ok {
		return nil, false, fmt.Errorf("hold %s failed releasetrust.VerifyHold check", filename)
	}
	return &verifiedHoldCandidate{
		name:       filename,
		digest:     hold.Digest,
		holdSHA256: release.DigestBytes(raw),
		expiresAt:  expiresAt,
		raw:        raw,
	}, true, nil
}

func allowedHoldBranchDirs(allowedTriggerWorkflow string) map[string]bool {
	dirs := map[string]bool{
		".":                true,
		"staging":          true,
		"staging/holds":    true,
		"production":       true,
		"production/holds": true,
	}
	if allowedTriggerWorkflow != "" {
		cur := path.Dir(allowedTriggerWorkflow)
		for cur != "." && cur != "/" {
			dirs[cur] = true
			cur = path.Dir(cur)
		}
	}
	return dirs
}

func verifyHoldsBranch(holdsDir, liveHoldsDir, mainDir, stagingDirOverride, allowedTriggerWorkflow, outActiveStagingHolds string, policy holdPolicy) error {
	if strings.TrimSpace(mainDir) == "" {
		return errors.New("-main-dir is required with -verify-holds-dir")
	}
	allowedTrigger := strings.TrimPrefix(path.Clean(filepath.ToSlash(strings.TrimSpace(allowedTriggerWorkflow))), "./")
	if strings.TrimSpace(allowedTriggerWorkflow) == "" {
		allowedTrigger = ""
	}
	if allowedTrigger != "" && (strings.HasPrefix(allowedTrigger, "/") || strings.HasPrefix(allowedTrigger, "..")) {
		return fmt.Errorf("invalid -allowed-trigger-workflow %q", allowedTriggerWorkflow)
	}

	stagingDir := filepath.Join(mainDir, "staging")
	if strings.TrimSpace(stagingDirOverride) != "" {
		stagingDir = stagingDirOverride
	}

	now := time.Now().UTC()
	allowedDirs := allowedHoldBranchDirs(allowedTrigger)
	rootsByEnv := make(map[string]*metadata.Metadata[metadata.RootType])
	loadEnvRoot := func(envName string) (*metadata.Metadata[metadata.RootType], error) {
		if root, ok := rootsByEnv[envName]; ok {
			return root, nil
		}
		metaDir := filepath.Join(mainDir, envName, "metadata")
		if envName == "staging" {
			metaDir = filepath.Join(stagingDir, "metadata")
		}
		tm, _, err := verifyRootChain(metaDir, "", now)
		if err != nil {
			return nil, err
		}
		rootsByEnv[envName] = tm.Root
		return tm.Root, nil
	}

	stagingCandidates := make(map[release.Digest][]verifiedHoldCandidate)
	var branchValid, liveValid, expiredHolds, skippedInvalid int

	handleInvalid := func(err error, skipDir bool) error {
		if !policy.skipInvalid {
			return err
		}
		skippedInvalid++
		fmt.Printf("::error::Skipping invalid holds branch entry: %v\n", err)
		if skipDir {
			return filepath.SkipDir
		}
		return nil
	}

	err := filepath.WalkDir(holdsDir, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relOS, err := filepath.Rel(holdsDir, fullPath)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(relOS)
		if rel == "." {
			return nil
		}
		if rel == ".git" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return handleInvalid(fmt.Errorf("symlinks are refused on holds branch: %s", rel), false)
		}
		if d.IsDir() {
			if !allowedDirs[rel] {
				return handleInvalid(fmt.Errorf("disallowed directory on holds branch (only <env>/holds/ is permitted): %s", rel), true)
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return handleInvalid(fmt.Errorf("non-regular file refused on holds branch: %s", rel), false)
		}
		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("stat %s on holds branch: %w", rel, err)
		}
		if info.Size() > maxHoldFileBytes {
			return handleInvalid(fmt.Errorf("file %s on holds branch exceeds %d-byte limit (got %d)", rel, maxHoldFileBytes, info.Size()), false)
		}

		if allowedTrigger != "" && rel == allowedTrigger {
			holdsRaw, err := os.ReadFile(fullPath)
			if err != nil {
				return fmt.Errorf("read holds trigger workflow %s: %w", rel, err)
			}
			mainRaw, err := os.ReadFile(filepath.Join(mainDir, filepath.FromSlash(allowedTrigger)))
			if err != nil {
				return fmt.Errorf("read main trigger workflow %s: %w", rel, err)
			}
			if !bytes.Equal(holdsRaw, mainRaw) {
				return handleInvalid(fmt.Errorf("trigger workflow %s on holds branch differs from main", rel), false)
			}
			return nil
		}

		matches := holdRelPathRe.FindStringSubmatch(rel)
		if matches == nil {
			return handleInvalid(fmt.Errorf("disallowed file on holds branch (only <env>/holds/<sha256>.json is permitted): %s", rel), false)
		}
		envName := matches[1]
		root, err := loadEnvRoot(envName)
		if err != nil {
			return handleInvalid(fmt.Errorf("load %s root from main for hold %s: %w", envName, rel, err), false)
		}

		raw, err := os.ReadFile(fullPath)
		if err != nil {
			return fmt.Errorf("read hold %s: %w", rel, err)
		}
		cand, active, err := verifySignedHoldFile(path.Base(rel), raw, root, now, policy)
		if err != nil {
			return handleInvalid(fmt.Errorf("%s: %w", rel, err), false)
		}
		if !active {
			expiredHolds++
			return nil
		}
		branchValid++
		if envName == "staging" {
			stagingCandidates[cand.digest] = append(stagingCandidates[cand.digest], *cand)
		}
		return nil
	})
	if err != nil {
		return err
	}

	if strings.TrimSpace(liveHoldsDir) != "" {
		entries, err := os.ReadDir(liveHoldsDir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("read live holds dir %s: %w", liveHoldsDir, err)
		}
		if len(entries) > 0 {
			stagingRoot, err := loadEnvRoot("staging")
			if err != nil {
				return fmt.Errorf("load staging root for live holds: %w", err)
			}
			for _, entry := range entries {
				name := entry.Name()
				if entry.IsDir() || !entry.Type().IsRegular() || !digestJSONNameRe.MatchString(name) {
					continue
				}
				info, err := entry.Info()
				if err != nil {
					return fmt.Errorf("stat live hold %s: %w", name, err)
				}
				if info.Size() > maxHoldFileBytes {
					fmt.Printf("::error::Skipping oversized live hold %s (%d bytes)\n", name, info.Size())
					skippedInvalid++
					continue
				}
				raw, err := os.ReadFile(filepath.Join(liveHoldsDir, name))
				if err != nil {
					return fmt.Errorf("read live hold %s: %w", name, err)
				}
				cand, active, err := verifySignedHoldFile(name, raw, stagingRoot, now, policy)
				if err != nil {
					fmt.Printf("::error::Skipping invalid live hold %s: %v\n", name, err)
					skippedInvalid++
					continue
				}
				if !active {
					expiredHolds++
					continue
				}
				liveValid++
				stagingCandidates[cand.digest] = append(stagingCandidates[cand.digest], *cand)
			}
		}
	}

	lifts, err := loadHoldLifts(stagingDir)
	if err != nil {
		return err
	}

	// Enforce: published holds = (valid live holds U valid holds on branch) - lifted.
	// When multiple unlifted holds exist for one digest, keep the one with the later expires.
	var published []verifiedHoldCandidate
	var liftedCount int
	digests := make([]string, 0, len(stagingCandidates))
	for d := range stagingCandidates {
		digests = append(digests, string(d))
	}
	slices.Sort(digests)
	for _, dStr := range digests {
		d := release.Digest(dStr)
		lift, hasLift := lifts[d]
		var best *verifiedHoldCandidate
		seenSHA := make(map[release.Digest]bool)
		for _, cand := range stagingCandidates[d] {
			if seenSHA[cand.holdSHA256] {
				continue
			}
			seenSHA[cand.holdSHA256] = true
			if hasLift && slices.Contains(lift.HoldSHA256, cand.holdSHA256) {
				liftedCount++
				continue
			}
			if best == nil ||
				cand.expiresAt.After(best.expiresAt) ||
				(cand.expiresAt.Equal(best.expiresAt) && cand.holdSHA256 > best.holdSHA256) {
				c := cand
				best = &c
			}
		}
		if best != nil {
			published = append(published, *best)
		}
	}

	if strings.TrimSpace(outActiveStagingHolds) != "" {
		if err := os.MkdirAll(outActiveStagingHolds, 0o755); err != nil {
			return fmt.Errorf("create active staging holds dir: %w", err)
		}
		existing, err := os.ReadDir(outActiveStagingHolds)
		if err != nil {
			return fmt.Errorf("read active staging holds dir: %w", err)
		}
		for _, e := range existing {
			if err := os.RemoveAll(filepath.Join(outActiveStagingHolds, e.Name())); err != nil {
				return fmt.Errorf("clean active staging holds dir: %w", err)
			}
		}
		for _, h := range published {
			dst := filepath.Join(outActiveStagingHolds, h.name)
			if err := os.WriteFile(dst, h.raw, 0o644); err != nil {
				return fmt.Errorf("write active hold %s: %w", h.name, err)
			}
		}
	}

	fmt.Printf("Verified holds branch: branch_valid=%d live_valid=%d expired=%d lifted=%d published_staging=%d skipped_invalid=%d\n",
		branchValid, liveValid, expiredHolds, liftedCount, len(published), skippedInvalid)
	return nil
}

type memReleaseStore struct {
	items map[string]releaseverifier.Release
}

func (s *memReleaseStore) Get(_ context.Context, name string) (releaseverifier.Release, bool, error) {
	rel, ok := s.items[name]
	return rel, ok, nil
}

func (s *memReleaseStore) List(_ context.Context) ([]releaseverifier.Release, error) {
	out := make([]releaseverifier.Release, 0, len(s.items))
	for _, r := range s.items {
		out = append(out, r)
	}
	return out, nil
}

func (s *memReleaseStore) Upsert(_ context.Context, rel releaseverifier.Release) (releaseverifier.Release, error) {
	if s.items == nil {
		s.items = make(map[string]releaseverifier.Release)
	}
	s.items[rel.Metadata.Name] = rel
	return rel, nil
}

func (s *memReleaseStore) Delete(_ context.Context, name string) error {
	delete(s.items, name)
	return nil
}

// parseNamespaceMap parses a release-verifier --namespace-map value
// (role=namespace,...) and checks it covers exactly the namespace roles.
func parseNamespaceMap(raw string) (map[string]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("%w: -namespace-map is required", releaseverifier.ErrInvalidNamespaceMap)
	}
	out := make(map[string]string)
	for _, entry := range strings.Split(raw, ",") {
		role, ns, ok := strings.Cut(strings.TrimSpace(entry), "=")
		role, ns = strings.TrimSpace(role), strings.TrimSpace(ns)
		if !ok || role == "" || ns == "" {
			return nil, fmt.Errorf("%w: invalid namespace mapping %q (expected role=namespace)", releaseverifier.ErrInvalidNamespaceMap, entry)
		}
		if _, dup := out[role]; dup {
			return nil, fmt.Errorf("%w: duplicate namespace mapping for role %q", releaseverifier.ErrInvalidNamespaceMap, role)
		}
		out[role] = ns
	}
	if err := releaseverifier.ValidateNamespaceMap(out); err != nil {
		return nil, err
	}
	return out, nil
}

func defaultStagingNamespaceMap() map[string]string {
	return map[string]string{
		releaseverifier.NamespaceRoleIssuer:  "allodium-dataplane-issuer",
		releaseverifier.NamespaceRoleStorage: "allodium-dataplane-storage",
		releaseverifier.NamespaceRoleCompute: "allodium-dataplane-compute",
	}
}

func verifyReleaseStatusHeld(feedDir, pinnedPath, channelStr string, minSeq int64, expectedDigest string) error {
	rel, err := pollRefusedRelease(feedDir, pinnedPath, channelStr, minSeq, string(releasetrust.ReasonHeld))
	if err != nil {
		return err
	}
	if rel.Status.Hold == nil {
		return errors.New("expected Release status.hold to be populated")
	}
	if expectedDigest != "" && rel.Status.Hold.Digest != expectedDigest {
		return fmt.Errorf("expected held digest %q, got %q", expectedDigest, rel.Status.Hold.Digest)
	}
	enc, _ := json.Marshal(rel.Status)
	fmt.Printf("Verified Release status held: name=%s status=%s\n", rel.Metadata.Name, string(enc))
	return nil
}

func verifyReleaseStatusRefused(feedDir, pinnedPath, channelStr string, minSeq int64, expectedReason string) error {
	if strings.TrimSpace(expectedReason) == "" {
		return errors.New("-expected-reason is required with -verify-release-refused")
	}
	rel, err := pollRefusedRelease(feedDir, pinnedPath, channelStr, minSeq, expectedReason)
	if err != nil {
		return err
	}
	enc, _ := json.Marshal(rel.Status)
	fmt.Printf("Verified Release status refused (%s): name=%s status=%s\n", expectedReason, rel.Metadata.Name, string(enc))
	return nil
}

// pollRefusedRelease polls a feed once, as an install's release-verifier
// does, and checks that it refuses the feed with the given reason.
func pollRefusedRelease(feedDir, pinnedPath, channelStr string, minSeq int64, expectedReason string) (releaseverifier.Release, error) {
	if pinnedPath == "" {
		pinnedPath = filepath.Join(feedDir, "metadata", "1.root.json")
	}
	pinnedRoot, err := os.ReadFile(pinnedPath)
	if err != nil {
		return releaseverifier.Release{}, fmt.Errorf("read pinned root: %w", err)
	}
	ch, err := release.ParseChannel(channelStr)
	if err != nil {
		return releaseverifier.Release{}, err
	}
	store := &memReleaseStore{}
	v, err := releaseverifier.NewVerifier(releaseverifier.Config{
		PinnedRoot:  pinnedRoot,
		MinSequence: minSeq,
		Channel:     ch,
		Render: releaseverifier.RenderOptions{
			NamespaceMap: defaultStagingNamespaceMap(),
		},
	}, releasetrust.NewFSRepository(os.DirFS(feedDir)), nil, store, nil, nil, nil)
	if err != nil {
		return releaseverifier.Release{}, fmt.Errorf("init release verifier: %w", err)
	}
	rel, err := v.PollOnce(context.Background())
	if err != nil {
		return releaseverifier.Release{}, fmt.Errorf("poll once: %w", err)
	}
	if rel.Status.Phase != releaseverifier.PhaseRefused {
		return releaseverifier.Release{}, fmt.Errorf("expected Release status phase=%q, got %q", releaseverifier.PhaseRefused, rel.Status.Phase)
	}
	if rel.Status.Reason != expectedReason {
		return releaseverifier.Release{}, fmt.Errorf("expected Release status reason=%q, got %q (message=%q)", expectedReason, rel.Status.Reason, rel.Status.Message)
	}
	return rel, nil
}

type HoldsIndex struct {
	Schema int                               `json:"schema"`
	Holds  map[release.Digest]release.Digest `json:"holds"`
}

func parseStrictHoldsIndex(raw []byte) (HoldsIndex, error) {
	if err := checkNoDuplicateJSONKeys(raw); err != nil {
		return HoldsIndex{}, fmt.Errorf("holds index JSON: %w", err)
	}
	var idx HoldsIndex
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&idx); err != nil {
		return HoldsIndex{}, fmt.Errorf("decode holds index: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return HoldsIndex{}, errors.New("trailing data after holds index JSON")
	}
	if idx.Schema != release.CurrentSchemaVersion {
		return HoldsIndex{}, fmt.Errorf("unsupported holds index schema %d (want %d)", idx.Schema, release.CurrentSchemaVersion)
	}
	if idx.Holds == nil {
		return HoldsIndex{}, errors.New("holds index missing required holds map")
	}
	for manifestDigest, holdDigest := range idx.Holds {
		if !manifestDigest.Valid() {
			return HoldsIndex{}, fmt.Errorf("invalid manifest digest %q in holds index", manifestDigest)
		}
		if !holdDigest.Valid() {
			return HoldsIndex{}, fmt.Errorf("invalid hold digest %q for %s in holds index", holdDigest, manifestDigest)
		}
	}
	canonical, err := json.Marshal(idx)
	if err != nil {
		return HoldsIndex{}, fmt.Errorf("marshal canonical holds index: %w", err)
	}
	if !bytes.Equal(raw, canonical) {
		return HoldsIndex{}, errors.New("holds index bytes are not canonical sorted-key JSON")
	}
	return idx, nil
}

func checkNoDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := checkJSONValueKeys(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

func checkJSONValueKeys(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('{'):
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("expected JSON object key string")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = struct{}{}
			if err := checkJSONValueKeys(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case json.Delim('['):
		for dec.More() {
			if err := checkJSONValueKeys(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	default:
		return nil
	}
}

func verifyPublishedHoldsIndex(feedDir, pinnedPath string) error {
	now := time.Now().UTC()
	metaDir := filepath.Join(feedDir, "metadata")
	tm, rootHistory, _, err := verifyRootChainHistory(metaDir, pinnedPath, now)
	if err != nil {
		return err
	}

	if _, err := os.Lstat(filepath.Join(metaDir, holdsIndexMetaKey)); !errors.Is(err, fs.ErrNotExist) {
		if err == nil {
			return fmt.Errorf("unversioned metadata/%s must not be published", holdsIndexMetaKey)
		}
		return fmt.Errorf("stat metadata/%s: %w", holdsIndexMetaKey, err)
	}

	tsRaw, err := os.ReadFile(filepath.Join(metaDir, "timestamp.json"))
	if err != nil {
		return fmt.Errorf("read timestamp.json: %w", err)
	}
	tsMeta, err := metadata.Timestamp().FromBytes(tsRaw)
	if err != nil {
		return fmt.Errorf("parse timestamp.json: %w", err)
	}
	if err := tm.Root.VerifyDelegate(metadata.TIMESTAMP, tsMeta); err != nil {
		return fmt.Errorf("verify timestamp signature: %w", err)
	}
	snapInfo := tsMeta.Signed.Meta["snapshot.json"]
	if snapInfo == nil || snapInfo.Version < 1 {
		return errors.New("timestamp.json missing valid snapshot.json entry")
	}
	latestSnapVer := snapInfo.Version

	entries, err := os.ReadDir(metaDir)
	if err != nil {
		return fmt.Errorf("read metadata dir: %w", err)
	}

	snapshotVersions := make(map[int64]string)
	indexVersions := make(map[int64]string)
	revocationVersions := make(map[int64]string)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if verStr, ok := strings.CutSuffix(name, ".snapshot.json"); ok {
			v, err := strconv.ParseInt(verStr, 10, 64)
			if err != nil || v < 1 {
				return fmt.Errorf("invalid versioned snapshot filename %q", name)
			}
			snapshotVersions[v] = filepath.Join(metaDir, name)
		}
		if verStr, ok := strings.CutSuffix(name, "."+holdsIndexMetaKey); ok {
			v, err := strconv.ParseInt(verStr, 10, 64)
			if err != nil || v < 1 {
				return fmt.Errorf("invalid versioned holds-index filename %q", name)
			}
			indexVersions[v] = filepath.Join(metaDir, name)
		}
		if verStr, ok := strings.CutSuffix(name, "."+revocationsMetaKey); ok {
			v, err := strconv.ParseInt(verStr, 10, 64)
			if err != nil || v < 1 {
				return fmt.Errorf("invalid versioned revocation list filename %q", name)
			}
			revocationVersions[v] = filepath.Join(metaDir, name)
		}
	}

	if _, ok := snapshotVersions[latestSnapVer]; !ok {
		return fmt.Errorf("latest snapshot metadata/%d.snapshot.json is missing", latestSnapVer)
	}

	sortedSnapVers := make([]int64, 0, len(snapshotVersions))
	for v := range snapshotVersions {
		sortedSnapVers = append(sortedSnapVers, v)
	}
	slices.Sort(sortedSnapVers)

	verifiedIndexVers := make(map[int64]bool)
	var latestIndex HoldsIndex
	listedRevocations := make(map[int64]*metadata.MetaFiles)
	for _, v := range sortedSnapVers {
		snapRaw, err := os.ReadFile(snapshotVersions[v])
		if err != nil {
			return fmt.Errorf("read snapshot v%d: %w", v, err)
		}
		snapMeta, err := metadata.Snapshot().FromBytes(snapRaw)
		if err != nil {
			return fmt.Errorf("parse snapshot v%d: %w", v, err)
		}
		if snapMeta.Signed.Version != v {
			return fmt.Errorf("snapshot v%d has signed.version=%d", v, snapMeta.Signed.Version)
		}
		// Verify the newest snapshot against the latest root. Older retained
		// snapshots (N-1, N-2) are authenticated against the verified root
		// chain newest-first so an online key rotation does not jam publishing
		// while still rejecting unauthenticated retained snapshots.
		if v == latestSnapVer {
			if err := tm.Root.VerifyDelegate(metadata.SNAPSHOT, snapMeta); err != nil {
				return fmt.Errorf("verify snapshot v%d signature: %w", v, err)
			}
		} else {
			var verifiedByRoot bool
			var lastErr error
			for i := len(rootHistory) - 1; i >= 0; i-- {
				if err := rootHistory[i].VerifyDelegate(metadata.SNAPSHOT, snapMeta); err == nil {
					verifiedByRoot = true
					break
				} else {
					lastErr = err
				}
			}
			if !verifiedByRoot {
				return fmt.Errorf("verify retained snapshot v%d signature against committed root chain: %w", v, lastErr)
			}
		}
		listedRevocations[v] = snapMeta.Signed.Meta[revocationsMetaKey]
		idxMeta := snapMeta.Signed.Meta[holdsIndexMetaKey]
		if idxMeta == nil {
			if v == latestSnapVer {
				return fmt.Errorf("latest snapshot v%d missing required %s meta entry", v, holdsIndexMetaKey)
			}
			continue
		}
		if idxMeta.Version != v {
			return fmt.Errorf("snapshot v%d %s meta version=%d (want %d)", v, holdsIndexMetaKey, idxMeta.Version, v)
		}
		if idxMeta.Length <= 0 {
			return fmt.Errorf("snapshot v%d %s meta length=%d (want > 0)", v, holdsIndexMetaKey, idxMeta.Length)
		}
		wantHash := idxMeta.Hashes["sha256"]
		if len(wantHash) != sha256.Size {
			return fmt.Errorf("snapshot v%d %s missing valid sha256 hash", v, holdsIndexMetaKey)
		}
		idxPath, ok := indexVersions[v]
		if !ok {
			return fmt.Errorf("snapshot v%d lists %s v%d, but metadata/%d.%s is missing", v, holdsIndexMetaKey, v, v, holdsIndexMetaKey)
		}
		idxRaw, err := os.ReadFile(idxPath)
		if err != nil {
			return fmt.Errorf("read metadata/%d.%s: %w", v, holdsIndexMetaKey, err)
		}
		if int64(len(idxRaw)) != idxMeta.Length {
			return fmt.Errorf("metadata/%d.%s length=%d, snapshot meta wants %d", v, holdsIndexMetaKey, len(idxRaw), idxMeta.Length)
		}
		sum := sha256.Sum256(idxRaw)
		if !bytes.Equal(sum[:], wantHash) {
			return fmt.Errorf("metadata/%d.%s sha256 mismatch against snapshot v%d", v, holdsIndexMetaKey, v)
		}
		idx, err := parseStrictHoldsIndex(idxRaw)
		if err != nil {
			return fmt.Errorf("metadata/%d.%s: %w", v, holdsIndexMetaKey, err)
		}
		verifiedIndexVers[v] = true
		if v == latestSnapVer {
			latestIndex = idx
		}
	}

	for v := range indexVersions {
		if !verifiedIndexVers[v] {
			return fmt.Errorf("orphan metadata/%d.%s has no matching snapshot listing %s", v, holdsIndexMetaKey, holdsIndexMetaKey)
		}
	}

	if err := verifyPublishedRevocationLists(feedDir, latestSnapVer, listedRevocations, revocationVersions); err != nil {
		return err
	}

	publishedHolds := make(map[release.Digest]release.Digest)
	holdsDir := filepath.Join(feedDir, "holds")
	dirInfo, err := os.Lstat(holdsDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("stat holds/: %w", err)
	}
	if err == nil {
		if dirInfo.Mode()&fs.ModeSymlink != 0 || !dirInfo.IsDir() {
			return errors.New("published holds/ must be a regular directory")
		}
		holdEntries, err := os.ReadDir(holdsDir)
		if err != nil {
			return fmt.Errorf("read published holds/: %w", err)
		}
		policy := holdPolicy{
			maxWindow:     maxHoldDuration,
			maxFutureSkew: maxHoldClockSkew,
		}
		for _, entry := range holdEntries {
			name := entry.Name()
			if entry.Type()&fs.ModeSymlink != 0 || entry.IsDir() || !entry.Type().IsRegular() {
				return fmt.Errorf("published holds/%s must be a regular file", name)
			}
			if !digestJSONNameRe.MatchString(name) {
				return fmt.Errorf("published holds/%s has invalid filename (expected <64-hex>.json)", name)
			}
			raw, err := os.ReadFile(filepath.Join(holdsDir, name))
			if err != nil {
				return fmt.Errorf("read published holds/%s: %w", name, err)
			}
			cand, active, err := verifySignedHoldFile(name, raw, tm.Root, now, policy)
			if err != nil {
				return fmt.Errorf("published holds/%s invalid: %w", name, err)
			}
			if !active {
				return fmt.Errorf("published holds/%s is expired and must not be published", name)
			}
			publishedHolds[cand.digest] = cand.holdSHA256
		}
	}

	for manifestDigest, wantHoldSHA := range latestIndex.Holds {
		gotHoldSHA, ok := publishedHolds[manifestDigest]
		if !ok {
			return fmt.Errorf("holds index lists %s (%s), but holds/%s.json is missing", manifestDigest, wantHoldSHA, manifestDigest.Hex())
		}
		if gotHoldSHA != wantHoldSHA {
			return fmt.Errorf("holds index digest mismatch for %s: got %s, want %s", manifestDigest, gotHoldSHA, wantHoldSHA)
		}
	}
	for manifestDigest, gotHoldSHA := range publishedHolds {
		if _, ok := latestIndex.Holds[manifestDigest]; !ok {
			return fmt.Errorf("published holds/%s.json (%s) is missing from holds index", manifestDigest.Hex(), gotHoldSHA)
		}
	}

	retained := make([]int64, 0, len(verifiedIndexVers))
	for v := range verifiedIndexVers {
		retained = append(retained, v)
	}
	slices.Sort(retained)
	fmt.Printf("Verified published holds index: snapshot=v%d index=metadata/%d.%s holds=%d retained_indexes=%v\n",
		latestSnapVer, latestSnapVer, holdsIndexMetaKey, len(latestIndex.Holds), retained)
	return nil
}

// verifyPublishedRevocationLists checks that every published snapshot that lists
// revocations.json finds its versioned copy, that the newest snapshot lists the
// served revocations.json, and that no copy is published that nothing lists.
func verifyPublishedRevocationLists(feedDir string, latestSnapVer int64, listed map[int64]*metadata.MetaFiles, copies map[int64]string) error {
	latest := listed[latestSnapVer]
	if latest == nil {
		return fmt.Errorf("latest snapshot v%d missing required %s meta entry (the entry can never be dropped once published)", latestSnapVer, revocationsMetaKey)
	}
	served, err := os.ReadFile(filepath.Join(feedDir, revocationsMetaKey))
	if err != nil {
		return fmt.Errorf("read %s: %w", revocationsMetaKey, err)
	}
	if err := checkMetaFileBytes(served, latest); err != nil {
		return fmt.Errorf("%s does not match latest snapshot v%d: %w", revocationsMetaKey, latestSnapVer, err)
	}

	// The newest snapshot that lists a version decides which bytes its copy has.
	newestListing := make(map[int64]int64)
	for snapVer, entry := range listed {
		if entry != nil {
			newestListing[entry.Version] = max(newestListing[entry.Version], snapVer)
		}
	}
	for snapVer, entry := range listed {
		if entry == nil {
			continue
		}
		copyPath, ok := copies[entry.Version]
		if !ok {
			return fmt.Errorf("snapshot v%d lists %s v%d, but metadata/%d.%s is missing", snapVer, revocationsMetaKey, entry.Version, entry.Version, revocationsMetaKey)
		}
		raw, err := os.ReadFile(copyPath)
		if err != nil {
			return fmt.Errorf("read metadata/%d.%s: %w", entry.Version, revocationsMetaKey, err)
		}
		err = checkMetaFileBytes(raw, entry)
		if err != nil && snapVer != newestListing[entry.Version] {
			// Only the signatures of this version changed (the CLI refuses other
			// content under a published version). One path cannot hold both files.
			// Failing here would stop every later publish, so warn instead.
			fmt.Printf("::warning::metadata/%d.%s was signed again without a new version; clients with a cached timestamp for snapshot v%d are refused until it expires from their cache: %v\n",
				entry.Version, revocationsMetaKey, snapVer, err)
			continue
		}
		if err != nil {
			return fmt.Errorf("metadata/%d.%s does not match snapshot v%d: %w", entry.Version, revocationsMetaKey, snapVer, err)
		}
	}
	retained := make([]int64, 0, len(copies))
	for v := range copies {
		if _, ok := newestListing[v]; !ok {
			return fmt.Errorf("orphan metadata/%d.%s is not listed by any published snapshot", v, revocationsMetaKey)
		}
		retained = append(retained, v)
	}
	slices.Sort(retained)
	fmt.Printf("Verified published revocation list: snapshot=v%d list=metadata/%d.%s retained_lists=%v\n",
		latestSnapVer, latest.Version, revocationsMetaKey, retained)
	return nil
}

func checkMetaFileBytes(raw []byte, entry *metadata.MetaFiles) error {
	if int64(len(raw)) != entry.Length {
		return fmt.Errorf("length %d, snapshot lists %d", len(raw), entry.Length)
	}
	sum := sha256.Sum256(raw)
	if !bytes.Equal(sum[:], entry.Hashes["sha256"]) {
		return errors.New("sha256 differs from the snapshot entry")
	}
	return nil
}

func verifyTargets(
	repoDir string,
	targetsMeta *metadata.Metadata[metadata.TargetsType],
	sigsumCfg releasetrust.SigsumConfig,
	channel release.Channel,
	minSeq int64,
	revocations release.RevocationList,
) (int, channelReleases, error) {
	paths := make([]string, 0, len(targetsMeta.Signed.Targets))
	for p := range targetsMeta.Signed.Targets {
		paths = append(paths, p)
	}
	slices.Sort(paths)

	var matchingChannel int
	var latest channelReleases
	for _, p := range paths {
		tf := targetsMeta.Signed.Targets[p]
		manifest, err := verifySingleTarget(repoDir, p, tf, sigsumCfg)
		if err != nil {
			return 0, channelReleases{}, fmt.Errorf("target %s: %w", p, err)
		}
		if manifest.Channel != channel {
			continue
		}
		matchingChannel++
		if manifest.Sequence > latest.newest.Sequence {
			latest.newest = manifest
		}
		digest := release.Digest("sha256:" + hex.EncodeToString(tf.Hashes[release.HashSHA256]))
		if !revocations.IsRevoked(digest) && (latest.left == nil || manifest.Sequence > latest.left.Sequence) {
			left := manifest
			latest.left = &left
		}
	}
	if matchingChannel == 0 {
		return 0, channelReleases{}, fmt.Errorf("no releases found on channel %q", channel)
	}
	if latest.newest.Sequence < minSeq {
		return 0, channelReleases{}, fmt.Errorf("highest %q sequence %d is below required minimum %d", channel, latest.newest.Sequence, minSeq)
	}
	return len(paths), latest, nil
}

func verifyLatestCharts(repoDir string, manifest release.Manifest) (int, error) {
	return renderCharts(repoDir, manifest, defaultStagingNamespaceMap())
}

func renderCharts(repoDir string, manifest release.Manifest, nsMap map[string]string) (int, error) {
	hasChart := false
	for _, comp := range manifest.Components {
		if comp.Chart != nil {
			hasChart = true
			break
		}
	}
	if !hasChart {
		return 0, nil
	}
	src := releaseverifier.NewRepoChartSource(releasetrust.NewFSRepository(os.DirFS(repoDir)), "charts")
	objs, err := releaseverifier.RenderManifest(context.Background(), manifest, src, releaseverifier.RenderOptions{
		NamespaceMap: nsMap,
	})
	if err != nil {
		return 0, fmt.Errorf("render charts for %s (seq %d): %w", manifest.Version, manifest.Sequence, err)
	}
	if len(objs) == 0 {
		return 0, fmt.Errorf("render charts for %s (seq %d): rendered 0 Kubernetes objects", manifest.Version, manifest.Sequence)
	}
	return len(objs), nil
}

func verifySingleTarget(repoDir, path string, tf *metadata.TargetFiles, sigsumCfg releasetrust.SigsumConfig) (release.Manifest, error) {
	if tf == nil || tf.Custom == nil {
		return release.Manifest{}, errors.New("missing target custom metadata")
	}
	custom, err := release.ParseTargetCustom(*tf.Custom)
	if err != nil {
		return release.Manifest{}, err
	}
	hashes := make(map[string]string, len(tf.Hashes))
	for alg, raw := range tf.Hashes {
		hashes[alg] = hex.EncodeToString(raw)
	}
	target := release.Target{
		Path:   path,
		Length: tf.Length,
		Hashes: hashes,
		Custom: custom,
	}
	if err := target.Validate(); err != nil {
		return release.Manifest{}, err
	}

	plainPath := filepath.Join(repoDir, "targets", filepath.FromSlash(path))
	raw, err := os.ReadFile(plainPath)
	if err != nil {
		return release.Manifest{}, fmt.Errorf("read %s: %w", plainPath, err)
	}
	shaHex := hashes[release.HashSHA256]
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != shaHex {
		return release.Manifest{}, fmt.Errorf("sha256 mismatch for %s", plainPath)
	}
	if int64(len(raw)) != tf.Length {
		return release.Manifest{}, fmt.Errorf("length mismatch for %s: got %d want %d", plainPath, len(raw), tf.Length)
	}

	dir, base := filepath.Split(filepath.FromSlash(path))
	hashedPath := filepath.Join(repoDir, "targets", dir, shaHex+"."+base)
	hashedRaw, err := os.ReadFile(hashedPath)
	if err != nil {
		return release.Manifest{}, fmt.Errorf("read consistent-snapshot target %s: %w", hashedPath, err)
	}
	if !bytes.Equal(raw, hashedRaw) {
		return release.Manifest{}, fmt.Errorf("consistent-snapshot target %s differs from plain target", hashedPath)
	}

	manifest, err := target.Unwrap(raw)
	if err != nil {
		return release.Manifest{}, err
	}
	if err := manifest.ValidateForUpdater(releasetrust.UpdaterVersion); err != nil {
		return release.Manifest{}, err
	}

	if sigsumCfg.Mode == releasetrust.LogProofRequired {
		if target.Custom.SigsumProof == "" {
			return release.Manifest{}, errors.New("sigsum proof required by root but target has no sigsum_proof path")
		}
		proofRaw, err := os.ReadFile(filepath.Join(repoDir, "targets", filepath.FromSlash(target.Custom.SigsumProof)))
		if err != nil {
			return release.Manifest{}, fmt.Errorf("read sigsum proof: %w", err)
		}
		pol, keys, err := releasetrust.ParseSigsumConfig(sigsumCfg)
		if err != nil {
			return release.Manifest{}, err
		}
		if err := releasetrust.VerifySigsumProof(raw, proofRaw, pol, keys); err != nil {
			return release.Manifest{}, err
		}
	}

	return manifest, nil
}
