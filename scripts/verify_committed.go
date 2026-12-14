package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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

func main() {
	repoDir := flag.String("repo", "", "path to committed TUF repository directory (e.g. staging)")
	channelStr := flag.String("channel", string(release.ChannelStable), "required release channel")
	minSeq := flag.Int64("min-sequence", 1, "minimum release sequence required")
	upgradeMode := flag.Bool("verify-stateful-upgrade", false, "verify stateful releasetrust.Verify upgrade from -prev-dir to -next-dir")
	prevDir := flag.String("prev-dir", "", "previous live feed directory (for -verify-stateful-upgrade)")
	nextDir := flag.String("next-dir", "", "newly assembled feed directory (for -verify-stateful-upgrade)")
	pinnedRootPath := flag.String("pinned-root", "", "pinned root path (defaults to <repo>/metadata/1.root.json)")
	flag.Parse()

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
		RunningUpdater: release.CurrentSchemaVersion,
		Now:            func() time.Time { return prevNow },
	})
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
		RunningUpdater: release.CurrentSchemaVersion,
		State:          prevRes.State,
		Now:            func() time.Time { return now },
	})
	if err != nil {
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

	if err := verifyHolds(repoDir, tm.Root, now); err != nil {
		return err
	}

	count, latestManifest, err := verifyTargets(repoDir, targetsMeta, *sigsumCfg, ch, minSeq)
	if err != nil {
		return err
	}

	rendered, err := verifyLatestCharts(repoDir, latestManifest)
	if err != nil {
		return err
	}

	fmt.Printf("Verified committed staging metadata: root=v%d targets=v%d revocations=v%d sigsum=%s releases=%d latest=%s(seq=%d) rendered_objects=%d\n",
		tm.Root.Signed.Version, targetsMeta.Signed.Version, revList.Version, sigsumCfg.Mode, count, latestManifest.Version, latestManifest.Sequence, rendered)
	return nil
}

func verifyRootChain(metaDir, pinnedPath string, now time.Time) (*trustedmetadata.TrustedMetadata, string, error) {
	if pinnedPath == "" {
		pinnedPath = filepath.Join(metaDir, "1.root.json")
	}
	pinnedBytes, err := os.ReadFile(pinnedPath)
	if err != nil {
		return nil, "", fmt.Errorf("read pinned root %s: %w", pinnedPath, err)
	}
	tm, err := trustedmetadata.New(pinnedBytes)
	if err != nil {
		return nil, "", fmt.Errorf("verify pinned root: %w", err)
	}
	tm.RefTime = now

	latestPath := pinnedPath
	for nextVer := tm.Root.Signed.Version + 1; ; nextVer++ {
		nextPath := filepath.Join(metaDir, fmt.Sprintf("%d.root.json", nextVer))
		raw, err := os.ReadFile(nextPath)
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("read root v%d: %w", nextVer, err)
		}
		if _, err := tm.UpdateRoot(raw); err != nil {
			return nil, "", fmt.Errorf("verify root v%d: %w", nextVer, err)
		}
		latestPath = nextPath
	}
	if tm.Root.Signed.IsExpired(now) {
		return nil, "", fmt.Errorf("root v%d expired at %s", tm.Root.Signed.Version, tm.Root.Signed.Expires.Format(time.RFC3339))
	}
	if !tm.Root.Signed.ConsistentSnapshot {
		return nil, "", errors.New("root must enable consistent_snapshot")
	}
	return tm, latestPath, nil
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

func verifyHolds(repoDir string, root *metadata.Metadata[metadata.RootType], now time.Time) error {
	holdsDir := filepath.Join(repoDir, "holds")
	entries, err := os.ReadDir(holdsDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read holds/: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(holdsDir, entry.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		h, err := releasetrust.ParseHold(raw)
		if err != nil {
			return fmt.Errorf("parse hold %s: %w", entry.Name(), err)
		}
		expectedPath, err := releasetrust.HoldPath(h.Digest)
		if err != nil {
			return fmt.Errorf("hold %s digest: %w", entry.Name(), err)
		}
		if filepath.Base(expectedPath) != entry.Name() {
			return fmt.Errorf("hold filename %q does not match digest %s", entry.Name(), h.Digest)
		}
		if _, active := releasetrust.VerifyHold(raw, h.Digest, root, now); !active {
			if exp, parseErr := time.Parse(time.RFC3339, h.Expires); parseErr == nil && now.Before(exp) {
				return fmt.Errorf("hold %s failed signature verification", entry.Name())
			}
		}
	}
	return nil
}

func verifyTargets(
	repoDir string,
	targetsMeta *metadata.Metadata[metadata.TargetsType],
	sigsumCfg releasetrust.SigsumConfig,
	channel release.Channel,
	minSeq int64,
) (int, release.Manifest, error) {
	paths := make([]string, 0, len(targetsMeta.Signed.Targets))
	for p := range targetsMeta.Signed.Targets {
		paths = append(paths, p)
	}
	slices.Sort(paths)

	var matchingChannel int
	var maxChannelSeq int64
	var latestManifest release.Manifest
	for _, p := range paths {
		tf := targetsMeta.Signed.Targets[p]
		manifest, err := verifySingleTarget(repoDir, p, tf, sigsumCfg)
		if err != nil {
			return 0, release.Manifest{}, fmt.Errorf("target %s: %w", p, err)
		}
		if manifest.Channel == channel {
			matchingChannel++
			if manifest.Sequence > maxChannelSeq {
				maxChannelSeq = manifest.Sequence
				latestManifest = manifest
			}
		}
	}
	if matchingChannel == 0 {
		return 0, release.Manifest{}, fmt.Errorf("no releases found on channel %q", channel)
	}
	if maxChannelSeq < minSeq {
		return 0, release.Manifest{}, fmt.Errorf("highest %q sequence %d is below required minimum %d", channel, maxChannelSeq, minSeq)
	}
	return len(paths), latestManifest, nil
}

func verifyLatestCharts(repoDir string, manifest release.Manifest) (int, error) {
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
	objs, err := releaseverifier.RenderManifest(context.Background(), manifest, src, releaseverifier.RenderOptions{})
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
	if err := manifest.ValidateForUpdater(release.CurrentSchemaVersion); err != nil {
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
