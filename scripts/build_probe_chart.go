package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
)

const defaultProbeConfigMap = "allodium-release-dryrun-probe"

func isSafeToken(s string) bool {
	if s == "" || s == "." || strings.Contains(s, "..") || strings.ContainsAny(s, "/\\") {
		return false
	}
	return strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}) < 0
}

func buildDryRunChartTGZ(chartName, chartVersion, probeConfigMap string) ([]byte, string, error) {
	files := map[string]string{
		chartName + "/Chart.yaml":  "apiVersion: v2\nname: " + chartName + "\nversion: " + chartVersion + "\n",
		chartName + "/values.yaml": "releaseVersion: " + chartVersion + "\n",
		chartName + "/templates/dryrun-probe-configmap.yaml": strings.Join([]string{
			"apiVersion: v1",
			"kind: ConfigMap",
			"metadata:",
			"  name: " + probeConfigMap,
			"  labels:",
			"    app.kubernetes.io/name: " + chartName,
			"data:",
			"  version: {{ .Values.releaseVersion | quote }}",
		}, "\n") + "\n",
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.ModTime = time.Unix(0, 0).UTC()
	gz.OS = 255 // unknown/platform-independent per RFC 1952
	tw := tar.NewWriter(gz)

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)

	for _, name := range names {
		data := []byte(files[name])
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(data)),
			ModTime:  time.Unix(0, 0).UTC(),
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, "", err
		}
		if _, err := tw.Write(data); err != nil {
			return nil, "", err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, "", err
	}
	if err := gz.Close(); err != nil {
		return nil, "", err
	}

	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, "sha256:" + hex.EncodeToString(sum[:]), nil
}

func main() {
	chartName := flag.String("name", "allodium-dataplane-compute", "Helm chart name")
	chartVersion := flag.String("version", "", "Helm chart version (required)")
	probeConfigMap := flag.String("configmap", defaultProbeConfigMap, "probe ConfigMap metadata.name")
	outPath := flag.String("out", "", "output .tgz path (required)")
	flag.Parse()

	name := strings.TrimSpace(*chartName)
	version := strings.TrimSpace(*chartVersion)
	cmName := strings.TrimSpace(*probeConfigMap)
	out := strings.TrimSpace(*outPath)
	if !isSafeToken(name) || !isSafeToken(version) || !isSafeToken(cmName) || out == "" {
		fmt.Fprintln(os.Stderr, "usage: build_probe_chart.go -name <chart> -version <ver> -out <path.tgz> [-configmap <name>]")
		os.Exit(2)
	}

	raw, digest, err := buildDryRunChartTGZ(name, version, cmName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build probe chart: %v\n", err)
		os.Exit(1)
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir output dir: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(out, raw, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", out, err)
		os.Exit(1)
	}
	fmt.Printf("%s  %s (%d bytes)\n", digest, out, len(raw))
}
