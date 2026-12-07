package main

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// writeTree writes files under a fresh directory and returns it.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// roundTrip runs one request through the run() the binary's main does, under the context main
// builds from the environment, over on-disk pipes, and decodes the response.
func roundTrip(t *testing.T, req plugin.Request) plugin.Response {
	t.Helper()
	req.Protocol = plugin.ProtocolVersion
	line, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	in, err := os.CreateTemp(t.TempDir(), "in")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := in.Write(append(line, '\n')); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	out, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	if err := run(analyzerContext(context.Background()), in, out); err != nil {
		t.Fatalf("run returned a hard error: %v", err)
	}
	if _, err := out.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(out); err != nil {
		t.Fatal(err)
	}
	var resp plugin.Response
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &resp); err != nil {
		t.Fatalf("decode response: %v\nraw: %s", err, buf.String())
	}
	if resp.Error != "" {
		t.Fatalf("response carried a hard error: %s", resp.Error)
	}
	return resp
}

// warmedKinds is the run-cache entries the warm stores.
var warmedKinds = []string{"index", "ingresses", "buildpackages", "versions", "callgraph", "installsurfaces"}

// coldRequiredKinds is the warmed kinds the cold advisories must store, so the fixture exercises
// each.
var coldRequiredKinds = warmedKinds

// runCacheEntries is the warmed kinds' entries in dir, each by name with its file.
func runCacheEntries(t *testing.T, dir string) map[string]os.FileInfo {
	t.Helper()
	des, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]os.FileInfo{}
	for _, de := range des {
		n := de.Name()
		if i := strings.LastIndex(n, "-"); i < 0 || !slices.Contains(warmedKinds, n[:i]) {
			continue
		}
		fi, err := os.Stat(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		out[n] = fi
	}
	return out
}

// TestWarmRunCacheKeyParityOverTheWire pins, over the protocol the host speaks and with the run
// cache reaching the analyzer the way the host passes it, that every advisory op after a warm finds
// the warm's call graphs, parse products and version read: none is replaced and none is added,
// whatever the advisory's own request fields hold, for each combination of strict and the entry
// override.
func TestWarmRunCacheKeyParityOverTheWire(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"package.json":      `{"name":"app","version":"1.0.0","dependencies":{"qs":"6.7.0"}}`,
		"package-lock.json": `{"name":"app","lockfileVersion":3,"requires":true,"packages":{"":{"name":"app","version":"1.0.0"}}}`,
		"index.js":          "const qs = require('qs');\nconst http = require('http');\nhttp.createServer((req, res) => res.end(JSON.stringify(qs.parse(req.url)))).listen(3000);\n",
	})
	depCache := t.TempDir()
	overrides, err := plugin.ParseEntryOverrides("!js:bin:tool")
	if err != nil {
		t.Fatal(err)
	}
	override := overrides[plugin.EntryLaneJS]
	for _, scan := range []struct {
		name     string
		strict   bool
		override *plugin.EntryOverride
		steps    int
	}{
		{"plain", false, nil, 5},
		{"strict", true, nil, 5},
		{"override, strict", true, &override, 6},
		{"override, not strict", false, &override, 6},
	} {
		t.Run(scan.name, func(t *testing.T) {
			advisories := func() {
				for _, adv := range []struct {
					vulnID, purl, pkg, symbol string
					env                       map[string]string
				}{
					{"GHSA-0000-0000-0001", "pkg:npm/qs@6.7.0", "pkg:npm/qs@6.7.0", "qs.parse", nil},
					{"GHSA-0000-0000-0002", "pkg:npm/qs", "", "qs.stringify", map[string]string{"node": "18"}},
				} {
					for _, req := range []plugin.Request{
						{Op: plugin.OpResolveVersions, ResolveVersions: &plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: adv.pkg, Strict: scan.strict}},
						{Op: plugin.OpResolveVersionsBatch, ResolveVersionsBatch: &plugin.ResolveVersionsBatchRequest{BuildDir: dir, Coordinates: []string{adv.purl, "qs"}, Strict: scan.strict}},
						{Op: plugin.OpResolveSymbols, ResolveSymbols: &plugin.ResolveSymbolsRequest{BuildDir: dir, GoWork: "go.work", PURL: adv.purl, AdvisorySymbols: []string{adv.symbol},
							VulnID: adv.vulnID, TargetEnv: adv.env, Package: adv.pkg, PackageVersions: []string{"6.7.0"}, DependencyCache: depCache, Strict: scan.strict}},
						{Op: plugin.OpCallGraph, CallGraph: &plugin.CallGraphRequest{BuildDir: dir, GoWork: "go.work", Algorithm: "cha", DependencyCache: depCache, Strict: scan.strict}},
						{Op: plugin.OpReachability, Reachability: &plugin.ReachabilityRequest{BuildDir: dir, VulnID: adv.vulnID, Symbols: []string{adv.symbol}, Package: adv.pkg,
							TargetEnv: adv.env, DependencyCache: depCache, LibraryEntrypoints: &plugin.LibraryEntrypoints{}, EntryOverride: scan.override, Strict: scan.strict}},
						{Op: plugin.OpFindIngresses, FindIngresses: &plugin.FindIngressesRequest{BuildDir: dir, GoWork: "go.work"}},
						{Op: plugin.OpIndexSymbols, IndexSymbols: &plugin.IndexSymbolsRequest{BuildDir: dir, GoWork: "go.work"}},
						{Op: plugin.OpComputeTaint, ComputeTaint: &plugin.ComputeTaintRequest{BuildDir: dir, Sinks: []string{adv.symbol}, DependencyCache: depCache, Strict: scan.strict}},
					} {
						roundTrip(t, req)
					}
				}
			}

			coldCache := t.TempDir()
			t.Setenv(envRunCacheDir, coldCache)
			advisories()
			cold := runCacheEntries(t, coldCache)
			for _, k := range coldRequiredKinds {
				if !slices.ContainsFunc(slices.Collect(maps.Keys(cold)), func(n string) bool { return strings.HasPrefix(n, k+"-") }) {
					t.Fatalf("cold advisories store no %s entry; the fixture no longer exercises it", k)
				}
			}

			cache := t.TempDir()
			t.Setenv(envRunCacheDir, cache)
			resp := roundTrip(t, plugin.Request{Op: plugin.OpWarmRunCache, WarmRunCache: &plugin.WarmRunCacheRequest{BuildDir: dir, DependencyCache: depCache,
				Strict: scan.strict, EntryOverride: scan.override}})
			if resp.WarmRunCache == nil || len(resp.WarmRunCache.Steps) != scan.steps {
				t.Fatalf("warm response = %+v, want %d steps", resp.WarmRunCache, scan.steps)
			}
			for _, s := range resp.WarmRunCache.Steps {
				if s.Outcome != plugin.WarmStored {
					t.Errorf("step %s = %s %s, want stored", s.Kind, s.Outcome, s.Detail)
				}
			}
			warmed := runCacheEntries(t, cache)
			for n := range cold {
				if _, ok := warmed[n]; !ok {
					t.Errorf("cold advisories store %s, which the warm did not", n)
				}
			}

			advisories()
			for n, fi := range runCacheEntries(t, cache) {
				was, ok := warmed[n]
				switch {
				case !ok:
					t.Errorf("an advisory op stored %s after the warm", n)
				case !os.SameFile(was, fi):
					t.Errorf("an advisory op replaced the warm's %s", n)
				}
			}
		})
	}
}

// TestWarmRunCacheMissingPayloadIsHardError pins that a warm_run_cache op with no per-op payload is a
// hard failure, as for every other op.
func TestWarmRunCacheMissingPayloadIsHardError(t *testing.T) {
	if _, err := dispatch(context.Background(), plugin.Request{Op: plugin.OpWarmRunCache}); err == nil {
		t.Fatal("warm_run_cache with no payload must be a hard error")
	}
}
