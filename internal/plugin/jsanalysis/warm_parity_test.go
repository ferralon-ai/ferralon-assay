package jsanalysis

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// warmedKinds is the run-cache entries the warm stores: the build's parse products and version read,
// the call graph, and the install surfaces the version read and the dependency layout read.
var warmedKinds = []string{"index", "ingresses", "buildpackages", "versions", "callgraph", "installsurfaces"}

// parseKinds is the build's parse products.
var parseKinds = []string{"index", "ingresses", "buildpackages"}

// buildKinds is the entries keyed by the build dir alone, its parse products and version read, which
// every fill of the warm stores first.
var buildKinds = append(slices.Clone(parseKinds), "versions")

// warmAdvisory is one advisory's call-graph reads, every per-advisory request field set to that
// advisory's value, so a field that reached a call-graph key would miss the warm.
type warmAdvisory struct {
	vulnID, purl, pkg, symbol, sink, algorithm, goWork string
	versions                                           []string
	targetEnv                                          map[string]string
	entry                                              *plugin.LibraryEntrypoints
}

var warmAdvisories = []warmAdvisory{
	{vulnID: "GHSA-0000-0000-0001", purl: "pkg:npm/qs@6.7.0", pkg: "pkg:npm/qs@6.7.0", symbol: "qs.parse", sink: "qs.parse"},
	{vulnID: "GHSA-0000-0000-0002", purl: "pkg:npm/body-parser", symbol: "body-parser.urlencoded", sink: "urlencoded", algorithm: "cha", goWork: "go.work",
		versions: []string{"1.19.0"}, targetEnv: map[string]string{"node": "18"}, entry: &plugin.LibraryEntrypoints{Mode: plugin.LibraryEntrypointsAuto}},
}

// warmScan is the scan-wide settings an advisory's call-graph reads are keyed by besides the build
// and its dependency cache.
type warmScan struct {
	name     string
	strict   bool
	override *plugin.EntryOverride
}

func warmScans(t *testing.T) []warmScan {
	t.Helper()
	overrides, err := plugin.ParseEntryOverrides("!js:bin:tool")
	if err != nil {
		t.Fatal(err)
	}
	o := overrides[plugin.EntryLaneJS]
	return []warmScan{{name: "plain"}, {name: "strict", strict: true}, {name: "override, strict", strict: true, override: &o}, {name: "override, not strict", override: &o}}
}

// run runs a's ops in the order a scan does: the version reads, symbol mapping, then reachability's
// shared call graph, Reachability and ComputeTaint.
func (a warmAdvisory) run(t *testing.T, ctx context.Context, dir, depCache string, scan warmScan) {
	t.Helper()
	ops := []struct {
		name string
		do   func() error
	}{
		{"ResolveDependencyVersions", func() error {
			_, err := ResolveDependencyVersions(ctx, plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: a.pkg, Strict: scan.strict})
			return err
		}},
		{"ResolveDependencyVersionsBatch", func() error {
			_, err := ResolveDependencyVersionsBatch(ctx, plugin.ResolveVersionsBatchRequest{BuildDir: dir, Coordinates: []string{a.purl, a.pkg}, Strict: scan.strict})
			return err
		}},
		{"ResolveDependencySymbols", func() error {
			_, err := ResolveDependencySymbols(ctx, plugin.ResolveSymbolsRequest{BuildDir: dir, GoWork: a.goWork, VulnID: a.vulnID, PURL: a.purl, AdvisorySymbols: []string{a.symbol},
				TargetEnv: a.targetEnv, Package: a.pkg, PackageVersions: a.versions, DependencyCache: depCache})
			return err
		}},
		{"CallGraph", func() error {
			_, err := CallGraph(ctx, plugin.CallGraphRequest{BuildDir: dir, GoWork: a.goWork, Algorithm: a.algorithm, DependencyCache: depCache, Strict: scan.strict})
			return err
		}},
		{"Reachability", func() error {
			_, err := Reachability(ctx, plugin.ReachabilityRequest{BuildDir: dir, GoWork: a.goWork, VulnID: a.vulnID, Symbols: []string{a.sink}, Package: a.pkg, TargetEnv: a.targetEnv,
				DependencyCache: depCache, LibraryEntrypoints: a.entry, EntryOverride: scan.override, Strict: scan.strict})
			return err
		}},
		{"ComputeTaint", func() error {
			_, err := ComputeTaint(ctx, plugin.ComputeTaintRequest{BuildDir: dir, GoWork: a.goWork, Sinks: []string{a.sink}, DependencyCache: depCache, Strict: scan.strict})
			return err
		}},
	}
	for _, op := range ops {
		if err := op.do(); err != nil {
			t.Fatalf("%s %s: %v", a.vulnID, op.name, err)
		}
	}
}

// countComputes counts, by kind, the run-cache entries computed from here to the end of the test.
func countComputes(t *testing.T) map[string]int {
	t.Helper()
	got := map[string]int{}
	onRunCacheCompute = func(kind string) { got[kind]++ }
	t.Cleanup(func() { onRunCacheCompute = nil })
	return got
}

// TestWarmRunCacheKeyParity pins that the warm stores each call graph and parse product under the key
// every advisory's ops read it by, for each combination of strict and the entry override: after a
// warm, no advisory computes or stores any of them, whatever its per-advisory request fields hold,
// and a cold run of the same advisories stores exactly the entries the warm does.
func TestWarmRunCacheKeyParity(t *testing.T) {
	f := qsFixture(t)
	depCache := f.diskCache(t)
	for _, scan := range warmScans(t) {
		t.Run(scan.name, func(t *testing.T) {
			cold := countComputes(t)
			coldDir := t.TempDir()
			for _, a := range warmAdvisories {
				a.run(t, WithRunCacheDir(context.Background(), coldDir), f.dir, depCache, scan)
			}
			for _, k := range append([]string{"callgraph"}, buildKinds...) {
				if cold[k] == 0 {
					t.Fatalf("a cold advisory never computes %s; the fixture no longer exercises it", k)
				}
			}
			coldEntries := entriesOf(t, coldDir, warmedKinds)

			warmDir := t.TempDir()
			ctx := WithRunCacheDir(context.Background(), warmDir)
			res, err := WarmRunCache(ctx, plugin.WarmRunCacheRequest{BuildDir: f.dir, DependencyCache: depCache, Strict: scan.strict, EntryOverride: scan.override})
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range res.Steps {
				if s.Outcome != plugin.WarmStored {
					t.Errorf("step %s = %s %s, want stored", s.Kind, s.Outcome, s.Detail)
				}
			}
			warmed := entriesOf(t, warmDir, warmedKinds)
			if !maps.Equal(warmed, coldEntries) {
				t.Errorf("the warm stores %v, cold advisories %v", slices.Sorted(maps.Keys(warmed)), slices.Sorted(maps.Keys(coldEntries)))
			}

			counts := countComputes(t)
			for _, a := range warmAdvisories {
				a.run(t, ctx, f.dir, depCache, scan)
			}
			for _, k := range warmedKinds {
				if counts[k] != 0 {
					t.Errorf("after the warm the advisories computed %s %d times, want 0", k, counts[k])
				}
			}
			if after := entriesOf(t, warmDir, warmedKinds); !maps.Equal(after, warmed) {
				t.Errorf("after the warm the advisories stored %v beyond the warm's %v", slices.Sorted(maps.Keys(after)), slices.Sorted(maps.Keys(warmed)))
			}
		})
	}
}

// TestWarmRunCacheSteps pins the fills the warm runs for each combination of the scan-wide settings:
// the parse products and the version read always, and no call graph without a dependency cache,
// where every advisory builds its graph uncached.
func TestWarmRunCacheSteps(t *testing.T) {
	f := qsFixture(t)
	depCache := f.diskCache(t)
	override := warmScans(t)[2].override
	for _, tc := range []struct {
		name      string
		req       plugin.WarmRunCacheRequest
		want      []string
		wantStore int
	}{
		{name: "no dependency cache", req: plugin.WarmRunCacheRequest{BuildDir: f.dir, Strict: true, EntryOverride: override}, want: []string{"callgraph=" + plugin.WarmSkipped}},
		{name: "plain", req: plugin.WarmRunCacheRequest{BuildDir: f.dir, DependencyCache: depCache}, want: []string{graphStored}, wantStore: 1},
		{name: "strict", req: plugin.WarmRunCacheRequest{BuildDir: f.dir, DependencyCache: depCache, Strict: true}, want: []string{graphStored, graphStored}, wantStore: 2},
		{name: "override, strict", req: plugin.WarmRunCacheRequest{BuildDir: f.dir, DependencyCache: depCache, Strict: true, EntryOverride: override},
			want: []string{graphStored, graphStored, graphStored}, wantStore: 3},
		{name: "override, not strict", req: plugin.WarmRunCacheRequest{BuildDir: f.dir, DependencyCache: depCache, EntryOverride: override},
			want: []string{graphStored, graphStored}, wantStore: 2},
		{name: "override that removes nothing", req: plugin.WarmRunCacheRequest{BuildDir: f.dir, DependencyCache: depCache, EntryOverride: &plugin.EntryOverride{Lane: plugin.EntryLaneJS}},
			want: []string{graphStored}, wantStore: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cacheDir := t.TempDir()
			res, err := WarmRunCache(WithRunCacheDir(context.Background(), cacheDir), tc.req)
			if err != nil {
				t.Fatal(err)
			}
			want := append(slices.Clone(buildSteps), tc.want...)
			if got := stepsOf(res); !slices.Equal(got, want) {
				t.Errorf("steps %v, want %v", got, want)
			}
			if n := len(entriesOf(t, cacheDir, []string{"callgraph"})); n != tc.wantStore {
				t.Errorf("stored %d call graphs, want %d", n, tc.wantStore)
			}
			if n := len(entriesOf(t, cacheDir, buildKinds)); n != len(buildKinds) {
				t.Errorf("stored %d parse products and version reads, want %d", n, len(buildKinds))
			}
		})
	}
}

// graphStored is a stored call-graph fill, as stepsOf renders it.
const graphStored = "callgraph=" + plugin.WarmStored

// buildSteps is the fills of the parse products and the version read, as stepsOf renders them, which
// open every warm of a build that loads.
var buildSteps = []string{"index=stored", "ingresses=stored", "buildpackages=stored", "versions=stored"}

// stepsOf renders each step of res as kind=outcome.
func stepsOf(res plugin.WarmRunCacheResult) []string {
	var out []string
	for _, s := range res.Steps {
		out = append(out, s.Kind+"="+s.Outcome)
	}
	return out
}

// TestWarmRunCacheRefusesOverride pins that an override Reachability would refuse fails only its own
// fill, rather than warm a key no advisory reads, and leaves the graphs the other ops read warmed.
func TestWarmRunCacheRefusesOverride(t *testing.T) {
	f := qsFixture(t)
	cacheDir := t.TempDir()
	ctx := WithRunCacheDir(context.Background(), cacheDir)
	res, err := WarmRunCache(ctx, plugin.WarmRunCacheRequest{BuildDir: f.dir, DependencyCache: f.diskCache(t), Strict: true, EntryOverride: &plugin.EntryOverride{Lane: plugin.EntryLaneGo}})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := stepsOf(res), append(slices.Clone(buildSteps), graphStored, graphStored, "callgraph=failed"); !slices.Equal(got, want) {
		t.Fatalf("steps %+v, want %v", res.Steps, want)
	}
	if n := len(entriesOf(t, cacheDir, []string{"callgraph"})); n != 2 {
		t.Errorf("stored %d call graphs, want the 2 an override does not key", n)
	}
}

// TestWarmRunCacheFailureStoresNothing pins that a fill that fails stores no entry, so the advisory
// computes the graph and the parse products it reads once the build is there.
func TestWarmRunCacheFailureStoresNothing(t *testing.T) {
	f := qsFixture(t)
	depCache := f.diskCache(t)
	dir := filepath.Join(t.TempDir(), "build")
	cacheDir := t.TempDir()
	ctx := WithRunCacheDir(context.Background(), cacheDir)

	res, err := WarmRunCache(ctx, plugin.WarmRunCacheRequest{BuildDir: dir, DependencyCache: depCache, Strict: true})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := stepsOf(res), []string{"index=failed", "ingresses=failed", "buildpackages=failed", "versions=failed", "callgraph=failed", "callgraph=failed"}; !slices.Equal(got, want) {
		t.Fatalf("steps %+v: want every fill of a missing build to fail, %v", res.Steps, want)
	}
	if got := entriesOf(t, cacheDir, warmedKinds); len(got) != 0 {
		t.Fatalf("failed fills left entries %v", got)
	}

	if err := os.Rename(f.dir, dir); err != nil {
		t.Fatal(err)
	}
	counts := countComputes(t)
	req := qsAdvisory
	req.BuildDir, req.DependencyCache = dir, depCache
	if _, err := ResolveDependencySymbols(ctx, req); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveDependencyVersions(ctx, plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: req.Package, Strict: true}); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"callgraph", "index", "buildpackages", "versions"} {
		if counts[k] != 1 || len(entriesOf(t, cacheDir, []string{k})) != 1 {
			t.Errorf("the advisory computed %s %d times; want it computed and stored once", k, counts[k])
		}
	}
}

// TestWarmRunCacheNeedsRunCache pins that a warm without a run cache refuses rather than build what
// nothing would keep.
func TestWarmRunCacheNeedsRunCache(t *testing.T) {
	if _, err := WarmRunCache(context.Background(), plugin.WarmRunCacheRequest{BuildDir: t.TempDir(), DependencyCache: t.TempDir()}); err == nil {
		t.Fatal("want an error without a run cache")
	}
}

// TestWarmRunCacheVersionsParity pins that the version read and install surfaces the warm stores are
// the ones ResolveDependencyVersions and its batch read: after a warm, neither computes either entry
// and each answers as it does from a cold cache, on builds whose lock selection the two could
// plausibly read apart.
func TestWarmRunCacheVersionsParity(t *testing.T) {
	nestedLock := `{"name":"tools","lockfileVersion":3,"requires":true,"packages":{"":{"name":"tools","dependencies":{"qs":"6.5.0"}},` +
		`"node_modules/qs":{"version":"6.5.0","resolved":"https://registry.npmjs.org/qs/-/qs-6.5.0.tgz"}}}`
	for _, tc := range []struct {
		name  string
		extra map[string]string
	}{
		{name: "nested lockfile", extra: map[string]string{
			"tools/package.json":      `{"name":"tools","version":"1.0.0","dependencies":{"qs":"6.5.0"}}`,
			"tools/package-lock.json": nestedLock,
		}},
		{name: "unparseable lock", extra: map[string]string{
			"legacy/package.json": `{"name":"legacy","version":"1.0.0"}`,
			"legacy/yarn.lock":    "\x00\x01 this is not a yarn lockfile {{{\n",
		}},
		{name: "workspaces", extra: map[string]string{
			"package.json":                 `{"name":"app","version":"1.0.0","private":true,"workspaces":["packages/*"]}`,
			"packages/a/package.json":      `{"name":"a","version":"1.0.0","dependencies":{"qs":"6.5.0"}}`,
			"packages/a/package-lock.json": nestedLock,
			"packages/b/package.json":      `{"name":"b","version":"1.0.0"}`,
			"packages/b/pnpm-lock.yaml":    "lockfileVersion: [[[ not yaml\n",
		}},
	} {
		firstParty := map[string]string{"index.js": bodyParserApp}
		maps.Copy(firstParty, tc.extra)
		f := newDepFixture(t, firstParty, bodyParserPkg("node_modules/body-parser", "6.7.0"), qsPkg("node_modules/qs", "6.7.0"))
		depCache := f.diskCache(t)
		for _, strict := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, strict %v", tc.name, strict), func(t *testing.T) {
				req := plugin.ResolveVersionsRequest{BuildDir: f.dir, Coordinate: "qs", Strict: strict}
				batchReq := plugin.ResolveVersionsBatchRequest{BuildDir: f.dir, Coordinates: []string{"qs", "body-parser", "missing"}, Strict: strict}
				coldCounts := countComputes(t)
				cold, err := ResolveDependencyVersions(WithRunCacheDir(context.Background(), t.TempDir()), req)
				if err != nil {
					t.Fatal(err)
				}
				coldBatch, err := ResolveDependencyVersionsBatch(WithRunCacheDir(context.Background(), t.TempDir()), batchReq)
				if err != nil {
					t.Fatal(err)
				}
				for _, k := range []string{"installsurfaces", "versions"} {
					if coldCounts[k] < 2 {
						t.Fatalf("the cold reads computed %s %d times, want once each; the fixture no longer exercises the shared entry", k, coldCounts[k])
					}
				}

				warmDir := t.TempDir()
				ctx := WithRunCacheDir(context.Background(), warmDir)
				if _, err := WarmRunCache(ctx, plugin.WarmRunCacheRequest{BuildDir: f.dir, DependencyCache: depCache, Strict: strict}); err != nil {
					t.Fatal(err)
				}
				for _, k := range []string{"installsurfaces", "versions"} {
					if len(entriesOf(t, warmDir, []string{k})) == 0 {
						t.Fatalf("the warm stored no %s; the fixture no longer exercises the shared entry", k)
					}
				}
				counts := countComputes(t)
				warm, err := ResolveDependencyVersions(ctx, req)
				if err != nil {
					t.Fatal(err)
				}
				warmBatch, err := ResolveDependencyVersionsBatch(ctx, batchReq)
				if err != nil {
					t.Fatal(err)
				}
				for _, k := range []string{"installsurfaces", "versions"} {
					if counts[k] != 0 {
						t.Errorf("the version reads computed %s %d times after the warm", k, counts[k])
					}
				}
				if !reflect.DeepEqual(warm, cold) {
					t.Errorf("after the warm:\n%+v\nwant the cold answer:\n%+v", warm, cold)
				}
				if !reflect.DeepEqual(warmBatch, coldBatch) {
					t.Errorf("batch after the warm:\n%+v\nwant the cold answer:\n%+v", warmBatch, coldBatch)
				}
			})
		}
	}
}
