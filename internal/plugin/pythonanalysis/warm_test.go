package pythonanalysis

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// warmedKinds is the entries WarmRunCache stores, each keyed by the build alone.
var warmedKinds = []string{"callgraph", "index", "ingress"}

var warmTree = map[string]string{"app.py": flaskApp, "myapp/auth.py": "def encode(c):\n    return c\n", "myapp/use.py": runCacheCallsEncode}

// warmAdvisory is one advisory's run-cache reads, every per-advisory request field set to that
// advisory's value, so a field that reached a build-keyed entry's key would miss the warm.
type warmAdvisory struct {
	vulnID, purl, pkg, symbol, dependencyCache string
	strict                                     bool
	targetEnv                                  map[string]string
}

var warmAdvisories = []warmAdvisory{
	{vulnID: "PYSEC-2099-1", purl: "pkg:pypi/pyjwt", pkg: "pyjwt", symbol: "jwt.encode", dependencyCache: "/cache/a"},
	{vulnID: "PYSEC-2099-2", purl: "pkg:pypi/pyjwt@2.0.0", pkg: "jwt", symbol: "jwt.decode", dependencyCache: "/cache/b", strict: true,
		targetEnv: map[string]string{"python_version": "3.9", "sys_platform": "win32"}},
}

func (a warmAdvisory) run(t *testing.T, cacheDir, dir string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(WithRunCacheDir(context.Background(), cacheDir), time.Minute)
	defer cancel()
	sink := funcSCIP("app", nil, "open_conn", 1)
	entry := &plugin.LibraryEntrypoints{}
	ops := []struct {
		name string
		do   func() error
	}{
		{"ResolveDependencySymbols", func() error {
			_, err := ResolveDependencySymbols(ctx, plugin.ResolveSymbolsRequest{BuildDir: dir, GoWork: "go.work", PURL: a.purl, AdvisorySymbols: []string{a.symbol},
				VulnID: a.vulnID, TargetEnv: a.targetEnv, Package: a.pkg, PackageVersions: []string{"2.0.0"}, DependencyCache: a.dependencyCache})
			return err
		}},
		{"IndexSymbols", func() error {
			_, err := IndexSymbols(ctx, plugin.IndexSymbolsRequest{BuildDir: dir, GoWork: "go.work"})
			return err
		}},
		{"FindIngresses", func() error {
			_, err := FindIngresses(ctx, plugin.FindIngressesRequest{BuildDir: dir, GoWork: "go.work"})
			return err
		}},
		{"CallGraph", func() error {
			_, err := CallGraph(ctx, plugin.CallGraphRequest{BuildDir: dir, GoWork: "go.work", Algorithm: "rta", DependencyCache: a.dependencyCache, Strict: a.strict})
			return err
		}},
		{"Reachability", func() error {
			_, err := Reachability(ctx, plugin.ReachabilityRequest{BuildDir: dir, GoWork: "go.work", VulnID: a.vulnID, Symbols: []string{sink}, Package: a.pkg,
				TargetEnv: a.targetEnv, DependencyCache: a.dependencyCache, LibraryEntrypoints: entry, EntryOverride: &plugin.EntryOverride{Lane: "python"}, Strict: a.strict})
			return err
		}},
		{"ComputeTaint", func() error {
			_, err := ComputeTaint(ctx, plugin.ComputeTaintRequest{BuildDir: dir, GoWork: "go.work", Sinks: []string{sink}, DependencyCache: a.dependencyCache, Strict: a.strict})
			return err
		}},
	}
	for _, op := range ops {
		if err := op.do(); err != nil {
			t.Fatalf("%s %s: %v", a.vulnID, op.name, err)
		}
	}
}

// entriesOf is the run-cache entries in dir of the given kinds, by name.
func entriesOf(t *testing.T, dir string, kinds []string) map[string]bool {
	t.Helper()
	des, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, de := range des {
		n := de.Name()
		if i := strings.LastIndex(n, "-"); i >= 0 && slices.Contains(kinds, n[:i]) {
			out[n] = true
		}
	}
	return out
}

// TestWarmRunCacheKeyParity pins that the warm stores each entry under the key every advisory's
// ops read it by: after a warm, no advisory computes or stores a callgraph, index or ingress entry,
// whatever its per-advisory request fields hold. A cold run of the same advisories computes each,
// so the fixture reaches all three.
func TestWarmRunCacheKeyParity(t *testing.T) {
	dir := writeTree(t, warmTree)

	cold := countComputes(t)
	coldDir := t.TempDir()
	for _, a := range warmAdvisories {
		a.run(t, coldDir, dir)
	}
	for _, k := range warmedKinds {
		if cold[k] == 0 {
			t.Fatalf("a cold advisory never computes %s; the fixture no longer exercises it", k)
		}
	}

	warmDir := t.TempDir()
	res, err := WarmRunCache(WithRunCacheDir(context.Background(), warmDir), plugin.WarmRunCacheRequest{BuildDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, s := range res.Steps {
		kinds = append(kinds, s.Kind)
		if s.Outcome != plugin.WarmStored {
			t.Errorf("step %s = %s %s, want stored", s.Kind, s.Outcome, s.Detail)
		}
	}
	if !slices.Equal(kinds, warmedKinds) {
		t.Errorf("steps = %v, want %v", kinds, warmedKinds)
	}
	warmed := entriesOf(t, warmDir, warmedKinds)

	counts := countComputes(t)
	for _, a := range warmAdvisories {
		a.run(t, warmDir, dir)
	}
	for _, k := range warmedKinds {
		if counts[k] != 0 {
			t.Errorf("after the warm the advisories computed %s %d times, want 0", k, counts[k])
		}
	}
	if after := entriesOf(t, warmDir, warmedKinds); len(after) != len(warmed) {
		t.Errorf("after the warm the advisories stored %v beyond the warm's %v", after, warmed)
	}
	if coldEntries := entriesOf(t, coldDir, warmedKinds); len(coldEntries) != len(warmed) {
		t.Errorf("cold advisories store %d build-keyed entries, the warm %d", len(coldEntries), len(warmed))
	}
}

// TestWarmRunCacheFailureStoresNothing pins that a warm step that fails stores no entry, so the
// advisory computes it once the build is there.
func TestWarmRunCacheFailureStoresNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "build")
	cacheDir := t.TempDir()
	ctx := WithRunCacheDir(context.Background(), cacheDir)

	res, err := WarmRunCache(ctx, plugin.WarmRunCacheRequest{BuildDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	var failed []string
	for _, s := range res.Steps {
		if s.Outcome == plugin.WarmFailed {
			failed = append(failed, s.Kind)
		}
	}
	if !slices.Equal(failed, warmedKinds) {
		t.Fatalf("steps %+v: want every step of a missing build to fail", res.Steps)
	}
	if got := entriesOf(t, cacheDir, failed); len(got) != 0 {
		t.Fatalf("failed steps %v left entries %v", failed, got)
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(flaskApp), 0o644); err != nil {
		t.Fatal(err)
	}
	counts := countComputes(t)
	if _, err := CallGraph(ctx, plugin.CallGraphRequest{BuildDir: dir}); err != nil {
		t.Fatal(err)
	}
	if counts["callgraph"] != 1 || len(entriesOf(t, cacheDir, []string{"callgraph"})) != 1 {
		t.Errorf("the advisory computed the call graph %d times; want it computed and stored once", counts["callgraph"])
	}
}

// TestWarmRunCacheBeatsAdvisoryLimit pins what the warm is for: an advisory whose time limit is
// shorter than the build-keyed work it needs gets no result on its own, and gets one once the warm,
// run without that limit, has stored the work. The host enforces the limit by killing the plugin
// process; here build-keyed work is longer than any limit, so the test abandons the call as soon as
// the advisory starts it, with no wall clock to race.
func TestWarmRunCacheBeatsAdvisoryLimit(t *testing.T) {
	dir := writeTree(t, warmTree)
	var exceeded, release chan struct{}
	onRunCacheCompute = func(kind string) {
		if exceeded != nil && slices.Contains(warmedKinds, kind) {
			select {
			case exceeded <- struct{}{}:
			default:
			}
			<-release
		}
	}
	t.Cleanup(func() { onRunCacheCompute = nil })

	limited := func(ctx context.Context) bool {
		exceeded, release = make(chan struct{}, 1), make(chan struct{})
		defer func() { exceeded = nil }()
		done := make(chan error, 1)
		go func() {
			_, err := ResolveDependencySymbols(ctx, plugin.ResolveSymbolsRequest{BuildDir: dir, PURL: "pkg:pypi/pyjwt", AdvisorySymbols: []string{"jwt.encode"}})
			done <- err
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("ResolveDependencySymbols: %v", err)
			}
			return true
		case <-exceeded:
			close(release)
			<-done
			return false
		}
	}

	for _, warmed := range []bool{false, true} {
		ctx := WithRunCacheDir(context.Background(), t.TempDir())
		if warmed {
			if _, err := WarmRunCache(ctx, plugin.WarmRunCacheRequest{BuildDir: dir}); err != nil {
				t.Fatal(err)
			}
		}
		if got := limited(ctx); got != warmed {
			t.Errorf("warmed %v: the limited advisory finished = %v, want %v", warmed, got, warmed)
		}
	}
}

// TestWarmRunCacheNeedsRunCache pins that a warm without a run cache refuses rather than compute
// what nothing would keep.
func TestWarmRunCacheNeedsRunCache(t *testing.T) {
	if _, err := WarmRunCache(context.Background(), plugin.WarmRunCacheRequest{BuildDir: t.TempDir()}); err == nil {
		t.Fatal("want an error without a run cache")
	}
}
