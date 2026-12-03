package jsanalysis

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// qsAdvisory is an npm-dependency advisory of the body-parser fixture: its PURL names a package the
// build depends on, so ResolveDependencySymbols reads the call graph with the dependency code.
var qsAdvisory = plugin.ResolveSymbolsRequest{PURL: "pkg:npm/qs@6.7.0", Package: "pkg:npm/qs@6.7.0", AdvisorySymbols: []string{"qs.parse"}}

func qsFixture(t *testing.T) *depFixture {
	t.Helper()
	return newDepFixture(t, map[string]string{"index.js": bodyParserApp},
		bodyParserPkg("node_modules/body-parser", "6.7.0"),
		qsPkg("node_modules/qs", "6.7.0"))
}

// TestWarmRunCacheBeatsAdvisoryLimit pins what the warm is for: a dependency advisory whose time
// limit is shorter than the call-graph build gets no result on its own, because symbol mapping's
// ResolveDependencySymbols builds the graph inside it, and the host's strict call-graph fill does not
// cover the non-strict graph it reads. The host enforces the limit by killing the plugin process;
// here the build is longer than any limit, so the test abandons the call as soon as a build with the
// dependency code finishes inside it, before its entry is stored, with no wall clock to race.
func TestWarmRunCacheBeatsAdvisoryLimit(t *testing.T) {
	f := qsFixture(t)
	cache := f.diskCache(t)
	var exceeded, release chan struct{}
	prev := graphBuilt
	graphBuilt = func(dir string, b builtGraph) {
		prev(dir, b)
		if exceeded != nil {
			select {
			case exceeded <- struct{}{}:
			default:
			}
			<-release
		}
	}
	t.Cleanup(func() { graphBuilt = prev })

	limited := func(t *testing.T, ctx context.Context, cacheDir string) bool {
		before := entriesOf(t, cacheDir, []string{"callgraph"})
		exceeded, release = make(chan struct{}, 1), make(chan struct{})
		defer func() { exceeded = nil }()
		req := qsAdvisory
		req.BuildDir, req.DependencyCache = f.dir, cache
		done := make(chan error, 1)
		go func() {
			_, err := ResolveDependencySymbols(ctx, req)
			done <- err
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("ResolveDependencySymbols: %v", err)
			}
			return true
		case <-exceeded:
			if after := entriesOf(t, cacheDir, []string{"callgraph"}); len(after) != len(before) {
				t.Errorf("callgraph entries %v were stored before the advisory's build finished; before it %v", after, before)
			}
			close(release)
			<-done
			return false
		}
	}

	strict, nonStrict := true, false
	for _, tc := range []struct {
		name string
		// fill is a CallGraph call run first, as the host's detached fill (plugin.SharedCallGraph)
		// with the scan's strict; a scan reaches that fill only after symbol mapping. Nil is none.
		fill *bool
		warm func(ctx context.Context) error
		want bool
	}{
		{name: "cold", want: false},
		{name: "strict host fill", fill: &strict, want: false},
		{name: "non-strict fill ahead of the advisory", fill: &nonStrict, want: true},
		{name: "warm", warm: func(ctx context.Context) error {
			_, err := WarmRunCache(ctx, plugin.WarmRunCacheRequest{BuildDir: f.dir, DependencyCache: cache})
			return err
		}, want: true},
		{name: "strict host fill, strict warm", fill: &strict, warm: func(ctx context.Context) error {
			_, err := WarmRunCache(ctx, plugin.WarmRunCacheRequest{BuildDir: f.dir, DependencyCache: cache, Strict: true})
			return err
		}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cacheDir := t.TempDir()
			ctx := WithRunCacheDir(context.Background(), cacheDir)
			if tc.fill != nil {
				if _, err := CallGraph(ctx, plugin.CallGraphRequest{BuildDir: f.dir, DependencyCache: cache, Strict: *tc.fill}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.warm != nil {
				if err := tc.warm(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if got := limited(t, ctx, cacheDir); got != tc.want {
				t.Errorf("the limited advisory finished = %v, want %v", got, tc.want)
			}
		})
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
