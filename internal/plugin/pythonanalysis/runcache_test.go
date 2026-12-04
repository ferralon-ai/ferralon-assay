package pythonanalysis

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

const runCacheCallsEncode = "import jwt\n\ndef issue(c):\n    return jwt.encode(c)\n"

// countComputes records which cached ops compute while it is installed; the run cache is correct
// only if a replay computes nothing.
func countComputes(t *testing.T) map[string]int {
	t.Helper()
	got := map[string]int{}
	onRunCacheCompute = func(kind string) { got[kind]++ }
	t.Cleanup(func() { onRunCacheCompute = nil })
	return got
}

func cachedCtx(t *testing.T) context.Context {
	t.Helper()
	return WithRunCacheDir(context.Background(), t.TempDir())
}

// TestRunCacheOpsReplayWithoutComputing pins, per op, that a run cache changes no result and that a
// second identical request computes nothing. A change that drops a cached op's caching leaves
// its count above zero.
func TestRunCacheOpsReplayWithoutComputing(t *testing.T) {
	files := map[string]string{"app.py": flaskApp, "myapp/auth.py": "def encode(c):\n    return c\n", "myapp/use.py": runCacheCallsEncode}
	dir := writeTree(t, files)
	sink := funcSCIP("app", nil, "open_conn", 1)
	tests := []struct {
		name string
		op   func(ctx context.Context) (any, error)
		// kinds is what the first call computes under a cache, once each.
		kinds []string
	}{
		{"call graph", func(ctx context.Context) (any, error) {
			return CallGraph(ctx, plugin.CallGraphRequest{BuildDir: dir})
		}, []string{"callgraph", "versurf"}},
		{"find ingresses", func(ctx context.Context) (any, error) {
			return FindIngresses(ctx, plugin.FindIngressesRequest{BuildDir: dir})
		}, []string{"ingress", "versurf"}},
		{"index symbols", func(ctx context.Context) (any, error) {
			return IndexSymbols(ctx, plugin.IndexSymbolsRequest{BuildDir: dir})
		}, []string{"index"}},
		{"reachability", func(ctx context.Context) (any, error) {
			return Reachability(ctx, plugin.ReachabilityRequest{BuildDir: dir, Symbols: []string{sink}})
		}, []string{"callgraph", "ingress", "reachability", "versurf"}},
		{"reachability without symbols", func(ctx context.Context) (any, error) {
			return Reachability(ctx, plugin.ReachabilityRequest{BuildDir: dir})
		}, []string{"callgraph", "ingress", "reachability", "versurf"}},
		{"resolve first party", func(ctx context.Context) (any, error) {
			return ResolveDependencySymbols(ctx, plugin.ResolveSymbolsRequest{BuildDir: dir, AdvisorySymbols: []string{"open_conn"}})
		}, []string{"index", "resolve"}},
		{"resolve dependency", func(ctx context.Context) (any, error) {
			return ResolveDependencySymbols(ctx, plugin.ResolveSymbolsRequest{BuildDir: dir, PURL: "pkg:pypi/pyjwt", AdvisorySymbols: []string{"jwt.encode"}})
		}, []string{"index", "resolve", "callgraph", "versurf"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want, err := tt.op(context.Background())
			if err != nil {
				t.Fatalf("uncached: %v", err)
			}
			counts := countComputes(t)
			ctx := cachedCtx(t)
			for i := range 3 {
				got, err := tt.op(ctx)
				if err != nil {
					t.Fatalf("call %d: %v", i, err)
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("call %d with a run cache differs from none:\n got %+v\nwant %+v", i, got, want)
				}
			}
			for _, k := range tt.kinds {
				if counts[k] != 1 {
					t.Errorf("%s computed %d times over three calls, want 1", k, counts[k])
				}
			}
			if len(counts) != len(tt.kinds) {
				t.Errorf("computed kinds = %v, want only %v", counts, tt.kinds)
			}
		})
	}
}

// TestRunCacheNoDirComputesEveryTime pins that without a cache directory each call computes.
func TestRunCacheNoDirComputesEveryTime(t *testing.T) {
	dir := writeTree(t, map[string]string{"app.py": flaskApp})
	counts := countComputes(t)
	for range 2 {
		if _, err := CallGraph(context.Background(), plugin.CallGraphRequest{BuildDir: dir}); err != nil {
			t.Fatal(err)
		}
		if _, err := CallGraph(WithRunCacheDir(context.Background(), ""), plugin.CallGraphRequest{BuildDir: dir}); err != nil {
			t.Fatal(err)
		}
	}
	if counts["callgraph"] != 4 {
		t.Fatalf("computed %d times, want 4", counts["callgraph"])
	}
}

// TestRunCacheKeysSeparateRequests pins that requests differing in a field the op reads miss each
// other, and that those differing only in a field it does not read hit.
func TestRunCacheKeysSeparateRequests(t *testing.T) {
	files := map[string]string{"app.py": flaskApp, "myapp/auth.py": "def encode(c):\n    return c\n", "myapp/use.py": runCacheCallsEncode}
	dirA := writeTree(t, files)
	dirB := writeTree(t, files)
	openConn := funcSCIP("app", nil, "open_conn", 1)
	fetchURL := funcSCIP("app", nil, "fetch_url", 1)

	type step struct {
		name string
		do   func(ctx context.Context) (any, error)
		// want is the compute count for kind after this step.
		kind string
		want int
	}
	reach := func(dir string, syms ...string) func(context.Context) (any, error) {
		return func(ctx context.Context) (any, error) {
			return Reachability(ctx, plugin.ReachabilityRequest{BuildDir: dir, Symbols: syms})
		}
	}
	resolve := func(req plugin.ResolveSymbolsRequest) func(context.Context) (any, error) {
		return func(ctx context.Context) (any, error) { return ResolveDependencySymbols(ctx, req) }
	}
	steps := []step{
		{"reach sink A", reach(dirA, openConn), "reachability", 1},
		{"reach sink B misses", reach(dirA, fetchURL), "reachability", 2},
		{"reach both misses", reach(dirA, openConn, fetchURL), "reachability", 3},
		{"reach both reordered misses", reach(dirA, fetchURL, openConn), "reachability", 4},
		{"reach sink A again hits", reach(dirA, openConn), "reachability", 4},
		{"reach other tree misses", reach(dirB, openConn), "reachability", 5},
		{"reach nil and empty share", reach(dirA), "reachability", 6},
		{"reach empty hits nil", func(ctx context.Context) (any, error) {
			return Reachability(ctx, plugin.ReachabilityRequest{BuildDir: dirA, Symbols: []string{}})
		}, "reachability", 6},
		{"reach ignores the advisory", func(ctx context.Context) (any, error) {
			return Reachability(ctx, plugin.ReachabilityRequest{BuildDir: dirA, Symbols: []string{openConn}, VulnID: "PYSEC-1", Package: "pkg:pypi/x@1", TargetEnv: map[string]string{"os": "linux"}})
		}, "reachability", 6},
		{"resolve", resolve(plugin.ResolveSymbolsRequest{BuildDir: dirA, PURL: "pkg:pypi/pyjwt", AdvisorySymbols: []string{"jwt.encode"}}), "resolve", 1},
		{"resolve other purl misses", resolve(plugin.ResolveSymbolsRequest{BuildDir: dirA, PURL: "pkg:pypi/python-jose", AdvisorySymbols: []string{"jwt.encode"}}), "resolve", 2},
		{"resolve other symbol misses", resolve(plugin.ResolveSymbolsRequest{BuildDir: dirA, PURL: "pkg:pypi/pyjwt", AdvisorySymbols: []string{"jwt.decode"}}), "resolve", 3},
		{"resolve other tree misses", resolve(plugin.ResolveSymbolsRequest{BuildDir: dirB, PURL: "pkg:pypi/pyjwt", AdvisorySymbols: []string{"jwt.encode"}}), "resolve", 4},
		{"resolve symbols do not run together", resolve(plugin.ResolveSymbolsRequest{BuildDir: dirA, PURL: "pkg:pypi/pyjwt", AdvisorySymbols: []string{"jwt.", "encode"}}), "resolve", 5},
		{"resolve ignores the advisory", resolve(plugin.ResolveSymbolsRequest{
			BuildDir: dirA, PURL: "pkg:pypi/pyjwt", AdvisorySymbols: []string{"jwt.encode"},
			VulnID: "PYSEC-2", Package: "pkg:pypi/pyjwt@2.8.0", PackageVersions: []string{"2.8.0"}, TargetEnv: map[string]string{"os": "linux"}, DependencyCache: "/x", GoWork: "off",
		}), "resolve", 5},
	}
	counts := countComputes(t)
	ctx := cachedCtx(t)
	for _, s := range steps {
		if _, err := s.do(ctx); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		if counts[s.kind] != s.want {
			t.Fatalf("%s: %s computed %d times, want %d", s.name, s.kind, counts[s.kind], s.want)
		}
	}
}

// TestRunCacheTreesDoNotShareEntries pins that the per-tree ops replay only their own tree: two
// trees with different content, one cache, and each tree must still get its own uncached result.
// A key that dropped BuildDir would replay the first tree's bytes for the second.
func TestRunCacheTreesDoNotShareEntries(t *testing.T) {
	dirA := writeTree(t, map[string]string{"app.py": flaskApp})
	dirB := writeTree(t, map[string]string{"other.py": "def lone():\n    return 1\n\ndef caller():\n    return lone()\n"})
	ops := []struct {
		name string
		op   func(ctx context.Context, dir string) (any, error)
	}{
		{"call graph", func(ctx context.Context, dir string) (any, error) {
			return CallGraph(ctx, plugin.CallGraphRequest{BuildDir: dir})
		}},
		{"find ingresses", func(ctx context.Context, dir string) (any, error) {
			return FindIngresses(ctx, plugin.FindIngressesRequest{BuildDir: dir})
		}},
		{"index symbols", func(ctx context.Context, dir string) (any, error) {
			return IndexSymbols(ctx, plugin.IndexSymbolsRequest{BuildDir: dir})
		}},
	}
	for _, tt := range ops {
		t.Run(tt.name, func(t *testing.T) {
			wantA, err := tt.op(context.Background(), dirA)
			if err != nil {
				t.Fatal(err)
			}
			wantB, err := tt.op(context.Background(), dirB)
			if err != nil {
				t.Fatal(err)
			}
			if reflect.DeepEqual(wantA, wantB) {
				t.Fatal("the two trees give equal results, so the test cannot tell a wrong replay")
			}
			ctx := cachedCtx(t)
			for i, c := range []struct {
				dir  string
				want any
			}{{dirA, wantA}, {dirB, wantB}, {dirA, wantA}, {dirB, wantB}} {
				got, err := tt.op(ctx, c.dir)
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(got, c.want) {
					t.Fatalf("call %d on %s replayed another tree's result:\n got %+v\nwant %+v", i, c.dir, got, c.want)
				}
			}
		})
	}
}

// TestRunCacheKeysCoverEveryRequestField fails when a request type gains a field, so whoever adds
// it decides whether the op reads it and, if so, adds it to the run cache key.
func TestRunCacheKeysCoverEveryRequestField(t *testing.T) {
	fields := func(v any) []string {
		var names []string
		for f := range reflect.TypeOf(v).Fields() {
			names = append(names, f.Name)
		}
		slices.Sort(names)
		return names
	}
	tests := []struct {
		name string
		req  any
		// keyed are the fields the op reads, all in the key; unread are the ones it never reads;
		// replayed are the ones it reads only on the cached entry, which holds every reading of them.
		keyed, unread, replayed []string
	}{
		{"reachability", plugin.ReachabilityRequest{}, []string{"BuildDir", "Strict", "Symbols"},
			[]string{"DependencyCache", "EntryOverride", "GoToolchain", "GoToolchainFloor", "GoWork", "LibraryEntrypoints", "MatchOnly", "MatchOutsideToolchain", "Package", "TargetEnv", "VulnID"}, nil},
		{"resolve symbols", plugin.ResolveSymbolsRequest{}, []string{"AdvisorySymbols", "BuildDir", "PURL"},
			[]string{"DependencyCache", "GoWork", "Package", "PackageVersions", "Strict", "TargetEnv", "VulnID"}, nil},
		{"call graph", plugin.CallGraphRequest{}, []string{"BuildDir"}, []string{"Algorithm", "DependencyCache", "GoWork"}, []string{"Strict"}},
		{"find ingresses", plugin.FindIngressesRequest{}, []string{"BuildDir"}, []string{"GoWork"}, nil},
		{"index symbols", plugin.IndexSymbolsRequest{}, []string{"BuildDir"}, []string{"GoWork"}, nil},
	}
	for _, tt := range tests {
		want := slices.Sorted(slices.Values(slices.Concat(tt.keyed, tt.unread, tt.replayed)))
		if got := fields(tt.req); !slices.Equal(got, want) {
			t.Errorf("%s request fields = %v, classified %v: decide whether the new field is read and keyed", tt.name, got, want)
		}
	}
}

// TestRunCacheDegrades pins that a cache directory that cannot be written, or an entry that cannot
// be decoded, still yields the right result, and that a failure is never stored.
func TestRunCacheDegrades(t *testing.T) {
	dir := writeTree(t, map[string]string{"app.py": flaskApp})
	want, err := CallGraph(context.Background(), plugin.CallGraphRequest{BuildDir: dir})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("unwritable dir", func(t *testing.T) {
		ctx := WithRunCacheDir(context.Background(), filepath.Join(t.TempDir(), "missing", "cache"))
		for range 2 {
			got, err := CallGraph(ctx, plugin.CallGraphRequest{BuildDir: dir})
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v, %v; want the uncached result", got, err)
			}
		}
	})

	t.Run("corrupt entry", func(t *testing.T) {
		cache := t.TempDir()
		ctx := WithRunCacheDir(context.Background(), cache)
		if _, err := CallGraph(ctx, plugin.CallGraphRequest{BuildDir: dir}); err != nil {
			t.Fatal(err)
		}
		entries, _ := filepath.Glob(filepath.Join(cache, "callgraph-*"))
		if len(entries) != 1 {
			t.Fatalf("want one callgraph entry, got %v", entries)
		}
		if err := os.WriteFile(entries[0], []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := CallGraph(ctx, plugin.CallGraphRequest{BuildDir: dir})
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, %v; want the uncached result", got, err)
		}
	})

	t.Run("failure not stored", func(t *testing.T) {
		counts := countComputes(t)
		cache := t.TempDir()
		ctx := WithRunCacheDir(context.Background(), cache)
		missing := filepath.Join(t.TempDir(), "absent")
		for range 2 {
			if _, err := CallGraph(ctx, plugin.CallGraphRequest{BuildDir: missing}); err == nil {
				t.Fatal("want an error for a missing build dir")
			}
		}
		if counts["callgraph"] != 2 {
			t.Fatalf("computed %d times, want 2", counts["callgraph"])
		}
		if entries, _ := filepath.Glob(filepath.Join(cache, "*")); len(entries) != 0 {
			t.Fatalf("a failure left entries behind: %v", entries)
		}
	})
}

// TestRunCacheResultsDoNotDependOnOrder pins that what a request returns is the same whichever
// requests populated the cache before it.
func TestRunCacheResultsDoNotDependOnOrder(t *testing.T) {
	dir := writeTree(t, map[string]string{"app.py": flaskApp, "myapp/auth.py": "def encode(c):\n    return c\n", "myapp/use.py": runCacheCallsEncode})
	sink := funcSCIP("app", nil, "open_conn", 1)
	reach := plugin.ReachabilityRequest{BuildDir: dir, Symbols: []string{sink}}
	resolve := plugin.ResolveSymbolsRequest{BuildDir: dir, PURL: "pkg:pypi/pyjwt", AdvisorySymbols: []string{"jwt.encode"}}
	steps := map[string]func(context.Context) error{
		"call graph": func(ctx context.Context) error {
			_, err := CallGraph(ctx, plugin.CallGraphRequest{BuildDir: dir})
			return err
		},
		"ingresses": func(ctx context.Context) error {
			_, err := FindIngresses(ctx, plugin.FindIngressesRequest{BuildDir: dir})
			return err
		},
		"index": func(ctx context.Context) error {
			_, err := IndexSymbols(ctx, plugin.IndexSymbolsRequest{BuildDir: dir})
			return err
		},
		"resolve": func(ctx context.Context) error { _, err := ResolveDependencySymbols(ctx, resolve); return err },
		"reach":   func(ctx context.Context) error { _, err := Reachability(ctx, reach); return err },
	}
	wantReach, err := Reachability(context.Background(), reach)
	if err != nil {
		t.Fatal(err)
	}
	wantResolve, err := ResolveDependencySymbols(context.Background(), resolve)
	if err != nil {
		t.Fatal(err)
	}
	orders := [][]string{
		{"call graph", "ingresses", "index", "resolve", "reach"},
		{"reach", "resolve", "index", "ingresses", "call graph"},
		{"index", "call graph", "reach", "ingresses", "resolve"},
	}
	for _, order := range orders {
		ctx := cachedCtx(t)
		for _, name := range order {
			if err := steps[name](ctx); err != nil {
				t.Fatalf("%v: %s: %v", order, name, err)
			}
		}
		if got, _ := Reachability(ctx, reach); !reflect.DeepEqual(got, wantReach) {
			t.Errorf("%v: reachability = %+v, want %+v", order, got, wantReach)
		}
		if got, _ := ResolveDependencySymbols(ctx, resolve); !reflect.DeepEqual(got, wantResolve) {
			t.Errorf("%v: resolve = %+v, want %+v", order, got, wantResolve)
		}
	}
}

// TestResolveSharesTheTreeGraphAcrossSymbolSets pins that resolving different symbols, or for
// different packages, against one tree builds the tree's program and call graph once, and that
// CallGraph reads the same entry in either order. Each result must equal the uncached one.
func TestResolveSharesTheTreeGraphAcrossSymbolSets(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app.py":       "import jwt\nimport yaml\n\ndef issue(c):\n    yaml.safe_load(c)\n    return jwt.encode(c)\n",
		"myapp/use.py": runCacheCallsEncode,
	})
	reqs := []plugin.ResolveSymbolsRequest{
		{BuildDir: dir, PURL: "pkg:pypi/pyjwt", AdvisorySymbols: []string{"jwt.encode"}},
		{BuildDir: dir, PURL: "pkg:pypi/pyjwt", AdvisorySymbols: []string{"jwt.decode"}},
		{BuildDir: dir, PURL: "pkg:pypi/pyjwt", AdvisorySymbols: []string{"jwt.encode", "jwt.decode"}},
		{BuildDir: dir, PURL: "pkg:pypi/pyyaml", AdvisorySymbols: []string{"yaml.safe_load"}},
		{BuildDir: dir, PURL: "pkg:pypi/myapp", AdvisorySymbols: []string{"issue"}},
	}
	want := make([]plugin.SymbolResolutionResult, len(reqs))
	for i, r := range reqs {
		var err error
		if want[i], err = ResolveDependencySymbols(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	if len(want[0].Resolved) == 0 || len(want[3].Resolved) == 0 || len(want[4].Resolved) == 0 {
		t.Fatalf("the fixture resolves no boundary node, so the test cannot tell a wrong graph: %+v %+v", want[0], want[3])
	}
	wantGraph, err := CallGraph(context.Background(), plugin.CallGraphRequest{BuildDir: dir})
	if err != nil {
		t.Fatal(err)
	}

	for _, graphFirst := range []bool{false, true} {
		counts := countComputes(t)
		ctx := cachedCtx(t)
		graph := func() {
			got, err := CallGraph(ctx, plugin.CallGraphRequest{BuildDir: dir})
			if err != nil || !reflect.DeepEqual(got, wantGraph) {
				t.Fatalf("graphFirst=%v: call graph = %+v, %v; want the uncached one", graphFirst, got, err)
			}
		}
		if graphFirst {
			graph()
		}
		for i, r := range reqs {
			got, err := ResolveDependencySymbols(ctx, r)
			if err != nil || !reflect.DeepEqual(got, want[i]) {
				t.Fatalf("graphFirst=%v: request %d = %+v, %v; want %+v", graphFirst, i, got, err, want[i])
			}
		}
		if !graphFirst {
			graph()
		}
		if counts["callgraph"] != 1 {
			t.Errorf("graphFirst=%v: the tree's graph computed %d times, want 1", graphFirst, counts["callgraph"])
		}
		if counts["resolve"] != len(reqs) {
			t.Errorf("graphFirst=%v: resolve computed %d times, want %d (the symbols work stays per request)", graphFirst, counts["resolve"], len(reqs))
		}
	}
}

// TestResolveReplaysAPartialGraphAsPartial pins that a tree that could not be fully read gives
// resolve the same declared partiality from a replayed graph as from a fresh one, and that the
// replayed graph still says so.
func TestResolveReplaysAPartialGraphAsPartial(t *testing.T) {
	dir := writeTree(t, map[string]string{"app.py": runCacheCallsEncode, "locked.py": "def f():\n    return 1\n"})
	locked := filepath.Join(dir, "locked.py")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o644) })
	if f, err := os.Open(locked); err == nil {
		_ = f.Close()
		t.Skip("file stays readable with mode 0 (running as root)")
	}
	req := plugin.ResolveSymbolsRequest{BuildDir: dir, PURL: "pkg:pypi/pyjwt", AdvisorySymbols: []string{"jwt.encode"}}
	want, err := ResolveDependencySymbols(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !hasToolFailure(want.Partiality) || len(want.Resolved) == 0 {
		t.Fatalf("fixture: want a resolved node under tool_failure partiality, got %+v", want)
	}

	ctx := cachedCtx(t)
	for _, syms := range [][]string{{"jwt.encode"}, {"jwt.encode", "jwt.decode"}} {
		r := req
		r.AdvisorySymbols = syms
		fresh, err := ResolveDependencySymbols(context.Background(), r)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ResolveDependencySymbols(ctx, r)
		if err != nil || !reflect.DeepEqual(got, fresh) {
			t.Fatalf("symbols %v = %+v, %v; want %+v", syms, got, err, fresh)
		}
		if got.Partiality.Complete || !hasToolFailure(got.Partiality) {
			t.Fatalf("symbols %v: partiality = %+v, want declared partial with tool_failure", syms, got.Partiality)
		}
	}
	graph, err := CallGraph(ctx, plugin.CallGraphRequest{BuildDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if graph.Partiality.Complete || !hasToolFailure(graph.Partiality) {
		t.Fatalf("replayed graph partiality = %+v, want declared partial with tool_failure", graph.Partiality)
	}
}
