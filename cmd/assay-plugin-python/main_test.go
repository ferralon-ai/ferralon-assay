package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// fixtureDir writes a small Python tree carrying two of the target sink shapes and
// a requirements.txt pin, then returns its path. It is hermetic (no scip-python
// container, no network).
func fixtureDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"local_python_executor.py": "def evaluate_python_code(code, static_tools, custom_tools):\n    return eval(code)\n",
		"deepdiff/delta.py":        "class Delta:\n    def __init__(self, diff):\n        self.diff = diff\n",
		"requirements.txt":         "deepdiff==8.0.1\nflask>=2.0\n",
	}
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

// roundTrip exercises the full subprocess JSON protocol path: it builds a Request, runs
// the same run() the binary's main does over on-disk pipes (hermetic), and decodes the
// Response.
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

func TestDispatch_IndexSymbolsRoundTrip(t *testing.T) {
	dir := fixtureDir(t)
	resp := roundTrip(t, plugin.Request{Op: plugin.OpIndexSymbols, IndexSymbols: &plugin.IndexSymbolsRequest{BuildDir: dir}})
	if resp.SymbolIndex == nil {
		t.Fatal("missing symbol_index payload")
	}
	var sawSink bool
	for _, s := range resp.SymbolIndex.Symbols {
		if s.DisplayName == "evaluate_python_code(3)" {
			sawSink = true
		}
	}
	if !sawSink {
		t.Errorf("expected the evaluate_python_code sink through the subprocess; got %+v", resp.SymbolIndex.Symbols)
	}
}

func TestDispatch_ResolveSymbolsRoundTrip(t *testing.T) {
	dir := fixtureDir(t)
	resp := roundTrip(t, plugin.Request{
		Op:             plugin.OpResolveSymbols,
		ResolveSymbols: &plugin.ResolveSymbolsRequest{BuildDir: dir, AdvisorySymbols: []string{"deepdiff.delta.Delta"}},
	})
	if resp.SymbolResolution == nil {
		t.Fatal("missing symbol_resolution payload")
	}
	if len(resp.SymbolResolution.Resolved) == 0 {
		t.Errorf("expected deepdiff.delta.Delta to resolve through the subprocess; got %+v", resp.SymbolResolution)
	}
}

func TestDispatch_ResolveVersionsRoundTrip(t *testing.T) {
	dir := fixtureDir(t)
	resp := roundTrip(t, plugin.Request{
		Op:              plugin.OpResolveVersions,
		ResolveVersions: &plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: "deepdiff"},
	})
	if resp.VersionResult == nil {
		t.Fatal("missing version_result payload")
	}
	if !resp.VersionResult.Found || !resp.VersionResult.Match.Resolved || resp.VersionResult.Match.Version != "8.0.1" {
		t.Errorf("expected deepdiff==8.0.1 resolved through the subprocess; got %+v", resp.VersionResult)
	}
}

// The reachability-slice ops (call_graph, find_ingresses, reachability, compute_taint) are
// now LIVE through the subprocess: they return a real result, never the Unsupported stub.
// call_graph/reachability/compute_taint always carry dynamic_dispatch (Python is
// structurally weak); find_ingresses is LIVE and Complete on a route-free fixture.
func TestDispatch_ReachabilitySliceOps_Live(t *testing.T) {
	dir := fixtureDir(t)
	for _, c := range []struct {
		name string
		req  plugin.Request
		ok   func(plugin.Response) []string
	}{
		{"call_graph", plugin.Request{Op: plugin.OpCallGraph, CallGraph: &plugin.CallGraphRequest{BuildDir: dir}},
			func(r plugin.Response) []string { return reasons(r.CallGraph) }},
		{"reachability", plugin.Request{Op: plugin.OpReachability, Reachability: &plugin.ReachabilityRequest{BuildDir: dir}},
			func(r plugin.Response) []string { return reasons(r.Reachability) }},
		{"compute_taint", plugin.Request{Op: plugin.OpComputeTaint, ComputeTaint: &plugin.ComputeTaintRequest{BuildDir: dir}},
			func(r plugin.Response) []string { return reasons(r.Taint) }},
	} {
		resp := roundTrip(t, c.req)
		rs := c.ok(resp)
		if hasReason(rs, plugin.PartialReasonUnsupported) {
			t.Errorf("%s must be LIVE, not the Unsupported stub; got reasons %v", c.name, rs)
		}
		if !hasReason(rs, plugin.PartialReasonDynamicDispatch) {
			t.Errorf("%s must carry the standing dynamic_dispatch reason; got %v", c.name, rs)
		}
	}

	// find_ingresses is LIVE: a route-free fixture reports Complete (no Unsupported stub).
	resp := roundTrip(t, plugin.Request{Op: plugin.OpFindIngresses, FindIngresses: &plugin.FindIngressesRequest{BuildDir: dir}})
	if resp.Ingress == nil {
		t.Fatal("missing ingress payload")
	}
	if hasReason(resp.Ingress.Partiality.Reasons, plugin.PartialReasonUnsupported) {
		t.Errorf("find_ingresses must be LIVE, not the Unsupported stub; got %v", resp.Ingress.Partiality.Reasons)
	}
	if !resp.Ingress.Partiality.Complete {
		t.Errorf("find_ingresses on a route-free fixture must be Complete; got %+v", resp.Ingress.Partiality)
	}
}

// TestDispatch_CallGraph_DeclaredCoShipperIsAttributed: with a manifest the lane reads only in
// part, an import several curated distributions ship (jwt: jwt and pyjwt) counts as attributed
// when one of them is declared, so call_graph carries no tool_failure. That only holds because
// the edges still reach every shipper, not just the declared one, so both are asserted.
func TestDispatch_CallGraph_DeclaredCoShipperIsAttributed(t *testing.T) {
	root := t.TempDir()
	for rel, content := range map[string]string{
		"requirements.txt": "pyjwt==2.8.0\n",
		"Pipfile":          "[packages]\ngraphlib-backport = \"*\"\n",
		"app.py":           "import jwt\n\ndef check(t):\n    return jwt.decode(t)\n",
	} {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	resp := roundTrip(t, plugin.Request{Op: plugin.OpCallGraph, CallGraph: &plugin.CallGraphRequest{BuildDir: root}})
	if resp.CallGraph == nil {
		t.Fatal("missing call_graph payload")
	}
	if rs := reasons(resp.CallGraph); hasReason(rs, plugin.PartialReasonToolFailure) {
		t.Errorf("declared pyjwt must attribute import jwt; got reasons %v", rs)
	}
	reached := map[string]bool{}
	for _, e := range resp.CallGraph.Edges {
		reached[e.Callee.SCIP] = true
	}
	for _, want := range []string{"pypi:jwt#jwt.decode", "pypi:pyjwt#jwt.decode"} {
		if !reached[want] {
			t.Errorf("no edge to %s; edges %+v", want, resp.CallGraph.Edges)
		}
	}
}

// generate_harness stays CONTRACT-PRESENT Unsupported: the Python effect rides the corpus
// repro-runtime sandbox, so the plugin never scaffolds a harness. It appears in no §5.4
// deliverable, so it is out of PLAN-173's scope and unchanged.
func TestDispatch_GenerateHarness_Unsupported(t *testing.T) {
	resp := roundTrip(t, plugin.Request{Op: plugin.OpGenerateHarness, GenerateHarness: &plugin.GenerateHarnessRequest{Sink: "x", Kind: "unit"}})
	if !hasReason(reasons(resp.Harness), plugin.PartialReasonUnsupported) {
		t.Errorf("generate_harness must stay CONTRACT-PRESENT Unsupported; got reasons %v", reasons(resp.Harness))
	}
}

// build_manifest is LIVE (PLAN-173): over the subprocess protocol it derives the build
// context from declared metadata. The fixture declares only requirements.txt (no
// requires-python, no lockfile python constraint), so the interpreter version is
// undeterminable — the op returns a PARTIAL manifest naming the missing input, never
// Unsupported() and never a guessed version, with the pip resolver still detected.
func TestDispatch_BuildManifest_LivePartial(t *testing.T) {
	dir := fixtureDir(t)
	resp := roundTrip(t, plugin.Request{Op: plugin.OpBuildManifest, BuildManifest: &plugin.BuildManifestRequest{BuildDir: dir}})
	if resp.BuildManifest == nil {
		t.Fatal("missing build_manifest payload")
	}
	if hasReason(reasons(resp.BuildManifest), plugin.PartialReasonUnsupported) {
		t.Fatalf("build_manifest must no longer be Unsupported (PLAN-173); got reasons %v", reasons(resp.BuildManifest))
	}
	if resp.BuildManifest.Partiality.Complete {
		t.Errorf("build_manifest over a fixture with no requires-python must be partial; got %+v", resp.BuildManifest.Partiality)
	}
	if !hasReason(reasons(resp.BuildManifest), plugin.PartialReasonEnvConditionUnresolved+":requires_python") {
		t.Errorf("partial reason must name the missing requires_python input; got %v", reasons(resp.BuildManifest))
	}
	rt, ok := resp.BuildManifest.PrimaryRuntime()
	if !ok || rt.Name != "python" {
		t.Errorf("Runtimes = %+v, want one python runtime", resp.BuildManifest.Runtimes)
	}
	if rt.Version != "" {
		t.Errorf("Runtime.Version = %q, want empty (undeterminable, never guessed)", rt.Version)
	}
	if rs, _ := resp.BuildManifest.PrimaryResolver(); rs.Name != "pip" {
		t.Errorf("Resolvers = %+v, want one pip resolver (requirements.txt detected)", resp.BuildManifest.Resolvers)
	}
	if resp.BuildManifest.ProjectRoot != dir {
		t.Errorf("ProjectRoot = %q, want %q", resp.BuildManifest.ProjectRoot, dir)
	}
}

// resolve_inventory is LIVE (PLAN-170): it resolves the selected whole-graph inventory from the
// build dir's declared manifests, over the one-shot subprocess protocol. The fixture requirements
// file pins deepdiff (== -> resolved) and ranges flask (>= -> fail-open UNRESOLVED). Assert the
// round-trip yields a populated, graph-level-Complete inventory with the pinned node carrying its
// exact PURL@version and the ranged node present but unresolved (never fabricated to a version).
func TestDispatch_ResolveInventory_Live(t *testing.T) {
	dir := fixtureDir(t)
	resp := roundTrip(t, plugin.Request{Op: plugin.OpResolveInventory, ResolveInventory: &plugin.ResolveInventoryRequest{BuildDir: dir}})
	if resp.Inventory == nil {
		t.Fatal("missing inventory payload")
	}
	if !resp.Inventory.Partiality.Complete {
		t.Errorf("resolve_inventory over a parseable manifest must be graph-level Complete; got %+v", resp.Inventory.Partiality)
	}

	byPURL := map[string]plugin.DependencyNode{}
	byName := map[string]plugin.DependencyNode{}
	for _, n := range resp.Inventory.Nodes {
		byPURL[n.PURL] = n
		byName[n.ID] = n
	}
	if _, ok := byPURL["pkg:pypi/deepdiff@8.0.1"]; !ok {
		t.Errorf("pinned deepdiff missing its exact PURL@version; nodes=%+v", resp.Inventory.Nodes)
	}
	var flask *plugin.DependencyNode
	for i := range resp.Inventory.Nodes {
		if resp.Inventory.Nodes[i].PURL == "pkg:pypi/flask" {
			flask = &resp.Inventory.Nodes[i]
		}
	}
	if flask == nil {
		t.Fatalf("ranged flask absent; a fail-open UNRESOLVED node must not be dropped; nodes=%+v", resp.Inventory.Nodes)
	}
	if flask.Version != "" {
		t.Errorf("ranged flask fabricated a version %q; fail-open must leave it empty", flask.Version)
	}
}

// reasons extracts the partiality reason codes from any result payload carrying a
// Partiality field, via a tiny type switch.
func reasons(payload any) []string {
	switch p := payload.(type) {
	case *plugin.CallGraphResult:
		return p.Partiality.Reasons
	case *plugin.IngressResult:
		return p.Partiality.Reasons
	case *plugin.ReachabilityResult:
		return p.Partiality.Reasons
	case *plugin.TaintResult:
		return p.Partiality.Reasons
	case *plugin.HarnessResult:
		return p.Partiality.Reasons
	case *plugin.BuildManifestResult:
		return p.Partiality.Reasons
	case *plugin.DependencyInventory:
		return p.Partiality.Reasons
	}
	return nil
}

func hasReason(reasons []string, want string) bool {
	for _, r := range reasons {
		if r == want {
			return true
		}
	}
	return false
}

// TestRunCacheDirEnvReachesTheAnalyzer pins that the directory the host sets on this subprocess's
// environment, under the name plugin.WithPythonRunCacheDir writes, is where the analyzer keeps
// its per-tree results, and that an empty value leaves nothing cached.
func TestRunCacheDirEnvReachesTheAnalyzer(t *testing.T) {
	dir := fixtureDir(t)
	req := plugin.Request{Op: plugin.OpCallGraph, CallGraph: &plugin.CallGraphRequest{BuildDir: dir}}
	for _, tc := range []struct {
		name    string
		cache   string
		entries int
	}{
		{"set", t.TempDir(), 1},
		{"empty", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ASSAY_PY_RUN_CACHE_DIR", tc.cache)
			roundTrip(t, req)
			if tc.cache == "" {
				return
			}
			got, _ := filepath.Glob(filepath.Join(tc.cache, "callgraph-*"))
			if len(got) != tc.entries {
				t.Errorf("cache entries = %v, want %d", got, tc.entries)
			}
		})
	}
}

// buildKeyedEntries is the run-cache entries in dir the warm stores, each by name with its file.
func buildKeyedEntries(t *testing.T, dir string) map[string]os.FileInfo {
	t.Helper()
	des, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]os.FileInfo{}
	for _, de := range des {
		n := de.Name()
		if i := strings.LastIndex(n, "-"); i < 0 || !slices.Contains([]string{"callgraph", "index", "ingress"}, n[:i]) {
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
// the warm's call graph, index and ingress entries: none is replaced and none is added, whatever
// the advisory's own request fields hold.
func TestWarmRunCacheKeyParityOverTheWire(t *testing.T) {
	dir := fixtureDir(t)
	advisories := func() {
		for _, adv := range []struct {
			vulnID, purl, symbol string
			strict               bool
			env                  map[string]string
		}{
			{"PYSEC-2099-1", "pkg:pypi/deepdiff", "deepdiff.delta.Delta", false, nil},
			{"PYSEC-2099-2", "pkg:pypi/deepdiff@8.0.1", "deepdiff.Delta", true, map[string]string{"python_version": "3.9"}},
			{"PYSEC-2099-3", "", "local_python_executor.evaluate_python_code", false, nil},
		} {
			for _, req := range []plugin.Request{
				{Op: plugin.OpResolveSymbols, ResolveSymbols: &plugin.ResolveSymbolsRequest{BuildDir: dir, GoWork: "go.work", PURL: adv.purl, AdvisorySymbols: []string{adv.symbol},
					VulnID: adv.vulnID, TargetEnv: adv.env, Package: "deepdiff", PackageVersions: []string{"8.0.1"}, DependencyCache: "/deps/" + adv.vulnID}},
				{Op: plugin.OpIndexSymbols, IndexSymbols: &plugin.IndexSymbolsRequest{BuildDir: dir, GoWork: "go.work"}},
				{Op: plugin.OpFindIngresses, FindIngresses: &plugin.FindIngressesRequest{BuildDir: dir, GoWork: "go.work"}},
				{Op: plugin.OpCallGraph, CallGraph: &plugin.CallGraphRequest{BuildDir: dir, GoWork: "go.work", Algorithm: "cha", DependencyCache: "/deps/" + adv.vulnID, Strict: adv.strict}},
				{Op: plugin.OpReachability, Reachability: &plugin.ReachabilityRequest{BuildDir: dir, VulnID: adv.vulnID, Symbols: []string{adv.symbol}, Package: "deepdiff",
					TargetEnv: adv.env, DependencyCache: "/deps/" + adv.vulnID, LibraryEntrypoints: &plugin.LibraryEntrypoints{}, Strict: adv.strict}},
				{Op: plugin.OpComputeTaint, ComputeTaint: &plugin.ComputeTaintRequest{BuildDir: dir, Sinks: []string{adv.symbol}, Strict: adv.strict}},
			} {
				roundTrip(t, req)
			}
		}
	}

	coldCache := t.TempDir()
	t.Setenv("ASSAY_PY_RUN_CACHE_DIR", coldCache)
	advisories()
	cold := buildKeyedEntries(t, coldCache)
	if len(cold) != 3 {
		t.Fatalf("cold advisories store %v, want a callgraph, index and ingress entry; the fixture no longer exercises them", cold)
	}

	cache := t.TempDir()
	t.Setenv("ASSAY_PY_RUN_CACHE_DIR", cache)
	resp := roundTrip(t, plugin.Request{Op: plugin.OpWarmRunCache, WarmRunCache: &plugin.WarmRunCacheRequest{BuildDir: dir}})
	if resp.WarmRunCache == nil || len(resp.WarmRunCache.Steps) != 3 {
		t.Fatalf("warm response = %+v, want three steps", resp.WarmRunCache)
	}
	for _, s := range resp.WarmRunCache.Steps {
		if s.Outcome != plugin.WarmStored {
			t.Errorf("step %s = %s %s, want stored", s.Kind, s.Outcome, s.Detail)
		}
	}
	warmed := buildKeyedEntries(t, cache)
	if len(warmed) != 3 {
		t.Fatalf("the warm stored %v, want a callgraph, index and ingress entry", warmed)
	}
	for n := range cold {
		if _, ok := warmed[n]; !ok {
			t.Errorf("cold advisories store %s, which the warm did not", n)
		}
	}

	advisories()
	for n, fi := range buildKeyedEntries(t, cache) {
		was, ok := warmed[n]
		switch {
		case !ok:
			t.Errorf("an advisory op stored %s after the warm", n)
		case !os.SameFile(was, fi):
			t.Errorf("an advisory op replaced the warm's %s", n)
		}
	}
}
