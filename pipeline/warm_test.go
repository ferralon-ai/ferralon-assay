package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/ferralon-ai/ferralon-assay/artifact"
	"github.com/ferralon-ai/ferralon-assay/assessment"
	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// heldInventoryPlugin holds ResolveInventory until release is closed or the call's context ends.
type heldInventoryPlugin struct {
	inventoryPlugin
	release chan struct{}
	mu      sync.Mutex
	ctxs    []context.Context
}

func (p *heldInventoryPlugin) ResolveInventory(ctx context.Context, req plugin.ResolveInventoryRequest) (plugin.DependencyInventory, error) {
	p.mu.Lock()
	p.ctxs = append(p.ctxs, ctx)
	p.mu.Unlock()
	select {
	case <-p.release:
		return p.inventoryPlugin.ResolveInventory(ctx, req)
	case <-ctx.Done():
		return plugin.DependencyInventory{}, ctx.Err()
	}
}

// firstCall waits for the first ResolveInventory call and returns its context.
func (p *heldInventoryPlugin) firstCall() context.Context {
	for {
		p.mu.Lock()
		if len(p.ctxs) > 0 {
			ctx := p.ctxs[0]
			p.mu.Unlock()
			return ctx
		}
		p.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
}

// TestDependencyAcquisitionOutlastsAdvisoryLimit pins that, under a scan's context, the acquisition
// every advisory of a build shares goes on past the time limit of the advisory that started it: that
// advisory gets a cancelled result, and the next one the whole acquisition, observed once.
func TestDependencyAcquisitionOutlastsAdvisoryLimit(t *testing.T) {
	var observed []DependencyAcquisitionResult
	d := &dependencyAcquirer{
		cfg:   DependencyAcquisition{Mode: DependencyCodeFetch, CacheDir: t.TempDir(), Observe: func(r DependencyAcquisitionResult) { observed = append(observed, r) }},
		byDir: map[string]*acquiredBuild{},
	}
	p := &heldInventoryPlugin{release: make(chan struct{})}
	build := t.TempDir()
	scan := plugin.WithScanContext(context.Background())

	capped, cancel := context.WithTimeout(scan, 20*time.Millisecond)
	defer cancel()
	first := d.result(capped, build, build, p)
	if !first.InventoryCancelled || first.Fallback == nil {
		t.Fatalf("first advisory: %+v, want a cancelled inventory and a fallback", first)
	}
	if err := p.firstCall().Err(); err != nil {
		t.Fatalf("the acquisition ended with the first advisory's limit: %v", err)
	}

	close(p.release)
	later := d.result(scan, build, build, p)
	if later.InventoryCancelled || len(later.InventoryPartial) != 0 || later.Fallback != nil {
		t.Errorf("later advisory: %+v, want the whole acquisition", later)
	}
	if len(p.ctxs) != 1 || len(observed) != 1 {
		t.Errorf("inventory resolved %d times, observed %d times; want 1 and 1", len(p.ctxs), len(observed))
	}
}

// TestDependencyAcquisitionWithoutScanContext pins that without a scan context the acquisition runs
// under its first asker's context, as before.
func TestDependencyAcquisitionWithoutScanContext(t *testing.T) {
	d := &dependencyAcquirer{cfg: DependencyAcquisition{Mode: DependencyCodeOffline, CacheDir: t.TempDir()}, byDir: map[string]*acquiredBuild{}}
	p := &heldInventoryPlugin{release: make(chan struct{})}
	defer close(p.release)
	build := t.TempDir()
	capped, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if res := d.result(capped, build, build, p); !res.InventoryCancelled {
		t.Fatalf("%+v, want a cancelled inventory", res)
	}
	if res := d.result(context.Background(), build, build, p); !res.InventoryCancelled || len(p.ctxs) != 1 {
		t.Errorf("%+v after %d runs, want the first asker's result kept", res, len(p.ctxs))
	}
}

// TestDependencyAcquisitionMixedCallers pins that callers with and without a scan context share one
// acquisition: a caller that gives up while the other's is running gets a cancelled result, never a
// complete-looking one, and a caller arriving after it finished reads it without blocking.
func TestDependencyAcquisitionMixedCallers(t *testing.T) {
	scan := plugin.WithScanContext(context.Background())
	tests := []struct {
		name          string
		first, second context.Context
	}{
		{name: "scan first", first: scan, second: context.Background()},
		{name: "no scan first", first: context.Background(), second: scan},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &dependencyAcquirer{cfg: DependencyAcquisition{Mode: DependencyCodeFetch, CacheDir: t.TempDir()}, byDir: map[string]*acquiredBuild{}}
			p := &heldInventoryPlugin{release: make(chan struct{})}
			build := t.TempDir()
			firstDone := make(chan DependencyAcquisitionResult, 1)
			go func() { firstDone <- d.result(tt.first, build, build, p) }()
			p.firstCall()

			waiting, cancel := context.WithTimeout(tt.second, 20*time.Millisecond)
			defer cancel()
			if res := d.result(waiting, build, build, p); !res.InventoryCancelled || res.Fallback == nil {
				t.Fatalf("a caller giving up during the other's acquisition: %+v, want a cancelled inventory and a fallback", res)
			}

			close(p.release)
			if res := <-firstDone; res.InventoryCancelled || len(res.InventoryPartial) != 0 {
				t.Fatalf("first caller: %+v, want the whole acquisition", res)
			}
			got := make(chan DependencyAcquisitionResult, 1)
			go func() { got <- d.result(tt.second, build, build, p) }()
			select {
			case res := <-got:
				if res.InventoryCancelled || len(res.InventoryPartial) != 0 {
					t.Errorf("later caller: %+v, want the whole acquisition", res)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("a later caller blocked on the finished acquisition")
			}
			if len(p.ctxs) != 1 {
				t.Errorf("inventory resolved %d times, want 1", len(p.ctxs))
			}
		})
	}
}

// TestDependencyAcquisitionCutOffByScanEnd pins that an acquisition its scan's end cut off is
// cancelled for the callers that waited on it and not kept: a later scan reusing the option set
// acquires the build again.
func TestDependencyAcquisitionCutOffByScanEnd(t *testing.T) {
	d := &dependencyAcquirer{cfg: DependencyAcquisition{Mode: DependencyCodeFetch, CacheDir: t.TempDir()}, byDir: map[string]*acquiredBuild{}}
	p := &heldInventoryPlugin{release: make(chan struct{})}
	build := t.TempDir()

	run, endRun := context.WithCancel(context.Background())
	scan := plugin.WithScanContext(run)
	firstDone := make(chan DependencyAcquisitionResult, 1)
	go func() { firstDone <- d.result(scan, build, build, p) }()
	p.firstCall()
	d.mu.Lock()
	fill := d.byDir[build]
	d.mu.Unlock()
	endRun()
	if res := <-firstDone; !res.InventoryCancelled || res.Fallback == nil {
		t.Fatalf("caller of the cut-off acquisition: %+v, want a cancelled inventory and a fallback", res)
	}
	<-fill.done
	if !fill.res.InventoryCancelled {
		t.Fatalf("cut-off acquisition: %+v, want a cancelled inventory", fill.res)
	}

	close(p.release)
	got := make(chan DependencyAcquisitionResult, 1)
	go func() { got <- d.result(plugin.WithScanContext(context.Background()), build, build, p) }()
	select {
	case res := <-got:
		if res.InventoryCancelled || len(res.InventoryPartial) != 0 || res.Fallback != nil {
			t.Errorf("next scan: %+v, want the whole acquisition", res)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the next scan blocked on the cut-off acquisition")
	}
	p.mu.Lock()
	n := len(p.ctxs)
	p.mu.Unlock()
	if n != 2 {
		t.Errorf("inventory resolved %d times, want 2", n)
	}
}

// TestWarmRunCacheSkips pins when the warm leaves the plugin alone, per lane, and whether a later
// advisory of the scan may still warm.
func TestWarmRunCacheSkips(t *testing.T) {
	const caseID = "c1"
	inventory := func(language string) *artifact.MemStore {
		store := artifact.NewMemStore()
		putJSON(t, store, caseID, artifact.TypeInventory, map[string]string{"language": language, "build_dir": t.TempDir()})
		return store
	}
	goAdvisory := assessment.Request{Vulnerability: assessment.VulnRef{ID: "GO-2024-0001"}}
	pyAdvisory := assessment.Request{Vulnerability: assessment.VulnRef{ID: "PYSEC-2024-1"}}
	noBuildDir := artifact.NewMemStore()
	putJSON(t, noBuildDir, caseID, artifact.TypeInventory, map[string]string{"language": "python"})
	noJSBuildDir := artifact.NewMemStore()
	putJSON(t, noJSBuildDir, caseID, artifact.TypeInventory, map[string]string{"language": "js"})
	tests := []struct {
		name     string
		store    *artifact.MemStore
		req      assessment.Request
		opts     []AssessOption
		wantDone bool
		want     string
	}{
		{name: "no plugin", store: inventory("go"), req: goAdvisory, wantDone: true, want: "skipped: no plugin"},
		{name: "no build", store: artifact.NewMemStore(), req: goAdvisory, opts: []AssessOption{WithPlugin(plugin.StubPlugin{})}, wantDone: true, want: "skipped: no build"},
		{name: "js, no warm operation", store: inventory("js"), req: goAdvisory, opts: []AssessOption{WithPlugin(plugin.Memoize(plugin.StubPlugin{}))}, wantDone: true, want: "skipped: the plugin has no warm operation"},
		{name: "js, no build dir", store: noJSBuildDir, req: goAdvisory, opts: []AssessOption{WithPlugin(plugin.StubPlugin{})}, wantDone: true, want: "skipped: no JS build"},
		{name: "java build", store: inventory("java"), req: goAdvisory, opts: []AssessOption{WithPlugin(plugin.StubPlugin{})}, wantDone: true, want: "skipped: no warm for a java build"},
		{name: "dotnet build", store: inventory("dotnet"), req: goAdvisory, opts: []AssessOption{WithPlugin(plugin.StubPlugin{})}, wantDone: true, want: "skipped: no warm for a dotnet build"},
		{name: "not a Go advisory", store: inventory("go"), req: assessment.Request{Vulnerability: assessment.VulnRef{ID: "CVE-2024-0001"}}, opts: []AssessOption{WithPlugin(plugin.StubPlugin{})}, want: "skipped: not a Go advisory"},
		{name: "no warm operation", store: inventory("go"), req: goAdvisory, opts: []AssessOption{WithPlugin(plugin.Memoize(plugin.StubPlugin{}))}, wantDone: true, want: "skipped: the plugin has no warm operation"},
		{name: "python, no warm operation", store: inventory("python"), req: pyAdvisory, opts: []AssessOption{WithPlugin(plugin.Memoize(plugin.StubPlugin{}))}, wantDone: true, want: "skipped: the plugin has no warm operation"},
		{name: "python, no build dir", store: noBuildDir, req: pyAdvisory, opts: []AssessOption{WithPlugin(plugin.StubPlugin{})}, wantDone: true, want: "skipped: no Python build"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := WarmRunCache(context.Background(), tt.store, caseID, tt.req, tt.opts...)
			if got.Done != tt.wantDone || got.Ran || got.Detail != tt.want {
				t.Errorf("WarmRunCache = %+v, want done %v, not ran, %q", got, tt.wantDone, tt.want)
			}
		})
	}
}

// TestWarmOverlaps pins that only a lane declaring it lets an advisory's analysis run alongside the
// warm; every other build, and an advisory with no build, is held until the warm is done.
func TestWarmOverlaps(t *testing.T) {
	const caseID = "c1"
	for _, tt := range []struct {
		language string
		want     bool
	}{
		{"go", true},
		{"python", false},
		{"js", false},
		{"java", false},
		{"", false},
	} {
		t.Run("language "+tt.language, func(t *testing.T) {
			store := artifact.NewMemStore()
			putJSON(t, store, caseID, artifact.TypeInventory, map[string]string{"language": tt.language, "build_dir": t.TempDir()})
			if got := WarmOverlaps(store, caseID); got != tt.want {
				t.Errorf("WarmOverlaps = %v, want %v", got, tt.want)
			}
		})
	}
	if WarmOverlaps(artifact.NewMemStore(), caseID) {
		t.Error("WarmOverlaps = true with no inventory, want false")
	}
}

// TestWarmRunCachePython pins that a Python build is warmed for any advisory, through the Python
// client, with the inventory's build dir, the one the analysis stages read the build from.
func TestWarmRunCachePython(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell script as the stand-in plugin binary")
	}
	const caseID = "c1"
	build := t.TempDir()
	store := artifact.NewMemStore()
	putJSON(t, store, caseID, artifact.TypeInventory, map[string]string{"language": "python", "build_dir": build})

	seen := filepath.Join(t.TempDir(), "request.json")
	bin := filepath.Join(t.TempDir(), "assay-plugin-python")
	script := fmt.Sprintf("#!/bin/sh\ncat >'%s'\nprintf '%%s\\n' '{\"protocol\":\"%s\",\"warm_run_cache\":{\"steps\":[{\"kind\":\"callgraph\",\"outcome\":\"stored\"}]}}'\n", seen, plugin.ProtocolVersion)
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	p, err := plugin.NewPythonPlugin(plugin.WithPythonBinaryPath(bin), plugin.WithPythonRunCacheDir(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}

	got := WarmRunCache(context.Background(), store, caseID, assessment.Request{Vulnerability: assessment.VulnRef{ID: "CVE-2024-0001"}}, WithPlugin(plugin.Memoize(p)))
	if want := (WarmOutcome{Done: true, Ran: true, Detail: "Python build: callgraph=stored"}); got != want {
		t.Errorf("WarmRunCache = %+v, want %+v", got, want)
	}
	b, err := os.ReadFile(seen)
	if err != nil {
		t.Fatal(err)
	}
	var req plugin.Request
	if err := json.Unmarshal(b, &req); err != nil {
		t.Fatalf("decode %s: %v", b, err)
	}
	if req.Op != plugin.OpWarmRunCache || req.WarmRunCache == nil || req.WarmRunCache.BuildDir != build {
		t.Errorf("request = %s, want %s with build dir %s", b, plugin.OpWarmRunCache, build)
	}
	if dir, err := InventoryBuildDir(store, caseID); err != nil || dir != build {
		t.Errorf("InventoryBuildDir = %q, %v; the stages read a different build than the warm", dir, err)
	}
}

// TestWarmRunCacheJS pins that a JS build is warmed for any advisory with the arguments its stages
// read the call graph with: the inventory's build dir, the acquisition's dependency cache (none
// when there is no acquisition or it fell back to reading no dependency code), the scan's strict
// and the entry override reachability hands the lane (none when the lane refuses the input).
func TestWarmRunCacheJS(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell script as the stand-in plugin binary")
	}
	const caseID = "c1"
	tests := []struct {
		name string
		// mode is the dependency acquisition's; empty runs none.
		mode           DependencyCodeMode
		inventoryFails bool
		strict         bool
		entrypoints    string
		wantCache      bool
		wantOverride   *plugin.EntryOverride
		wantDetail     string
	}{
		{name: "offline", mode: DependencyCodeOffline, wantCache: true, wantDetail: "JS build: callgraph=stored"},
		{name: "fetch, fell back", mode: DependencyCodeFetch, inventoryFails: true, wantDetail: "JS build: callgraph=skipped"},
		{name: "dependency code off", wantDetail: "JS build: callgraph=skipped"},
		{name: "override, strict", mode: DependencyCodeOffline, strict: true, entrypoints: "!js:bin:tool", wantCache: true,
			wantOverride: &plugin.EntryOverride{Lane: plugin.EntryLaneJS, KindOverride: plugin.KindOverride{Mode: plugin.LibraryEntrypointsAuto, Exclude: []string{"bin:tool"}}, Input: "!js:bin:tool"},
			wantDetail:   "JS build: callgraph=stored"},
		// The lane refuses a bare "none", so the advisory's stage fails before it reads an override.
		{name: "entrypoints the lane refuses", mode: DependencyCodeOffline, entrypoints: "none", wantCache: true, wantDetail: "JS build: callgraph=stored"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			build := t.TempDir()
			store := artifact.NewMemStore()
			putJSON(t, store, caseID, artifact.TypeInventory, map[string]string{"language": "js", "build_dir": build, "checkout_root": build})

			inventory := `{"protocol":"` + plugin.ProtocolVersion + `","inventory":{"partiality":{"complete":true},"nodes":[],"edges":[]}}`
			if tt.inventoryFails {
				inventory = `{"protocol":"` + plugin.ProtocolVersion + `","error":"inventory failed"}`
			}
			seen := filepath.Join(t.TempDir(), "request.json")
			in := filepath.Join(t.TempDir(), "in.json")
			bin := filepath.Join(t.TempDir(), "assay-plugin-js")
			// The stand-in warms as the analyzer does: a request without a dependency cache is skipped.
			script := fmt.Sprintf("#!/bin/sh\ncat >'%s'\nif grep -q '\"op\":\"%s\"' '%s'; then\n  cp '%s' '%s'\n  outcome=skipped\n  grep -q '\"dependency_cache\"' '%s' && outcome=stored\n  printf '%%s\\n' '{\"protocol\":\"%s\",\"warm_run_cache\":{\"steps\":[{\"kind\":\"callgraph\",\"outcome\":\"'$outcome'\"}]}}'\nelse\n  printf '%%s\\n' '%s'\nfi\n",
				in, plugin.OpWarmRunCache, in, in, seen, in, plugin.ProtocolVersion, inventory)
			if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			p, err := plugin.NewJSPlugin(plugin.WithJSBinaryPath(bin), plugin.WithJSRunCacheDir(t.TempDir()))
			if err != nil {
				t.Fatal(err)
			}
			entrypoints, err := plugin.ParseEntryOverrides(tt.entrypoints)
			if err != nil {
				t.Fatal(err)
			}
			acq := DependencyAcquisition{Mode: tt.mode, CacheDir: t.TempDir()}
			opts := []AssessOption{WithPlugin(plugin.Memoize(p)), WithStrict(tt.strict), WithEntrypoints(entrypoints)}
			if tt.mode != "" {
				opts = append(opts, WithDependencyAcquisition(acq))
			}

			got := WarmRunCache(context.Background(), store, caseID, assessment.Request{Vulnerability: assessment.VulnRef{ID: "CVE-2024-0001"}}, opts...)
			if want := (WarmOutcome{Done: true, Ran: true, Detail: tt.wantDetail}); got != want {
				t.Errorf("WarmRunCache = %+v, want %+v", got, want)
			}
			b, err := os.ReadFile(seen)
			if err != nil {
				t.Fatal(err)
			}
			var req plugin.Request
			if err := json.Unmarshal(b, &req); err != nil {
				t.Fatalf("decode %s: %v", b, err)
			}
			if req.Op != plugin.OpWarmRunCache || req.WarmRunCache == nil {
				t.Fatalf("request = %s, want %s", b, plugin.OpWarmRunCache)
			}
			w := req.WarmRunCache
			if dir, err := InventoryBuildDir(store, caseID); err != nil || w.BuildDir != dir || dir != build {
				t.Errorf("warm build dir %q, stages' %q (%v), want %q", w.BuildDir, dir, err, build)
			}
			wantCache := ""
			if tt.wantCache {
				wantCache = acq.CacheDir
			}
			if w.DependencyCache != wantCache {
				t.Errorf("warm dependency cache %q, want %q", w.DependencyCache, wantCache)
			}
			if w.Strict != tt.strict {
				t.Errorf("warm strict %v, want %v", w.Strict, tt.strict)
			}
			if !reflect.DeepEqual(w.EntryOverride, tt.wantOverride) {
				t.Errorf("warm entry override %+v, want %+v", w.EntryOverride, tt.wantOverride)
			}
		})
	}
}

// TestWarmRunCacheGoLibraryEntrypoints pins that a Go build is warmed under the library-entrypoints
// statement its advisories' reachability stage hands the lane: the WithLibraryEntrypoints one, else
// the one a go:library= clause of the entrypoints input routes to the go lane, with Base set to the
// checkout root, which for a nested module lies above the build directory; none when neither is given.
func TestWarmRunCacheGoLibraryEntrypoints(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell script as the stand-in plugin binary")
	}
	const caseID = "c1"
	tests := []struct {
		name        string
		statement   *plugin.LibraryEntrypoints
		entrypoints string
		want        func(root string) *plugin.LibraryEntrypoints
	}{
		{
			name:      "WithLibraryEntrypoints",
			statement: &plugin.LibraryEntrypoints{Mode: plugin.LibraryEntrypointsPaths, Include: []string{"pkg/api"}, Exclude: []string{"pkg/api/internal"}},
			want: func(root string) *plugin.LibraryEntrypoints {
				return &plugin.LibraryEntrypoints{Mode: plugin.LibraryEntrypointsPaths, Include: []string{"pkg/api"}, Exclude: []string{"pkg/api/internal"}, Base: root}
			},
		},
		{
			name:        "go:library clause",
			entrypoints: "go:library=pkg/api",
			want: func(root string) *plugin.LibraryEntrypoints {
				return &plugin.LibraryEntrypoints{Mode: plugin.LibraryEntrypointsPaths, Include: []string{"pkg/api"}, Base: root}
			},
		},
		{name: "neither", want: func(string) *plugin.LibraryEntrypoints { return nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			build := filepath.Join(root, "module")
			store := artifact.NewMemStore()
			putJSON(t, store, caseID, artifact.TypeInventory, map[string]string{"language": "go", "build_dir": build, "checkout_root": root})

			seen := filepath.Join(t.TempDir(), "request.json")
			in := filepath.Join(t.TempDir(), "in.json")
			bin := filepath.Join(t.TempDir(), "assay-plugin-go")
			script := fmt.Sprintf("#!/bin/sh\ncat >'%s'\ncp '%s' '%s'\nprintf '%%s\\n' '{\"protocol\":\"%s\",\"warm_run_cache\":{\"steps\":[{\"kind\":\"callgraph\",\"outcome\":\"stored\"}]}}'\n",
				in, in, seen, plugin.ProtocolVersion)
			if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			p, err := plugin.NewGoPlugin(plugin.WithBinaryPath(bin), plugin.WithRunCacheDir(t.TempDir()))
			if err != nil {
				t.Fatal(err)
			}
			entrypoints, err := plugin.ParseEntryOverrides(tt.entrypoints)
			if err != nil {
				t.Fatal(err)
			}
			opts := []AssessOption{WithPlugin(plugin.Memoize(p)), WithEntrypoints(entrypoints)}
			if tt.statement != nil {
				opts = append(opts, WithLibraryEntrypoints(*tt.statement))
			}

			got := WarmRunCache(context.Background(), store, caseID, assessment.Request{Vulnerability: assessment.VulnRef{ID: "GO-2024-0001"}}, opts...)
			if want := (WarmOutcome{Done: true, Ran: true, Detail: "Go build: callgraph=stored"}); got != want {
				t.Errorf("WarmRunCache = %+v, want %+v", got, want)
			}
			b, err := os.ReadFile(seen)
			if err != nil {
				t.Fatal(err)
			}
			var req plugin.Request
			if err := json.Unmarshal(b, &req); err != nil {
				t.Fatalf("decode %s: %v", b, err)
			}
			if req.Op != plugin.OpWarmRunCache || req.WarmRunCache == nil {
				t.Fatalf("request = %s, want %s", b, plugin.OpWarmRunCache)
			}
			if w := req.WarmRunCache.LibraryEntrypoints; !reflect.DeepEqual(w, tt.want(root)) {
				t.Errorf("warm library entrypoints %+v, want %+v", w, tt.want(root))
			}
		})
	}
}

// TestReachabilityStageIsAssessStages pins that the reachability stage cfg.reachabilityStage builds
// is the one AssessStages runs, with every field set from the scan's options. It does not run a warm;
// the warms' requests are pinned by TestWarmRunCacheJS and TestWarmRunCacheGoLibraryEntrypoints.
func TestReachabilityStageIsAssessStages(t *testing.T) {
	entrypoints, err := plugin.ParseEntryOverrides("!js:bin:tool")
	if err != nil {
		t.Fatal(err)
	}
	opts := []AssessOption{
		WithPlugin(plugin.StubPlugin{}),
		WithSubjectToolchainReachability(true),
		WithSkipDisqualifiedAnalysis(true),
		WithDependencyAcquisition(DependencyAcquisition{Mode: DependencyCodeOffline, CacheDir: t.TempDir()}),
		WithLibraryEntrypoints(plugin.LibraryEntrypoints{Mode: plugin.LibraryEntrypointsAuto}),
		WithEntrypoints(entrypoints),
		WithStrict(true),
	}
	cfg := &AssessConfig{}
	for _, o := range opts {
		o(cfg)
	}
	want := cfg.reachabilityStage()
	v := reflect.ValueOf(want)
	for i := range v.NumField() {
		if v.Field(i).IsZero() {
			t.Errorf("field %s is not set from the options", v.Type().Field(i).Name)
		}
	}
	var stages []reachabilityIngress
	for _, s := range AssessStages(opts...) {
		if r, ok := s.(reachabilityIngress); ok {
			stages = append(stages, r)
		}
	}
	if len(stages) != 1 || !reflect.DeepEqual(stages[0], want) {
		t.Errorf("AssessStages runs %+v, the warms read %+v", stages, want)
	}
}
