package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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
		{name: "js build", store: inventory("js"), req: goAdvisory, opts: []AssessOption{WithPlugin(plugin.StubPlugin{})}, wantDone: true, want: "skipped: no warm for a js build"},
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
