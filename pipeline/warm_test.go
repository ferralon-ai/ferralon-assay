package pipeline

import (
	"context"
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
	if err := p.ctxs[0].Err(); err != nil {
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

// TestWarmGoRunCacheSkips pins when the warm leaves the plugin alone, and whether a later advisory
// of the scan may still warm.
func TestWarmGoRunCacheSkips(t *testing.T) {
	const caseID = "c1"
	inventory := func(language string) *artifact.MemStore {
		store := artifact.NewMemStore()
		putJSON(t, store, caseID, artifact.TypeInventory, map[string]string{"language": language, "build_dir": t.TempDir()})
		return store
	}
	goAdvisory := assessment.Request{Vulnerability: assessment.VulnRef{ID: "GO-2024-0001"}}
	tests := []struct {
		name     string
		store    *artifact.MemStore
		req      assessment.Request
		opts     []AssessOption
		wantDone bool
		want     string
	}{
		{name: "no plugin", store: inventory("go"), req: goAdvisory, wantDone: true, want: "skipped: no plugin"},
		{name: "not a Go build", store: inventory("javascript"), req: goAdvisory, opts: []AssessOption{WithPlugin(plugin.StubPlugin{})}, wantDone: true, want: "skipped: not a Go build"},
		{name: "no build", store: artifact.NewMemStore(), req: goAdvisory, opts: []AssessOption{WithPlugin(plugin.StubPlugin{})}, wantDone: true, want: "skipped: not a Go build"},
		{name: "not a Go advisory", store: inventory("go"), req: assessment.Request{Vulnerability: assessment.VulnRef{ID: "CVE-2024-0001"}}, opts: []AssessOption{WithPlugin(plugin.StubPlugin{})}, want: "skipped: not a Go advisory"},
		{name: "no warm operation", store: inventory("go"), req: goAdvisory, opts: []AssessOption{WithPlugin(plugin.Memoize(plugin.StubPlugin{}))}, wantDone: true, want: "skipped: the plugin has no warm operation"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := WarmGoRunCache(context.Background(), tt.store, caseID, tt.req, nil, tt.opts...)
			if got.Done != tt.wantDone || got.Ran || got.Detail != tt.want {
				t.Errorf("WarmGoRunCache = %+v, want done %v, not ran, %q", got, tt.wantDone, tt.want)
			}
		})
	}
}
