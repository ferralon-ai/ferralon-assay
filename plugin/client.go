package plugin

import (
	"context"
	"fmt"
	"sync"

	"github.com/ferralon-ai/ferralon-assay/capability"
	"github.com/ferralon-ai/ferralon-assay/internal/brand"
)

// goPlugin is the out-of-process client stub: it implements LanguagePlugin by execing
// the assay-plugin-go subprocess once per operation and exchanging a single
// newline-delimited JSON Request/Response over the child's stdin/stdout (§4.1). It
// deliberately imports neither internal/plugin/goanalysis nor the heavy analysis
// libraries (x/tools, x/vuln) — the analysis code links only into the subprocess
// binary. That import-light boundary is the inv.8 mechanism (§6).
type goPlugin struct {
	bin string   // resolved path to the assay-plugin-go binary
	env []string // KEY=VALUE pairs added to the subprocess environment

	metricsOnce sync.Once
	metrics     pluginMetrics
}

var _ LanguagePlugin = (*goPlugin)(nil)

// Option configures a goPlugin during construction.
type Option func(*goPlugin)

// WithBinaryPath sets an explicit path to the assay-plugin-go binary, taking
// precedence over PATH lookup (§4.4).
func WithBinaryPath(path string) Option {
	return func(p *goPlugin) { p.bin = path }
}

// WithRunCacheDir hands the subprocess a directory, owned by the caller for one scan over one
// checkout, where it keeps per-tree results every advisory's analysis would otherwise recompute:
// the govulncheck stream, the reconciliation call graph, the symbol index and the taint ingresses.
// The caller removes the directory after the scan. An empty dir turns the cache off, including one
// the host process's own environment would otherwise pass down, and every run computes its own.
func WithRunCacheDir(dir string) Option {
	return func(p *goPlugin) { p.env = append(p.env, goRunCacheDirEnv+"="+dir) }
}

// goRunCacheDirEnv is read by cmd/assay-plugin-go, which hands it to the analyzer, so the run cache
// travels on the child's environment rather than on the plugin protocol.
const goRunCacheDirEnv = brand.EnvPrefix + "_GO_RUN_CACHE_DIR"

// goLockWaitMarkerEnv carries the path WithLockWaitMarker sets to the subprocess, as
// goRunCacheDirEnv carries the run cache.
const goLockWaitMarkerEnv = brand.EnvPrefix + "_GO_LOCK_WAIT_MARKER"

type lockWaitMarkerKey struct{}

// WithLockWaitMarker returns ctx carrying path, a file each Go analyzer subprocess a call on ctx
// starts creates when it begins waiting for another process's compute of a run cache entry, and
// removes when it stops. The caller reads it to tell time an analysis spent waiting on that compute
// from time it spent on its own work. An empty path sets none.
func WithLockWaitMarker(ctx context.Context, path string) context.Context {
	if path == "" {
		return ctx
	}
	return context.WithValue(ctx, lockWaitMarkerKey{}, path)
}

func lockWaitMarker(ctx context.Context) string {
	path, _ := ctx.Value(lockWaitMarkerKey{}).(string)
	return path
}

// NewGoPlugin constructs the subprocess-backed plugin client. Binary discovery (§4.4):
// an explicit path via WithBinaryPath takes precedence; otherwise exec.LookPath resolves
// BinaryName("go") on PATH. The run cache is off unless WithRunCacheDir turns it on, whatever
// the host's environment says.
func NewGoPlugin(opts ...Option) (LanguagePlugin, error) {
	p := &goPlugin{env: []string{goRunCacheDirEnv + "=", goLockWaitMarkerEnv + "="}}
	for _, opt := range opts {
		opt(p)
	}
	if p.bin == "" {
		bin, err := discoverBinary("go")
		if err != nil {
			return nil, err
		}
		p.bin = bin
	}
	return p, nil
}

func (*goPlugin) Language() string { return "go" }

// run meters one language-plugin subprocess call around the
// shared bounded exchange execSubprocess performs, via the single record site
// runSubprocessCall that every language plugin's run funnels through (see subprocess.go) — one
// instrument site covers them all, and it cannot drift per-language since there is only one body.
func (p *goPlugin) run(ctx context.Context, req Request) (*Response, error) {
	p.ensureMetrics()
	return runSubprocessCall(ctx, p.bin, p.Language(), &p.metrics, req, p.callEnv(ctx)...)
}

// callEnv is the environment a call on ctx adds to its subprocess: the plugin's, then the lock-wait
// marker ctx carries (WithLockWaitMarker).
func (p *goPlugin) callEnv(ctx context.Context) []string {
	if m := lockWaitMarker(ctx); m != "" {
		return append(p.env[:len(p.env):len(p.env)], goLockWaitMarkerEnv+"="+m)
	}
	return p.env
}

func (p *goPlugin) IndexSymbols(ctx context.Context, req IndexSymbolsRequest) (SymbolIndexResult, error) {
	resp, err := p.run(ctx, Request{Op: OpIndexSymbols, IndexSymbols: &req})
	if err != nil {
		return SymbolIndexResult{}, err
	}
	if resp.SymbolIndex == nil {
		return SymbolIndexResult{}, fmt.Errorf("plugin: %s response missing symbol_index payload", OpIndexSymbols)
	}
	return *resp.SymbolIndex, nil
}

func (p *goPlugin) ResolveDependencySymbols(ctx context.Context, req ResolveSymbolsRequest) (SymbolResolutionResult, error) {
	resp, err := p.run(ctx, Request{Op: OpResolveSymbols, ResolveSymbols: &req})
	if err != nil {
		return SymbolResolutionResult{}, err
	}
	if resp.SymbolResolution == nil {
		return SymbolResolutionResult{}, fmt.Errorf("plugin: %s response missing symbol_resolution payload", OpResolveSymbols)
	}
	return *resp.SymbolResolution, nil
}

func (p *goPlugin) ResolveDependencyVersions(ctx context.Context, req ResolveVersionsRequest) (DependencyVersionResult, error) {
	resp, err := p.run(ctx, Request{Op: OpResolveVersions, ResolveVersions: &req})
	if err != nil {
		return DependencyVersionResult{}, err
	}
	if resp.VersionResult == nil {
		return DependencyVersionResult{}, fmt.Errorf("plugin: %s response missing version_result payload", OpResolveVersions)
	}
	return *resp.VersionResult, nil
}

func (p *goPlugin) CallGraph(ctx context.Context, req CallGraphRequest) (CallGraphResult, error) {
	resp, err := p.run(ctx, Request{Op: OpCallGraph, CallGraph: &req})
	if err != nil {
		return CallGraphResult{}, err
	}
	if resp.CallGraph == nil {
		return CallGraphResult{}, fmt.Errorf("plugin: %s response missing call_graph payload", OpCallGraph)
	}
	return *resp.CallGraph, nil
}

func (p *goPlugin) FindIngresses(ctx context.Context, req FindIngressesRequest) (IngressResult, error) {
	resp, err := p.run(ctx, Request{Op: OpFindIngresses, FindIngresses: &req})
	if err != nil {
		return IngressResult{}, err
	}
	if resp.Ingress == nil {
		return IngressResult{}, fmt.Errorf("plugin: %s response missing ingress payload", OpFindIngresses)
	}
	return *resp.Ingress, nil
}

func (p *goPlugin) Reachability(ctx context.Context, req ReachabilityRequest) (ReachabilityResult, error) {
	resp, err := p.run(ctx, Request{Op: OpReachability, Reachability: &req})
	if err != nil {
		return ReachabilityResult{}, err
	}
	if resp.Reachability == nil {
		return ReachabilityResult{}, fmt.Errorf("plugin: %s response missing reachability payload", OpReachability)
	}
	return *resp.Reachability, nil
}

func (p *goPlugin) ComputeTaint(ctx context.Context, req ComputeTaintRequest) (TaintResult, error) {
	resp, err := p.run(ctx, Request{Op: OpComputeTaint, ComputeTaint: &req})
	if err != nil {
		return TaintResult{}, err
	}
	if resp.Taint == nil {
		return TaintResult{}, fmt.Errorf("plugin: %s response missing taint payload", OpComputeTaint)
	}
	return *resp.Taint, nil
}

func (p *goPlugin) GenerateHarness(ctx context.Context, req GenerateHarnessRequest) (HarnessResult, error) {
	resp, err := p.run(ctx, Request{Op: OpGenerateHarness, GenerateHarness: &req})
	if err != nil {
		return HarnessResult{}, err
	}
	if resp.Harness == nil {
		return HarnessResult{}, fmt.Errorf("plugin: %s response missing harness payload", OpGenerateHarness)
	}
	return *resp.Harness, nil
}

func (p *goPlugin) BuildManifest(ctx context.Context, req BuildManifestRequest) (BuildManifestResult, error) {
	resp, err := p.run(ctx, Request{Op: OpBuildManifest, BuildManifest: &req})
	if err != nil {
		return BuildManifestResult{}, err
	}
	if resp.BuildManifest == nil {
		return BuildManifestResult{}, fmt.Errorf("plugin: %s response missing build_manifest payload", OpBuildManifest)
	}
	return *resp.BuildManifest, nil
}

func (p *goPlugin) ResolveInventory(ctx context.Context, req ResolveInventoryRequest) (DependencyInventory, error) {
	resp, err := p.run(ctx, Request{Op: OpResolveInventory, ResolveInventory: &req})
	if err != nil {
		return DependencyInventory{}, err
	}
	if resp.Inventory == nil {
		return DependencyInventory{}, fmt.Errorf("plugin: %s response missing inventory payload", OpResolveInventory)
	}
	return *resp.Inventory, nil
}

func (p *goPlugin) CapabilityManifest(ctx context.Context, req CapabilityManifestRequest) (capability.Manifest, error) {
	resp, err := p.run(ctx, Request{Op: OpCapabilityManifest, CapabilityManifest: &req})
	if err != nil {
		return capability.Manifest{}, err
	}
	if resp.Manifest == nil {
		return capability.Manifest{}, fmt.Errorf("plugin: %s response missing manifest payload", OpCapabilityManifest)
	}
	return *resp.Manifest, nil
}
