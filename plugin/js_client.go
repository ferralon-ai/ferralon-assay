package plugin

import (
	"context"
	"fmt"
	"sync"

	"github.com/ferralon-ai/ferralon-assay/capability"
	"github.com/ferralon-ai/ferralon-assay/internal/brand"
)

// jsPlugin is the out-of-process client for the JavaScript/TypeScript language
// plugin. It is the exact analog of goPlugin and javaPlugin: it implements
// LanguagePlugin by execing the assay-plugin-js subprocess once per operation and
// exchanging a single newline-delimited JSON Request/Response over the child's
// stdin/stdout. Like the others it imports neither internal/plugin/jsanalysis nor any
// heavy parsing code — the JS analysis links only into the subprocess binary (inv.8).
type jsPlugin struct {
	bin string // resolved path to the assay-plugin-js binary
	env []string

	metricsOnce sync.Once
	metrics     pluginMetrics
}

var (
	_ LanguagePlugin  = (*jsPlugin)(nil)
	_ VersionsBatcher = (*jsPlugin)(nil)
)

// JSOption configures a jsPlugin during construction.
type JSOption func(*jsPlugin)

// WithJSBinaryPath sets an explicit path to the assay-plugin-js binary, taking
// precedence over PATH lookup.
func WithJSBinaryPath(path string) JSOption {
	return func(p *jsPlugin) { p.bin = path }
}

// WithJSRunCacheDir hands the subprocess a directory, owned by the caller for one scan over one
// checkout, where it keeps the build's analysis products (call graph, symbol index, ingresses, build
// packages, install surfaces) that every advisory's analysis would otherwise rebuild. The
// caller removes the directory after the scan. An empty dir turns the cache off, including one the
// host process's own environment would otherwise pass down.
func WithJSRunCacheDir(dir string) JSOption {
	return func(p *jsPlugin) { p.env = append(p.env, jsRunCacheDirEnv+"="+dir) }
}

// jsRunCacheDirEnv is read by cmd/assay-plugin-js, which hands it to the analyzer.
const jsRunCacheDirEnv = brand.EnvPrefix + "_JS_RUN_CACHE_DIR"

// NewJSPlugin constructs the subprocess-backed JS plugin client. Binary discovery
// mirrors NewGoPlugin/NewJavaPlugin: an explicit path via WithJSBinaryPath takes
// precedence; otherwise exec.LookPath resolves BinaryName("js") on PATH.
func NewJSPlugin(opts ...JSOption) (LanguagePlugin, error) {
	p := &jsPlugin{env: []string{jsRunCacheDirEnv + "="}}
	for _, opt := range opts {
		opt(p)
	}
	if p.bin == "" {
		bin, err := discoverBinary("js")
		if err != nil {
			return nil, err
		}
		p.bin = bin
	}
	return p, nil
}

func (*jsPlugin) Language() string { return "js" }

// run meters one language-plugin subprocess call around the
// shared bounded exchange execSubprocess performs, via the single record site
// runSubprocessCall that every language plugin's run funnels through (see subprocess.go) —
// identical in shape to goPlugin.run/javaPlugin.run/pythonPlugin.run/dotnetPlugin.run.
func (p *jsPlugin) run(ctx context.Context, req Request) (*Response, error) {
	p.ensureMetrics()
	return runSubprocessCall(ctx, p.bin, p.Language(), &p.metrics, req, p.env...)
}

// ensureMetrics lazily creates the client's instruments on first use, mirroring
// goPlugin.ensureMetrics (see metrics.go).
func (p *jsPlugin) ensureMetrics() {
	p.metricsOnce.Do(func() { p.metrics = newPluginMetrics() })
}

// IndexSymbols drives the subprocess's real source indexer.
func (p *jsPlugin) IndexSymbols(ctx context.Context, req IndexSymbolsRequest) (SymbolIndexResult, error) {
	resp, err := p.run(ctx, Request{Op: OpIndexSymbols, IndexSymbols: &req})
	if err != nil {
		return SymbolIndexResult{}, err
	}
	if resp.SymbolIndex == nil {
		return SymbolIndexResult{}, fmt.Errorf("plugin: %s response missing symbol_index payload", OpIndexSymbols)
	}
	return *resp.SymbolIndex, nil
}

func (p *jsPlugin) ResolveDependencySymbols(ctx context.Context, req ResolveSymbolsRequest) (SymbolResolutionResult, error) {
	resp, err := p.run(ctx, Request{Op: OpResolveSymbols, ResolveSymbols: &req})
	if err != nil {
		return SymbolResolutionResult{}, err
	}
	if resp.SymbolResolution == nil {
		return SymbolResolutionResult{}, fmt.Errorf("plugin: %s response missing symbol_resolution payload", OpResolveSymbols)
	}
	return *resp.SymbolResolution, nil
}

func (p *jsPlugin) ResolveDependencyVersions(ctx context.Context, req ResolveVersionsRequest) (DependencyVersionResult, error) {
	resp, err := p.run(ctx, Request{Op: OpResolveVersions, ResolveVersions: &req})
	if err != nil {
		return DependencyVersionResult{}, err
	}
	if resp.VersionResult == nil {
		return DependencyVersionResult{}, fmt.Errorf("plugin: %s response missing version_result payload", OpResolveVersions)
	}
	return *resp.VersionResult, nil
}

func (p *jsPlugin) ResolveDependencyVersionsBatch(ctx context.Context, req ResolveVersionsBatchRequest) (ResolveVersionsBatchResult, error) {
	resp, err := p.run(ctx, Request{Op: OpResolveVersionsBatch, ResolveVersionsBatch: &req})
	if err != nil {
		return ResolveVersionsBatchResult{}, err
	}
	if resp.VersionBatch == nil {
		return ResolveVersionsBatchResult{}, fmt.Errorf("plugin: %s response missing version_batch payload", OpResolveVersionsBatch)
	}
	return *resp.VersionBatch, nil
}

func (p *jsPlugin) CallGraph(ctx context.Context, req CallGraphRequest) (CallGraphResult, error) {
	resp, err := p.run(ctx, Request{Op: OpCallGraph, CallGraph: &req})
	if err != nil {
		return CallGraphResult{}, err
	}
	if resp.CallGraph == nil {
		return CallGraphResult{}, fmt.Errorf("plugin: %s response missing call_graph payload", OpCallGraph)
	}
	return *resp.CallGraph, nil
}

func (p *jsPlugin) FindIngresses(ctx context.Context, req FindIngressesRequest) (IngressResult, error) {
	resp, err := p.run(ctx, Request{Op: OpFindIngresses, FindIngresses: &req})
	if err != nil {
		return IngressResult{}, err
	}
	if resp.Ingress == nil {
		return IngressResult{}, fmt.Errorf("plugin: %s response missing ingress payload", OpFindIngresses)
	}
	return *resp.Ingress, nil
}

func (p *jsPlugin) Reachability(ctx context.Context, req ReachabilityRequest) (ReachabilityResult, error) {
	resp, err := p.run(ctx, Request{Op: OpReachability, Reachability: &req})
	if err != nil {
		return ReachabilityResult{}, err
	}
	if resp.Reachability == nil {
		return ReachabilityResult{}, fmt.Errorf("plugin: %s response missing reachability payload", OpReachability)
	}
	return *resp.Reachability, nil
}

func (p *jsPlugin) ComputeTaint(ctx context.Context, req ComputeTaintRequest) (TaintResult, error) {
	resp, err := p.run(ctx, Request{Op: OpComputeTaint, ComputeTaint: &req})
	if err != nil {
		return TaintResult{}, err
	}
	if resp.Taint == nil {
		return TaintResult{}, fmt.Errorf("plugin: %s response missing taint payload", OpComputeTaint)
	}
	return *resp.Taint, nil
}

func (p *jsPlugin) GenerateHarness(ctx context.Context, req GenerateHarnessRequest) (HarnessResult, error) {
	resp, err := p.run(ctx, Request{Op: OpGenerateHarness, GenerateHarness: &req})
	if err != nil {
		return HarnessResult{}, err
	}
	if resp.Harness == nil {
		return HarnessResult{}, fmt.Errorf("plugin: %s response missing harness payload", OpGenerateHarness)
	}
	return *resp.Harness, nil
}

func (p *jsPlugin) BuildManifest(ctx context.Context, req BuildManifestRequest) (BuildManifestResult, error) {
	resp, err := p.run(ctx, Request{Op: OpBuildManifest, BuildManifest: &req})
	if err != nil {
		return BuildManifestResult{}, err
	}
	if resp.BuildManifest == nil {
		return BuildManifestResult{}, fmt.Errorf("plugin: %s response missing build_manifest payload", OpBuildManifest)
	}
	return *resp.BuildManifest, nil
}

func (p *jsPlugin) ResolveInventory(ctx context.Context, req ResolveInventoryRequest) (DependencyInventory, error) {
	resp, err := p.run(ctx, Request{Op: OpResolveInventory, ResolveInventory: &req})
	if err != nil {
		return DependencyInventory{}, err
	}
	if resp.Inventory == nil {
		return DependencyInventory{}, fmt.Errorf("plugin: %s response missing inventory payload", OpResolveInventory)
	}
	return *resp.Inventory, nil
}

func (p *jsPlugin) CapabilityManifest(ctx context.Context, req CapabilityManifestRequest) (capability.Manifest, error) {
	resp, err := p.run(ctx, Request{Op: OpCapabilityManifest, CapabilityManifest: &req})
	if err != nil {
		return capability.Manifest{}, err
	}
	if resp.Manifest == nil {
		return capability.Manifest{}, fmt.Errorf("plugin: %s response missing manifest payload", OpCapabilityManifest)
	}
	return *resp.Manifest, nil
}
