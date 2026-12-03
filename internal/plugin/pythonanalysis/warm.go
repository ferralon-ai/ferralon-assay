package pythonanalysis

import (
	"context"
	"fmt"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// WarmRunCache fills the run-cache entries every advisory of a scan reads for req.BuildDir, so none
// is first computed under one advisory's time limit: the tree's call graph ("callgraph", which
// ResolveDependencySymbols, CallGraph, Reachability and ComputeTaint read), its symbol index
// ("index") and its ingresses ("ingress"). Each is filled through the function the advisory path
// reads it through, and each is keyed by the build dir alone, so the path finds it under the same
// key. Nothing is stored for a step that fails; the advisory path then computes it as it would
// have without the warm.
//
// Not covered: resolve and reachability, which are keyed by each advisory's own symbols.
func WarmRunCache(ctx context.Context, req plugin.WarmRunCacheRequest) (plugin.WarmRunCacheResult, error) {
	var res plugin.WarmRunCacheResult
	if runCacheDir(ctx) == "" {
		return res, fmt.Errorf("%s: no run cache", plugin.OpWarmRunCache)
	}
	step := func(kind string, err error) {
		if err != nil {
			res.Steps = append(res.Steps, plugin.WarmStep{Kind: kind, Outcome: plugin.WarmFailed, Detail: err.Error()})
			return
		}
		res.Steps = append(res.Steps, plugin.WarmStep{Kind: kind, Outcome: plugin.WarmStored})
	}
	_, err := treeGraphOf(ctx, req.BuildDir)
	step("callgraph", err)
	_, err = IndexSymbols(ctx, plugin.IndexSymbolsRequest{BuildDir: req.BuildDir})
	step("index", err)
	_, err = FindIngresses(ctx, plugin.FindIngressesRequest{BuildDir: req.BuildDir})
	step("ingress", err)
	return res, nil
}
