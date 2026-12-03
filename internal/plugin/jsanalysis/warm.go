package jsanalysis

import (
	"context"
	"fmt"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// WarmRunCache fills the "callgraph" entries the advisories of a scan read for req.BuildDir, so
// none is first built under one advisory's time limit. Each is filled through callGraphAndClosure
// with the arguments an advisory passes it, so the advisory finds it under the same key:
//
//   - no override, non-strict: ResolveDependencySymbols for an npm advisory;
//   - no override, req.Strict: CallGraph, ComputeTaint and the host's shared call-graph fill;
//   - req.EntryOverride, req.Strict: Reachability.
//
// Without a dependency cache every advisory builds its graph uncached, so there is nothing to
// warm. Nothing is stored for a fill that fails; the advisory then builds it as it would have
// without the warm. An override the lane refuses fails only its own fill, after the fills that do
// not read it: Reachability then refuses it, while the other ops still read the warmed graphs.
func WarmRunCache(ctx context.Context, req plugin.WarmRunCacheRequest) (plugin.WarmRunCacheResult, error) {
	var res plugin.WarmRunCacheResult
	if runCacheDir(ctx) == "" {
		return res, fmt.Errorf("%s: no run cache", plugin.OpWarmRunCache)
	}
	if req.DependencyCache == "" {
		res.Steps = append(res.Steps, plugin.WarmStep{Kind: "callgraph", Outcome: plugin.WarmSkipped, Detail: "no dependency cache"})
		return res, nil
	}
	fill := func(override *plugin.EntryOverride, strict bool) {
		_, _, err := callGraphAndClosure(ctx, req.BuildDir, req.DependencyCache, override, strict)
		if err != nil {
			res.Steps = append(res.Steps, plugin.WarmStep{Kind: "callgraph", Outcome: plugin.WarmFailed, Detail: err.Error()})
			return
		}
		res.Steps = append(res.Steps, plugin.WarmStep{Kind: "callgraph", Outcome: plugin.WarmStored})
	}
	fill(nil, false)
	if req.Strict {
		fill(nil, true)
	}
	override, err := entryOverrideOf(req.EntryOverride)
	if err != nil {
		res.Steps = append(res.Steps, plugin.WarmStep{Kind: "callgraph", Outcome: plugin.WarmFailed, Detail: err.Error()})
		return res, nil
	}
	if override != nil {
		fill(override, req.Strict)
	}
	return res, nil
}
