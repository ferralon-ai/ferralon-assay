package jsanalysis

import (
	"context"
	"fmt"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// WarmRunCache fills the run-cache entries the advisories of a scan read for req.BuildDir, so none
// is first built under one advisory's time limit. Each is filled through the function an advisory
// reads it by, with the arguments the advisory passes, so the advisory finds it under the same key.
//
// The build's parse products depend on nothing else: the symbol index ResolveDependencySymbols
// reads ("index"), the ingresses Reachability and ComputeTaint read ("ingresses"), the build
// packages ResolveDependencySymbols reads ("buildpackages"), and the version read
// ResolveDependencyVersions and its batch read whatever the coordinate and strict ("versions").
//
// The "callgraph" entries are filled through callGraphAndClosure:
//
//   - no override, non-strict: ResolveDependencySymbols for an npm advisory;
//   - no override, req.Strict: CallGraph, ComputeTaint and the host's shared call-graph fill;
//   - req.EntryOverride, req.Strict: Reachability.
//
// Without a dependency cache every advisory builds its graph uncached, so no graph is warmed.
// Nothing is stored for a fill that fails; the advisory then computes it as it would have without
// the warm. An override the lane refuses fails only its own fill, after the fills that do not read
// it: Reachability then refuses it, while the other ops still read the warmed entries.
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
	_, err := IndexSymbols(ctx, plugin.IndexSymbolsRequest{BuildDir: req.BuildDir})
	step("index", err)
	_, err = FindIngresses(ctx, plugin.FindIngressesRequest{BuildDir: req.BuildDir})
	step("ingresses", err)
	_, err = buildPackagesFor(ctx, req.BuildDir)
	step("buildpackages", err)
	_, err = versionTreeFor(ctx, req.BuildDir)
	step("versions", err)
	if req.DependencyCache == "" {
		res.Steps = append(res.Steps, plugin.WarmStep{Kind: "callgraph", Outcome: plugin.WarmSkipped, Detail: "no dependency cache"})
		return res, nil
	}
	fill := func(override *plugin.EntryOverride, strict bool) {
		_, _, err := callGraphAndClosure(ctx, req.BuildDir, req.DependencyCache, override, strict)
		step("callgraph", err)
	}
	fill(nil, false)
	if req.Strict {
		fill(nil, true)
	}
	override, err := entryOverrideOf(req.EntryOverride)
	if err != nil {
		step("callgraph", err)
		return res, nil
	}
	if override != nil {
		fill(override, req.Strict)
	}
	return res, nil
}
