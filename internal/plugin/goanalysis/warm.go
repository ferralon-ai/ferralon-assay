package goanalysis

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// WarmRunCache fills the run-cache entries the scan's advisories share for req's build, so none is
// first computed under one advisory's time limit. Each entry is filled through the function the
// advisory path reads it through, under the context and environment that path resolves, so the
// path finds it under the same key. Nothing is stored for a step that fails; the advisory path
// then computes it as it would have without the warm. Each step's detail carries how long it took.
//
// Covered: symbolindex (ResolveDependencySymbols), and govulncheck, reconcile (with its marker and
// summary) and entryroots (Reachability): the whole-tree work every advisory reads before anything
// of its own.
//
// Not covered: the advisory-gated entries (govulncheck-programs, leftout) and taint, which the
// advisory that reads them computes, as the passes reach it; and modlist, goflagsblock,
// moddownload, forkresolve and sourceimports, which those steps fill as they run or which cost one
// go command each. The passes run beside the warm and read advisories in the order they would
// reach these entries, so a warm that computed them would only run ahead of the advisory that
// waits on it, holding a second process's memory and CPU for it.
func WarmRunCache(ctx context.Context, req plugin.WarmRunCacheRequest) (plugin.WarmRunCacheResult, error) {
	var res plugin.WarmRunCacheResult
	start := time.Now()
	step := func(kind, outcome, detail string) {
		took := time.Since(start).Round(time.Millisecond).String()
		if detail != "" {
			took = detail + "; " + took
		}
		res.Steps = append(res.Steps, plugin.WarmStep{Kind: kind, Outcome: outcome, Detail: took})
		start = time.Now()
	}
	if RunCacheDir(ctx) == "" {
		return res, fmt.Errorf("%s: no run cache", plugin.OpWarmRunCache)
	}
	// ResolveDependencySymbols runs under the build's GOWORK alone, never strict.
	wctx, err := withGoWork(ctx, req.GoWork)
	if err != nil {
		return res, err
	}
	if _, err := resolutionIndex(wctx, req.BuildDir); err != nil {
		step("symbolindex", plugin.WarmFailed, err.Error())
	} else {
		step("symbolindex", plugin.WarmStored, "")
	}
	warmReachability(ctx, req, step)
	return res, nil
}

// warmReachability fills the whole-tree entries Reachability reads for every advisory.
func warmReachability(ctx context.Context, req plugin.WarmRunCacheRequest, step func(kind, outcome, detail string)) {
	ctx, _, _, scanned, err := reachScan(ctx, plugin.ReachabilityRequest{
		BuildDir: req.BuildDir, GoWork: req.GoWork, GoToolchain: req.GoToolchain, GoToolchainFloor: req.GoToolchainFloor, Strict: req.Strict,
	})
	if err != nil {
		// Every Reachability request fails the same way, so nothing past it can be read.
		step("govulncheck", plugin.WarmFailed, err.Error())
		return
	}
	step("govulncheck", plugin.WarmStored, "")

	load := sync.OnceValues(func() (*LoadResult, error) {
		return loadForBuild(ctx, req.BuildDir, req.GoToolchain, req.GoToolchainFloor)
	})
	// reconcileCallGraph stores the edges, the marker and the summary that reconcileSummaryGraph
	// reads; the advisory path reads one or the other by whether it has a path.
	if _, err := reconcileCallGraph(ctx, req.BuildDir, scanned.partial.readImports(), load); err != nil {
		step("reconcile", plugin.WarmFailed, err.Error())
		return
	}
	step("reconcile", plugin.WarmStored, "")

	var entry plugin.LibraryEntrypoints
	if req.LibraryEntrypoints != nil {
		entry = *req.LibraryEntrypoints
	}
	withoutLoad(ctx, plugin.ReachabilityResult{}, req.BuildDir, entry, load)
	step("entryroots", plugin.WarmRan, "")
}
