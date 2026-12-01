package goanalysis

import (
	"context"
	"fmt"
	"sync"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// WarmRunCache fills the run-cache entries the scan's advisories share for req's build, so none is
// first computed under one advisory's time limit. Each entry is filled through the function the
// advisory path reads it through, under the context and environment that path resolves, so the
// path finds it under the same key. Nothing is stored for a step that fails; the advisory path
// then computes it as it would have without the warm.
//
// Covered: symbolindex (ResolveDependencySymbols), govulncheck, reconcile (with its marker and
// summary), entryroots, govulncheck-programs and leftout (Reachability), and taint (ComputeTaint).
// Two of them are gated on req.VulnIDs, and each gate over-approximates the advisory path's own
// condition, so it can only spend time on an entry no advisory reads, never leave out one an
// advisory reads:
//
//   - govulncheck-programs, through programView for each id with the library view's refutation
//     taken as absent. The view runs only when that refutation is absent, so the warm runs it for
//     every advisory the path does, and for some it does not.
//   - leftout, built once when any id with findings and no symbol finding (only such an advisory's
//     library view can hold a refutation, which is what asks for the engine) has a module some
//     left-out file imports by leftOutImporters, or whose walk fails. The engine is asked for only
//     by a file leftOutOf keeps, which that walk counts or follows past, so a walk that finds
//     nothing means no file asks. The program view's own leftout read is covered by running it.
//
// Not covered: modlist, goflagsblock, moddownload, forkresolve and sourceimports, which those steps
// fill as they run or which cost one go command each.
func WarmRunCache(ctx context.Context, req plugin.WarmRunCacheRequest) (plugin.WarmRunCacheResult, error) {
	var res plugin.WarmRunCacheResult
	step := func(kind, outcome, detail string) {
		res.Steps = append(res.Steps, plugin.WarmStep{Kind: kind, Outcome: outcome, Detail: detail})
	}
	if RunCacheDir(ctx) == "" {
		return res, fmt.Errorf("%s: no run cache", plugin.OpWarmRunCache)
	}
	// ResolveDependencySymbols and ComputeTaint run under the build's GOWORK alone, never strict.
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
	if _, err := taintClosureOf(wctx, req.BuildDir); err != nil {
		step("taint", plugin.WarmFailed, err.Error())
	} else {
		step("taint", plugin.WarmStored, "")
	}
	return res, nil
}

// warmReachability fills the entries Reachability reads, as it reads them for each of req.VulnIDs.
func warmReachability(ctx context.Context, req plugin.WarmRunCacheRequest, step func(kind, outcome, detail string)) {
	ctx, env, _, scanned, err := reachScan(ctx, plugin.ReachabilityRequest{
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
	g, err := reconcileCallGraph(ctx, req.BuildDir, scanned.partial.readImports(), load)
	if err != nil {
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

	programs, leftout := false, false
	leftoutFailed := false
	for _, id := range req.VulnIDs {
		sc, err := parseFindings(scanned.stream, id)
		if err != nil || len(sc.findings) == 0 {
			continue
		}
		sc.partial = scanned.partial
		evidence := withholdForPartialRun(evidenceResult(sc.findings, g.CallGraph, env), sc)
		programView(ctx, plugin.ReachabilityResult{}, evidence, sc, g, req.BuildDir, env, load)
		programs = true

		if leftout || len(findingsToStacks(sc.findings)) > 0 {
			continue
		}
		loaded, err := load()
		if err != nil || loaded.cgoUnresolved {
			continue
		}
		for _, module := range findingModules(sc.findings) {
			if found, failed := leftOutImporters(ctx, loaded.Packages, module, sc.countingPackages(module), loaded.buildRelease(), req.BuildDir, env); found || failed {
				leftoutFailed = loadLofEngine(ctx, loaded.Packages, loaded.buildRelease(), req.BuildDir, env).Fail == lofGraphError
				leftout = true
				break
			}
		}
	}
	if programs {
		step("govulncheck-programs", plugin.WarmRan, "")
	} else {
		step("govulncheck-programs", plugin.WarmSkipped, "no admitted advisory has a finding")
	}
	switch {
	case !leftout:
		step("leftout", plugin.WarmSkipped, "no admitted advisory's library view may ask for the engine")
	case leftoutFailed:
		step("leftout", plugin.WarmFailed, "the engine could not be built")
	default:
		step("leftout", plugin.WarmStored, "")
	}
}
