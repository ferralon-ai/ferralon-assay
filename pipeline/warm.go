package pipeline

import (
	"context"
	"fmt"
	"strings"

	"github.com/ferralon-ai/ferralon-assay/artifact"
	"github.com/ferralon-ai/ferralon-assay/assessment"
	"github.com/ferralon-ai/ferralon-assay/checkout"
	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// WarmOutcome is what WarmRunCache did. Done is false when the advisory it was handed is not one
// to warm for, so a later advisory of the scan may be; once it is true the scan is not warmed again.
// Ran is whether the plugin was asked to warm. Detail describes the outcome for a log line.
type WarmOutcome struct {
	Done, Ran bool
	Detail    string
}

// WarmRunCache has the build's language plugin fill the run-cache entries the scan's advisories
// share, before any of them is analysed, so none is first computed under one advisory's time limit.
// It runs under ctx alone; a caller passes the scan's context, not an advisory's. A build whose lane
// has no warm is Done at once.
//
// store and caseID are req's first pass (SplitAssessStages' settle stages): the warm reads
// that advisory's build from its inventory, as the analysis stages do, rather than resolve the
// inventory again. A caller hands it the first advisory the first pass did not settle, in order,
// until Done.
//
// It never fails: an entry the warm does not store is computed by the advisory that reads it, as
// without the warm.
func WarmRunCache(ctx context.Context, store artifact.Store, caseID string, req assessment.Request, opts ...AssessOption) WarmOutcome {
	cfg := &AssessConfig{}
	for _, o := range opts {
		o(cfg)
	}
	if cfg.Plugin == nil {
		return WarmOutcome{Done: true, Detail: "skipped: no plugin"}
	}
	buildDir, checkoutRoot, language, err := inventoryBuildLanguage(store, caseID)
	if err != nil || language == "" {
		return WarmOutcome{Done: true, Detail: "skipped: no build"}
	}
	lane, ok := warmLanes[language]
	if !ok {
		return WarmOutcome{Done: true, Detail: "skipped: no warm for a " + language + " build"}
	}
	return lane.warm(ctx, cfg, store, caseID, buildDir, checkoutRoot, req)
}

// warmLane is a lane's run-cache warm.
type warmLane struct {
	warm func(ctx context.Context, cfg *AssessConfig, store artifact.Store, caseID, buildDir, checkoutRoot string, req assessment.Request) WarmOutcome
	// overlaps declares that the lane's run cache lets an advisory's analysis run alongside the
	// warm: an advisory that reads an entry the warm is computing waits for that entry under the
	// cache's lock, and marks the wait so its time limit does not count it. A lane that does not
	// declare it has each advisory of its builds held until the warm is done (WarmOverlaps).
	overlaps bool
}

// warmLanes are the lanes with a warm, by inventory language.
var warmLanes = map[string]warmLane{
	"go":            {warm: warmGo, overlaps: true},
	"python":        {warm: warmPython},
	checkout.LangJS: {warm: warmJS},
}

// WarmOverlaps reports whether the analysis of the advisory whose first pass is store and caseID
// may run alongside the scan's warm: its build's lane declares it (warmLane.overlaps). Every other
// advisory's analysis waits until the warm is done.
func WarmOverlaps(store artifact.Store, caseID string) bool {
	_, _, language, err := inventoryBuildLanguage(store, caseID)
	return err == nil && warmLanes[language].overlaps
}

// warmPython warms the entries keyed by the build alone; none depends on the advisory, so any
// advisory of a Python build is one to warm for.
func warmPython(ctx context.Context, cfg *AssessConfig, _ artifact.Store, _, buildDir, _ string, _ assessment.Request) WarmOutcome {
	if buildDir == "" {
		return WarmOutcome{Done: true, Detail: "skipped: no Python build"}
	}
	res, supported, err := plugin.WarmRunCache(ctx, cfg.Plugin, plugin.WarmRunCacheRequest{BuildDir: buildDir})
	return warmed(res, supported, err, "Python build")
}

// warmJS warms what every advisory of a JS build reads: the build's symbol index, ingresses and
// build packages, keyed by the build alone, and the call graphs, keyed by the build, its dependency
// cache, the entry override and strict. None of these depends on the advisory.
//
// The dependency cache is the one symbol mapping and reachability read: the acquisition's, from the
// result dependency_acquisition records for each advisory. Under the scan's context that result is
// acquired once for the build, so the warm's acquisition is the one the advisories then read.
func warmJS(ctx context.Context, cfg *AssessConfig, store artifact.Store, caseID, buildDir, checkoutRoot string, _ assessment.Request) WarmOutcome {
	if buildDir == "" {
		return WarmOutcome{Done: true, Detail: "skipped: no JS build"}
	}
	var depCache string
	if acq := cfg.DependencyAcquisition; acq != nil && acquiresFor(buildDir, checkout.LangJS, cfg.Plugin) {
		depCache = acq.cacheOf(acq.result(ctx, buildDir, checkoutRoot, cfg.Plugin))
	}
	req := plugin.WarmRunCacheRequest{BuildDir: buildDir, DependencyCache: depCache, Strict: cfg.Strict}
	reach := cfg.reachabilityStage()
	// An entrypoints input the lane refuses fails reachability before it reads the override.
	if _, err := reach.entrypointsFor(store, caseID); err == nil {
		req.EntryOverride = reach.entryOverrideFor()
	}
	res, supported, err := plugin.WarmRunCache(ctx, cfg.Plugin, req)
	return warmed(res, supported, err, "JS build")
}

// warmGo is WarmRunCache for a Go build. It warms for the first advisory govulncheck can report,
// filling only the whole-tree entries every Go advisory reads; none depends on which advisory.
func warmGo(ctx context.Context, cfg *AssessConfig, store artifact.Store, caseID, buildDir, _ string, req assessment.Request) WarmOutcome {
	if buildDir == "" {
		return WarmOutcome{Done: true, Detail: "skipped: no Go build"}
	}
	if !isGoAdvisory(store, caseID, govulnMatchID(store, caseID, req.Vulnerability.ID)) {
		return WarmOutcome{Detail: "skipped: not a Go advisory"}
	}
	goWork, err := InventoryGoWorkspace(store, caseID)
	if err != nil {
		return WarmOutcome{Done: true, Detail: "skipped: " + err.Error()}
	}
	reach := cfg.reachabilityStage()
	// A statement the lane refuses fails every advisory's stage before it reads an entry.
	entrypoints, err := reach.entrypointsFor(store, caseID)
	if err != nil {
		return WarmOutcome{Done: true, Detail: "skipped: " + err.Error()}
	}
	res, supported, err := plugin.WarmRunCache(ctx, cfg.Plugin, plugin.WarmRunCacheRequest{
		BuildDir:           buildDir,
		GoWork:             goWork.File,
		GoToolchain:        requestedToolchain(cfg.SubjectToolchainReachability, store, caseID),
		GoToolchainFloor:   inventoryGoFloor(store, caseID),
		LibraryEntrypoints: entrypoints,
		Strict:             cfg.Strict,
	})
	return warmed(res, supported, err, "Go build")
}

// warmed is the outcome of a warm the plugin was asked for, its steps described after what.
func warmed(res plugin.WarmRunCacheResult, supported bool, err error, what string) WarmOutcome {
	switch {
	case !supported:
		return WarmOutcome{Done: true, Detail: "skipped: the plugin has no warm operation"}
	case err != nil:
		return WarmOutcome{Done: true, Ran: true, Detail: "failed: " + err.Error()}
	}
	steps := make([]string, 0, len(res.Steps))
	for _, s := range res.Steps {
		step := s.Kind + "=" + s.Outcome
		if s.Detail != "" {
			step += fmt.Sprintf(" (%s)", s.Detail)
		}
		steps = append(steps, step)
	}
	return WarmOutcome{Done: true, Ran: true, Detail: what + ": " + strings.Join(steps, ", ")}
}

// isGoAdvisory reports whether the advisory intake read for caseID is one govulncheck can report:
// a GO- id, or a package in the Go ecosystem.
func isGoAdvisory(store artifact.Store, caseID, matchID string) bool {
	if strings.HasPrefix(matchID, "GO-") {
		return true
	}
	for _, purl := range AdvisoryPackagePURLs(store, caseID) {
		if strings.HasPrefix(purl, "pkg:golang/") {
			return true
		}
	}
	return false
}
