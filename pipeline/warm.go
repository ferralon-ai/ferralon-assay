package pipeline

import (
	"context"
	"fmt"
	"slices"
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
// inventory again. rest is the scan's advisories after it. A caller hands it the first advisory the
// first pass did not settle, in order, until Done.
//
// It never fails: an entry the warm does not store is computed by the advisory that reads it, as
// without the warm.
func WarmRunCache(ctx context.Context, store artifact.Store, caseID string, req assessment.Request, rest []assessment.Request, opts ...AssessOption) WarmOutcome {
	cfg := &AssessConfig{}
	for _, o := range opts {
		o(cfg)
	}
	if cfg.Plugin == nil {
		return WarmOutcome{Done: true, Detail: "skipped: no plugin"}
	}
	buildDir, checkoutRoot, language, err := inventoryBuildLanguage(store, caseID)
	switch {
	case err != nil || language == "":
		return WarmOutcome{Done: true, Detail: "skipped: no build"}
	case language == "go":
		return warmGo(ctx, cfg, store, caseID, buildDir, req, rest)
	case language == "python":
		return warmPython(ctx, cfg, buildDir)
	case language == checkout.LangJS:
		return warmJS(ctx, cfg, store, caseID, buildDir, checkoutRoot)
	default:
		return WarmOutcome{Done: true, Detail: "skipped: no warm for a " + language + " build"}
	}
}

// warmPython warms the entries keyed by the build alone; none depends on the advisory, so any
// advisory of a Python build is one to warm for.
func warmPython(ctx context.Context, cfg *AssessConfig, buildDir string) WarmOutcome {
	if buildDir == "" {
		return WarmOutcome{Done: true, Detail: "skipped: no Python build"}
	}
	res, supported, err := plugin.WarmRunCache(ctx, cfg.Plugin, plugin.WarmRunCacheRequest{BuildDir: buildDir})
	return warmed(res, supported, err, "Python build")
}

// warmJS warms the call graphs every advisory of a JS build reads; they are keyed by the build, its
// dependency cache, the entry override and strict, none of which depends on the advisory.
//
// The dependency cache is the one symbol mapping and reachability read: the acquisition's, from the
// result dependency_acquisition records for each advisory. Under the scan's context that result is
// acquired once for the build, so the warm's acquisition is the one the advisories then read.
func warmJS(ctx context.Context, cfg *AssessConfig, store artifact.Store, caseID, buildDir, checkoutRoot string) WarmOutcome {
	if buildDir == "" {
		return WarmOutcome{Done: true, Detail: "skipped: no JS build"}
	}
	var depCache string
	if acq := cfg.DependencyAcquisition; acq != nil && acquiresFor(buildDir, checkout.LangJS, cfg.Plugin) {
		depCache = acq.cacheOf(acq.result(ctx, buildDir, checkoutRoot, cfg.Plugin))
	}
	req := plugin.WarmRunCacheRequest{BuildDir: buildDir, DependencyCache: depCache, Strict: cfg.Strict}
	reach := reachabilityIngress{plugin: cfg.Plugin, entrypoints: cfg.Entrypoints}
	// An entrypoints input the lane refuses fails reachability before it reads the override.
	if _, err := reach.entrypointsFor(store, caseID); err == nil {
		req.EntryOverride = reach.entryOverrideFor()
	}
	res, supported, err := plugin.WarmRunCache(ctx, cfg.Plugin, req)
	return warmed(res, supported, err, "JS build")
}

// warmGo is WarmRunCache for a Go build. It warms for the first advisory govulncheck can report,
// with the GO- ids of rest read by advisory intake alone.
func warmGo(ctx context.Context, cfg *AssessConfig, store artifact.Store, caseID, buildDir string, req assessment.Request, rest []assessment.Request) WarmOutcome {
	if buildDir == "" {
		return WarmOutcome{Done: true, Detail: "skipped: no Go build"}
	}
	matchID := govulnMatchID(store, caseID, req.Vulnerability.ID)
	if !isGoAdvisory(store, caseID, matchID) {
		return WarmOutcome{Detail: "skipped: not a Go advisory"}
	}
	vulnIDs := []string{matchID}
	intake := advisoryIntake{src: cfg.Source}
	for _, r := range rest {
		if ctx.Err() != nil {
			return WarmOutcome{Done: true, Detail: "stopped: " + ctx.Err().Error()}
		}
		assessments, s := assessment.NewMemStore(), artifact.NewMemStore()
		a, err := assessments.Create(r)
		if err != nil || intake.Run(ctx, a, s) != nil {
			continue
		}
		if id := govulnMatchID(s, a.ID, r.Vulnerability.ID); isGoAdvisory(s, a.ID, id) && !slices.Contains(vulnIDs, id) {
			vulnIDs = append(vulnIDs, id)
		}
	}

	goWork, err := InventoryGoWorkspace(store, caseID)
	if err != nil {
		return WarmOutcome{Done: true, Detail: "skipped: " + err.Error()}
	}
	reach := reachabilityIngress{plugin: cfg.Plugin, libraryEntrypoints: cfg.LibraryEntrypoints, entrypoints: cfg.Entrypoints}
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
		VulnIDs:            vulnIDs,
	})
	return warmed(res, supported, err, fmt.Sprintf("%d Go advisories", len(vulnIDs)))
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
