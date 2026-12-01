package pipeline

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/ferralon-ai/ferralon-assay/artifact"
	"github.com/ferralon-ai/ferralon-assay/assessment"
	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// WarmOutcome is what WarmGoRunCache did. Done is false when the advisory it was handed is not one
// to warm for, so a later advisory of the scan may be; once it is true the scan is not warmed again.
// Ran is whether the plugin was asked to warm. Detail describes the outcome for a log line.
type WarmOutcome struct {
	Done, Ran bool
	Detail    string
}

// WarmGoRunCache has the Go plugin fill the run-cache entries the scan's Go advisories share, before
// any of them is analysed, so none is first computed under one advisory's time limit. It runs under
// ctx alone; a caller passes the scan's context, not an advisory's.
//
// store and caseID are req's first pass (SplitAssessStages' settle stages): the warm reads
// that advisory's build from its inventory, as reachability_ingress does, rather than resolve the
// inventory again. rest is the scan's advisories after it; their GO- ids are read by advisory intake
// alone. A caller hands it the first advisory the first pass did not settle, in order, until Done.
//
// It never fails: an entry the warm does not store is computed by the advisory that reads it, as
// without the warm.
func WarmGoRunCache(ctx context.Context, store artifact.Store, caseID string, req assessment.Request, rest []assessment.Request, opts ...AssessOption) WarmOutcome {
	cfg := &AssessConfig{}
	for _, o := range opts {
		o(cfg)
	}
	if cfg.Plugin == nil {
		return WarmOutcome{Done: true, Detail: "skipped: no plugin"}
	}
	if extractCodebaseEcosystem(store, caseID) != "golang" {
		return WarmOutcome{Done: true, Detail: "skipped: not a Go build"}
	}
	buildDir, err := InventoryBuildDir(store, caseID)
	if err != nil || buildDir == "" {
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
	return WarmOutcome{Done: true, Ran: true, Detail: fmt.Sprintf("%d Go advisories: %s", len(vulnIDs), strings.Join(steps, ", "))}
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
