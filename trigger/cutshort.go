package trigger

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ferralon-ai/ferralon-assay/artifact"
	"github.com/ferralon-ai/ferralon-assay/assessment"
	"github.com/ferralon-ai/ferralon-assay/pipeline"
	"github.com/ferralon-ai/ferralon-assay/plugin"
	"github.com/ferralon-ai/ferralon-assay/report"
)

// analysisOr is the context a run's analysis half runs under: the request's Analysis context, or
// ctx when the caller set none. Every advisory of the run assesses one checked-out tree, so it
// carries one nested-module walk for them all (pipeline.WithNestedModuleMemo), and marks itself as the
// scan's context (plugin.WithScanContext), so work the advisories share outlives one advisory's time
// limit. The caller must call cancel when the run returns, which ends that work.
func analysisOr(analysis, ctx context.Context) (context.Context, context.CancelFunc) {
	if analysis == nil {
		analysis = ctx
	}
	scan, cancel := context.WithCancel(analysis)
	return plugin.WithScanContext(pipeline.WithNestedModuleMemo(scan)), cancel
}

// scanOptions is opts with one inventory memo for the scan that calls it, so the advisories of a
// scan share their checkout-constant reads. Call it once per scan, over the one checkout it assesses.
func scanOptions(opts []pipeline.AssessOption) []pipeline.AssessOption {
	return append(opts[:len(opts):len(opts)], pipeline.WithInventoryMemo(pipeline.NewInventoryMemo()))
}

// assessWithin runs one advisory's assessment under analysis and reports stopped when the scan
// stopped before the assessment returned. A stopped assessment's result is discarded whether it
// succeeded or failed: a stage may swallow the cancellation and return a result built on work it
// never finished, and a refutation resting on that would be a false negative.
//
// The assessment runs under the per-advisory time limit analysis carries; one that runs past it is
// discarded the same way and returns a cappedError.
func assessWithin(analysis context.Context, areq assessment.Request, opts ...pipeline.AssessOption) (artifact.Store, string, bool, error) {
	if analysis.Err() != nil {
		return nil, "", true, nil
	}
	start := time.Now()
	capped, release := withAdvisoryTimeLimit(analysis)
	st, assessmentID, err := assess(capped, areq, opts...)
	hit := hitLimit(capped)
	release()
	if analysis.Err() != nil {
		return nil, "", true, nil
	}
	observeAssessed(analysis, areq.Vulnerability, start)
	if hit {
		return nil, "", false, &cappedError{limit: advisoryTimeLimit(analysis)}
	}
	return st, assessmentID, false, err
}

// inventoryWithin resolves the codebase inventory under analysis, with the launch digest the
// plugin reported for the tree it was resolved from. When the scan stopped before it returned, the inventory is declared
// unresolved instead, so the Report is still built and every advisory still gets its row.
func inventoryWithin(analysis context.Context, codebase assessment.CodebaseRef, opts ...pipeline.AssessOption) (plugin.DependencyInventory, string, string, error) {
	start := time.Now()
	inv, language, _, err := pipeline.ResolveCodebaseInventory(analysis, codebase, "", opts...)
	digest := inv.LaunchDigest
	if analysis.Err() != nil {
		return plugin.DependencyInventory{Partiality: plugin.Partial(report.ReasonScanCutShort)}, language, digest, nil
	}
	observePhase(analysis, "inventory", start)
	return inv, language, digest, err
}

// cutShortFinding is the row for an advisory the scan stopped before assessing. Like
// assessFailureFinding it carries no Package and no Basis: nothing was resolved for it. It does
// carry the advisory's aliases from src, as an assessed row does, so a consumer joining on a CVE
// or GHSA identifier finds the row rather than reading the advisory as absent.
func cutShortFinding(adv assessment.VulnRef, src pipeline.AdvisorySource) report.AdvisoryFinding {
	return report.AdvisoryFinding{
		Advisory:           unassessedAdvisory(adv, src),
		Verdict:            report.VerdictUndetermined,
		UndeterminedReason: report.ReasonScanCutShort,
		Evidence:           report.EvidenceSummary{Detail: "the scan stopped before this advisory was assessed"},
	}
}

// unassessedAdvisory is the Advisory of a row built without an assessment: the advisory's ID and
// source, and its aliases from src, so a consumer joining on a CVE or GHSA identifier finds the row.
// The aliases are copied, so the row never shares a slice with src.
func unassessedAdvisory(adv assessment.VulnRef, src pipeline.AdvisorySource) report.Advisory {
	var aliases []string
	if src != nil {
		if facts, ok := src.Lookup(adv.ID); ok {
			aliases = slices.Clone(facts.Aliases)
		}
	}
	return report.Advisory{ID: adv.ID, Source: adv.Source, Aliases: aliases}
}

// cutShortCountSep separates a cut-short note's count from the stop's cause.
const cutShortCountSep = " advisories were not assessed: "

// carriedSentence matches the sentence a cut-short note appends when advisories were carried from
// the previous run, so the stop's cause can be read back without it.
var carriedSentence = regexp.MustCompile(`\. \d+ advisor(?:y|ies) carried from the previous run (?:was|were) assessed first\.$`)

// cutShortNote is the one scan-level disclosure for a Report holding cut rows of its total
// unassessed. Its detail carries the stop's cause, which names how to give the scan more time,
// and, when carried is positive, how many advisories from the previous run's cut rows the scan
// assessed first.
func cutShortNote(cut, total int, cause string, carried int) report.PartialityNote {
	detail := fmt.Sprintf("%d of %d%s%s", cut, total, cutShortCountSep, cause)
	switch {
	case carried == 1:
		detail += ". 1 advisory carried from the previous run was assessed first."
	case carried > 1:
		detail += fmt.Sprintf(". %d advisories carried from the previous run were assessed first.", carried)
	}
	return report.PartialityNote{Reason: report.ReasonScanCutShort, Detail: detail}
}

// stopCause is the cause of a stopped analysis, as a cut-short note states it.
func stopCause(analysis context.Context) string {
	return context.Cause(analysis).Error()
}

// isCutShortCount reports whether n is the scan-level count cutShortNote writes, as opposed to an
// inventory or work set the scan stopped before resolving.
func isCutShortCount(n report.PartialityNote) bool {
	return n.Reason == report.ReasonScanCutShort && strings.Contains(n.Detail, cutShortCountSep)
}

// withoutCutShortCount is notes less their cut-short count. A pass that carries rows forward drops
// it and states a count of its own (recountCutShort), since a carried row may have been replaced.
func withoutCutShortCount(notes []report.PartialityNote) []report.PartialityNote {
	var out []report.PartialityNote
	for _, n := range notes {
		if !isCutShortCount(n) {
			out = append(out, n)
		}
	}
	return out
}

// recountCutShort is the cut-short count for the rows a pass built, or false when none of them is
// a scan_cut_short row. cause is the pass's own stop when it cut rows itself, else "", and then the
// cause the carried notes stated stands.
func recountCutShort(rows []report.AdvisoryFinding, carried []report.PartialityNote, cause string) (report.PartialityNote, bool) {
	cut := 0
	for _, f := range rows {
		if f.UndeterminedReason == report.ReasonScanCutShort {
			cut++
		}
	}
	if cut == 0 {
		return report.PartialityNote{}, false
	}
	for _, n := range carried {
		if _, c, ok := strings.Cut(n.Detail, cutShortCountSep); cause == "" && ok && n.Reason == report.ReasonScanCutShort {
			cause = carriedSentence.ReplaceAllString(c, "")
		}
	}
	if cause == "" {
		cause = "an earlier scan was cut short"
	}
	return cutShortNote(cut, len(rows), cause, 0), true
}

// priorSBOMNote discloses a baseline Report whose SBOM is the one stored before it, because the
// scan stopped before this commit's dependency inventory resolved. A stored SBOM may itself have
// been carried, so the note names no commit.
var priorSBOMNote = report.PartialityNote{
	Reason: report.ReasonScanCutShort,
	Detail: "the scan stopped before the dependency inventory was resolved; the SBOM is from the last baseline that resolved it, kept so CVE-watch still queries it",
}

// hasCutShort reports whether notes disclose a scan cut short.
func hasCutShort(notes []report.PartialityNote) bool {
	return slices.ContainsFunc(notes, func(n report.PartialityNote) bool { return n.Reason == report.ReasonScanCutShort })
}

// inventoryCutShort reports whether notes declare an inventory the scan stopped before resolving.
func inventoryCutShort(notes []report.PartialityNote) bool {
	for _, n := range notes {
		if n.Reason == report.ReasonScanCutShort && isInventoryLimit(n) {
			return true
		}
	}
	return false
}

// unqueriedModules returns notes' inventory limits that name Go modules the build root's module
// graph leaves out, whose dependencies the SBOM therefore does not hold.
func unqueriedModules(notes []report.PartialityNote) []report.PartialityNote {
	var out []report.PartialityNote
	for _, n := range inventoryLimits(notes) {
		if n.Reason == plugin.PartialReasonNestedModule {
			out = append(out, n)
		}
	}
	return out
}

// ownStop is the cause recountCutShort states for a pass that cut rows itself, "" for one that cut
// none.
func ownStop(analysis context.Context, cut int) string {
	if cut == 0 {
		return ""
	}
	return stopCause(analysis)
}
