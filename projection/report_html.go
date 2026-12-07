// report_html.go
//
// Single self-contained, file://-safe HTML projection of a report.Report.
//
// Design constraints (RFC plan, Phase 2 item 4):
//   - ONE file. All CSS and JS are inlined; there are NO external references
//     (<link>, <script src>, <img src=http…>) and NO runtime fetch/XHR. The page
//     renders correctly when opened directly from disk via a file:// URL.
//   - The report data is embedded once as canonical JSON inside an inline
//     <script type="application/json" id="report-data"> block. The JS reads it
//     from the DOM (document.getElementById(...).textContent) and renders the
//     summary, the per-advisory table, and SVG charts. The JSON is the single
//     source of truth; the HTML is a view over it.
//   - SVG charts are drawn by the inline JS (no chart library, no canvas image
//     decode) so the file is portable and dependency-free.
//
// The JSON is the SAME neutral Report (so a consumer can extract it from the page
// and re-project), guaranteeing all three projectors are driven from one Report.
package projection

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"slices"
	"strings"

	"github.com/ferralon-ai/ferralon-assay/internal/brand"
	"github.com/ferralon-ai/ferralon-assay/plugin"
	"github.com/ferralon-ai/ferralon-assay/report"
)

// ReportHTMLDataElementID is the id of the inline <script type="application/json">
// element that carries the canonical Report JSON. Tests and downstream extractors
// key on it.
const ReportHTMLDataElementID = "report-data"

// reportHTMLView is the precomputed, render-ready view the template consumes. The
// raw Report JSON travels in DataJSON; the rest are convenience fields so the Go
// template stays declarative and the file is correct even with JS disabled.
type reportHTMLView struct {
	Title       string
	Brand       string
	Repo        string
	Revision    string
	Commit      string
	Analyzer    string
	GeneratedAt string
	Total       int
	Counts      reportHTMLCounts
	Findings    []reportHTMLFinding
	// Limits are the scan's coverage disclosures (Report.Partiality). WithheldCount is how many
	// advisories a limit removed from the findings table entirely — the v1 shape, zero on a
	// report this analyzer produced. UndeterminedCount is how many findings carry no verdict;
	// together they gate the "not assessed" heading, which must read as a first-class result and
	// not as a footnote: an advisory unassessed for honesty that renders nowhere is
	// indistinguishable from one that was never in the corpus.
	Limits []reportHTMLLimit
	// CoverageStatus opens the page when the scan is partial (cut short, a tool failed, nothing
	// inventoried); empty for a scan that covered what it set out to.
	CoverageStatus    string
	WithheldCount     int
	UndeterminedCount int
	// Mode is the strictness the run adjudicated under and the statement that decided it, nil for a
	// report that records none; the header then names no strictness, as the job summary does.
	Mode     *report.Mode
	DataJSON template.JS
}

// NotAssessedCount is the number of advisories the disclosed limits left without a verdict, by
// either shape: an undetermined row (v2) or an id a limit withheld from the table (an upgraded v1
// document, or another producer's report). The two are disjoint by construction — ProjectReportHTML
// drops a withheld id that is also a row — so the sum never double-counts one advisory.
func (v reportHTMLView) NotAssessedCount() int { return v.UndeterminedCount + v.WithheldCount }

type reportHTMLLimit struct {
	Reason    string
	Label     string
	Ecosystem string
	// Package and Path locate a limit bounded to one package (report.PartialityNote).
	Package    string
	Path       string
	Advisories []string
	// Withheld is true when this limit suppressed verdicts (Advisories is non-empty), which is a
	// materially different disclosure from a limit that merely narrowed coverage.
	Withheld bool
}

type reportHTMLCounts struct {
	Disqualified       int
	NotExploitable     int
	ReachableCandidate int
	Undetermined       int
	MaliciousPresent   int
}

type reportHTMLFinding struct {
	ID       string
	Source   string
	Aliases  string
	Package  string
	Verdict  string
	Label    string
	Severity string // CSS class suffix: affected | ok | info | candidate | notassessed
	Detail   string
	// Assumptions are the stated assumptions a not_exploitable holds under, one line each.
	Assumptions []string
	// Scoped are the sentences for the finding's scoped verdicts, shown beside its own.
	Scoped []string
	// Annotations are the assumptions the analysis made in reaching the verdict, one line each.
	Annotations []string
	Path        string
	// UndeterminedReason is the machine-readable code behind a "not assessed" row, rendered
	// alongside the human sentence so a reader can match it to the coverage limit above and to
	// the same code in the SARIF and JSON.
	UndeterminedReason string
	// NextAction is the one next step for the verdict; for an undetermined row it is the cause
	// group's, named by Cause.
	NextAction string
	Cause      string
	// Priority / intel fields — zero values mean "not present"; the template gates on HasPriority,
	// and on HasEPSS / KEVListed for each value, which it shows with its own stamp.
	HasPriority       bool
	HasEPSS           bool
	EPSSScore         float64
	EPSSPercentile    float64
	EPSSPct           int    // EPSSPercentile as an integer percentile (0–100) for display
	EPSSAsOf          string // the EPSS model date the score is from
	KEVListed         bool
	KEVDateAdded      string
	KEVCatalogVersion string // the CISA catalog the KEV observation was read from
	KEVDateReleased   string
	// Reachability-grade and entry-point fields — gated on HasGrade / HasEntryPoint.
	HasGrade             bool
	Grade                string // "attacker_tainted" | "control_flow_only"
	GradeLabel           string // human-readable badge text
	HasEntryPoint        bool
	EntrySymbol          string
	EntryKind            string
	AttackerControllable bool
	// CallPath structured frames.
	CallFrames []reportHTMLFrame
}

type reportHTMLFrame struct {
	Symbol string
	File   string
	Line   int
}

// ProjectReportHTML renders a report.Report into a single self-contained,
// file://-safe HTML document. The returned bytes are a complete HTML page.
func ProjectReportHTML(r report.Report) ([]byte, error) {
	if r.SchemaVersion == "" {
		return nil, fmt.Errorf("projection/report_html: report has no schema version")
	}

	// Canonical, indented JSON of the exact Report — the page's single source of truth.
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("projection/report_html: marshal report: %w", err)
	}
	// Defang any "</script" sequence so the JSON cannot break out of its <script>
	// container. JSON marshalling escapes "<"/">" as </> already (Go's
	// default), but be explicit and robust regardless of upstream changes.
	safe := bytes.ReplaceAll(data, []byte("</"), []byte("<\\/"))

	view := reportHTMLView{
		Title:       brand.ReportTitle(),
		Brand:       brand.Name,
		Repo:        r.Subject.Repo,
		Revision:    r.Subject.Revision,
		Commit:      r.Subject.ResolvedCommit,
		Analyzer:    r.Provenance.AnalyzerVersion,
		GeneratedAt: r.Provenance.Timestamp.UTC().Format("2006-01-02 15:04:05 UTC"),
		Total:       len(r.Advisories),
		Mode:        r.Mode,
		DataJSON:    template.JS(safe), //nolint:gosec // defanged above; html/template would double-escape JSON in a <script type=application/json> block.
	}

	for i := range r.Advisories {
		f := r.Advisories[i]
		view.Findings = append(view.Findings, reportHTMLFindingFrom(f))
		switch f.Verdict {
		case report.VerdictDisqualified:
			view.Counts.Disqualified++
		case report.VerdictNotExploitable:
			view.Counts.NotExploitable++
		case report.VerdictReachableCandidate:
			view.Counts.ReachableCandidate++
		case report.VerdictUndetermined:
			view.Counts.Undetermined++
			view.UndeterminedCount++
		case report.VerdictMaliciousPresent:
			view.Counts.MaliciousPresent++
		}
	}

	rowIDs := make(map[string]struct{}, len(r.Advisories))
	for i := range r.Advisories {
		rowIDs[r.Advisories[i].Advisory.ID] = struct{}{}
	}
	for _, n := range r.Partiality {
		// An id present in the findings table is not also listed under its limit: it already
		// renders as an undetermined row, and naming it twice would double the "not assessed"
		// count a reader sees. Only an id the limit removed from the table entirely (the v1
		// shape) needs the limit to name it.
		withheld := make([]string, 0, len(n.Advisories))
		for _, id := range n.Advisories {
			if _, ok := rowIDs[id]; ok {
				continue
			}
			withheld = append(withheld, id)
		}
		view.Limits = append(view.Limits, reportHTMLLimit{
			Reason:     n.Reason,
			Label:      reportHTMLLimitLabel(n.Reason),
			Ecosystem:  n.Ecosystem,
			Package:    n.Package,
			Path:       n.Path,
			Advisories: withheld,
			Withheld:   len(withheld) > 0,
		})
		view.WithheldCount += len(withheld)
	}

	view.CoverageStatus = reportHTMLCoverageStatus(r, view)

	var buf bytes.Buffer
	if err := reportHTMLTemplate.Execute(&buf, view); err != nil {
		return nil, fmt.Errorf("projection/report_html: render: %w", err)
	}
	return buf.Bytes(), nil
}

// MarshalReportHTML is the convenience alias matching the Marshal* family. It is
// identical to ProjectReportHTML (the HTML page is already the serialized form).
func MarshalReportHTML(r report.Report) ([]byte, error) {
	return ProjectReportHTML(r)
}

func reportHTMLFindingFrom(f report.AdvisoryFinding) reportHTMLFinding {
	var pkg string
	if f.Package != nil {
		pkg = f.Package.Ecosystem + ":" + f.Package.Label()
	}
	var aliases string
	if len(f.Advisory.Aliases) > 0 {
		for i, a := range f.Advisory.Aliases {
			if i > 0 {
				aliases += ", "
			}
			aliases += a
		}
	}
	label, severity := reportHTMLLabel(f.Verdict)
	out := reportHTMLFinding{
		ID:                 f.Advisory.ID,
		Source:             f.Advisory.Source,
		Aliases:            aliases,
		Package:            pkg,
		Verdict:            string(f.Verdict),
		Label:              label,
		Severity:           severity,
		Detail:             f.Evidence.Detail,
		Assumptions:        f.Evidence.Assumptions,
		Scoped:             scopedStatementList(f.ScopedVerdicts),
		Annotations:        annotationDetails(f.Annotations),
		Path:               f.Evidence.ReachablePath,
		UndeterminedReason: f.UndeterminedReason,
		NextAction:         report.VerdictNextAction(f.Verdict),
	}
	if f.Verdict == report.VerdictUndetermined {
		cause := report.CauseOfReason(f.UndeterminedReason)
		out.Cause, out.NextAction = cause.Title(), cause.NextAction()
	}
	if out.Detail == "" && (f.Verdict == report.VerdictDisqualified || f.Verdict == report.VerdictNotExploitable) {
		out.Detail = basisGrounds(f.Evidence.Basis)
	}

	// Priority: EPSS/KEV exploitation-likelihood context from the run's signals file, each value
	// with its own stamp. These are NEVER exploitability claims for this codebase (inv. 5).
	if p := f.Priority; p != nil {
		out.HasPriority = true
		if p.HasEPSS() {
			out.HasEPSS = true
			out.EPSSScore = p.EPSSScore
			out.EPSSPercentile = p.EPSSPercentile
			out.EPSSPct = int(p.EPSSPercentile * 100)
			out.EPSSAsOf = p.EPSSAsOf
		}
		if p.HasKEV() {
			out.KEVListed = p.KEVListed
			out.KEVDateAdded = p.KEVDateAdded
			out.KEVCatalogVersion = p.KEVCatalogVersion
			out.KEVDateReleased = p.KEVDateReleased
		}
	}

	// Reachability grade — evidence-strength context for a reachable_candidate.
	if f.Evidence.Grade != "" {
		out.HasGrade = true
		out.Grade = string(f.Evidence.Grade)
		out.GradeLabel = reportHTMLGradeLabel(f.Evidence.Grade)
	}

	// Entry point — ingress at the path head.
	if f.Evidence.EntryPoint != nil {
		out.HasEntryPoint = true
		out.EntrySymbol = f.Evidence.EntryPoint.Symbol
		out.EntryKind = f.Evidence.EntryPoint.Kind
		out.AttackerControllable = f.Evidence.EntryPoint.AttackerControllable
	}

	// Call frames — structured ingress→sink path.
	if len(f.Evidence.CallPath) > 0 {
		out.CallFrames = make([]reportHTMLFrame, len(f.Evidence.CallPath))
		for i, fr := range f.Evidence.CallPath {
			out.CallFrames[i] = reportHTMLFrame{
				Symbol: fr.Symbol,
				File:   fr.File,
				Line:   fr.Line,
			}
		}
	}

	return out
}

// reportHTMLLimitLabel renders a human sentence for a partiality reason code. The vocabulary is OPEN
// (report.PartialityNote.Reason), so an unrecognized code falls through to the raw code rather than
// being dropped — dropping it restores the silent-clean-scan failure the disclosure exists to prevent.
func reportHTMLLimitLabel(reason string) string {
	switch reason {
	case report.ReasonGoToolchainUnresolved:
		return "The Go toolchain this codebase builds with could not be determined, so advisories that " +
			"affect the toolchain itself were not assessed. Declare the exact Go release it builds with in the " +
			"Action input subject-go-version (CLI -subject-go-version), or, if one is declared, check that it is a valid Go release."
	case report.ReasonGoToolchainNotScanned:
		return "Advisories affecting the Go toolchain were not assessed against this codebase's own " +
			"toolchain version, so no verdict is reported for them. To get a verdict, declare the exact Go release it builds " +
			"with, at or above its go.mod minimum, in the Action input subject-go-version (CLI -subject-go-version) and " +
			"leave subject-toolchain-reachability on; if both are already in place, the analysis could not run under that release " +
			"(for example, the toolchain could not be fetched or could not load the module)."
	case report.ReasonAnalysisDidNotRun:
		return "The analysis steps that would locate this advisory's code in what this repository " +
			"builds did not run, so no verdict is reported for it."
	case report.ReasonPackageVersionUnresolved:
		return "The installed version of an affected package could not be resolved, so no verdict is " +
			"reported for its advisories."
	case report.ReasonOwnReleaseVersionUnknown:
		return "Some advisories are on this repository's own code, and the release version of this checkout " +
			"could not be established, so no verdict is reported for them."
	case report.ReasonAdvisorySymbolAbsent:
		return "Some advisories name no vulnerable function to search for, so no verdict is reported for them."
	case report.ReasonVulnerableSymbolUnresolved:
		return "Some advisories' vulnerable functions were not all located inside the affected package and " +
			"searched, so no verdict is reported for them."
	case report.ReasonAdvisorySymbolsUnvetted:
		return "Some advisories list vulnerable functions that were not declared by the advisory database or " +
			"curated, so finding no path to them is not reported as a verdict."
	case report.ReasonAdvisoryUnknownToAnalyzer:
		return "The call-tracing analyzer reported nothing about some advisories, so no verdict is reported for them."
	case report.ReasonRefutationWithheld:
		return "The analysis found no path to some advisories' vulnerable code, but code the search did not " +
			"cover may reach it, so no verdict is reported for them."
	case report.ReasonAdvisoryRangeAbsent:
		return "Some advisories record no affected version range that can be checked against the installed " +
			"version, so a path to their code is reported as evidence without a verdict."
	case report.ReasonScanCutShort:
		return "The scan was cut short before every advisory was assessed, so no verdict is reported for " +
			"the advisories it did not finish."
	case report.ReasonAdvisoryTimeLimit:
		return "Some advisories' analysis ran past the per-advisory time limit and was stopped, so no " +
			"verdict is reported for them. A later run assesses them again."
	case report.ReasonDependencyNotFetched:
		return "Some advisories were last assessed on a run that did not read all the dependency code the " +
			"lockfile pins, so the verdicts that run reached are withheld and no verdict is reported for them."
	case plugin.PartialReasonPartialRunUnversioned:
		return "The scanned module's own version could not be established and the analysis searched only " +
			"part of the build, so no verdict is reported for advisories on the module itself."
	default:
		return reason
	}
}

// reportHTMLCoverageStatus is the plain-words coverage line that opens the page for a partial scan,
// or "" for a scan that covered what it set out to.
func reportHTMLCoverageStatus(r report.Report, v reportHTMLView) string {
	cutOrFailed := slices.ContainsFunc(r.Partiality, func(n report.PartialityNote) bool {
		return n.Reason == report.ReasonScanCutShort || n.Reason == plugin.PartialReasonToolFailure ||
			strings.HasPrefix(n.Reason, plugin.PartialReasonToolFailure+":")
	})
	for i := range r.Advisories {
		if r.Advisories[i].Verdict == report.VerdictUndetermined &&
			report.CauseOfReason(r.Advisories[i].UndeterminedReason) == report.CauseScanIncomplete {
			cutOrFailed = true
		}
	}
	switch {
	case cutOrFailed:
		return "Coverage: partial — the scan did not complete. Advisories it did not finish are shown as exposure assessment incomplete, never as clear. Fix the scan and run it again."
	case v.Total == 0 && len(r.SBOM.Packages) == 0 && len(r.Partiality) == 0:
		return "Coverage: nothing was inventoried. The scan found no packages to assess, so no advisory was checked. This is not a clean result."
	}
	return ""
}

func reportHTMLGradeLabel(g report.ReachabilityGrade) string {
	switch g {
	case report.GradeAttackerTainted:
		return "attacker-tainted candidate"
	case report.GradeControlFlowOnly:
		return "control-flow only"
	default:
		return string(g)
	}
}

func reportHTMLLabel(v report.Verdict) (label, severity string) {
	label = report.VerdictLabel(v)
	switch v {
	case report.VerdictMaliciousPresent:
		// The one decisive OSS "affected": a known-malicious package is present. Its own badge
		// class, the strongest in the palette — never the candidate colour.
		return label, "affected"
	case report.VerdictDisqualified:
		return label, "ok"
	case report.VerdictNotExploitable:
		return label, "info"
	case report.VerdictReachableCandidate:
		return label, "candidate"
	case report.VerdictUndetermined:
		// Its own badge class, sharing the coverage-limits panel's colour. Deliberately not
		// "info" (the not_exploitable class): a reader scanning badge colours must not read an
		// incomplete assessment as a ruled-out one.
		return label, "notassessed"
	default:
		return label, "info"
	}
}

// annotationDetails returns each annotation's Detail, the line a reader checks it by.
func annotationDetails(annotations []plugin.Annotation) []string {
	var out []string
	for _, a := range annotations {
		out = append(out, a.Detail)
	}
	return out
}

// scopedStatementList is the sentence for each of a finding's scoped verdicts.
func scopedStatementList(scoped []report.ScopedVerdict) []string {
	var out []string
	for _, v := range scoped {
		out = append(out, v.Statement())
	}
	return out
}
