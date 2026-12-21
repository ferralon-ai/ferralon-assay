// verdict_tables.go — the per-verdict tables, the run and report links and the "For agents" block
// that the job summary, the sticky PR comment and the pinned Issue share.
//
// The counts table says how many advisories fell in each verdict; the tables here name them, so a
// reader can check any one against what the scan found. Call path found stays visible; the three
// other groups (ruled out, outside the affected range, assessment incomplete) render collapsed, so
// the headline stays short. A body past the surface's size limit is cut by row, never by group:
// every group still appears, with the count of the rows it dropped and where the rest is. The
// call-path groups get the budget first; the collapsed groups share what they leave.
package github

import (
	"fmt"
	"sort"
	"strings"

	"github.com/ferralon-ai/ferralon-assay/report"
	"github.com/ferralon-ai/ferralon-assay/verdict"
)

const (
	// DefaultReportArtifact is the name the README Quickstart's upload step gives the artifact that
	// holds report.json, report.sarif.json and openvex.json, and passes as the action's
	// report-artifact input. The action uploads nothing itself, so the surfaces name an artifact
	// only when the caller sets that input; this name is never filled in for them.
	DefaultReportArtifact = "ferralon-assay-report"

	// bodyMaxLen is GitHub's limit on an issue or comment body, in characters.
	bodyMaxLen = 65536
	// summaryMaxLen is kept under GitHub's 1 MiB limit on one step's job summary, in bytes.
	summaryMaxLen = 1000000
	// bodyMargin leaves room for what a surface adds around the rendered body (its marker).
	bodyMargin = 1024
)

// runRef names the workflow run a surface is published from and the artifact holding its report.
// The zero value (not in a run, or a run with no id) renders no link and no For agents block; a run
// with no artifact named renders the run link alone.
type runRef struct {
	// Repo is "owner/repo".
	Repo string
	// ID is the run id (GITHUB_RUN_ID).
	ID string
	// URL is the run's page.
	URL string
	// Artifact is the name of the artifact the caller's workflow uploads the report files under,
	// "" when the caller named none.
	Artifact string
}

// runRefOf derives the run reference from the detected environment.
func runRefOf(env Env) runRef {
	if env.Repository == "" || env.RunID == "" {
		return runRef{}
	}
	server := strings.TrimRight(env.ServerURL, "/")
	if server == "" {
		server = "https://github.com"
	}
	return runRef{
		Repo: env.Repository, ID: env.RunID, URL: server + "/" + env.Repository + "/actions/runs/" + env.RunID,
		Artifact: strings.TrimSpace(env.ReportArtifact),
	}
}

func (r runRef) ok() bool { return r.ID != "" }

// line links the run and, when the caller named one, the artifact holding the report; "" outside
// a run.
func (r runRef) line() string {
	if !r.ok() {
		return ""
	}
	line := fmt.Sprintf("**Run:** [%s #%s](%s)  \n", r.Repo, r.ID, r.URL)
	if r.Artifact != "" {
		line += fmt.Sprintf("**Report artifact:** %s (`report.json`, `report.sarif.json`, `openvex.json`)  \n", mdCode(r.Artifact))
	}
	return line
}

// agentsBlock is the collapsed "For agents" block: how to fetch the report and what each file
// holds, in three lines. "" outside a run, or when the caller named no artifact to fetch.
func (r runRef) agentsBlock() string {
	if !r.ok() || r.Artifact == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString("<details>\n<summary>For agents</summary>\n\n")
	fmt.Fprintf(&b, "- %s — any token that can read the repository; in Actions, `GITHUB_TOKEN` with `actions: read`.\n",
		mdCode(fmt.Sprintf("gh run download %s -R %s -n %s", r.ID, r.Repo, r.Artifact)))
	b.WriteString("- `report.json` holds every finding, with its verdict and grounds; start there. `report.sarif.json` is the same findings for code scanning.\n")
	b.WriteString("- `openvex.json` holds one OpenVEX statement per advisory and product.\n")
	b.WriteString("\n</details>\n\n")
	return b.String()
}

// verdictGroup is one section of findings: an opening (heading or <details> and its table head),
// the rows (each a whole line, newline included) and the text that closes it. A first group (call
// path found) is filled before any collapsed group gets a row.
type verdictGroup struct {
	open, close string
	rows        []string
	first       bool
}

// truncationLine says how many rows a group dropped and where the full list is.
func truncationLine(n int) string {
	return fmt.Sprintf("\nand %d more — see report.json\n", n)
}

// renderGroups renders the groups within budget bytes. The first groups are filled before the
// collapsed ones get a row, and the collapsed ones get none while a first group is cut; within each
// tier rows are added one per group in turn, so the budget is shared rather than spent on one
// group, and a group with rows left over ends with its truncation line. A group with no rows is
// omitted; one whose rows were all cut is not. When the budget cannot hold even the groups' fixed
// text, collapsed groups are dropped from the last, then first groups, so the result never exceeds
// the budget.
func renderGroups(groups []verdictGroup, budget int) string {
	reserve := len(truncationLine(1 << 30)) // the longest truncation line a group can need
	fixed := func(g verdictGroup) int { return len(g.open) + len(g.close) + reserve }
	keep := make([]bool, len(groups))
	used := 0
	for i, g := range groups {
		if keep[i] = len(g.rows) > 0; keep[i] {
			used += fixed(g)
		}
	}
	for _, first := range []bool{false, true} {
		for i := len(groups) - 1; i >= 0 && used > budget; i-- {
			if keep[i] && groups[i].first == first {
				keep[i] = false
				used -= fixed(groups[i])
			}
		}
	}
	shown := make([]int, len(groups))
	for _, first := range []bool{true, false} {
		if !first && firstCut(groups, keep, shown) {
			break // a collapsed row never takes space while a call-path row is cut
		}
		for progress := true; progress; {
			progress = false
			for i, g := range groups {
				if keep[i] && g.first == first && shown[i] < len(g.rows) && used+len(g.rows[shown[i]]) <= budget {
					used += len(g.rows[shown[i]])
					shown[i]++
					progress = true
				}
			}
		}
	}
	var b strings.Builder
	for i, g := range groups {
		if !keep[i] {
			continue
		}
		b.WriteString(g.open)
		for _, row := range g.rows[:shown[i]] {
			b.WriteString(row)
		}
		if dropped := len(g.rows) - shown[i]; dropped > 0 {
			b.WriteString(truncationLine(dropped))
		}
		b.WriteString(g.close)
	}
	return b.String()
}

// firstCut reports whether a kept first group has rows it could not show.
func firstCut(groups []verdictGroup, keep []bool, shown []int) bool {
	for i, g := range groups {
		if keep[i] && g.first && shown[i] < len(g.rows) {
			return true
		}
	}
	return false
}

// assembleBody joins the fixed head, the groups and the fixed tail, cutting group rows to keep the
// whole under limit.
func assembleBody(head string, groups []verdictGroup, tail string, limit int) string {
	return head + renderGroups(groups, limit-len(head)-len(tail)-bodyMargin) + tail
}

// collapsedGroup is a group inside a <details> block: a summary naming the verdict and its count,
// then a table.
func collapsedGroup(v report.Verdict, tableHead string, findings []report.AdvisoryFinding, row func(report.AdvisoryFinding) string) verdictGroup {
	g := verdictGroup{
		open: fmt.Sprintf("<details>\n<summary>%s (%s): %d</summary>\n\n%s", report.VerdictLabel(v), v, len(findings), tableHead),
		// The blank line before </details> keeps the table from reading into the tag.
		close: "\n</details>\n\n",
	}
	for _, f := range findings {
		g.rows = append(g.rows, row(f))
	}
	return g
}

// namedGroups are the three verdict groups other than call path found, collapsed and in stable order.
func namedGroups(r report.Report) []verdictGroup {
	by := map[report.Verdict][]report.AdvisoryFinding{}
	for _, f := range r.Advisories {
		by[f.Verdict] = append(by[f.Verdict], f)
	}
	for _, fs := range by {
		sort.SliceStable(fs, func(i, j int) bool {
			if fs[i].Advisory.ID != fs[j].Advisory.ID {
				return fs[i].Advisory.ID < fs[j].Advisory.ID
			}
			return packageCell(fs[i]) < packageCell(fs[j])
		})
	}
	var out []verdictGroup
	if fs := by[report.VerdictNotExploitable]; len(fs) > 0 {
		out = append(out, collapsedGroup(report.VerdictNotExploitable, "| Advisory | Package | Ground |\n|---|---|---|\n", fs, ruledOutRow))
	}
	if fs := by[report.VerdictDisqualified]; len(fs) > 0 {
		out = append(out, collapsedGroup(report.VerdictDisqualified, "| Advisory | Package | Evidence |\n|---|---|---|\n", fs, outsideRangeRow))
	}
	if fs := by[report.VerdictUndetermined]; len(fs) > 0 {
		out = append(out, collapsedGroup(report.VerdictUndetermined, "| Advisory | Package | Cause |\n|---|---|---|\n", fs, incompleteRow))
	}
	return out
}

// packageCell names the package as name@version. A version the scan only observed (a pin it did not
// resolve, or pins it read) is not a version of the package, so such a row names the package alone.
func packageCell(f report.AdvisoryFinding) string {
	switch {
	case f.Package == nil:
		return "—"
	case f.Package.Version == "" || f.Package.PinUnresolved():
		return mdCell(mdCode(f.Package.Name))
	}
	return mdCell(mdCode(f.Package.Label()))
}

func rowOf(f report.AdvisoryFinding, evidence string) string {
	return fmt.Sprintf("| %s | %s | %s |\n", mdCell(mdCode(f.Advisory.ID)), packageCell(f), evidence)
}

// ruledOutRow states the ground a finding was ruled out on: the search that found no path, or the
// assumption it holds under. The engine's own one-line ground is echoed where it adds to the basis
// sentence: after "no path found" it names the symbols searched for; after "symbol absent" it only
// restates the sentence, so it is left to report.json.
func ruledOutRow(f report.AdvisoryFinding) string {
	var parts []string
	detail := f.Evidence.Detail
	switch f.Evidence.Basis {
	case verdict.BasisSymbolUnreachable:
		parts = append(parts, "No path found from the entry points searched.")
	case verdict.BasisSymbolAbsent:
		parts = append(parts, "Vulnerable symbol absent from what this build contains.")
		detail = ""
	}
	if detail != "" {
		parts = append(parts, mdCode(detail))
	}
	for _, a := range f.Evidence.Assumptions {
		parts = append(parts, "Assumes: "+mdCode(a))
	}
	if len(parts) == 0 {
		parts = append(parts, "—")
	}
	return rowOf(f, mdCell(strings.Join(parts, " ")))
}

// outsideRangeRow states the installed version the finding was ruled out on. The engine's own
// one-line ground is not echoed here: it is free text, and these surfaces word the range only as the
// approved label does. report.json holds it.
func outsideRangeRow(f report.AdvisoryFinding) string {
	version := "the installed version"
	if f.Package != nil && f.Package.Version != "" && !f.Package.PinUnresolved() {
		version = mdCode(f.Package.Version)
	}
	var evidence string
	switch f.Evidence.Basis {
	case verdict.BasisVersionNotAffected:
		evidence = "Installed " + version + " is outside the affected range."
	case verdict.BasisAdvisoryEcosystemMismatch:
		evidence = "The advisory is for another ecosystem."
	case verdict.BasisNoManifestEntry:
		evidence = "The build installs no such package."
	case verdict.BasisSymbolAbsent:
		evidence = "Vulnerable symbol absent from the built artifact."
	default:
		evidence = "—"
	}
	return rowOf(f, evidence)
}

// incompleteRow names the cause group and the raw reason code the assessment stopped on.
func incompleteRow(f report.AdvisoryFinding) string {
	cause := report.CauseOfReason(f.UndeterminedReason)
	reason := f.UndeterminedReason
	if reason == "" {
		reason = "no reason recorded"
	}
	return rowOf(f, mdCell(cause.Title()+" ("+mdCode(reason)+")"))
}
