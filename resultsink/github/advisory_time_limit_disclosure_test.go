package github_test

import (
	"strings"
	"testing"
	"time"

	"github.com/ferralon-ai/ferralon-assay/report"
	"github.com/ferralon-ai/ferralon-assay/verdict"
)

// TestBothSurfaces_AdvisoryTimeLimit_Disclosed: a scan holding a capped row discloses the limit on
// both surfaces, naming the limit through the note's detail, and is not described as cut short.
func TestBothSurfaces_AdvisoryTimeLimit_Disclosed(t *testing.T) {
	const detail = "5m0s per-advisory time limit this run; each capped row names the limit it ran under. Raise advisory-timeout (ASSAY_ADVISORY_TIMEOUT) to give each advisory more time"
	pkg := report.Package{Ecosystem: "Go", Name: "golang.org/x/text", Version: "v0.3.6"}
	r := report.NewBuilder(report.Subject{Repo: "github.com/example/widget", ResolvedCommit: "abc123"}).
		NotExploitable(report.Advisory{ID: "GO-2021-0113", Source: "corpus"}, &pkg, verdict.BasisSymbolAbsent, "vulnerable symbol absent").
		Undetermined(report.Advisory{ID: "GO-2022-0322", Source: "corpus"}, nil, report.ReasonAdvisoryTimeLimit).
		AddPartiality(report.PartialityNote{Reason: report.ReasonAdvisoryTimeLimit, Detail: detail}).
		WithProvenance(report.Provenance{CommitSHA: "abc123", AnalyzerVersion: "v0.2.0", Timestamp: time.Unix(0, 0).UTC()}).
		Build()
	want := "Some advisories' analysis ran past the per-advisory time limit and was stopped. Each has no verdict and is counted as not assessed; a later run assesses it again. `" + detail + "`"
	for surface, s := range bothSurfaces(t, r) {
		if !strings.Contains(s, want) {
			t.Errorf("%s: disclosure missing %q\n---\n%s", surface, want, s)
		}
		if strings.Contains(s, cutShortTail) {
			t.Errorf("%s: a capped scan carries the cut-short tail\n---\n%s", surface, s)
		}
	}
}
