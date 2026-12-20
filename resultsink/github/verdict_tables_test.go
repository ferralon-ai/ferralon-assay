package github_test

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/report"
	"github.com/ferralon-ai/ferralon-assay/resultsink"
	ghsink "github.com/ferralon-ai/ferralon-assay/resultsink/github"
	"github.com/ferralon-ai/ferralon-assay/verdict"
)

// namedVerdictsReport holds one finding in every verdict group the surfaces name.
func namedVerdictsReport() report.Report {
	pkg := func(name, version string) *report.Package {
		return &report.Package{Ecosystem: "PyPI", Name: name, Version: version}
	}
	return report.NewBuilder(report.Subject{Repo: "github.com/example/widget", ResolvedCommit: "abc123"}).
		ReachableCandidate(report.Advisory{ID: "CVE-2024-3772", Source: "nvd"}, pkg("pydantic", "2.0.0"), "views.import_task → pydantic.EmailStr", "").
		NotExploitable(report.Advisory{ID: "CVE-2024-0002", Source: "nvd"}, pkg("requests", "2.31.0"), verdict.BasisSymbolUnreachable,
			"no path from any entry point reaches requests.adapters.send in requests@2.31.0").
		Disqualified(report.Advisory{ID: "CVE-2024-0003", Source: "nvd"}, pkg("urllib3", "2.2.1"), verdict.BasisVersionNotAffected,
			"resolved 2.2.1 is above the last affected version 1.26.18").
		Undetermined(report.Advisory{ID: "CVE-2024-0004", Source: "nvd"}, pkg("django", "4.2.0"), report.ReasonScanCutShort).
		Build()
}

func runEnv(serverURL string) ghsink.Env {
	return ghsink.Env{
		InActions: true, Token: "ghs_write", Repository: "owner/repo", EventName: "pull_request",
		ServerURL: serverURL, PRNumber: 7, RunID: "4242", ReportArtifact: "custom-report",
	}
}

// TestSurfaces_NameEveryVerdictAndPointToTheReport drives the job summary, the sticky comment and the
// pinned Issue with a report holding a row in every verdict group, and checks each names every group's
// advisories, links the run and carries the For agents block.
func TestSurfaces_NameEveryVerdictAndPointToTheReport(t *testing.T) {
	mock := newMockGitHub()
	srv := mock.server(t)
	env := runEnv(srv.URL)
	res := resultsink.Result{Report: namedVerdictsReport()}
	ctx := context.Background()

	summaryPath := filepath.Join(t.TempDir(), "summary.md")
	sumEnv := env
	sumEnv.StepSummaryPath, sumEnv.ServerURL = summaryPath, "https://github.com" // the summary needs no API server
	sum := ghsink.NewTier0Summary(sumEnv)
	sum.Annotations = io.Discard
	if err := sum.Publish(ctx, res); err != nil {
		t.Fatal(err)
	}
	summary, err := os.ReadFile(summaryPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ghsink.NewTier1PRComment(env, srv.Client()).Publish(ctx, res); err != nil {
		t.Fatal(err)
	}
	if err := ghsink.NewTier1Issue(env, srv.Client()).Publish(ctx, res); err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "named_verdicts.golden.md")
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(golden, summary, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if wantSummary, err := os.ReadFile(golden); err != nil || string(wantSummary) != string(summary) {
		t.Errorf("job summary differs from %s (err %v):\n%s", golden, err, summary)
	}
	bodies := map[string]string{
		"job summary": string(summary),
		"PR comment":  mock.commentsByIssue[7][0].Body,
		"issue":       mock.issues[0].Body,
	}
	want := []string{
		// Each group, by its approved label and raw name, with its advisory and package.
		"### Call path found", "`CVE-2024-3772`", "`pydantic@2.0.0`", "views.import_task → pydantic.EmailStr",
		"<summary>Exposure ruled out for this scan scope (not_exploitable): 1</summary>", "`CVE-2024-0002`", "`requests@2.31.0`",
		"No path found from the entry points searched.", "no path from any entry point reaches requests.adapters.send",
		"<summary>Outside the affected range (disqualified): 1</summary>", "`CVE-2024-0003`", "Installed `2.2.1` is outside the affected range.",
		"<summary>Exposure assessment incomplete (undetermined): 1</summary>", "`CVE-2024-0004`", "Scan didn't complete (`scan_cut_short`)",
		// The run and its report artifact.
		"[owner/repo #4242](" + "RUNHOST" + "/owner/repo/actions/runs/4242)", "**Report artifact:** `custom-report`",
		// The For agents block.
		"<summary>For agents</summary>", "`gh run download 4242 -R owner/repo -n custom-report`", "`actions: read`", "`openvex.json`",
	}
	for name, body := range bodies {
		host := srv.URL
		if name == "job summary" {
			host = "https://github.com"
		}
		for _, w := range want {
			w = strings.ReplaceAll(w, "RUNHOST", host)
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %q:\n%s", name, w, body)
			}
		}
	}
}

// TestTier1Comment_TruncatesEveryGroupAtTheSizeLimit renders far more rows than a comment holds and
// checks the body fits GitHub's limit with every group still present and its dropped rows counted.
func TestTier1Comment_TruncatesEveryGroupAtTheSizeLimit(t *testing.T) {
	b := report.NewBuilder(report.Subject{Repo: "github.com/example/widget", ResolvedCommit: "abc123"})
	pkg := &report.Package{Ecosystem: "PyPI", Name: "pkg", Version: "1.0.0"}
	const perGroup = 400
	for i := range perGroup {
		id := func(p string) report.Advisory {
			return report.Advisory{ID: fmt.Sprintf("%s-%04d", p, i), Source: "nvd"}
		}
		b.ReachableCandidate(id("CAND"), pkg, strings.Repeat("a.b → ", 20)+"c.d", "").
			NotExploitable(id("RULED"), pkg, verdict.BasisSymbolUnreachable, strings.Repeat("no path reaches x.y ", 10)).
			Disqualified(id("RANGE"), pkg, verdict.BasisVersionNotAffected, strings.Repeat("resolved version is outside ", 6)).
			Undetermined(id("OPEN"), pkg, report.ReasonScanCutShort)
	}
	mock := newMockGitHub()
	srv := mock.server(t)
	if err := ghsink.NewTier1PRComment(runEnv(srv.URL), srv.Client()).Publish(context.Background(), resultsink.Result{Report: b.Build()}); err != nil {
		t.Fatal(err)
	}
	body := mock.commentsByIssue[7][0].Body
	if n := len(body); n > 65536 {
		t.Errorf("body is %d bytes, over GitHub's 65536 limit", n)
	}
	for _, w := range []string{"### Call path found", "(not_exploitable): 400</summary>", "(disqualified): 400</summary>", "(undetermined): 400</summary>"} {
		if !strings.Contains(body, w) {
			t.Errorf("a group is missing, want %q", w)
		}
	}
	if n := strings.Count(body, " more — see report.json"); n != 4 {
		t.Errorf("want one 'and N more' line per group (4), got %d", n)
	}
	if !strings.Contains(body, "<summary>For agents</summary>") {
		t.Error("the For agents block was dropped")
	}
}
