package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/report"
	"github.com/ferralon-ai/ferralon-assay/verdict"
)

// reportJSON is a hand-written report.json holding the given advisories[] and partiality[] members.
func reportJSON(advisories, partiality string) string {
	return `{"schema_version":"tegron.report.v3",
"subject":{"repo":"ferralon-demo/x","resolved_commit":"abc"},
"sbom":{"packages":[]},
"advisories":[` + advisories + `],
"partiality":[` + partiality + `],
"provenance":{"commit_sha":"abc","analyzer_version":"ferralon-assay/main-test","advisory_cursor":"","timestamp":"2026-10-29T00:00:00Z"}}`
}

const (
	neGrounded   = `{"advisory":{"id":"GO-1","source":"osv"},"package":{"ecosystem":"Go","name":"golang.org/x/text","version":"v0.3.6","direct":true},"verdict":"not_exploitable","evidence":{"basis":"vulnerable_symbol_unreachable","detail":"no path"}}`
	neUngrounded = `{"advisory":{"id":"GO-2","source":"osv"},"verdict":"not_exploitable","evidence":{"detail":"nothing found"}}`
	neUnknown    = `{"advisory":{"id":"GO-3","source":"osv"},"verdict":"not_exploitable","evidence":{"basis":"looked_hard"}}`
	disqVersion  = `{"advisory":{"id":"GO-4","source":"osv"},"verdict":"disqualified","evidence":{"basis":"version_not_in_affected_range"}}`
	disqIntake   = `{"advisory":{"id":"GO-5","source":"osv"},"verdict":"disqualified","evidence":{"basis":"no_manifest_entry","detail":"no version or symbol comparison was performed"}}`
	disqStatic   = `{"advisory":{"id":"GO-6","source":"osv"},"verdict":"disqualified","evidence":{"basis":"static_refutation"}}`
	undetA       = `{"advisory":{"id":"GO-7","source":"osv"},"verdict":"undetermined","undetermined_reason":"advisory_symbol_absent","evidence":{}}`
	undetB       = `{"advisory":{"id":"GO-8","source":"osv"},"verdict":"undetermined","undetermined_reason":"advisory_symbol_absent","evidence":{}}`
	undetC       = `{"advisory":{"id":"GO-9","source":"osv"},"verdict":"undetermined","undetermined_reason":"package_version_unresolved","evidence":{}}`
	cutShort     = `{"advisory":{"id":"GO-10","source":"osv"},"verdict":"undetermined","undetermined_reason":"scan_cut_short","evidence":{}}`
	cutShortNote = `{"reason":"scan_cut_short","detail":"1 of 4 advisories were not assessed: the scan reached its 22m limit"}`
	capped       = `{"advisory":{"id":"GO-12","source":"osv"},"verdict":"undetermined","undetermined_reason":"advisory_time_limit","evidence":{}}`
	cappedNote   = `{"reason":"advisory_time_limit","detail":"5m0s per-advisory time limit this run"}`
	// disqNoBasisIntake is an intake disqualification as scanners through v0.6.0 wrote it: no basis,
	// the grounds only in the detail line. disqNoBasisCatchAll is a disqualification with no basis
	// and the scanner's line for a reason code it does not recognise.
	disqNoBasisIntake   = `{"advisory":{"id":"GO-13","source":"osv"},"verdict":"disqualified","evidence":{"detail":"` + intakeLine + `"}}`
	disqNoBasisCatchAll = `{"advisory":{"id":"GO-14","source":"osv"},"verdict":"disqualified","evidence":{"detail":"` + catchAllLine + `"}}`
)

// intakeLine is the scanner's ecosystem-mismatch line; catchAllLine is its line for a
// disqualification reason code it does not recognise (trigger's disqualDetail, default arm).
const (
	intakeLine   = "the advisory targets a different ecosystem than this codebase; no version or symbol comparison was performed"
	catchAllLine = "disqualified on an axis that is neither a version nor a symbol comparison; neither comparison was performed"
)

func intp(i int) *int { return &i }

func ok() Meta { return Meta{Repo: "ferralon-demo/x", Outcome: "success", ExitCode: intp(0)} }

func withReport(m Meta, rep string) *scanResult {
	return &scanResult{meta: m, report: []byte(rep), hasReport: true}
}

func kinds(fs []Failure) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Kind)
	}
	return out
}

func TestGroundsOf(t *testing.T) {
	for _, tc := range []struct {
		v      report.Verdict
		basis  verdict.NonExploitableBasis
		detail string
		want   grounds
	}{
		{report.VerdictNotExploitable, verdict.BasisSymbolUnreachable, "", groundsPresent},
		{report.VerdictNotExploitable, verdict.BasisSymbolAbsent, "", groundsPresent},
		{report.VerdictNotExploitable, verdict.BasisVersionNotAffected, "", groundsPresent},
		{report.VerdictNotExploitable, verdict.BasisStaticRefutation, "", groundsPresent},
		{report.VerdictNotExploitable, verdict.BasisNone, "", groundsMissing},
		{report.VerdictNotExploitable, "looked_hard", "", groundsMissing},
		{report.VerdictDisqualified, verdict.BasisVersionNotAffected, "", groundsPresent},
		{report.VerdictDisqualified, verdict.BasisSymbolAbsent, "", groundsPresent},
		{report.VerdictDisqualified, verdict.BasisNone, intakeLine, groundsUnverifiable},
		{report.VerdictDisqualified, verdict.BasisNone, intakeLine + " (per osv)", groundsUnverifiable},
		{report.VerdictDisqualified, verdict.BasisNone, catchAllLine, groundsMissing},
		{report.VerdictDisqualified, verdict.BasisNone, "", groundsMissing},
		{report.VerdictDisqualified, verdict.BasisAdvisoryEcosystemMismatch, "", groundsUnverifiable},
		{report.VerdictDisqualified, verdict.BasisNoManifestEntry, "", groundsUnverifiable},
		{report.VerdictNotExploitable, verdict.BasisNoManifestEntry, "", groundsMissing},
		{report.VerdictDisqualified, verdict.BasisStaticRefutation, "", groundsMissing},
		{report.VerdictReachableCandidate, verdict.BasisNone, "", groundsNotChecked},
		{report.VerdictUndetermined, verdict.BasisNone, "", groundsNotChecked},
		{report.VerdictMaliciousPresent, verdict.BasisNone, "", groundsNotChecked},
	} {
		f := report.AdvisoryFinding{Verdict: tc.v, Evidence: report.EvidenceSummary{Basis: tc.basis, Detail: tc.detail}}
		if got := groundsOf(f); got != tc.want {
			t.Errorf("%s/%q/%q: grounds = %d, want %d", tc.v, tc.basis, tc.detail, got, tc.want)
		}
	}
}

func TestEvaluate(t *testing.T) {
	tg := Target{Repo: "ferralon-demo/x", Language: "go"}
	for _, tc := range []struct {
		name         string
		sr           *scanResult
		pass         bool
		kinds        []string
		findings     []string // the first failure's findings
		unverifiable []string
		reasons      []ReasonCount
		truncated    bool
		// detail and plain, when set, are the first failure's detail and its plain-words form.
		detail, plain string
	}{
		{name: "grounded not_exploitable passes", sr: withReport(ok(), reportJSON(neGrounded, "")), pass: true},
		{name: "ungrounded not_exploitable is a malformed report", sr: withReport(ok(), reportJSON(neGrounded+","+neUngrounded, "")),
			kinds: []string{KindMalformed}},
		{name: "unknown basis is a malformed report", sr: withReport(ok(), reportJSON(neUnknown, "")),
			kinds: []string{KindMalformed}},
		{name: "disqualified with a version basis passes", sr: withReport(ok(), reportJSON(disqVersion, "")), pass: true},
		{name: "disqualified on an intake basis is unverifiable, not failed", sr: withReport(ok(), reportJSON(disqIntake, "")),
			pass: true, unverifiable: []string{"GO-5"}},
		{name: "disqualified with no basis and an intake line is unverifiable, not failed", sr: withReport(ok(), reportJSON(disqNoBasisIntake, "")),
			pass: true, unverifiable: []string{"GO-13"}},
		{name: "disqualified with no basis and any other line is a malformed report", sr: withReport(ok(), reportJSON(disqNoBasisCatchAll, "")),
			kinds: []string{KindMalformed}},
		{name: "disqualified on a refutation basis is a malformed report", sr: withReport(ok(), reportJSON(disqStatic, "")),
			kinds: []string{KindMalformed}},
		{name: "undetermined is counted with its reason", sr: withReport(ok(), reportJSON(undetA+","+undetC+","+undetB, "")),
			pass: true, reasons: []ReasonCount{{"advisory_symbol_absent", 2}, {"package_version_unresolved", 1}}},
		{name: "a truncated scan fails", sr: withReport(ok(), reportJSON(neGrounded+","+cutShort, cutShortNote)),
			kinds: []string{KindTruncated}, truncated: true, reasons: []ReasonCount{{"scan_cut_short", 1}}},
		{name: "a capped advisory fails", sr: withReport(ok(), reportJSON(neGrounded+","+capped, cappedNote)),
			kinds: []string{KindCapped}, findings: []string{"GO-12"}, reasons: []ReasonCount{{"advisory_time_limit", 1}},
			detail: "1 advisories ran past the per-advisory time limit and have no verdict",
			plain:  "1 advisories ran out of their per-advisory time (GO-12)"},
		{name: "a capped note with no capped row still fails", sr: withReport(ok(), reportJSON(neGrounded, cappedNote)),
			kinds:  []string{KindCapped},
			detail: "the report notes advisories that ran past the per-advisory time limit, but no row names one",
			plain:  "advisories ran out of their per-advisory time"},
		{name: "malformed JSON", sr: withReport(ok(), `{"schema_version":`), kinds: []string{KindMalformed}},
		{name: "unknown schema version", sr: withReport(ok(), strings.Replace(reportJSON("", ""), "tegron.report.v3", "tegron.report.v9", 1)),
			kinds: []string{KindMalformed}},
		{name: "a report that fails its own validation", sr: withReport(ok(), reportJSON(`{"advisory":{"id":"GO-11","source":"osv"},"verdict":"exploitable","evidence":{}}`, "")),
			kinds: []string{KindMalformed}},
		{name: "no result at all", sr: nil, kinds: []string{KindNoResult}},
		{name: "scanner exited non-zero but published", sr: withReport(Meta{Outcome: "failure", ExitCode: intp(1)}, reportJSON(neGrounded, "")),
			kinds: []string{KindScanFailed}},
		{name: "scanner exited non-zero without a report", sr: &scanResult{meta: Meta{Outcome: "failure", ExitCode: intp(1)}},
			kinds: []string{KindScanFailed}},
		{name: "job stopped mid-scan", sr: &scanResult{meta: Meta{Outcome: "cancelled"}}, kinds: []string{KindScanFailed}},
		{name: "scan step never ran", sr: &scanResult{meta: Meta{Outcome: "skipped"}}, kinds: []string{KindScanFailed}},
		{name: "a clean exit with no report", sr: &scanResult{meta: ok()}, kinds: []string{KindNoReport}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := evaluate(tg, "published-24h", tc.sr)
			if res.Pass != tc.pass {
				t.Fatalf("pass = %v, want %v (failures %+v)", res.Pass, tc.pass, res.Failures)
			}
			if got := strings.Join(kinds(res.Failures), ","); got != strings.Join(tc.kinds, ",") {
				t.Errorf("failure kinds = %q, want %q", got, strings.Join(tc.kinds, ","))
			}
			if tc.findings != nil && strings.Join(res.Failures[0].Findings, ",") != strings.Join(tc.findings, ",") {
				t.Errorf("findings = %v, want %v", res.Failures[0].Findings, tc.findings)
			}
			if strings.Join(res.Unverifiable, ",") != strings.Join(tc.unverifiable, ",") {
				t.Errorf("unverifiable = %v, want %v", res.Unverifiable, tc.unverifiable)
			}
			if tc.reasons != nil && !equalReasons(res.TopUndetermined, tc.reasons) {
				t.Errorf("top reasons = %v, want %v", res.TopUndetermined, tc.reasons)
			}
			if res.ScanTruncated != tc.truncated {
				t.Errorf("truncated = %v, want %v", res.ScanTruncated, tc.truncated)
			}
			if tc.detail != "" && res.Failures[0].Detail != tc.detail {
				t.Errorf("detail = %q, want %q", res.Failures[0].Detail, tc.detail)
			}
			if tc.plain != "" && plainFailure(res.Failures[0]) != tc.plain {
				t.Errorf("plain = %q, want %q", plainFailure(res.Failures[0]), tc.plain)
			}
		})
	}
}

// TestAssessReport_EmptyBasisDisqualified: past the decoder, an empty-basis disqualification is
// failed as ungrounded_disqualified unless its detail is an intake line, which is only counted.
func TestAssessReport_EmptyBasisDisqualified(t *testing.T) {
	disq := func(id, detail string) report.AdvisoryFinding {
		return report.AdvisoryFinding{Advisory: report.Advisory{ID: id}, Verdict: report.VerdictDisqualified,
			Evidence: report.EvidenceSummary{Detail: detail}}
	}
	var res RepoResult
	assessReport(&res, report.Report{Advisories: []report.AdvisoryFinding{disq("GO-13", intakeLine), disq("GO-14", catchAllLine)}})
	if got := strings.Join(kinds(res.Failures), ","); got != KindUngroundedDisq {
		t.Fatalf("failure kinds = %q, want %q", got, KindUngroundedDisq)
	}
	if got := strings.Join(res.Failures[0].Findings, ","); got != "GO-14" {
		t.Errorf("findings = %q, want GO-14", got)
	}
	if got := strings.Join(res.Unverifiable, ","); got != "GO-13" {
		t.Errorf("unverifiable = %q, want GO-13", got)
	}
}

func equalReasons(a, b []ReasonCount) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestTopReasonCounts(t *testing.T) {
	got := topReasonCounts(map[string]int{"b": 2, "a": 2, "c": 5, "d": 1}, 3)
	want := []ReasonCount{{"c", 5}, {"a", 2}, {"b", 2}}
	if !equalReasons(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseTargets(t *testing.T) {
	for _, tc := range []struct {
		name, json, err string
	}{
		{"valid", `{"policy":"published-24h","targets":[{"repo":"o/a","language":"go","ref":"baseline"}],"excluded":[{"repo":"o/b","reason":"no build"}]}`, ""},
		{"full policy refused", `{"policy":"full","targets":[{"repo":"o/a","language":"go"}]}`, "bounded"},
		{"no policy", `{"targets":[{"repo":"o/a","language":"go"}]}`, "policy is required"},
		{"no targets", `{"policy":"published-24h","targets":[]}`, "no targets"},
		{"unknown language", `{"policy":"published-24h","targets":[{"repo":"o/a","language":"cobol"}]}`, "language"},
		{"repo without owner", `{"policy":"published-24h","targets":[{"repo":"a","language":"go"}]}`, "owner/name"},
		{"option-shaped ref", `{"policy":"published-24h","targets":[{"repo":"o/a","language":"go","ref":"--upload-pack=x"}]}`, "ref"},
		{"duplicate name", `{"policy":"published-24h","targets":[{"repo":"o/a","language":"go"},{"repo":"p/a","language":"go"}]}`, "share the name"},
		{"misspelt key", `{"policy":"published-24h","targets":[{"repo":"o/a","langauge":"go"}]}`, "unknown field"},
		{"excluded and targeted", `{"policy":"published-24h","targets":[{"repo":"o/a","language":"go"}],"excluded":[{"repo":"o/a","reason":"x"}]}`, "both"},
		{"pinned full", `{"policy":"published-24h","targets":[{"repo":"o/a","language":"go"}],"pinned":{"policy":"full","targets":[{"repo":"o/b","language":"python","ref":"0123456789abcdef0123456789abcdef01234567"}]}}`, ""},
		{"pinned branch ref refused", `{"policy":"published-24h","targets":[{"repo":"o/a","language":"go"}],"pinned":{"policy":"full","targets":[{"repo":"o/b","language":"python","ref":"main"}]}}`, "full commit id"},
		{"pinned short sha refused", `{"policy":"published-24h","targets":[{"repo":"o/a","language":"go"}],"pinned":{"policy":"full","targets":[{"repo":"o/b","language":"python","ref":"0123456"}]}}`, "full commit id"},
		{"pinned no ref refused", `{"policy":"published-24h","targets":[{"repo":"o/a","language":"go"}],"pinned":{"policy":"full","targets":[{"repo":"o/b","language":"python"}]}}`, "full commit id"},
		{"pinned no policy", `{"policy":"published-24h","targets":[{"repo":"o/a","language":"go"}],"pinned":{"targets":[{"repo":"o/b","language":"python","ref":"0123456789abcdef0123456789abcdef01234567"}]}}`, "pinned: policy"},
		{"pinned no targets", `{"policy":"published-24h","targets":[{"repo":"o/a","language":"go"}],"pinned":{"policy":"full","targets":[]}}`, "pinned: no targets"},
		{"pinned name collides with demo", `{"policy":"published-24h","targets":[{"repo":"o/a","language":"go"}],"pinned":{"policy":"full","targets":[{"repo":"p/a","language":"python","ref":"0123456789abcdef0123456789abcdef01234567"}]}}`, "share the name"},
		{"pinned bad language", `{"policy":"published-24h","targets":[{"repo":"o/a","language":"go"}],"pinned":{"policy":"full","targets":[{"repo":"o/b","language":"cobol","ref":"0123456789abcdef0123456789abcdef01234567"}]}}`, "language"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseTargets([]byte(tc.json))
			switch {
			case tc.err == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
				t.Fatalf("error = %v, want one containing %q", err, tc.err)
			}
		})
	}
}

func TestMatrixOutput(t *testing.T) {
	for _, tc := range []struct {
		name, json, want string
	}{
		{
			"demo lane only",
			`{"policy":"published-24h","targets":[{"repo":"o/a","language":"python","ref":"baseline","include_house_canaries":true}]}`,
			`matrix={"include":[{"repo":"o/a","name":"a","language":"python","ref":"baseline","include_house_canaries":true,"policy":"published-24h"}]}` + "\npolicies=published-24h\n",
		},
		{
			"pinned lane carries its policy",
			`{"policy":"published-24h","targets":[{"repo":"o/a","language":"python","ref":"baseline"}],"pinned":{"policy":"full","targets":[{"repo":"o/b","language":"python","ref":"0123456789abcdef0123456789abcdef01234567"}]}}`,
			`matrix={"include":[{"repo":"o/a","name":"a","language":"python","ref":"baseline","include_house_canaries":false,"policy":"published-24h"},{"repo":"o/b","name":"b","language":"python","ref":"0123456789abcdef0123456789abcdef01234567","include_house_canaries":false,"policy":"full"}]}` + "\npolicies=published-24h full\n",
		},
		{
			"shared policy fetched once",
			`{"policy":"published-7d","targets":[{"repo":"o/a","language":"go"}],"pinned":{"policy":"published-7d","targets":[{"repo":"o/b","language":"go","ref":"0123456789abcdef0123456789abcdef01234567"}]}}`,
			`matrix={"include":[{"repo":"o/a","name":"a","language":"go","ref":"","include_house_canaries":false,"policy":"published-7d"},{"repo":"o/b","name":"b","language":"go","ref":"0123456789abcdef0123456789abcdef01234567","include_house_canaries":false,"policy":"published-7d"}]}` + "\npolicies=published-7d\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tg, err := parseTargets([]byte(tc.json))
			if err != nil {
				t.Fatal(err)
			}
			got, err := matrixOutput(tg)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("got %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestQualifiedSets(t *testing.T) {
	adv := func(v report.Verdict, id string, aliases ...string) report.AdvisoryFinding {
		return report.AdvisoryFinding{Advisory: report.Advisory{ID: id, Aliases: aliases}, Verdict: v}
	}
	rc, mal, ne, und := report.VerdictReachableCandidate, report.VerdictMaliciousPresent, report.VerdictNotExploitable, report.VerdictUndetermined
	for _, tc := range []struct {
		name string
		in   []report.AdvisoryFinding
		want []string
	}{
		{"none", nil, []string{}},
		{"an empty alias joins nothing", []report.AdvisoryFinding{adv(rc, "PYSEC-1", ""), adv(rc, "PYSEC-2", "")},
			[]string{"PYSEC-1", "PYSEC-2"}},
		{"one row, its aliases form one set", []report.AdvisoryFinding{adv(rc, "PYSEC-2016-15", "CVE-2016-2512", "GHSA-pw27-w7w4-9qc7")},
			[]string{"CVE-2016-2512 / GHSA-pw27-w7w4-9qc7 / PYSEC-2016-15"}},
		{"three rows of one advisory count once", []report.AdvisoryFinding{
			adv(rc, "PYSEC-2016-15", "CVE-2016-2512"), adv(rc, "CVE-2016-2512"), adv(rc, "GHSA-pw27-w7w4-9qc7", "CVE-2016-2512")},
			[]string{"CVE-2016-2512 / GHSA-pw27-w7w4-9qc7 / PYSEC-2016-15"}},
		{"linked through a chain", []report.AdvisoryFinding{adv(rc, "A", "B"), adv(rc, "C", "D"), adv(rc, "B", "C")},
			[]string{"A / B / C / D"}},
		{"distinct advisories stay apart", []report.AdvisoryFinding{adv(rc, "CVE-1"), adv(mal, "MAL-1")},
			[]string{"CVE-1", "MAL-1"}},
		{"refuted and open verdicts are not qualified", []report.AdvisoryFinding{adv(ne, "CVE-1"), adv(und, "CVE-2"), adv(report.VerdictDisqualified, "CVE-3")},
			[]string{}},
		{"an unqualified alias row does not join a set", []report.AdvisoryFinding{adv(rc, "CVE-1"), adv(ne, "GHSA-1", "CVE-1", "CVE-9")},
			[]string{"CVE-1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := qualifiedSets(tc.in); !slices.Equal(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAlert(t *testing.T) {
	failing := func(n int) Summary {
		s := Summary{RunURL: "https://example.test/run/1"}
		for i := 0; i < n; i++ {
			s.Repos = append(s.Repos, RepoResult{Repo: "o/r" + string(rune('a'+i)),
				Failures: []Failure{{Kind: KindUngroundedNE, Findings: []string{"GO-2", "GO-3"}}}})
		}
		s.Repos = append(s.Repos, RepoResult{Repo: "o/ok", Pass: true})
		return s
	}
	for _, tc := range []struct {
		n     int
		lines int
		has   string
	}{
		{0, 0, ""},
		{1, 3, "ra: 2 not_exploitable without grounds (GO-2 and 1 more)."},
		{2, 4, "rb: 2 not_exploitable"},
		{5, 4, "4 more repos failed"},
	} {
		text := failing(tc.n).alert()
		lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
		if text == "" {
			lines = nil
		}
		if len(lines) != tc.lines || len(lines) > alertBullets {
			t.Errorf("%d failing: %d lines, want %d:\n%s", tc.n, len(lines), tc.lines, text)
		}
		if tc.n > 0 && lines[len(lines)-1] != "• Run: https://example.test/run/1" {
			t.Errorf("%d failing: last line %q is not the run link", tc.n, lines[len(lines)-1])
		}
		if !strings.Contains(text, tc.has) {
			t.Errorf("%d failing: alert lacks %q:\n%s", tc.n, tc.has, text)
		}
	}
}

// TestCheckSmoke runs `floorcheck check` over a results directory laid out as the workflow's
// download step lays it out, and checks the exit status and the files it writes.
func TestCheckSmoke(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, data string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("targets.json", `{"policy":"published-24h","targets":[
		{"repo":"o/good","language":"go"},{"repo":"o/bad","language":"python"},{"repo":"o/gone","language":"java"}],
		"excluded":[{"repo":"o/skip","reason":"no build files"}]}`)
	write("results/floor-scan-good/meta.json", `{"repo":"o/good","policy":"published-24h","assay_commit":"0123456789abcdef","outcome":"success","exit_code":0,"duration_seconds":75}`)
	write("results/floor-scan-good/report.json", reportJSON(neGrounded+","+disqIntake+","+undetA, ""))
	write("results/floor-scan-bad/meta.json", `{"repo":"o/bad","policy":"published-24h","assay_commit":"0123456789abcdef","outcome":"success","exit_code":0,"duration_seconds":9}`)
	write("results/floor-scan-bad/report.json", reportJSON(neUngrounded, ""))
	write("caveats.json", testCaveats)

	out := func(name string) string { return filepath.Join(dir, name) }
	var stdout, stderr bytes.Buffer
	code := run([]string{"check", "-targets", out("targets.json"), "-results", out("results"),
		"-summary", out("s.json"), "-markdown", out("s.md"), "-alert", out("a.txt"), "-caveats", out("caveats.json"),
		"-assay-commit", "0123456789abcdef", "-run-url", "https://example.test/run/9"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit %d, want 1; stdout %s stderr %s", code, stdout.String(), stderr.String())
	}
	for name, want := range map[string][]string{
		"s.json": {`"schema": "ferralon.floor-summary.v1"`, `"pass": false`, `"malformed_report"`, `"no_result"`, `"unverifiable"`,
			`"caveat": "unmapped:advisory_symbol_absent"`, `"language": "python"`},
		"s.md": {"FAIL — 2 of 3 repos failed", "| dotnet | **no target** |", "| good | go | `0123456789ab` | published-24h | not_exploitable 1 · disqualified 1 · undetermined 1 | 0 | `advisory_symbol_absent` 1 | no | 1m15s | pass |",
			"**bad** — `malformed_report`", "o/skip: no build files",
			"### Caveats by language", "| `unmapped:advisory_symbol_absent` | 1 (good) | 1 |"},
		"a.txt": {"failed on 2 of 3 demo repos", "• Run: https://example.test/run/9"},
	} {
		data, err := os.ReadFile(out(name))
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if !strings.Contains(string(data), w) {
				t.Errorf("%s lacks %q:\n%s", name, w, data)
			}
		}
	}

	// The same run with the failing repos dropped passes and writes no alert, though caveats fired
	// and the caveat mapping is malformed: the tally is informational.
	write("targets.json", `{"policy":"published-24h","targets":[{"repo":"o/good","language":"go"}]}`)
	write("caveats.json", `{"mappings":[`)
	stdout.Reset()
	if code := run([]string{"check", "-targets", out("targets.json"), "-results", out("results"),
		"-summary", out("s.json"), "-markdown", out("s.md"), "-alert", out("b.txt"), "-caveats", out("caveats.json")}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d, want 0; stdout %s", code, stdout.String())
	}
	if _, err := os.Stat(out("b.txt")); !os.IsNotExist(err) {
		t.Errorf("a passing run wrote an alert (stat err %v)", err)
	}
	if data, _ := os.ReadFile(out("s.json")); !strings.Contains(string(data), `"caveat_mapping_error"`) ||
		!strings.Contains(string(data), `"caveat": "unmapped:advisory_symbol_absent"`) {
		t.Errorf("s.json lacks the mapping error or the raw reason:\n%s", data)
	}
}

func TestRunUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	for _, args := range [][]string{nil, {"nope"}, {"check"}, {"check", "-results", "x", "-targets", "/nonexistent/targets.json"}} {
		if code := run(args, &stdout, &stderr); code != 2 {
			t.Errorf("run(%q) = %d, want 2", args, code)
		}
	}
}

// TestShippedTargets keeps floor/targets.json valid: the workflow's build job reads it with the
// same parser and fails the run on an invalid file.
func TestShippedTargets(t *testing.T) {
	tg, err := loadTargets(filepath.Join("..", "..", "floor", "targets.json"))
	if err != nil {
		t.Fatal(err)
	}
	if tg.Policy == unboundedPolicy {
		t.Fatalf("shipped policy is %q", tg.Policy)
	}
	if tg.Pinned == nil || tg.Pinned.Policy != unboundedPolicy {
		t.Fatalf("shipped pinned lane = %+v, want one on %q", tg.Pinned, unboundedPolicy)
	}
}

func TestSummarizeLanes(t *testing.T) {
	const pin = "0123456789abcdef0123456789abcdef01234567"
	tg, err := parseTargets([]byte(`{"policy":"published-24h","targets":[{"repo":"o/demo","language":"python"}],
"pinned":{"policy":"full","targets":[{"repo":"o/real","language":"python","ref":"` + pin + `"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	rcDemo := `{"advisory":{"id":"CVE-2024-22195","source":"osv"},"verdict":"reachable_candidate","evidence":{}}`
	rcReal := `{"advisory":{"id":"PYSEC-2016-15","source":"osv","aliases":["CVE-2016-2512","GHSA-pw27-w7w4-9qc7"]},"verdict":"reachable_candidate","evidence":{}}`
	rcRealDup := `{"advisory":{"id":"GHSA-pw27-w7w4-9qc7","source":"osv","aliases":["CVE-2016-2512"]},"verdict":"reachable_candidate","evidence":{}}`
	results := map[string]*scanResult{
		"o/demo": {meta: Meta{Repo: "o/demo", Outcome: "success", ExitCode: intp(0)}, report: []byte(reportJSON(rcDemo, "")), hasReport: true},
		"o/real": {meta: Meta{Repo: "o/real", Outcome: "success", ExitCode: intp(0)}, report: []byte(reportJSON(rcReal+","+rcRealDup, "")), hasReport: true},
	}
	s := summarize(tg, results, "abc", "")
	if !s.Pass || s.PinnedPolicy != "full" {
		t.Fatalf("pass=%v pinned_policy=%q, want a passing run with pinned policy full", s.Pass, s.PinnedPolicy)
	}
	var py LanguageResult
	for _, l := range s.Languages {
		if l.Language == "python" {
			py = l
		}
	}
	if py.Targets != 2 || py.Qualified != 1 || py.PinnedQualified != 1 {
		t.Errorf("python = %+v, want 2 targets, 1 demo and 1 pinned qualified alias set", py)
	}
	if got := s.Repos[1].Policy; got != "full" {
		t.Errorf("pinned repo evaluated under %q, want full", got)
	}
	md := s.markdown()
	for _, want := range []string{
		"pinned real repos on `full`",
		"| python | 2 | 2 | 0 | 1 | 1 |",
		"| real@0123456789ab | python |",
		"| 1: CVE-2016-2512 / GHSA-pw27-w7w4-9qc7 / PYSEC-2016-15 |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
}

func TestPathOutsideModule(t *testing.T) {
	frames := func(syms ...string) []report.CallFrame {
		var out []report.CallFrame
		for _, s := range syms {
			out = append(out, report.CallFrame{Symbol: s})
		}
		return out
	}
	const (
		entry = "scip-go gomod example.com/app . example.com/app/main()."
		v4    = "scip-go gomod github.com/golang-jwt/jwt/v4 v4.5.1 github.com/golang-jwt/jwt/v4/Parser#ParseUnverified()."
		v5    = "scip-go gomod github.com/golang-jwt/jwt/v5 v5.2.1 github.com/golang-jwt/jwt/v5/Parser#ParseUnverified()."
	)
	for _, tc := range []struct {
		name string
		v    report.Verdict
		pkg  *report.Package
		path []report.CallFrame
		want bool
	}{
		{"v5 path on the v4 row", report.VerdictReachableCandidate, &report.Package{Ecosystem: "Go", Name: "github.com/golang-jwt/jwt/v4"}, frames(entry, v5), true},
		{"v5 path on the unversioned row", report.VerdictReachableCandidate, &report.Package{Ecosystem: "Go", Name: "github.com/golang-jwt/jwt"}, frames(entry, v5), true},
		{"v5 path on the v5 row", report.VerdictReachableCandidate, &report.Package{Ecosystem: "Go", Name: "github.com/golang-jwt/jwt/v5"}, frames(entry, v5), false},
		{"one frame under the module is enough", report.VerdictReachableCandidate, &report.Package{Ecosystem: "Go", Name: "github.com/golang-jwt/jwt/v4"}, frames(entry, v5, v4), false},
		{"plain symbol under the module", report.VerdictReachableCandidate, &report.Package{Ecosystem: "Go", Name: "golang.org/x/net"}, frames("golang.org/x/net/http2.Transport"), false},
		{"stdlib row", report.VerdictReachableCandidate, &report.Package{Ecosystem: "Go", Name: "-"}, frames(entry), false},
		{"no package", report.VerdictReachableCandidate, nil, frames(entry), false},
		{"no frames", report.VerdictReachableCandidate, &report.Package{Ecosystem: "Go", Name: "github.com/golang-jwt/jwt/v4"}, nil, false},
		{"another ecosystem", report.VerdictReachableCandidate, &report.Package{Ecosystem: "npm", Name: "left-pad"}, frames("other"), false},
		{"not a reachable row", report.VerdictUndetermined, &report.Package{Ecosystem: "Go", Name: "github.com/golang-jwt/jwt/v4"}, frames(entry, v5), false},
	} {
		f := report.AdvisoryFinding{Verdict: tc.v, Package: tc.pkg, Evidence: report.EvidenceSummary{CallPath: tc.path}}
		if got := pathOutsideModule(f); got != tc.want {
			t.Errorf("%s: pathOutsideModule = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestEvaluate_PathOutsideModuleFailsTheRowByName(t *testing.T) {
	row := `{"advisory":{"id":"CVE-2025-30204","source":"osv"},"package":{"ecosystem":"Go","name":"github.com/golang-jwt/jwt/v4","version":"v4.5.1","direct":true},"verdict":"reachable_candidate","evidence":{"reachable_path":"advisory symbol reachable","call_path":[{"symbol":"scip-go gomod github.com/golang-jwt/jwt/v5 v5.2.1 github.com/golang-jwt/jwt/v5/Parser#ParseUnverified()."}]}}`
	res := evaluate(Target{Repo: "ferralon-demo/x", Language: "go"}, "", withReport(ok(), reportJSON(row, "")))
	if res.Pass || len(res.Failures) != 1 || res.Failures[0].Kind != KindPathOutside {
		t.Fatalf("result = %+v, want one %s failure", res, KindPathOutside)
	}
	if d := res.Failures[0].Detail; !strings.Contains(d, "CVE-2025-30204") || strings.Contains(d, "\n") {
		t.Errorf("detail %q does not name the row on one line", d)
	}
}
