package main

import (
	"strings"
	"testing"
)

func TestGradeCountsInSummary(t *testing.T) {
	tg, err := parseTargets([]byte(`{"policy":"published-24h","targets":[{"repo":"o/tainted","language":"python"},{"repo":"o/flow","language":"python"},{"repo":"o/none","language":"python"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	row := func(id, ev string) string {
		return `{"advisory":{"id":"` + id + `","source":"osv"},"verdict":"reachable_candidate",` + `"evidence":{` + ev + `}}`
	}
	taint := `"reachability_grade":"attacker_tainted"`
	flow := `"reachability_grade":"control_flow_only"`
	results := map[string]*scanResult{
		"o/tainted": withReport(Meta{Repo: "o/tainted", Outcome: "success", ExitCode: intp(0)},
			reportJSON(row("A-1", taint)+","+row("A-2", taint)+","+row("A-3", flow)+","+row("A-4", "")+","+undetA, "")),
		"o/flow": withReport(Meta{Repo: "o/flow", Outcome: "success", ExitCode: intp(0)}, reportJSON(row("B-1", flow), "")),
		"o/none": {meta: Meta{Repo: "o/none", Outcome: "success", ExitCode: intp(0)}},
	}
	s := summarize(tg, results, "abc", "")

	want := map[string]GradeCounts{
		"o/tainted": {Reachable: 4, AttackerTainted: 2, ControlFlowOnly: 1, Other: 1},
		"o/flow":    {Reachable: 1, ControlFlowOnly: 1},
	}
	for _, r := range s.Repos {
		w, has := want[r.Repo]
		switch {
		case !has && r.Grades != nil:
			t.Errorf("%s: grades = %+v, want nil without a readable report", r.Repo, *r.Grades)
		case has && (r.Grades == nil || *r.Grades != w):
			t.Errorf("%s: grades = %+v, want %+v", r.Repo, r.Grades, w)
		}
	}

	md := s.markdown()
	for _, w := range []string{
		"### Reachable rows by grade",
		"| tainted | 4 | 2 | 1 | 1 |",
		"| flow | 1 | 0 | 1 | 0 |", // the grade that fired on no row is a visible zero
		"| none | — | — | — | — |",
	} {
		if !strings.Contains(md, w) {
			t.Errorf("markdown lacks %q:\n%s", w, md)
		}
	}
}
