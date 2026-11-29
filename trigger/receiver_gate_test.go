package trigger

import (
	"strings"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/artifact"
	"github.com/ferralon-ai/ferralon-assay/plugin"
	"github.com/ferralon-ai/ferralon-assay/report"
)

// TestFinding_ReceiverGatedCandidate: a candidate whose every path crosses an interface call into a
// receiver only code behind a never-written field makes interface values of is reported undetermined
// with that reason and the path kept; one path that crosses no such call keeps it a candidate.
func TestFinding_ReceiverGatedCandidate(t *testing.T) {
	const (
		ingress = "scip-go gomod example.com/app . example.com/app/Run()."
		caller  = "scip-go gomod example.com/rp v1.0.0 example.com/rp/receive$1()."
		callee  = "scip-go gomod example.com/rp v1.0.0 example.com/rp/Raw#ReadFrom()."
		sink    = "scip-go gomod example.com/vuln v1.0.0 example.com/vuln/Decode()."
	)
	gate := &plugin.PathGate{
		Caller:   "example.com/rp.receive$1",
		Callee:   "(*example.com/rp.Raw).ReadFrom",
		Receiver: "example.com/rp.Raw",
		Fields:   []string{"example.com/rp.Config.SinglePort"},
		Branches: []string{"example.com/rp server.go:41"},
	}
	path := func(g *plugin.PathGate, via string) plugin.ReachPath {
		return plugin.ReachPath{
			Ingress: plugin.Symbol{SCIP: ingress},
			Trace:   []plugin.Symbol{{SCIP: ingress}, {SCIP: caller}, {SCIP: via}, {SCIP: sink}},
			Gate:    g,
		}
	}
	cases := []struct {
		name          string
		paths         []plugin.ReachPath
		wantCandidate bool
	}{
		{"every path gated", []plugin.ReachPath{path(gate, callee)}, false},
		{"no path gated: the field is written", []plugin.ReachPath{path(nil, callee)}, true},
		{"one path of two gated", []plugin.ReachPath{path(gate, callee), path(nil, "scip-go gomod example.com/rp v1.0.0 example.com/rp/udp#ReadFrom().")}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := artifact.NewMemStore()
			const aid = "receiver-gated"
			putJSON(t, store, aid, artifact.TypeNormalizedAdvisory, map[string]any{
				"module":          "example.com/vuln",
				"purl":            "pkg:golang/example.com/vuln",
				"affected_ranges": []map[string]string{{"upper_exclusive": "v1.7.2"}},
			})
			seedReachArtifact(t, store, aid, plugin.CallGraphResult{Partiality: plugin.Complete()},
				plugin.ReachabilityResult{Partiality: plugin.Complete(), Paths: tc.paths})
			putJSON(t, store, aid, artifact.TypeCandidatePair, artifact.CandidatePair{Ingress: &artifact.Ref{}})
			pkg := &report.Package{Ecosystem: "Go", Name: "example.com/vuln", Version: "v1.0.0", PURL: "pkg:golang/example.com/vuln@v1.0.0"}

			f := finding(store, aid, report.Advisory{ID: "GO-2026-0001"}, pkg)
			if tc.wantCandidate {
				if f.Verdict != report.VerdictReachableCandidate || f.UndeterminedReason != "" {
					t.Fatalf("verdict = %q (%q), want reachable_candidate", f.Verdict, f.UndeterminedReason)
				}
				return
			}
			if f.Verdict != report.VerdictUndetermined || f.UndeterminedReason != report.ReasonReceiverBehindUnsetField {
				t.Fatalf("verdict = %q (%q), want undetermined (%s)", f.Verdict, f.UndeterminedReason, report.ReasonReceiverBehindUnsetField)
			}
			if f.Evidence.ReachablePath == "" || len(f.Evidence.CallPath) != 4 {
				t.Errorf("the path is not kept as evidence: %+v", f.Evidence)
			}
			for _, want := range []string{gate.Caller, gate.Callee, gate.Receiver, gate.Fields[0], gate.Branches[0]} {
				if !strings.Contains(f.Evidence.Detail, want) {
					t.Errorf("detail %q does not name %q", f.Evidence.Detail, want)
				}
			}
			if err := (report.Report{SchemaVersion: report.SchemaVersion, Advisories: []report.AdvisoryFinding{f}}).Validate(); err != nil {
				t.Errorf("report does not validate: %v", err)
			}
		})
	}
}
