package main

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/checkout"
	"github.com/ferralon-ai/ferralon-assay/pipeline"
	"github.com/ferralon-ai/ferralon-assay/plugin"
	"github.com/ferralon-ai/ferralon-assay/report"
)

// batchAnalyzer answers the batch op from the per-name reader it wraps, so a comparison with the
// wrapped reader asked per name differs only in how the question reaches it. batchErr, when set,
// fails the whole batch; omit drops names from its answer.
type batchAnalyzer struct {
	inventoryAnalyzer
	batchErr error
	omit     map[string]bool
	calls    *int
	perName  *int
}

func (a batchAnalyzer) ResolveDependencyVersions(ctx context.Context, req plugin.ResolveVersionsRequest) (plugin.DependencyVersionResult, error) {
	*a.perName++
	return a.inventoryAnalyzer.ResolveDependencyVersions(ctx, req)
}

func (a batchAnalyzer) ResolveDependencyVersionsBatch(ctx context.Context, req plugin.ResolveVersionsBatchRequest) (plugin.ResolveVersionsBatchResult, error) {
	*a.calls++
	if a.batchErr != nil {
		return plugin.ResolveVersionsBatchResult{}, a.batchErr
	}
	out := make(map[string]plugin.DependencyVersionMatch, len(req.Coordinates))
	for _, c := range req.Coordinates {
		if a.omit[c] {
			continue
		}
		r, err := a.inventoryAnalyzer.ResolveDependencyVersions(ctx, plugin.ResolveVersionsRequest{BuildDir: req.BuildDir, Coordinate: c, Strict: req.Strict})
		if err != nil {
			return plugin.ResolveVersionsBatchResult{}, err
		}
		out[c] = plugin.DependencyVersionMatch{Found: r.Found, Match: r.Match}
	}
	return plugin.ResolveVersionsBatchResult{Matches: out}, nil
}

// Asking for every name's version in one batch gives confirmByMatch the same resolved set,
// unresolved set and notes, in the same order, as asking per name: for found, multi-version
// (unresolved), not-found and unreadable names, and when the batch fails or is unsupported.
func TestConfirmByMatchBatchEqualsPerName(t *testing.T) {
	deps := []plugin.ResolvedDependency{
		{Coordinate: "found", Version: "1.0.0", Resolved: true},
		{Coordinate: "multi"},
		{Coordinate: "gone", Version: "2.0.0", Resolved: true},
		{Coordinate: "boom", Version: "3.0.0", Resolved: true},
		{Coordinate: "extra", Version: "9.9.9", Resolved: true},
	}
	base := inventoryAnalyzer{
		unsearchingAnalyzer: unsearchingAnalyzer{language: checkout.LangJS},
		deps:                deps,
		match:               map[string]plugin.ResolvedDependency{"multi": {Coordinate: "multi"}, "found": {Coordinate: "found", Version: "1.2.0", Resolved: true}},
		miss:                map[string]bool{"gone": true},
		fail:                map[string]bool{"boom": true},
	}
	resolved := []report.Package{
		{Ecosystem: "npm", Name: "found", Version: "1.0.0"},
		{Ecosystem: "npm", Name: "found", Version: "1.1.0"},
		{Ecosystem: "npm", Name: "multi", Version: "1.0.0"},
		{Ecosystem: "npm", Name: "gone", Version: "2.0.0"},
		{Ecosystem: "npm", Name: "boom", Version: "3.0.0"},
		{Ecosystem: "npm", Name: "extra", Version: "9.9.9"},
	}
	unresolved := []report.Package{{Ecosystem: "npm", Name: "multi"}}
	run := func(p plugin.LanguagePlugin) ([]report.Package, []report.Package, []report.PartialityNote) {
		acq := &acquired{buildDir: t.TempDir(), language: checkout.LangJS, plugin: p}
		return confirmByMatch(context.Background(), acq, "npm", append([]report.Package(nil), resolved...), append([]report.Package(nil), unresolved...))
	}
	wantR, wantU, wantN := run(base)
	if len(wantN) == 0 || len(wantU) <= len(unresolved) {
		t.Fatalf("fixture exercises neither a note nor a withheld name: notes=%v unresolved=%v", wantN, wantU)
	}
	for _, reason := range []string{reasonWorkSetDependencyUnreadable, reasonWorkSetDependencyNotFound} {
		if !hasReason(wantN, reason) {
			t.Fatalf("per-name path lacks a %s note: %+v", reason, wantN)
		}
	}

	for name, reason := range map[string]string{"gone": reasonWorkSetDependencyNotFound, "boom": reasonWorkSetDependencyUnreadable} {
		purl := versionlessPURL("npm", name)
		var got []string
		for _, n := range wantN {
			if n.Package == purl {
				got = append(got, n.Reason)
			}
		}
		if !reflect.DeepEqual(got, []string{reason}) {
			t.Errorf("%s notes = %v, want exactly %s", name, got, reason)
		}
	}
	for _, name := range []string{"found", "extra"} {
		if hasNoteFor(wantN, versionlessPURL("npm", name)) {
			t.Errorf("%s drew a note though it resolved", name)
		}
	}

	tests := []struct {
		name         string
		a            batchAnalyzer
		wantBatches  int
		wantPerNames int
	}{
		// The unreadable name's error is per name, so the batch wrapper cannot answer for it and
		// fails whole, which falls back to the per-name loop.
		{"batch fails on a name the reader cannot read", batchAnalyzer{inventoryAnalyzer: base}, 1, 5},
		{"batch fails whole", batchAnalyzer{inventoryAnalyzer: withoutFail(base), batchErr: errors.New("boom")}, 1, 5},
		{"older binary", batchAnalyzer{inventoryAnalyzer: withoutFail(base), batchErr: plugin.ErrBatchUnsupported}, 1, 5},
		{"batch leaves a name out", batchAnalyzer{inventoryAnalyzer: withoutFail(base), omit: map[string]bool{"gone": true}}, 1, 5},
		{"batch answers every name", batchAnalyzer{inventoryAnalyzer: withoutFail(base)}, 1, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls, perName := 0, 0
			tt.a.calls, tt.a.perName = &calls, &perName
			// The reference answer is the per-name path over the same reader.
			refR, refU, refN := run(tt.a.inventoryAnalyzer)
			gotR, gotU, gotN := run(tt.a)
			if !reflect.DeepEqual(gotR, refR) || !reflect.DeepEqual(gotU, refU) || !reflect.DeepEqual(gotN, refN) {
				t.Errorf("batch path differs from per-name path\nresolved   %+v\nvs         %+v\nunresolved %+v\nvs         %+v\nnotes      %+v\nvs         %+v", gotR, refR, gotU, refU, gotN, refN)
			}
			if calls != tt.wantBatches || perName != tt.wantPerNames {
				t.Errorf("batch calls = %d, per-name calls = %d; want %d and %d", calls, perName, tt.wantBatches, tt.wantPerNames)
			}
		})
	}
	// The unreadable-name case reproduces the full per-name output of the fixture above.
	calls, perName := 0, 0
	gotR, gotU, gotN := run(batchAnalyzer{inventoryAnalyzer: base, calls: &calls, perName: &perName})
	if !reflect.DeepEqual(gotR, wantR) || !reflect.DeepEqual(gotU, wantU) || !reflect.DeepEqual(gotN, wantN) {
		t.Errorf("fallback over the full fixture differs from the per-name path:\n%+v %+v %+v\nvs\n%+v %+v %+v", gotR, gotU, gotN, wantR, wantU, wantN)
	}
}

func withoutFail(a inventoryAnalyzer) inventoryAnalyzer {
	a.fail = nil
	return a
}

// With no batch answer, a name's version is read per name; with one, the batch's answer is used and
// the plugin is not asked again.
func TestVersionMatchPrefersBatch(t *testing.T) {
	calls, perName := 0, 0
	a := batchAnalyzer{inventoryAnalyzer: inventoryAnalyzer{unsearchingAnalyzer: unsearchingAnalyzer{language: checkout.LangJS}}, calls: &calls, perName: &perName}
	acq := &acquired{plugin: a}
	batch := map[string]plugin.DependencyVersionMatch{"x": {Found: true, Match: plugin.ResolvedDependency{Coordinate: "x", Version: "1.0.0", Resolved: true}}}
	got, err := versionMatch(context.Background(), acq, batch, "x")
	if err != nil || !got.Found || got.Match.Version != "1.0.0" || perName != 0 {
		t.Errorf("batched name: got %+v, %v, per-name calls %d", got, err, perName)
	}
	if _, err := versionMatch(context.Background(), acq, batch, "y"); err != nil || perName != 1 {
		t.Errorf("name outside the batch: err %v, per-name calls %d, want 1", err, perName)
	}
}

// The scan's work-set phase is timed into the Report's stage timings.
func TestScanWorkSetRecordsStageTiming(t *testing.T) {
	trapEgress(t)
	acq := treeFor(t, checkout.LangGo, false)
	acq.advisories = fixtureFloor(t, checkout.LangGo)
	f := runFlagsFor(t)
	f.resolvedSource = fixtureSource()
	ctx, clock := startRunClock(context.Background())
	if _, err := f.scanWorkSet(ctx, acq); err != nil {
		t.Fatal(err)
	}
	var got *report.StageTiming
	for _, st := range clock.timings().Stages {
		if st.Stage == "work_set" {
			got = &st
		}
	}
	if got == nil || got.Runs != 1 {
		t.Fatalf("provenance timings lack one work_set stage: %+v", clock.timings().Stages)
	}
}

// Timing a stage with no timer on the context is a no-op.
func TestTimeStageWithoutTimer(t *testing.T) {
	pipeline.TimeStage(context.Background(), "work_set")()
}

func hasNoteFor(notes []report.PartialityNote, purl string) bool {
	for _, n := range notes {
		if n.Package == purl {
			return true
		}
	}
	return false
}
