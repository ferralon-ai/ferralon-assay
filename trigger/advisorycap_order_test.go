package trigger

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/ferralon-ai/ferralon-assay/artifact"
	"github.com/ferralon-ai/ferralon-assay/assessment"
	"github.com/ferralon-ai/ferralon-assay/pipeline"
	"github.com/ferralon-ai/ferralon-assay/plugin"
	"github.com/ferralon-ai/ferralon-assay/report"
)

// TestNoVerdictReasons: each key maps to its no-verdict row's reason; a key holding both a cut and a
// capped row maps to scan_cut_short in either row order, and a verdict row maps to nothing.
func TestNoVerdictReasons(t *testing.T) {
	adv := cutShortCorpus[0]
	cut, capped := cutShortFinding(adv, nil), cappedFinding(adv, nil, testAdvisoryLimit)
	key := adv.ID + "\x00" + adv.Source
	for _, rows := range [][]report.AdvisoryFinding{{cut, capped}, {capped, cut}} {
		if got := noVerdictReasons(rows)[key]; got != report.ReasonScanCutShort {
			t.Errorf("rows %q, %q map to %q, want scan_cut_short", rows[0].UndeterminedReason, rows[1].UndeterminedReason, got)
		}
	}
	other := cutShortCorpus[1]
	rows := []report.AdvisoryFinding{
		cappedFinding(other, nil, testAdvisoryLimit),
		{Advisory: report.Advisory{ID: cutShortCorpus[2].ID, Source: cutShortCorpus[2].Source}, Verdict: report.VerdictUndetermined, UndeterminedReason: "reachability_undetermined"},
	}
	got := noVerdictReasons(rows)
	if len(got) != 1 || got[other.ID+"\x00"+other.Source] != report.ReasonAdvisoryTimeLimit {
		t.Errorf("reasons = %q, want only %s capped", got, other.ID)
	}
}

// TestCappedLast: advisories with a capped row move after the rest, each part in its order; one cut
// as well, or capped under another source, does not move.
func TestCappedLast(t *testing.T) {
	advs := passAdvisories("GO-T-1", "GO-T-2", "GO-T-3", "GO-T-4", "GO-T-5")
	rows := []report.AdvisoryFinding{
		cappedFinding(advs[0], nil, testAdvisoryLimit),
		cappedFinding(advs[2], nil, testAdvisoryLimit),
		cappedFinding(advs[3], nil, testAdvisoryLimit), cutShortFinding(advs[3], nil),
		cappedFinding(assessment.VulnRef{ID: "GO-T-5", Source: "other"}, nil, testAdvisoryLimit),
	}
	got := idsOf(cappedLast(advs, rows))
	if want := []string{"GO-T-2", "GO-T-4", "GO-T-5", "GO-T-1", "GO-T-3"}; !slices.Equal(got, want) {
		t.Errorf("cappedLast = %v, want %v", got, want)
	}
	if !slices.Equal(idsOf(advs), []string{"GO-T-1", "GO-T-2", "GO-T-3", "GO-T-4", "GO-T-5"}) {
		t.Errorf("cappedLast reordered its input: %v", idsOf(advs))
	}
}

// TestWithCarried_CutBeatsCapped: an advisory holding a cut and a capped row is carried, not capped,
// whichever row comes first.
func TestWithCarried_CutBeatsCapped(t *testing.T) {
	adv := cutShortCorpus[0]
	for _, rows := range [][]report.AdvisoryFinding{
		{cutShortFinding(adv, nil), cappedFinding(adv, nil, testAdvisoryLimit)},
		{cappedFinding(adv, nil, testAdvisoryLimit), cutShortFinding(adv, nil)},
	} {
		got := withCarried(scheduleFor(cutShortCorpus[:1], nil), &report.Report{Advisories: rows})
		if !got[0].carried || got[0].capped {
			t.Errorf("rows %q, %q: carried %v capped %v, want carried only", rows[0].UndeterminedReason, rows[1].UndeterminedReason, got[0].carried, got[0].capped)
		}
	}
}

// cappedNoteDetail is the capped note a run under testAdvisoryLimit states.
const cappedNoteDetail = "3s per-advisory time limit this run; each capped row names the limit it ran under. Raise advisory-timeout (" + EnvAdvisoryTimeout + ") to give each advisory more time"

// checkCappedNote fails the test unless rep holds one capped note naming testAdvisoryLimit when
// want, and none otherwise.
func checkCappedNote(t *testing.T, rep *report.Report, want bool) {
	t.Helper()
	notes := notesWithReason(rep, report.ReasonAdvisoryTimeLimit)
	switch {
	case !want && len(notes) != 0:
		t.Errorf("advisory_time_limit notes = %+v, want none", notes)
	case want && (len(notes) != 1 || notes[0].Detail != cappedNoteDetail):
		t.Errorf("advisory_time_limit notes = %+v, want one with detail %q", notes, cappedNoteDetail)
	}
}

// TestInheritFastPath_CappedLast: on an unchanged head, the fast path assesses an advisory the
// baseline capped after the new one in its work set, though it comes first. One capped again is
// named as capped, not assessed, and the note is restated naming this run's limit; one that
// finishes replaces the row and the note goes.
func TestInheritFastPath_CappedLast(t *testing.T) {
	cases := []struct {
		name     string
		holdAt   string
		assessed []string
		capped   []string
	}{
		{name: "the retry finishes", holdAt: "never", assessed: []string{"GO-T-2", "GO-T-3"}},
		{name: "the retry is capped again", holdAt: "GO-T-2", assessed: []string{"GO-T-3"}, capped: []string{"GO-T-2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := storedCapped(cutShortCorpus[:1], cutShortCorpus[1:2])
			opts, analysis, calls := cappingOptions(t, tc.holdAt, capAndFail, testAdvisoryLimit)
			res, err := RunPRInherit(context.Background(), store, PRInheritRequest{
				Subject:       Subject{Repo: "r", ResolvedCommit: "pr-sha"},
				Codebase:      assessment.CodebaseRef{Repo: "r", Revision: "main"},
				PRSBOM:        report.SBOM{Packages: slices.Clone(store.state.Report.SBOM.Packages)},
				Advisories:    cutShortCorpus,
				AssessOptions: opts,
				Analysis:      analysis,
			})
			if err != nil {
				t.Fatalf("RunPRInherit: %v", err)
			}
			if !res.Inherited {
				t.Fatalf("took the slow path (changed = %q)", res.ChangedPackages)
			}
			if err := res.Report.Validate(); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if got, want := calls.order(), []string{"GO-T-3", "GO-T-2"}; !slices.Equal(got, want) {
				t.Errorf("assessed in order %v, want %v", got, want)
			}
			if !slices.Equal(res.AssessedAdvisories, tc.assessed) || !slices.Equal(res.CappedAdvisories, tc.capped) || len(res.CutShortAdvisories) != 0 {
				t.Errorf("assessed %q, capped %q, cut short %q; want %q, %q, none",
					res.AssessedAdvisories, res.CappedAdvisories, res.CutShortAdvisories, tc.assessed, tc.capped)
			}
			checkCappedNote(t, res.Report, len(tc.capped) > 0)
			if len(tc.capped) > 0 {
				checkReasonAliases(t, res.Report, clonedSource{}, report.ReasonAdvisoryTimeLimit)
			}
		})
	}
}

// TestPRReanalysis_CappedLast: a changed head re-analyses every advisory, the baseline's capped one
// after the rest though it comes first, and restates the note naming this run's limit while a row
// it keeps is capped.
func TestPRReanalysis_CappedLast(t *testing.T) {
	cases := []struct {
		name   string
		holdAt string
		capped bool
	}{
		{name: "the retry finishes", holdAt: "never"},
		{name: "the retry is capped again", holdAt: "GO-T-1", capped: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := storedCapped(cutShortCorpus[1:], cutShortCorpus[:1])
			opts, analysis, calls := cappingOptions(t, tc.holdAt, capAndFail, testAdvisoryLimit)
			head := append(slices.Clone(store.state.Report.SBOM.Packages), report.Package{Ecosystem: "Go", Name: "example.com/other", Version: "v1.0.0"})
			res, err := RunPRInherit(context.Background(), store, PRInheritRequest{
				Subject:       Subject{Repo: "r", ResolvedCommit: "pr-sha"},
				Codebase:      assessment.CodebaseRef{Repo: "r", Revision: "main"},
				PRSBOM:        report.SBOM{Packages: head},
				Advisories:    cutShortCorpus,
				AssessOptions: opts,
				Analysis:      analysis,
			})
			if err != nil {
				t.Fatalf("RunPRInherit: %v", err)
			}
			if res.Inherited {
				t.Fatal("took the fast path; the head adds a package")
			}
			if err := res.Report.Validate(); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if got, want := calls.order(), []string{"GO-T-2", "GO-T-3", "GO-T-1"}; !slices.Equal(got, want) {
				t.Errorf("assessed in order %v, want %v", got, want)
			}
			rows := rowsByID(res.Report)["GO-T-1"]
			if len(rows) != 1 || (rows[0].UndeterminedReason == report.ReasonAdvisoryTimeLimit) != tc.capped {
				t.Errorf("GO-T-1 rows = %+v, want one, capped %v", rows, tc.capped)
			}
			checkCappedNote(t, res.Report, tc.capped)
			if tc.capped {
				checkReasonAliases(t, res.Report, clonedSource{}, report.ReasonAdvisoryTimeLimit)
			}
		})
	}
}

// TestCVEWatch_CappedRetryLast: cve-watch retries a capped row after a new advisory, though the
// signals rank the capped one first.
func TestCVEWatch_CappedRetryLast(t *testing.T) {
	store := storedCapped(nil, cutShortCorpus[1:2])
	opts, analysis, calls := cappingOptions(t, "never", capAndFail, testAdvisoryLimit)
	osv := &fakeOSV{result: OSVResult{Advisories: []OSVAdvisory{
		{ID: wiringAdvisory.ID, Package: wiringPkg},
		{ID: "GO-T-1", Package: wiringPkg},
	}}}
	res, err := RunCVEWatch(context.Background(), store, osv, CVEWatchRequest{
		Subject:       Subject{Repo: "r", ResolvedCommit: "head-sha"},
		Codebase:      assessment.CodebaseRef{Repo: "r", Revision: "main"},
		AssessOptions: opts,
		Analysis:      analysis,
		Signals:       orderSignals(t),
	})
	if err != nil {
		t.Fatalf("RunCVEWatch: %v", err)
	}
	if got, want := calls.order(), []string{"GO-T-1", "GO-T-2"}; !slices.Equal(got, want) {
		t.Errorf("assessed in order %v, want %v", got, want)
	}
	checkCappedNote(t, res.Report, false)
}

// ctxStage is an analyze stage that runs until its context ends and returns why, as a plugin-backed
// stage killed at the limit does. None of today's analyze stages does so for an advisory
// disqualification settled (they skip it), so the test adds one to reach the limit there.
type ctxStage struct{}

func (ctxStage) Name() string              { return "ctx_stage" }
func (ctxStage) Status() assessment.Status { return assessment.StatusAnalysis }
func (ctxStage) Run(ctx context.Context, _ *assessment.Assessment, _ artifact.Store) error {
	<-ctx.Done()
	return ctx.Err()
}

// TestBaseline_AdvisoryTimeLimitKeepsDisqualified: an advisory disqualification settled keeps its
// disqualified result when the limit fires in a later stage that fails on it; one it did not settle
// is capped.
func TestBaseline_AdvisoryTimeLimitKeepsDisqualified(t *testing.T) {
	analysis, cancel := context.WithCancelCause(context.Background())
	t.Cleanup(func() { cancel(nil) })
	opts := []pipeline.AssessOption{
		pipeline.WithCheckout(fixedCheckout{dir: writeGoMod(t, wiringGoMod), lang: "go"}),
		pipeline.WithPlugin(refutingGoPlugin{inventory: plugin.Complete()}),
		pipeline.WithAdvisorySource(disqualifiableSource{}),
	}
	limited := WithAdvisoryTimeLimit(analysis, time.Millisecond)
	passes := newAdvisoryPasses(limited, requestsFor(passAdvisories("GO-D-1", "GO-A-1"), assessment.CodebaseRef{Repo: "r", Revision: "main"}), opts)
	t.Cleanup(passes.close)
	passes.analyze = append(slices.Clone(passes.analyze), ctxStage{})

	store, id, stopped, err := passes.assess(0)
	if err != nil || stopped || store == nil {
		t.Fatalf("GO-D-1: store %v, stopped %v, err %v; want its settled store", store != nil, stopped, err)
	}
	if !pipeline.SettledByDisqualification(store, id) {
		t.Error("GO-D-1: the store returned is not settled by disqualification")
	}
	_, _, stopped, err = passes.assess(1)
	if limit, ok := cappedBy(err); !ok || stopped || limit != time.Millisecond {
		t.Errorf("GO-A-1: stopped %v, err %v; want capped at 1ms", stopped, err)
	}
}
