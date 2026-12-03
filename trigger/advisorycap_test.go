package trigger

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ferralon-ai/ferralon-assay/assessment"
	"github.com/ferralon-ai/ferralon-assay/pipeline"
	"github.com/ferralon-ai/ferralon-assay/plugin"
	"github.com/ferralon-ai/ferralon-assay/report"
	"github.com/ferralon-ai/ferralon-assay/statestore"
)

// testAdvisoryLimit is long enough that an advisory refutingGoPlugin answers at once never reaches
// it, so only the one a cappingPlugin holds does.
const testAdvisoryLimit = 3 * time.Second

// capMode is what cappingPlugin does once the advisory it holds reaches its time limit.
type capMode int

const (
	// capAndFail returns the cancellation, as a plugin subprocess killed mid-call does.
	capAndFail capMode = iota
	// capAndSucceed returns the refutation anyway: a stage that swallowed the cancellation.
	capAndSucceed
	// capThenStop stops the whole scan, then returns the cancellation.
	capThenStop
)

// cappingPlugin is refutingGoPlugin that holds the analysis of holdAt until its context ends.
type cappingPlugin struct {
	refutingGoPlugin
	holdAt string
	mode   capMode
	stop   context.CancelFunc
	calls  *callLog
}

func (p cappingPlugin) Reachability(ctx context.Context, req plugin.ReachabilityRequest) (plugin.ReachabilityResult, error) {
	if req.MatchOnly {
		return p.refutingGoPlugin.Reachability(ctx, req)
	}
	p.calls.add(req.VulnID)
	if req.VulnID != p.holdAt {
		return p.refutingGoPlugin.Reachability(ctx, req)
	}
	<-ctx.Done()
	switch p.mode {
	case capAndSucceed:
		return p.refutingGoPlugin.Reachability(ctx, req)
	case capThenStop:
		p.stop()
	}
	return plugin.ReachabilityResult{}, ctx.Err()
}

// cappingOptions returns assess options whose plugin holds holdAt, and an analysis context carrying
// limit that the plugin's capThenStop stops.
func cappingOptions(t *testing.T, holdAt string, mode capMode, limit time.Duration) ([]pipeline.AssessOption, context.Context, *callLog) {
	t.Helper()
	analysis, cancel := context.WithCancelCause(context.Background())
	t.Cleanup(func() { cancel(nil) })
	calls := &callLog{}
	p := cappingPlugin{
		refutingGoPlugin: refutingGoPlugin{inventory: plugin.Complete()},
		holdAt:           holdAt,
		mode:             mode,
		stop:             func() { cancel(errTestStop) },
		calls:            calls,
	}
	return []pipeline.AssessOption{
		pipeline.WithCheckout(fixedCheckout{dir: writeGoMod(t, wiringGoMod), lang: "go"}),
		pipeline.WithPlugin(p),
		pipeline.WithAdvisorySource(clonedSource{}),
	}, WithAdvisoryTimeLimit(analysis, limit), calls
}

func notesWithReason(rep *report.Report, reason string) []report.PartialityNote {
	var notes []report.PartialityNote
	for _, n := range rep.Partiality {
		if n.Reason == reason {
			notes = append(notes, n)
		}
	}
	return notes
}

// TestBaseline_AdvisoryTimeLimit: an advisory whose analysis runs past the per-advisory limit gets
// an undetermined advisory_time_limit row naming the limit, even when a stage swallows the
// cancellation and returns a refutation, and the scan goes on to assess the advisories after it.
// The report discloses it once, apart from the cut-short note. A scan stopped while the advisory is
// held is cut short instead.
func TestBaseline_AdvisoryTimeLimit(t *testing.T) {
	const ne, und = report.VerdictNotExploitable, report.VerdictUndetermined
	cases := []struct {
		name     string
		holdAt   string
		mode     capMode
		verdicts map[string]report.Verdict
		reasons  map[string]string
		capped   bool
		cut      bool
	}{
		{
			name: "control: nothing reaches the limit", holdAt: "never",
			verdicts: map[string]report.Verdict{"GO-T-1": ne, "GO-T-2": ne, "GO-T-3": ne},
		},
		{
			name: "the held advisory is capped and the scan goes on", holdAt: "GO-T-2", mode: capAndFail,
			verdicts: map[string]report.Verdict{"GO-T-1": ne, "GO-T-2": und, "GO-T-3": ne},
			reasons:  map[string]string{"GO-T-2": report.ReasonAdvisoryTimeLimit},
			capped:   true,
		},
		{
			name: "a refutation returned past the limit is discarded", holdAt: "GO-T-2", mode: capAndSucceed,
			verdicts: map[string]report.Verdict{"GO-T-1": ne, "GO-T-2": und, "GO-T-3": ne},
			reasons:  map[string]string{"GO-T-2": report.ReasonAdvisoryTimeLimit},
			capped:   true,
		},
		{
			name: "a scan stop after the limit is a cut, not a cap", holdAt: "GO-T-2", mode: capThenStop,
			verdicts: map[string]report.Verdict{"GO-T-1": ne, "GO-T-2": und, "GO-T-3": und},
			reasons:  map[string]string{"GO-T-2": report.ReasonScanCutShort, "GO-T-3": report.ReasonScanCutShort},
			cut:      true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts, analysis, calls := cappingOptions(t, tc.holdAt, tc.mode, testAdvisoryLimit)
			rep, err := buildBaselineReport(context.Background(), BaselineRequest{
				Subject:       Subject{Repo: "r", Revision: "main", ResolvedCommit: "head-sha"},
				Codebase:      assessment.CodebaseRef{Repo: "r", Revision: "main"},
				Advisories:    cutShortCorpus,
				AssessOptions: opts,
				Analysis:      analysis,
			})
			if err != nil {
				t.Fatalf("buildBaselineReport: %v", err)
			}
			if err := rep.Validate(); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			rows := rowsByID(rep)
			for _, adv := range cutShortCorpus {
				got := rows[adv.ID]
				if len(got) != 1 {
					t.Fatalf("%d rows for %s, want exactly one: %+v", len(got), adv.ID, got)
				}
				f := got[0]
				if f.Verdict != tc.verdicts[adv.ID] || f.UndeterminedReason != tc.reasons[adv.ID] {
					t.Errorf("%s = %q/%q, want %q/%q", adv.ID, f.Verdict, f.UndeterminedReason, tc.verdicts[adv.ID], tc.reasons[adv.ID])
				}
				if f.UndeterminedReason == report.ReasonAdvisoryTimeLimit {
					want := "the analysis ran past the 3s per-advisory time limit and was stopped"
					if f.Evidence.Detail != want || f.Evidence.Basis != "" || f.Package != nil {
						t.Errorf("%s = detail %q basis %q package %+v, want detail %q and no basis or package",
							adv.ID, f.Evidence.Detail, f.Evidence.Basis, f.Package, want)
					}
				}
			}
			if tc.capped {
				checkReasonAliases(t, rep, clonedSource{}, report.ReasonAdvisoryTimeLimit)
			}
			if tc.capped && !slices.Contains(calls.order(), "GO-T-3") {
				t.Errorf("assessed %v; the scan stopped at the capped advisory", calls.order())
			}
			if got := notesWithReason(rep, report.ReasonAdvisoryTimeLimit); (len(got) == 1) != tc.capped || len(got) > 1 {
				t.Errorf("advisory_time_limit notes = %+v, want one: %v", got, tc.capped)
			}
			if got := len(cutShortNotes(rep)) > 0; got != tc.cut {
				t.Errorf("scan_cut_short notes present = %v, want %v", got, tc.cut)
			}
		})
	}
}

// TestBaseline_NoAdvisoryTimeLimit: an analysis context carrying no limit, or a limit of zero,
// caps nothing.
func TestBaseline_NoAdvisoryTimeLimit(t *testing.T) {
	ctx := context.Background()
	if got := advisoryTimeLimit(WithAdvisoryTimeLimit(ctx, 0)); got != 0 {
		t.Errorf("limit of zero carries %s, want none", got)
	}
	capped, release := withAdvisoryTimeLimit(ctx)
	defer release()
	if _, ok := capped.Deadline(); ok {
		t.Error("an analysis with no limit got a deadline")
	}
}

// storedCapped is a stored baseline on wiringPkg holding a not_exploitable row for each of
// assessed and an advisory_time_limit row for each of capped, with the capped note.
func storedCapped(assessed, capped []assessment.VulnRef) *memStore {
	pkg := wiringPkg
	b := report.NewBuilder(report.Subject{Repo: "r", ResolvedCommit: "base-sha"}).AddPackage(pkg)
	for _, adv := range assessed {
		b.NotExploitable(report.Advisory{ID: adv.ID, Source: adv.Source}, &pkg, "vulnerable_symbol_absent", baselineDetail)
	}
	for _, adv := range capped {
		b.AddFinding(cappedFinding(adv, nil, testAdvisoryLimit))
	}
	b.AddPartiality(cappedNote(testAdvisoryLimit))
	baseline := b.WithProvenance(report.Provenance{CommitSHA: "base-sha", AdvisoryCursor: wiringAdvisory.ID}).Build()
	return &memStore{state: &statestore.State{Report: &baseline, SBOM: baseline.SBOM, Cursor: wiringAdvisory.ID}}
}

// TestCVEWatch_RetriesCappedRows: cve-watch assesses a stored advisory_time_limit row again. One
// that finishes this time replaces it and the capped note goes; one capped again stays capped, and
// the cursor still advances past the new advisories, since nothing about them was left unread.
func TestCVEWatch_RetriesCappedRows(t *testing.T) {
	cases := []struct {
		name    string
		holdAt  string
		verdict report.Verdict
		capped  bool
	}{
		{name: "the retry finishes", holdAt: "never", verdict: report.VerdictNotExploitable},
		{name: "the retry is capped again", holdAt: "GO-T-2", verdict: report.VerdictUndetermined, capped: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := storedCapped(cutShortCorpus[:1], cutShortCorpus[1:2])
			opts, analysis, calls := cappingOptions(t, tc.holdAt, capAndFail, testAdvisoryLimit)
			osv := &fakeOSV{result: OSVResult{Advisories: []OSVAdvisory{
				{ID: wiringAdvisory.ID, Package: wiringPkg},
				{ID: "GO-T-3", Package: wiringPkg},
			}}}
			res, err := RunCVEWatch(context.Background(), store, osv, CVEWatchRequest{
				Subject:       Subject{Repo: "r", ResolvedCommit: "head-sha"},
				Codebase:      assessment.CodebaseRef{Repo: "r", Revision: "main"},
				AssessOptions: opts,
				Analysis:      analysis,
			})
			if err != nil {
				t.Fatalf("RunCVEWatch: %v", err)
			}
			if res.Report == nil {
				t.Fatal("cve-watch ran no earnest pass")
			}
			if !slices.Contains(calls.order(), "GO-T-2") {
				t.Errorf("assessed %v, want the capped GO-T-2 retried", calls.order())
			}
			rows := rowsByID(res.Report)
			got := rows["GO-T-2"]
			if len(got) != 1 || got[0].Verdict != tc.verdict || (got[0].UndeterminedReason == report.ReasonAdvisoryTimeLimit) != tc.capped {
				t.Errorf("GO-T-2 rows = %+v, want one %q, capped %v", got, tc.verdict, tc.capped)
			}
			if n := len(notesWithReason(res.Report, report.ReasonAdvisoryTimeLimit)); (n == 1) != tc.capped || n > 1 {
				t.Errorf("%d advisory_time_limit notes, want one: %v", n, tc.capped)
			}
			if tc.capped {
				checkReasonAliases(t, res.Report, clonedSource{}, report.ReasonAdvisoryTimeLimit)
			}
			if want := "GO-2021-0113,GO-T-3"; res.Cursor != want {
				t.Errorf("cursor = %q, want %q", res.Cursor, want)
			}
		})
	}
}

// TestCutShortRetry_CappedRows: a stored advisory_time_limit row is retried as a cut row is.
func TestCutShortRetry_CappedRows(t *testing.T) {
	prior := storedCapped(cutShortCorpus[:1], cutShortCorpus[1:]).state.Report
	if got, want := retriedIDs(cutShortRetry(prior, nil, nil)), []string{"GO-T-2", "GO-T-3"}; !slices.Equal(got, want) {
		t.Errorf("retried %v, want %v", got, want)
	}
}

// holdOnNthPlugin is refutingGoPlugin whose nth analysis Reachability call is held until its
// context ends, then stops the scan when stop is set; a MatchOnly request is disqualification
// discovery's and is not counted.
type holdOnNthPlugin struct {
	refutingGoPlugin
	calls *atomic.Int32
	n     int32
	stop  context.CancelFunc
}

func (p holdOnNthPlugin) Reachability(ctx context.Context, req plugin.ReachabilityRequest) (plugin.ReachabilityResult, error) {
	if !req.MatchOnly && p.calls.Add(1) == p.n {
		<-ctx.Done()
		if p.stop != nil {
			p.stop()
		}
		return plugin.ReachabilityResult{}, ctx.Err()
	}
	return p.refutingGoPlugin.Reachability(ctx, req)
}

// TestBaseline_AdvisoryTimeLimitCapsSiblingInstance: a sibling instance whose assessment runs past
// the per-advisory limit gets its own advisory_time_limit row beside the primary's finished row,
// and the report discloses it. A scan stopped after the limit cuts the sibling short instead.
func TestBaseline_AdvisoryTimeLimitCapsSiblingInstance(t *testing.T) {
	cases := []struct {
		name   string
		stop   bool
		reason string
	}{
		{name: "capped", reason: report.ReasonAdvisoryTimeLimit},
		{name: "a scan stop after the limit is a cut", stop: true, reason: report.ReasonScanCutShort},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			analysis, cancel := context.WithCancelCause(context.Background())
			t.Cleanup(func() { cancel(nil) })
			p := holdOnNthPlugin{refutingGoPlugin: refutingGoPlugin{inventory: plugin.Complete()}, calls: &atomic.Int32{}, n: 2}
			if tc.stop {
				p.stop = func() { cancel(errTestStop) }
			}
			opts := []pipeline.AssessOption{
				pipeline.WithCheckout(fixedCheckout{dir: writeGoMod(t, siblingGoMod), lang: "go"}),
				pipeline.WithPlugin(p),
				pipeline.WithAdvisorySource(siblingSource{}),
			}
			rep := runPasses(t, passAdvisories("GO-S-1"), opts, WithAdvisoryTimeLimit(analysis, testAdvisoryLimit))
			rows := rowsByID(rep)["GO-S-1"]
			var sibling, primary int
			for _, f := range rows {
				switch {
				case f.Package == nil && f.UndeterminedReason == tc.reason:
					sibling++
				case f.Package != nil:
					primary++
				}
			}
			if len(rows) != 2 || sibling != 1 || primary != 1 {
				t.Fatalf("rows for GO-S-1 = %+v, want the primary's finished row and one %s sibling", rows, tc.reason)
			}
			capped := tc.reason == report.ReasonAdvisoryTimeLimit
			checkReasonAliases(t, rep, siblingSource{}, tc.reason)
			if n := len(notesWithReason(rep, report.ReasonAdvisoryTimeLimit)); (n == 1) != capped || n > 1 {
				t.Errorf("%d advisory_time_limit notes, want one: %v", n, capped)
			}
			if n := len(cutShortNotes(rep)); (n > 0) == capped {
				t.Errorf("%d scan_cut_short notes, want some: %v", n, !capped)
			}
		})
	}
}

// failOnNthPlugin is refutingGoPlugin whose nth analysis Reachability call fails; a MatchOnly
// request is disqualification discovery's and is not counted.
type failOnNthPlugin struct {
	refutingGoPlugin
	calls *atomic.Int32
	n     int32
}

func (p failOnNthPlugin) Reachability(ctx context.Context, req plugin.ReachabilityRequest) (plugin.ReachabilityResult, error) {
	if !req.MatchOnly && p.calls.Add(1) == p.n {
		return plugin.ReachabilityResult{}, errors.New("boom")
	}
	return p.refutingGoPlugin.Reachability(ctx, req)
}

// TestBaseline_SiblingInstanceFailureCarriesAliases: a sibling instance whose assessment fails gets
// its own analysis_did_not_run row beside the primary's finished row, carrying the advisory's aliases.
func TestBaseline_SiblingInstanceFailureCarriesAliases(t *testing.T) {
	opts := []pipeline.AssessOption{
		pipeline.WithCheckout(fixedCheckout{dir: writeGoMod(t, siblingGoMod), lang: "go"}),
		pipeline.WithPlugin(failOnNthPlugin{refutingGoPlugin: refutingGoPlugin{inventory: plugin.Complete()}, calls: &atomic.Int32{}, n: 2}),
		pipeline.WithAdvisorySource(siblingSource{}),
	}
	rep := runPasses(t, passAdvisories("GO-S-1"), opts, context.Background())
	var failed, primary int
	for _, f := range rowsByID(rep)["GO-S-1"] {
		switch {
		case f.Package == nil && f.UndeterminedReason == report.ReasonAnalysisDidNotRun:
			failed++
		case f.Package != nil:
			primary++
		}
	}
	if failed != 1 || primary != 1 {
		t.Fatalf("rows for GO-S-1 = %+v, want the primary's finished row and one analysis_did_not_run sibling", rowsByID(rep)["GO-S-1"])
	}
	checkReasonAliases(t, rep, siblingSource{}, report.ReasonAnalysisDidNotRun)
}

// TestWithAdvisoryTimeLimitDuringWarm pins how an advisory's limit counts while the scan's warm
// runs: from the advisory's start, so one that never waits on the warm is stopped at the limit with
// the warm still going; less the time it waits on the warm; and with every moment counted once the
// warm ends, so a marker a killed plugin process left behind exempts nothing past it.
func TestWithAdvisoryTimeLimitDuringWarm(t *testing.T) {
	const limit = 200 * time.Millisecond
	prev := advisoryCapPoll
	advisoryCapPoll = 10 * time.Millisecond
	t.Cleanup(func() { advisoryCapPoll = prev })
	analysis := WithAdvisoryTimeLimit(context.Background(), limit)

	// stoppedWithin waits up to d for capped to stop, and reports when it did.
	stoppedWithin := func(capped context.Context, d time.Duration) (time.Time, bool) {
		select {
		case <-capped.Done():
			return time.Now(), true
		case <-time.After(d):
			return time.Time{}, false
		}
	}
	checkCapped := func(t *testing.T, capped context.Context) {
		t.Helper()
		if !hitLimit(capped) {
			t.Errorf("cause = %v, want the advisory time limit", context.Cause(capped))
		}
	}

	t.Run("warm already finished", func(t *testing.T) {
		warm := make(chan struct{})
		close(warm)
		began := time.Now()
		capped, release := withAdvisoryTimeLimitDuringWarm(analysis, warm, func() bool { return true })
		defer release()
		at, ok := stoppedWithin(capped, 10*limit)
		if !ok {
			t.Fatal("not stopped at the limit")
		}
		checkCapped(t, capped)
		if d := at.Sub(began); d < limit {
			t.Errorf("stopped after %s, want at least %s", d, limit)
		}
	})

	// The #891 hazard: an advisory that touches none of the warm's entries is held to the limit
	// from its own start, not from the warm's end.
	t.Run("never waiting, stopped at the limit while the warm runs", func(t *testing.T) {
		warm := make(chan struct{})
		defer close(warm)
		began := time.Now()
		capped, release := withAdvisoryTimeLimitDuringWarm(analysis, warm, func() bool { return false })
		defer release()
		at, ok := stoppedWithin(capped, 10*limit)
		if !ok {
			t.Fatalf("not stopped %s after its start with the warm still running", 10*limit)
		}
		checkCapped(t, capped)
		if d := at.Sub(began); d < limit {
			t.Errorf("stopped after %s, want at least %s", d, limit)
		}
	})

	t.Run("time waiting on the warm is exempt", func(t *testing.T) {
		warm := make(chan struct{})
		defer close(warm)
		var waiting atomic.Bool
		waiting.Store(true)
		capped, release := withAdvisoryTimeLimitDuringWarm(analysis, warm, waiting.Load)
		defer release()
		if _, ok := stoppedWithin(capped, 3*limit); ok {
			t.Fatalf("stopped while waiting on the warm: %v", context.Cause(capped))
		}
		waiting.Store(false)
		resumed := time.Now()
		at, ok := stoppedWithin(capped, 10*limit)
		if !ok {
			t.Fatal("not stopped at the limit once it stopped waiting")
		}
		checkCapped(t, capped)
		// The wait's last poll may count, up to one advisoryCapPoll.
		if d := at.Sub(resumed); d < limit-advisoryCapPoll {
			t.Errorf("stopped %s after it stopped waiting, want at least %s", d, limit-advisoryCapPoll)
		}
	})

	// A plugin process killed while it waited leaves its marker behind: the warm's end ends the
	// exemption.
	t.Run("a marker left behind exempts nothing past the warm", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "marker")
		if err := os.WriteFile(marker, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		warm := make(chan struct{})
		capped, release := withAdvisoryTimeLimitDuringWarm(analysis, warm, lockWaitMarkerPresent(marker))
		defer release()
		if _, ok := stoppedWithin(capped, 3*limit); ok {
			t.Fatalf("stopped while the marker stood and the warm ran: %v", context.Cause(capped))
		}
		close(warm)
		closed := time.Now()
		at, ok := stoppedWithin(capped, 10*limit)
		if !ok {
			t.Fatal("not stopped at the limit after the warm finished, with the marker still there")
		}
		checkCapped(t, capped)
		if d := at.Sub(closed); d < limit-advisoryCapPoll {
			t.Errorf("stopped %s after the warm finished, want at least %s", d, limit-advisoryCapPoll)
		}
	})

	t.Run("no marker exempts nothing", func(t *testing.T) {
		warm := make(chan struct{})
		defer close(warm)
		capped, release := withAdvisoryTimeLimitDuringWarm(analysis, warm, lockWaitMarkerPresent(""))
		defer release()
		if _, ok := stoppedWithin(capped, 10*limit); !ok {
			t.Fatal("not stopped at the limit while the warm runs")
		}
		checkCapped(t, capped)
	})

	t.Run("released while the warm runs", func(t *testing.T) {
		warm := make(chan struct{})
		defer close(warm)
		capped, release := withAdvisoryTimeLimitDuringWarm(analysis, warm, func() bool { return true })
		release()
		<-capped.Done()
		if hitLimit(capped) {
			t.Error("a released analysis reads as capped")
		}
	})

	t.Run("no limit", func(t *testing.T) {
		warm := make(chan struct{})
		defer close(warm)
		capped, release := withAdvisoryTimeLimitDuringWarm(context.Background(), warm, func() bool { return true })
		defer release()
		if capped != context.Background() {
			t.Error("an analysis with no limit got a derived context")
		}
	})
}
