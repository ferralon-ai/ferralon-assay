package trigger

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ferralon-ai/ferralon-assay/artifact"
	"github.com/ferralon-ai/ferralon-assay/assessment"
	"github.com/ferralon-ai/ferralon-assay/pipeline"
	"github.com/ferralon-ai/ferralon-assay/plugin"
	"github.com/ferralon-ai/ferralon-assay/report"
)

// warmCall is one call of the scan's warm, as fakeWarm saw it.
type warmCall struct {
	id       string
	deadline bool
	scan     bool
}

// warmHarness drives a scan whose warm is fakeWarm: an analysis context carrying an advisory time
// limit, a timing hook, and a stop the warm can pull.
type warmHarness struct {
	analysis context.Context
	stop     context.CancelCauseFunc
	settled  chan struct{}
	calls    *callLog
	mu       sync.Mutex
	warms    []warmCall
	phases   []string
}

func newWarmHarness(t *testing.T) *warmHarness {
	t.Helper()
	h := &warmHarness{calls: &callLog{}, settled: make(chan struct{})}
	analysis, cancel := context.WithCancelCause(context.Background())
	t.Cleanup(func() { cancel(nil) })
	h.stop = cancel
	analysis = context.WithValue(analysis, passesDoneKey{}, sync.OnceFunc(func() { close(h.settled) }))
	// The hook is not guarded: under -race a call from a second goroutine is reported.
	analysis = WithTiming(analysis, func(phase string, _ time.Duration) {
		h.phases = append(h.phases, phase)
		if phase == "warm" {
			h.calls.add("warm-reported")
		}
	})
	h.analysis = WithAdvisoryTimeLimit(analysis, testAdvisoryLimit)
	return h
}

// fakeWarm replaces the scan's warm with one that records each call, waits in hold, and answers
// with outcome.
func (h *warmHarness) fakeWarm(t *testing.T, hold func(ctx context.Context, id string), outcome func(id string) pipeline.WarmOutcome) {
	t.Helper()
	prev := warmGoRunCache
	t.Cleanup(func() { warmGoRunCache = prev })
	warmGoRunCache = func(ctx context.Context, _ artifact.Store, _ string, req assessment.Request, _ []assessment.Request, _ ...pipeline.AssessOption) pipeline.WarmOutcome {
		_, deadline := ctx.Deadline()
		h.mu.Lock()
		h.warms = append(h.warms, warmCall{id: req.Vulnerability.ID, deadline: deadline, scan: plugin.HasScanContext(ctx)})
		h.mu.Unlock()
		h.calls.add("warm:" + req.Vulnerability.ID)
		if hold != nil {
			hold(ctx, req.Vulnerability.ID)
		}
		h.calls.add("warmed:" + req.Vulnerability.ID)
		return outcome(req.Vulnerability.ID)
	}
}

func (h *warmHarness) run(t *testing.T, order ...string) *report.Report {
	t.Helper()
	p := stoppingPlugin{
		refutingGoPlugin: refutingGoPlugin{inventory: plugin.Complete()},
		stopAt:           "never",
		calls:            h.calls,
	}
	opts := []pipeline.AssessOption{
		pipeline.WithCheckout(fixedCheckout{dir: writeGoMod(t, wiringGoMod), lang: "go"}),
		pipeline.WithPlugin(p),
		pipeline.WithAdvisorySource(disqualifiableSource{}),
	}
	return runPasses(t, passAdvisories(order...), opts, h.analysis)
}

func (h *warmHarness) warmCalls() []warmCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.warms)
}

// TestBaseline_GoRunCacheWarm pins how a scan warms the Go run cache: once, for the first advisory
// disqualification does not settle, under the scan's context and not the advisory's limit, finished
// before that advisory's analysis; a stop while it runs cuts short only the advisories waiting on
// it, and the first pass goes on settling meanwhile.
func TestBaseline_GoRunCacheWarm(t *testing.T) {
	const (
		ne  = report.VerdictNotExploitable
		dq  = report.VerdictDisqualified
		und = report.VerdictUndetermined
	)
	done := func(string) pipeline.WarmOutcome { return pipeline.WarmOutcome{Done: true, Ran: true} }

	t.Run("once before the first unsettled advisory", func(t *testing.T) {
		h := newWarmHarness(t)
		h.fakeWarm(t, func(context.Context, string) { time.Sleep(50 * time.Millisecond) }, done)
		rep := h.run(t, "GO-D-1", "GO-A-1", "GO-D-2", "GO-A-2")
		checkCutShort(t, rep, map[string]report.Verdict{"GO-D-1": dq, "GO-A-1": ne, "GO-D-2": dq, "GO-A-2": ne}, "")
		want := []warmCall{{id: "GO-A-1", deadline: false, scan: true}}
		if got := h.warmCalls(); !slices.Equal(got, want) {
			t.Errorf("warm calls = %+v, want %+v", got, want)
		}
		wantOrder := []string{"warm:GO-A-1", "warmed:GO-A-1", "warm-reported", "GO-A-1", "GO-A-2"}
		if got := h.calls.order(); !slices.Equal(got, wantOrder) {
			t.Errorf("calls = %v, want %v", got, wantOrder)
		}
		if n := countOf(h.phases, "warm"); n != 1 {
			t.Errorf("warm phase reported %d times, want 1: %v", n, h.phases)
		}
	})

	t.Run("retried on the next advisory until done", func(t *testing.T) {
		h := newWarmHarness(t)
		h.fakeWarm(t, nil, func(id string) pipeline.WarmOutcome {
			if id == "GO-A-1" {
				return pipeline.WarmOutcome{Detail: "skipped: not a Go advisory"}
			}
			return pipeline.WarmOutcome{Done: true, Ran: true}
		})
		rep := h.run(t, "GO-A-1", "GO-D-1", "GO-A-2", "GO-A-3")
		checkCutShort(t, rep, map[string]report.Verdict{"GO-A-1": ne, "GO-D-1": dq, "GO-A-2": ne, "GO-A-3": ne}, "")
		var ids []string
		for _, c := range h.warmCalls() {
			ids = append(ids, c.id)
		}
		if want := []string{"GO-A-1", "GO-A-2"}; !slices.Equal(ids, want) {
			t.Errorf("warmed for %v, want %v", ids, want)
		}
		order := h.calls.order()
		if i, j := slices.Index(order, "warmed:GO-A-2"), slices.Index(order, "GO-A-2"); i < 0 || j < i {
			t.Errorf("calls = %v, want GO-A-2's warm finished before its analysis", order)
		}
	})

	t.Run("not run when every advisory settles", func(t *testing.T) {
		h := newWarmHarness(t)
		h.fakeWarm(t, nil, done)
		rep := h.run(t, "GO-D-1", "GO-D-2")
		checkCutShort(t, rep, map[string]report.Verdict{"GO-D-1": dq, "GO-D-2": dq}, "")
		if got := h.warmCalls(); len(got) != 0 {
			t.Errorf("warm calls = %+v, want none", got)
		}
	})

	// The warm holds until the first pass has settled every advisory, or 2s, then stops the scan:
	// a first pass that waited for the warm never settles the advisories behind it.
	t.Run("a stop during the warm keeps what the first pass settled", func(t *testing.T) {
		h := newWarmHarness(t)
		h.fakeWarm(t, func(ctx context.Context, _ string) {
			select {
			case <-h.settled:
			case <-time.After(2 * time.Second):
			}
			h.stop(errTestStop)
			<-ctx.Done()
		}, done)
		rep := h.run(t, "GO-A-1", "GO-D-1", "GO-A-2", "GO-D-2")
		checkCutShort(t, rep, map[string]report.Verdict{"GO-A-1": und, "GO-D-1": dq, "GO-A-2": und, "GO-D-2": dq},
			"2 of 4 advisories were not assessed: test stop")
		if got := h.calls.order(); slices.Contains(got, "GO-A-1") || slices.Contains(got, "GO-A-2") {
			t.Errorf("calls = %v, want no analysis after the stop", got)
		}
	})
}

// TestBaseline_ScanContextEndsWithRun pins that a run ends its scan's context when it returns, so
// work scoped to the scan (plugin.ScanScoped) does not outlive the run, while the caller's own
// analysis context stays live.
func TestBaseline_ScanContextEndsWithRun(t *testing.T) {
	h := newWarmHarness(t)
	var scoped context.Context
	h.fakeWarm(t, func(ctx context.Context, _ string) {
		var cancel context.CancelFunc
		scoped, cancel = plugin.ScanScoped(ctx)
		t.Cleanup(cancel)
	}, func(string) pipeline.WarmOutcome { return pipeline.WarmOutcome{Done: true, Ran: true} })
	h.run(t, "GO-A-1")
	if scoped == nil {
		t.Fatal("the warm did not run")
	}
	// ScanScoped ends its context from an AfterFunc, so the end may land just after the return.
	select {
	case <-scoped.Done():
	case <-time.After(5 * time.Second):
		t.Error("work scoped to the scan outlived the run")
	}
	if err := h.analysis.Err(); err != nil {
		t.Errorf("the caller's analysis context ended: %v", err)
	}
}

func countOf(xs []string, x string) int {
	n := 0
	for _, v := range xs {
		if v == x {
			n++
		}
	}
	return n
}
