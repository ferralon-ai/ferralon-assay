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
	// lang is the build's language as the checkout reports it; "go" when empty.
	lang string
	// after holds an advisory's analysis until the warm is called for another: a Go build's
	// analysis overlaps the warm, so without it the run may return, and cancel the warm, before
	// the warm starts.
	after   map[string]string
	started map[string]chan struct{}
}

// warmStarted is closed once the warm is called for id.
func (h *warmHarness) warmStarted(id string) chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.started == nil {
		h.started = map[string]chan struct{}{}
	}
	ch, ok := h.started[id]
	if !ok {
		ch = make(chan struct{})
		h.started[id] = ch
	}
	return ch
}

// warmGatedPlugin is stoppingPlugin with the analysis of each advisory in h.after held until the
// warm is called for the advisory it names.
type warmGatedPlugin struct {
	stoppingPlugin
	h *warmHarness
}

func (p warmGatedPlugin) Reachability(ctx context.Context, req plugin.ReachabilityRequest) (plugin.ReachabilityResult, error) {
	if w, ok := p.h.after[req.VulnID]; ok && !req.MatchOnly {
		select {
		case <-p.h.warmStarted(w):
		case <-ctx.Done():
		}
	}
	return p.stoppingPlugin.Reachability(ctx, req)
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
	prev := warmRunCache
	t.Cleanup(func() { warmRunCache = prev })
	warmRunCache = func(ctx context.Context, _ artifact.Store, _ string, req assessment.Request, _ ...pipeline.AssessOption) pipeline.WarmOutcome {
		_, deadline := ctx.Deadline()
		h.mu.Lock()
		h.warms = append(h.warms, warmCall{id: req.Vulnerability.ID, deadline: deadline, scan: plugin.HasScanContext(ctx)})
		h.mu.Unlock()
		h.calls.add("warm:" + req.Vulnerability.ID)
		if ch := h.warmStarted(req.Vulnerability.ID); !isClosed(ch) {
			close(ch)
		}
		if hold != nil {
			hold(ctx, req.Vulnerability.ID)
		}
		h.calls.add("warmed:" + req.Vulnerability.ID)
		return outcome(req.Vulnerability.ID)
	}
}

func (h *warmHarness) run(t *testing.T, order ...string) *report.Report {
	t.Helper()
	p := warmGatedPlugin{stoppingPlugin: stoppingPlugin{
		refutingGoPlugin: refutingGoPlugin{inventory: plugin.Complete()},
		stopAt:           "never",
		calls:            h.calls,
	}, h: h}
	lang := h.lang
	if lang == "" {
		lang = "go"
	}
	opts := []pipeline.AssessOption{
		pipeline.WithCheckout(fixedCheckout{dir: writeGoMod(t, wiringGoMod), lang: lang}),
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
// disqualification does not settle, under the scan's context and not the advisory's limit, while the
// advisories' analysis goes on; a stop while it runs ends it with the scan.
func TestBaseline_GoRunCacheWarm(t *testing.T) {
	const (
		ne  = report.VerdictNotExploitable
		dq  = report.VerdictDisqualified
		und = report.VerdictUndetermined
	)
	done := func(string) pipeline.WarmOutcome { return pipeline.WarmOutcome{Done: true, Ran: true} }

	// The warm holds until both unsettled advisories are analysed, or 2s: analysis that waited for
	// the warm would never reach them.
	t.Run("once, alongside the analysis", func(t *testing.T) {
		h := newWarmHarness(t)
		h.after = map[string]string{"GO-A-2": "GO-A-1"}
		h.fakeWarm(t, func(ctx context.Context, _ string) {
			deadline := time.After(2 * time.Second)
			for !slices.Contains(h.calls.order(), "GO-A-2") {
				select {
				case <-deadline:
					return
				case <-time.After(5 * time.Millisecond):
				}
			}
		}, done)
		rep := h.run(t, "GO-D-1", "GO-A-1", "GO-D-2", "GO-A-2")
		checkCutShort(t, rep, map[string]report.Verdict{"GO-D-1": dq, "GO-A-1": ne, "GO-D-2": dq, "GO-A-2": ne}, "")
		want := []warmCall{{id: "GO-A-1", deadline: false, scan: true}}
		if got := h.warmCalls(); !slices.Equal(got, want) {
			t.Errorf("warm calls = %+v, want %+v", got, want)
		}
		// The warm and GO-A-1's analysis start together, so either may record first.
		order := h.calls.order()
		if n := countOf(order, "warm:GO-A-1"); n != 1 {
			t.Errorf("calls = %v, want warm:GO-A-1 once", order)
		}
		warmed, reported := slices.Index(order, "warmed:GO-A-1"), slices.Index(order, "warm-reported")
		if warmed < 0 || reported < warmed {
			t.Errorf("calls = %v, want warmed:GO-A-1 then warm-reported", order)
		}
		for _, id := range []string{"GO-A-1", "GO-A-2"} {
			if i := slices.Index(order, id); i < 0 || i > warmed {
				t.Errorf("calls = %v, want %s analysed before the warm is done", order, id)
			}
		}
		if n := countOf(h.phases, "warm"); n != 1 {
			t.Errorf("warm phase reported %d times, want 1: %v", n, h.phases)
		}
	})

	// A Python build's lane does not declare overlap (pipeline.WarmOverlaps), so its advisories are
	// held until the warm is done. The warm holds until an advisory is analysed, or 2s: a held
	// advisory is never analysed during it, so the warm reaches its 2s.
	t.Run("held until done for a Python build", func(t *testing.T) {
		h := newWarmHarness(t)
		h.lang = "python"
		var analysedDuringWarm bool
		h.fakeWarm(t, func(ctx context.Context, _ string) {
			deadline := time.After(2 * time.Second)
			for {
				if slices.Contains(h.calls.order(), "GO-A-1") {
					analysedDuringWarm = true
					return
				}
				select {
				case <-deadline:
					return
				case <-time.After(5 * time.Millisecond):
				}
			}
		}, done)
		h.run(t, "GO-D-1", "GO-A-1", "GO-A-2")
		order := h.calls.order()
		if analysedDuringWarm {
			t.Fatalf("calls = %v, want no advisory analysed during the warm", order)
		}
		warmed := slices.Index(order, "warmed:GO-A-1")
		if warmed < 0 {
			t.Fatalf("calls = %v, want the warm to run for GO-A-1", order)
		}
		for _, id := range []string{"GO-A-1", "GO-A-2"} {
			if i := slices.Index(order, id); i < warmed {
				t.Errorf("calls = %v, want %s analysed after the warm", order, id)
			}
		}
	})

	t.Run("retried on the next advisory until done", func(t *testing.T) {
		h := newWarmHarness(t)
		h.after = map[string]string{"GO-A-3": "GO-A-2"}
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

	// The warm stops the scan once GO-A-1 is analysed, or after 2s, and holds until the stop reaches
	// it: the warm ends with the scan, and an advisory not analysed by then is cut short.
	t.Run("a stop during the warm ends it with the scan", func(t *testing.T) {
		h := newWarmHarness(t)
		h.after = map[string]string{"GO-A-2": "GO-A-1"}
		var stopped bool
		h.fakeWarm(t, func(ctx context.Context, _ string) {
			deadline := time.After(2 * time.Second)
			for !slices.Contains(h.calls.order(), "GO-A-1") {
				select {
				case <-deadline:
					return
				case <-time.After(5 * time.Millisecond):
				}
			}
			h.stop(errTestStop)
			<-ctx.Done()
			stopped = true
		}, done)
		h.run(t, "GO-A-1", "GO-D-1", "GO-A-2")
		if !stopped {
			t.Errorf("calls = %v, want the warm to end with the scan's stop", h.calls.order())
		}
	})
}

// TestBaseline_ScanContextEndsWithRun pins that a run ends its scan's context when it returns, so
// work scoped to the scan (plugin.ScanScoped) does not outlive the run, while the caller's own
// analysis context stays live.
func TestBaseline_ScanContextEndsWithRun(t *testing.T) {
	h := newWarmHarness(t)
	h.after = map[string]string{"GO-A-1": "GO-A-1"}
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

func isClosed(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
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
