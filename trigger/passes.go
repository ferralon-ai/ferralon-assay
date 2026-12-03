package trigger

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ferralon-ai/ferralon-assay/artifact"
	"github.com/ferralon-ai/ferralon-assay/assessment"
	"github.com/ferralon-ai/ferralon-assay/pipeline"
	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// advisoryPasses assesses a scan's advisories in two passes that overlap. The first takes every
// advisory, in the scan's order, through intake, inventory, malicious-presence and disqualification
// discovery and notes which settle there. It runs on one goroutine ahead of the second, which runs
// the stages after them, the plugin analysis, one advisory at a time in the scan's order as assess(i)
// is called for each, and waits only for the first pass to reach advisory i.
//
// A scan that stops during the second pass has still decided every advisory the first pass had
// disqualified, where one serial pass would have lost every advisory behind the one it stopped in.
// The first pass never delays the second: advisory i's analysis starts no later than a serial pass
// would start it, because the first pass has done only the settle stages of advisories 0..i by then
// and they are all that precede it serially. A scan that stops at any time T has therefore settled
// every advisory the first pass reached by T, and analysed every advisory a serial pass had finished
// by T, up to the contention the goroutines, the warm's among them, put on the machine. Each
// stage still runs once per advisory, in the order assess runs them, so a scan that never stops
// builds the Report assess builds.
//
// Alongside both runs the scan's warm of the run cache (pipeline.WarmRunCache). The first pass
// hands it each advisory it does not settle, and the warm runs on a goroutine of its own, under the
// scan's context, from the first of them until one is an advisory it warms for. The second pass holds
// each advisory's analysis until the warm is done, unless the advisory's build is of a lane whose run
// cache declares it safe to overlap (pipeline.WarmOverlaps). For such a build an advisory whose
// analysis reads an entry the warm is computing waits for that entry alone, through the run cache's
// lock, and one that reads none goes on. An advisory's time
// limit counts from when its analysis starts, less the time it spends, while the warm runs, waiting
// on a run cache entry's lock (withAdvisoryTimeLimitDuringWarm): no advisory is stopped for the
// warm's entries, which no single advisory pays for, and one that waits on none is held to the limit
// as it would be with no warm.
//
// The goroutines share the checkout's reads and the plugin: plugin.Memoize, InventoryMemo and the
// nested-module memo are guarded by mutexes, and every other input is read-only. Neither the first
// pass nor the warm reports to a timing hook; assess and close do, so the hooks stay
// single-goroutine.
type advisoryPasses struct {
	analysis context.Context
	analyze  []pipeline.Stage
	staged   []*stagedAssessment
	cancel   context.CancelFunc
	done     chan struct{}
	warm     *scanWarm
	// lockWaits is the directory holding each advisory's lock-wait marker (lockWaitMarker), "" for
	// none.
	lockWaits string
}

// scanWarm is the warm of the scan's run cache. ran and elapsed are written before done is
// closed; reported is read and written only on the goroutine that calls assess and close.
type scanWarm struct {
	// candidates are the advisories the first pass did not settle, in order.
	candidates chan int
	done       chan struct{}
	// ran is whether the plugin was asked to warm, and elapsed how long that took.
	ran      bool
	elapsed  time.Duration
	reported bool
}

// warmRunCache is pipeline.WarmRunCache, replaced in tests.
var warmRunCache = pipeline.WarmRunCache

// stagedAssessment is one advisory between the passes. Its fields are written by the first pass
// before ready is closed and read by assess after.
type stagedAssessment struct {
	ready chan struct{}
	// warmed is closed once the scan's warm no longer holds back this advisory's analysis.
	warmed      chan struct{}
	vuln        assessment.VulnRef
	assessments assessment.Store
	store       artifact.Store
	id          string
	// elapsed is the time the first pass took.
	elapsed time.Duration
	// settled is whether disqualification discovery disqualified the advisory, which is all its row reads.
	settled bool
	// stopped is whether the scan stopped before or during the first pass.
	stopped bool
	err     error
}

// passesDoneKey carries a function the first pass calls when it has finished with every advisory.
type passesDoneKey struct{}

// requestsFor is the assessment request for each of advisories against codebase.
func requestsFor(advisories []assessment.VulnRef, codebase assessment.CodebaseRef) []assessment.Request {
	reqs := make([]assessment.Request, len(advisories))
	for i, adv := range advisories {
		reqs[i] = assessment.Request{Vulnerability: adv, Codebase: codebase}
	}
	return reqs
}

// newAdvisoryPasses starts the first pass over reqs under analysis. The caller must close the
// result.
func newAdvisoryPasses(analysis context.Context, reqs []assessment.Request, opts []pipeline.AssessOption) *advisoryPasses {
	// As in assess: a disqualified advisory's row reads the discovery artifact alone.
	opts = append(opts[:len(opts):len(opts)], pipeline.WithSkipDisqualifiedAnalysis(true))
	settle, analyze := pipeline.SplitAssessStages(opts...)
	first, cancel := context.WithCancel(analysis)
	p := &advisoryPasses{
		analysis: analysis, analyze: analyze, staged: make([]*stagedAssessment, len(reqs)),
		cancel: cancel, done: make(chan struct{}),
		warm: &scanWarm{candidates: make(chan int, len(reqs)), done: make(chan struct{})},
	}
	if advisoryTimeLimit(analysis) > 0 {
		// Without the directory no wait is exempted, and every advisory is held to its whole limit.
		p.lockWaits, _ = os.MkdirTemp("", "assay-lock-wait-")
	}
	items := make([]*stagedAssessment, len(reqs))
	for i, req := range reqs {
		items[i] = &stagedAssessment{ready: make(chan struct{}), warmed: make(chan struct{}), vuln: req.Vulnerability}
		p.staged[i] = items[i]
	}
	go p.runWarm(first, items, reqs, opts)
	go func() {
		defer close(p.done)
		defer close(p.warm.candidates)
		for i, req := range reqs {
			settleWithin(first, req, settle, items[i])
			if s := items[i]; !s.stopped && s.err == nil && !s.settled {
				p.warm.candidates <- i
			}
			close(items[i].ready)
		}
		if f, ok := analysis.Value(passesDoneKey{}).(func()); ok {
			f()
		}
	}()
	return p
}

// runWarm warms the run cache the scan's advisories share, once, under the scan's context so no
// advisory's time limit cuts it short. Each candidate is tried in turn until the warm is done with
// one (pipeline.WarmOutcome.Done); it reads that advisory's settled build. A candidate the warm is
// not done with releases the advisories up to it from the hold, and the end of the warm releases
// the rest.
func (p *advisoryPasses) runWarm(ctx context.Context, items []*stagedAssessment, reqs []assessment.Request, opts []pipeline.AssessOption) {
	w := p.warm
	next := 0
	release := func(upTo int) {
		for ; next < upTo; next++ {
			close(items[next].warmed)
		}
	}
	// Done before release, so an advisory the end of the warm lets through sees it finished.
	defer func() {
		close(w.done)
		release(len(items))
	}()
	for i := range w.candidates {
		if ctx.Err() != nil {
			return
		}
		start := time.Now()
		out := warmRunCache(ctx, items[i].store, items[i].id, reqs[i], opts...)
		if out.Ran {
			w.ran, w.elapsed = true, time.Since(start)
		}
		if out.Done {
			log.Printf("trigger: warm_run_cache: %s (%s)", out.Detail, time.Since(start).Round(time.Millisecond))
			return
		}
		release(i + 1)
	}
}

// reportWarm reports the warm's duration to the timing hook once, after it finished.
func (p *advisoryPasses) reportWarm() {
	select {
	case <-p.warm.done:
	default:
		return
	}
	if p.warm.ran && !p.warm.reported {
		p.warm.reported = true
		observeDuration(p.analysis, "warm", p.warm.elapsed)
	}
}

// close stops the first pass and the warm and waits for them.
func (p *advisoryPasses) close() {
	p.cancel()
	<-p.done
	<-p.warm.done
	p.reportWarm()
	if p.lockWaits != "" {
		_ = os.RemoveAll(p.lockWaits)
	}
}

// lockWaitMarker is the file advisory i's plugin calls mark their waits on run cache locks with
// (plugin.WithLockWaitMarker), "" for none.
func (p *advisoryPasses) lockWaitMarker(i int) string {
	if p.lockWaits == "" {
		return ""
	}
	return filepath.Join(p.lockWaits, strconv.Itoa(i))
}

// settleWithin runs the first pass for one advisory into s. A stopped scan discards the result as
// assessWithin does: a stage may swallow the cancellation, and what it returns then rests on work
// it never finished.
func settleWithin(ctx context.Context, req assessment.Request, settle []pipeline.Stage, s *stagedAssessment) {
	if ctx.Err() != nil {
		s.stopped = true
		return
	}
	start := time.Now()
	assessments, store := assessment.NewMemStore(), artifact.NewMemStore()
	a, err := assessments.Create(req)
	if err != nil {
		s.err = fmt.Errorf("trigger: create assessment: %w", err)
		return
	}
	err = pipeline.NewOrchestrator(assessments, store, settle).Run(ctx, a.ID)
	if ctx.Err() != nil {
		s.stopped = true
		return
	}
	s.assessments, s.store, s.id = assessments, store, a.ID
	s.elapsed = time.Since(start)
	if err != nil {
		s.err = fmt.Errorf("trigger: assess %s: %w", req.Vulnerability.ID, err)
		return
	}
	s.settled = pipeline.SettledByDisqualification(store, a.ID)
}

// settledStore is advisory i's store and assessment id once the first pass has settled it, nil when
// the scan stopped before the first pass finished with it or the first pass failed. Analysis adds to
// the same store, so call it before assess(i).
func (p *advisoryPasses) settledStore(i int) (artifact.Store, string) {
	s := p.staged[i]
	<-s.ready
	if s.stopped || s.err != nil {
		return nil, ""
	}
	return s.store, s.id
}

// assess finishes the assessment of advisory i, in place of assessWithin(analysis, reqs[i], opts...):
// the same store, assessment id, stopped and error. Call it once per advisory.
//
// An advisory the first pass disqualified keeps its result when the scan has since stopped: nothing
// the later stages would add is read, and the stop cannot have touched work that finished before it.
// Every other advisory the scan stopped before finishing is stopped.
//
// The analysis runs under the per-advisory time limit analysis carries (WithAdvisoryTimeLimit),
// less the time it spends, while the scan's warm runs, waiting on another process's compute of a
// shared run-cache entry (withAdvisoryTimeLimitDuringWarm). An
// advisory not disqualified whose analysis runs past it returns a cappedError, its result discarded
// as a stopped one is, and the scan goes on to the next. A disqualified advisory keeps its result
// when the limit fires, as it does when the scan stops.
func (p *advisoryPasses) assess(i int) (artifact.Store, string, bool, error) {
	s := p.staged[i]
	p.staged[i] = nil
	<-s.ready
	if s.stopped {
		return nil, "", true, nil
	}
	if s.err != nil {
		if s.assessments != nil {
			observeAssessed(p.analysis, s.vuln, time.Now().Add(-s.elapsed))
		}
		return nil, "", false, s.err
	}
	if !s.settled && !pipeline.WarmOverlaps(s.store, s.id) {
		select {
		case <-s.warmed:
		case <-p.analysis.Done():
		}
	}
	p.reportWarm()
	if p.analysis.Err() != nil {
		if !s.settled {
			return nil, "", true, nil
		}
		observeAssessed(p.analysis, s.vuln, time.Now().Add(-s.elapsed))
		return s.store, s.id, false, nil
	}
	start := time.Now()
	marker := p.lockWaitMarker(i)
	capped, release := withAdvisoryTimeLimitDuringWarm(p.analysis, p.warm.done, lockWaitMarkerPresent(marker))
	err := pipeline.NewOrchestrator(s.assessments, s.store, p.analyze, pipeline.ResumingRun()).Run(plugin.WithLockWaitMarker(capped, marker), s.id)
	hit := hitLimit(capped)
	release()
	if marker != "" {
		// A plugin process killed while it waited leaves its marker behind.
		_ = os.Remove(marker)
	}
	if p.analysis.Err() != nil && !s.settled {
		return nil, "", true, nil
	}
	observeAssessed(p.analysis, s.vuln, start.Add(-s.elapsed))
	if hit {
		if !s.settled {
			return nil, "", false, &cappedError{limit: advisoryTimeLimit(p.analysis)}
		}
		return s.store, s.id, false, nil
	}
	if err != nil && p.analysis.Err() == nil {
		return nil, "", false, fmt.Errorf("trigger: assess %s: %w", s.vuln.ID, err)
	}
	return s.store, s.id, false, nil
}
