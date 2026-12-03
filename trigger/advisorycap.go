package trigger

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/ferralon-ai/ferralon-assay/assessment"
	"github.com/ferralon-ai/ferralon-assay/internal/brand"
	"github.com/ferralon-ai/ferralon-assay/pipeline"
	"github.com/ferralon-ai/ferralon-assay/report"
)

// advisoryTimeLimitKey carries the per-advisory time limit on a run's analysis context.
type advisoryTimeLimitKey struct{}

// WithAdvisoryTimeLimit returns analysis carrying limit as the longest any one advisory's analysis
// may run. An advisory that runs past it is stopped, gets an undetermined advisory_time_limit row
// naming the limit, and the scan goes on to the next advisory. A limit of zero or less sets none.
// Pass the result as a request's Analysis context.
func WithAdvisoryTimeLimit(analysis context.Context, limit time.Duration) context.Context {
	if limit <= 0 {
		return analysis
	}
	return context.WithValue(analysis, advisoryTimeLimitKey{}, limit)
}

// advisoryTimeLimit is the per-advisory time limit analysis carries, zero for none or a nil analysis.
func advisoryTimeLimit(analysis context.Context) time.Duration {
	if analysis == nil {
		return 0
	}
	limit, _ := analysis.Value(advisoryTimeLimitKey{}).(time.Duration)
	return limit
}

// errAdvisoryTimeLimit is the cause an advisory's capped context is cancelled with.
var errAdvisoryTimeLimit = errors.New("the advisory reached its time limit")

// withAdvisoryTimeLimit bounds one advisory's analysis by the limit analysis carries. The release
// must be called once the analysis returns.
func withAdvisoryTimeLimit(analysis context.Context) (context.Context, context.CancelFunc) {
	limit := advisoryTimeLimit(analysis)
	if limit <= 0 {
		return analysis, func() {}
	}
	return context.WithTimeoutCause(analysis, limit, errAdvisoryTimeLimit)
}

// advisoryCapPoll is how often, while the scan's warm runs, an advisory's time limit asks whether
// the advisory is waiting on another process's compute.
var advisoryCapPoll = 100 * time.Millisecond

// withAdvisoryTimeLimitDuringWarm is withAdvisoryTimeLimit counted from now, less the time the
// advisory spends waiting on another process's compute of a shared run-cache entry while the scan's
// warm runs: while warm is open, each advisoryCapPoll for which
// waiting reported true at its start does not count. Once warm is closed every moment counts, so a
// waiting that stays true, as a marker a killed process left behind does, exempts nothing past the
// warm. A nil waiting exempts nothing. The limit is checked once per advisoryCapPoll while warm is
// open, so an analysis may run up to that much past it.
func withAdvisoryTimeLimitDuringWarm(analysis context.Context, warm <-chan struct{}, waiting func() bool) (context.Context, context.CancelFunc) {
	select {
	case <-warm:
		return withAdvisoryTimeLimit(analysis)
	default:
	}
	limit := advisoryTimeLimit(analysis)
	if limit <= 0 || waiting == nil {
		return withAdvisoryTimeLimit(analysis)
	}
	capped, cancel := context.WithCancelCause(analysis)
	poll := advisoryCapPoll
	go func() {
		left, last, paused := limit, time.Now(), waiting()
		tick := time.NewTicker(poll)
		defer tick.Stop()
		// spend charges the time since last unless it was spent waiting.
		spend := func() {
			now := time.Now()
			if !paused {
				left -= now.Sub(last)
			}
			last = now
		}
		for {
			select {
			case <-capped.Done():
				return
			case <-warm:
				spend()
				t := time.NewTimer(max(left, 0))
				defer t.Stop()
				select {
				case <-t.C:
					cancel(errAdvisoryTimeLimit)
				case <-capped.Done():
				}
				return
			case <-tick.C:
				spend()
				if left <= 0 {
					cancel(errAdvisoryTimeLimit)
					return
				}
				paused = waiting()
			}
		}
	}()
	return capped, func() { cancel(context.Canceled) }
}

// lockWaitMarkerPresent is the waiting withAdvisoryTimeLimitDuringWarm reads for an advisory whose
// plugin calls carry marker (plugin.WithLockWaitMarker): whether one of them is waiting on another
// process's compute of a run cache entry. An empty marker is nil, which exempts nothing.
func lockWaitMarkerPresent(marker string) func() bool {
	if marker == "" {
		return nil
	}
	return func() bool {
		_, err := os.Stat(marker)
		return err == nil
	}
}

// cappedError reports an advisory whose analysis ran past the per-advisory time limit. Its
// analysis is discarded, as a stopped scan's is.
type cappedError struct {
	limit time.Duration
}

func (e *cappedError) Error() string {
	return fmt.Sprintf("the analysis ran past the %s per-advisory time limit", e.limit)
}

// cappedBy reports the per-advisory time limit err says an advisory's analysis ran past.
func cappedBy(err error) (time.Duration, bool) {
	var c *cappedError
	if errors.As(err, &c) {
		return c.limit, true
	}
	return 0, false
}

// hitLimit reports whether capped, the context withAdvisoryTimeLimit derived from an analysis
// context, ended at the per-advisory limit. A caller checks the scan's own stop first: a scan that
// stopped is cut short, whatever the advisory's limit did.
func hitLimit(capped context.Context) bool {
	return errors.Is(context.Cause(capped), errAdvisoryTimeLimit)
}

// cappedFinding is the row for an advisory whose analysis ran past the per-advisory time limit.
// Like cutShortFinding it carries no Package and no Basis: nothing it resolved is kept, but it does
// carry the advisory's aliases from src.
func cappedFinding(adv assessment.VulnRef, src pipeline.AdvisorySource, limit time.Duration) report.AdvisoryFinding {
	return report.AdvisoryFinding{
		Advisory:           unassessedAdvisory(adv, src),
		Verdict:            report.VerdictUndetermined,
		UndeterminedReason: report.ReasonAdvisoryTimeLimit,
		Evidence:           report.EvidenceSummary{Detail: fmt.Sprintf("the analysis ran past the %s per-advisory time limit and was stopped", limit)},
	}
}

// cappedNote is the one scan-level disclosure for a Report holding advisory_time_limit rows. It
// names limit, the per-advisory time limit of the run stating it (zero for none). A row carried from
// an earlier run names the limit it ran under, which may differ, so the note counts nothing: a pass
// that carries rows forward drops the carried note and states its own when a row it keeps is capped
// (recountCapped).
func cappedNote(limit time.Duration) report.PartialityNote {
	detail := "no per-advisory time limit this run; each capped row names the limit it ran under"
	if limit > 0 {
		detail = fmt.Sprintf("%s per-advisory time limit this run; each capped row names the limit it ran under. Raise advisory-timeout (%s) to give each advisory more time", limit, EnvAdvisoryTimeout)
	}
	return report.PartialityNote{Reason: report.ReasonAdvisoryTimeLimit, Detail: detail}
}

// recountCapped is cappedNote(limit) when rows hold an advisory_time_limit row, or false.
func recountCapped(rows []report.AdvisoryFinding, limit time.Duration) (report.PartialityNote, bool) {
	for _, f := range rows {
		if f.UndeterminedReason == report.ReasonAdvisoryTimeLimit {
			return cappedNote(limit), true
		}
	}
	return report.PartialityNote{}, false
}

// withoutRecounted is notes less the notes a pass that carries rows forward states afresh: the
// cut-short count (recountCutShort) and the capped note (recountCapped).
func withoutRecounted(notes []report.PartialityNote) []report.PartialityNote {
	var out []report.PartialityNote
	for _, n := range withoutCutShortCount(notes) {
		if n.Reason != report.ReasonAdvisoryTimeLimit {
			out = append(out, n)
		}
	}
	return out
}

// EnvAdvisoryTimeout is the environment variable that sets the per-advisory time limit.
const EnvAdvisoryTimeout = brand.EnvPrefix + "_ADVISORY_TIMEOUT"

// noVerdictReasons maps the (id, source) key of each advisory rows hold a noVerdictRow for to that
// row's reason. A key holding both a scan_cut_short and an advisory_time_limit row, as one with a
// capped sibling instance and a cut one does, maps to scan_cut_short: some of the advisory was never
// assessed at all, so it is not treated as one that ran out its time.
func noVerdictReasons(rows []report.AdvisoryFinding) map[string]string {
	reasons := map[string]string{}
	for _, f := range rows {
		key := f.Advisory.ID + "\x00" + f.Advisory.Source
		if noVerdictRow(f) && reasons[key] != report.ReasonScanCutShort {
			reasons[key] = f.UndeterminedReason
		}
	}
	return reasons
}

// cappedLast returns advisories with each one rows map to advisory_time_limit (noVerdictReasons)
// moved after the rest, each part keeping its order. A pass that carries rows forward retries a
// capped advisory with what the others leave of the budget, so an advisory that ran out its time
// before cannot cut short the ones after it on every run.
func cappedLast(advisories []assessment.VulnRef, rows []report.AdvisoryFinding) []assessment.VulnRef {
	reasons := noVerdictReasons(rows)
	out := slices.Clone(advisories)
	slices.SortStableFunc(out, func(a, b assessment.VulnRef) int {
		ac := reasons[a.ID+"\x00"+a.Source] == report.ReasonAdvisoryTimeLimit
		bc := reasons[b.ID+"\x00"+b.Source] == report.ReasonAdvisoryTimeLimit
		switch {
		case ac == bc:
			return 0
		case bc:
			return -1
		}
		return 1
	})
	return out
}

// noVerdictRow reports whether f is a row that says nothing about the codebase because its
// advisory's analysis did not finish: cut short by the scan's stop, or stopped at the per-advisory
// time limit. Neither stands over a fresh finding, and a later run assesses either again.
func noVerdictRow(f report.AdvisoryFinding) bool {
	return f.UndeterminedReason == report.ReasonScanCutShort || f.UndeterminedReason == report.ReasonAdvisoryTimeLimit
}
