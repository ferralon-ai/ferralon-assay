package trigger

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ferralon-ai/ferralon-assay/assessment"
	"github.com/ferralon-ai/ferralon-assay/internal/brand"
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

// advisoryTimeLimit is the per-advisory time limit analysis carries, zero for none.
func advisoryTimeLimit(analysis context.Context) time.Duration {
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
// Like cutShortFinding it carries no Package and no Basis: nothing it resolved is kept.
func cappedFinding(adv assessment.VulnRef, limit time.Duration) report.AdvisoryFinding {
	return report.AdvisoryFinding{
		Advisory:           report.Advisory{ID: adv.ID, Source: adv.Source},
		Verdict:            report.VerdictUndetermined,
		UndeterminedReason: report.ReasonAdvisoryTimeLimit,
		Evidence:           report.EvidenceSummary{Detail: fmt.Sprintf("the analysis ran past the %s per-advisory time limit and was stopped", limit)},
	}
}

// cappedNote is the one scan-level disclosure for a Report holding advisory_time_limit rows. Each
// row names its limit, so the note names none and counts nothing: a pass that carries rows forward
// drops the carried note and states its own when a row it keeps is capped (recountCapped).
var cappedNote = report.PartialityNote{
	Reason: report.ReasonAdvisoryTimeLimit,
	Detail: "one or more advisories' analysis ran past the per-advisory time limit and was stopped, and the scan went on to the next; each such row names the limit. Raise the advisory-timeout input (" + EnvAdvisoryTimeout + ") to give each advisory more time",
}

// recountCapped is cappedNote when rows hold an advisory_time_limit row, or false.
func recountCapped(rows []report.AdvisoryFinding) (report.PartialityNote, bool) {
	for _, f := range rows {
		if f.UndeterminedReason == report.ReasonAdvisoryTimeLimit {
			return cappedNote, true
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

// noVerdictRow reports whether f is a row that says nothing about the codebase because its
// advisory's analysis did not finish: cut short by the scan's stop, or stopped at the per-advisory
// time limit. Neither stands over a fresh finding, and a later run assesses either again.
func noVerdictRow(f report.AdvisoryFinding) bool {
	return f.UndeterminedReason == report.ReasonScanCutShort || f.UndeterminedReason == report.ReasonAdvisoryTimeLimit
}
