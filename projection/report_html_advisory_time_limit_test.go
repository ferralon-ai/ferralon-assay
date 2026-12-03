package projection

import (
	"testing"

	"github.com/ferralon-ai/ferralon-assay/report"
)

// TestReportHTMLLimitLabel_AdvisoryTimeLimit: the capped reason gets its own sentence, not the
// raw-code fallback.
func TestReportHTMLLimitLabel_AdvisoryTimeLimit(t *testing.T) {
	const want = "Some advisories' analysis ran past the per-advisory time limit and was stopped, so no " +
		"verdict is reported for them. A later run assesses them again."
	if got := reportHTMLLimitLabel(report.ReasonAdvisoryTimeLimit); got != want {
		t.Errorf("reportHTMLLimitLabel(%q) = %q, want %q", report.ReasonAdvisoryTimeLimit, got, want)
	}
}
