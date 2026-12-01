package report

import "testing"

// TestUndeterminedDetail_AdvisoryTimeLimit: a capped row explains itself in words and says a later
// run assesses it again.
func TestUndeterminedDetail_AdvisoryTimeLimit(t *testing.T) {
	const want = "this advisory's analysis ran past the per-advisory time limit and was stopped, so no verdict was established; a later run assesses it again"
	if got := UndeterminedDetail(ReasonAdvisoryTimeLimit); got != want {
		t.Errorf("UndeterminedDetail(%q) = %q, want %q", ReasonAdvisoryTimeLimit, got, want)
	}
}
