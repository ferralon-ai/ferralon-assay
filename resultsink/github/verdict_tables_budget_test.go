package github

import (
	"strings"
	"testing"
)

// TestAssembleBody_TinyBudgetStaysWithinTheLimit gives the groups less room than their fixed text
// and checks the groups are dropped, collapsed first, rather than rendered past the limit.
func TestAssembleBody_TinyBudgetStaysWithinTheLimit(t *testing.T) {
	groups := []verdictGroup{
		{open: "### Call path found\n\n", close: "\n", rows: []string{"| `CAND-1` | x | y |\n"}, first: true},
		{open: "<details>\n<summary>Ruled out: 1</summary>\n\n", close: "\n</details>\n\n", rows: []string{"| `RULED-1` | x | y |\n"}},
	}
	for _, budget := range []int{100, 0, -50} {
		if got := renderGroups(groups, budget); len(got) > max(budget, 0) {
			t.Errorf("budget %d: rendered %d bytes:\n%s", budget, len(got), got)
		}
	}
	got := renderGroups(groups, 100)
	if strings.Contains(got, "Ruled out") || !strings.Contains(got, "Call path found") {
		t.Errorf("budget 100 should keep the call-path group and drop the collapsed one:\n%s", got)
	}
	head, tail := "head\n", "tail\n"
	limit := len(head) + len(tail) + bodyMargin + 100
	if body := assembleBody(head, groups, tail, limit); len(body) > limit {
		t.Errorf("body is %d bytes, over its limit %d", len(body), limit)
	}
}
