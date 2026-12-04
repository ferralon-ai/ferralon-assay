// Offline test for pr-order-guard.sh: fixture listings stand in for `gh pr list`.
package scripts

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const guardListing = `[
 {"number":7,"title":"ASY-103: add guard","headRefName":"asy-103-guard","body":"closes ASY-103"},
 {"number":8,"title":"tidy docs","headRefName":"docs-tidy","body":"follow-up to ASY-200 and eric-req-ab12"},
 {"number":9,"title":"ASY-099: other","headRefName":"asy-099-other","body":""},
 {"number":10,"title":"no id","headRefName":"misc","body":null},
 {"number":11,"title":"eric-req-886-rebound-bracket: fix","headRefName":"rebound","body":""}
]`

func TestPROrderGuard(t *testing.T) {
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not on PATH")
		}
	}
	list := filepath.Join(t.TempDir(), "prs.json")
	if err := os.WriteFile(list, []byte(guardListing), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name              string
		num, branch, ttl  string
		wantExit          int
		wantOut, notInOut string
	}{
		{"match by branch", "20", "asy-103-again", "unrelated", 1, "#7", ""},
		{"match by title", "20", "feature", "ASY-103 retry", 1, "#7", ""},
		{"body mention does not match", "20", "asy-200-x", "x", 0, "", "#8"},
		{"request id in body does not match", "20", "eric-req-ab12", "x", 0, "", "#8"},
		{"match request id by title", "20", "feature", "eric-req-886-rebound-bracket retry", 1, "#11", ""},
		{"request ids sharing a first token are distinct", "20", "eric-req-886", "x", 0, "", "#11"},
		{"no match", "20", "asy-300-new", "ASY-300", 0, "", ""},
		{"prefix id does not match", "20", "asy-09-short", "ASY-09: short", 0, "", "#9"},
		{"longer id does not match shorter", "20", "asy-0990-x", "x", 0, "", ""},
		{"own entry excluded", "7", "asy-103-guard", "ASY-103: add guard", 0, "", ""},
		{"no order id passes", "20", "misc-cleanup", "tidy", 0, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cmd := exec.Command("bash", "pr-order-guard.sh", c.num, c.branch, c.ttl)
			cmd.Env = append(os.Environ(), "PR_LIST_FILE="+list)
			out, err := cmd.CombinedOutput()
			code := 0
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != c.wantExit {
				t.Fatalf("exit %d, want %d\n%s", code, c.wantExit, out)
			}
			if c.wantOut != "" && !strings.Contains(string(out), c.wantOut) {
				t.Errorf("output lacks %q:\n%s", c.wantOut, out)
			}
			if c.notInOut != "" && strings.Contains(string(out), c.notInOut) {
				t.Errorf("output has %q:\n%s", c.notInOut, out)
			}
		})
	}
}
