package projection_test

import (
	"strings"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/projection"
	"github.com/ferralon-ai/ferralon-assay/report"
)

// TestReportHTML_StrictnessRow pins the run header's strictness row to the job summary's mode line:
// the strictness and the statement that decided it when the report records a mode, nothing when it
// records none, and report text only through the template's escaping.
func TestReportHTML_StrictnessRow(t *testing.T) {
	cases := []struct {
		name   string
		mode   *report.Mode
		want   []string // substrings the rendered page must contain
		reject []string // substrings it must not contain
	}{
		{
			name: "strict",
			mode: &report.Mode{Strictness: report.StrictnessStrict, Source: report.ModeSourceInput},
			want: []string{
				`<span class="k">Strictness</span>`,
				`<span class="mono">strict</span> (input)`,
			},
		},
		{
			name: "practical",
			mode: &report.Mode{Strictness: report.StrictnessPractical, Source: report.ModeSourceDefault},
			want: []string{
				`<span class="k">Strictness</span>`,
				`<span class="mono">practical</span> (default)`,
			},
		},
		{
			name: "config source",
			mode: &report.Mode{Strictness: report.StrictnessStrict, Source: report.ModeSourceConfig},
			want: []string{`<span class="mono">strict</span> (ferralon.yml)`},
		},
		{
			name:   "absent",
			mode:   nil,
			reject: []string{`>Strictness<`, `id="m-strictness"`},
		},
		{
			name: "escaped",
			mode: &report.Mode{Strictness: `<b>strict</b>`, Source: `"><script>x()</script>`},
			want: []string{
				`<span class="mono">&lt;b&gt;strict&lt;/b&gt;</span>`,
				`(&#34;&gt;&lt;script&gt;x()&lt;/script&gt;)`,
			},
			reject: []string{`<b>strict</b>`, `<script>x()`},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := fixtureReport()
			r.Mode = tc.mode
			b, err := projection.ProjectReportHTML(r)
			if err != nil {
				t.Fatalf("ProjectReportHTML: %v", err)
			}
			html := string(b)
			for _, s := range tc.want {
				if !strings.Contains(html, s) {
					t.Errorf("rendered HTML lacks %q", s)
				}
			}
			for _, s := range tc.reject {
				if strings.Contains(html, s) {
					t.Errorf("rendered HTML contains %q", s)
				}
			}
		})
	}
}
