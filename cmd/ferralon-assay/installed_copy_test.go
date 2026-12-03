package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/plugin"
	"github.com/ferralon-ai/ferralon-assay/projection"
	"github.com/ferralon-ai/ferralon-assay/report"
)

// packTarball packs files, in the order given, under npm's "package/" top directory.
func packTarball(t *testing.T, files [][2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: "package/" + f[0], Mode: 0o644, Size: int64(len(f[1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(f[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// seedCache publishes tgz in the offline cache layout and returns its lock integrity.
func seedCache(t *testing.T, cache string, tgz []byte) string {
	t.Helper()
	sum := sha512.Sum512(tgz)
	h := hex.EncodeToString(sum[:])
	if err := os.MkdirAll(filepath.Join(cache, "sha512", h[:2]), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "sha512", h[:2], h), tgz, 0o644); err != nil {
		t.Fatal(err)
	}
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

// TestInstalledCopyNeverClears: the app loads wrap, which declares left-pad 1.3.0 (inside
// FERRALON-JS-DEP-0001's range) and never loads it. With wrap's lock entry recording no
// integrity, its code is read from the installed copy, which never loads left-pad; the row must
// stay Assessment incomplete in the JSON report and under_investigation in OpenVEX, with the
// assumption disclosed on both. With no installed copy it is incomplete as before, and nothing is
// disclosed. That the same code read as pinned would refute is TestInstalledCopy_NeverRefutes.
func TestInstalledCopyNeverClears(t *testing.T) {
	wrapManifest := `{"name":"wrap","version":"1.0.0","main":"index.js","dependencies":{"left-pad":"1.3.0"}}`
	wrapIndex := "exports.run = function run(s) { return s; };\n"
	leftPad := packTarball(t, [][2]string{
		{"package.json", `{"name":"left-pad","version":"1.3.0","main":"index.js"}`},
		{"index.js", "module.exports = function leftPad(s, n) { return s; };\n"},
	})

	for _, tc := range []struct {
		name          string
		copy          bool
		verdict       report.Verdict
		status        string
		disclosed     bool
		reasonInScope string
	}{
		{name: "installed_copy", copy: true, verdict: report.VerdictUndetermined, status: "under_investigation", disclosed: true, reasonInScope: plugin.PartialReasonInstalledCopyUnpinned},
		{name: "no_installed_copy", verdict: report.VerdictUndetermined, status: "under_investigation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := t.TempDir()
			lpSRI := seedCache(t, cache, leftPad)
			wrapEntry := `{"version":"1.0.0","resolved":"https://registry.npmjs.org/wrap/-/wrap-1.0.0.tgz","dependencies":{"left-pad":"1.3.0"}}`
			files := map[string]string{
				"package.json": `{"name":"app","version":"1.0.0","dependencies":{"wrap":"1.0.0"}}`,
				"package-lock.json": `{"name":"app","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{` +
					`"":{"name":"app","version":"1.0.0","dependencies":{"wrap":"1.0.0"}},` +
					`"node_modules/wrap":` + wrapEntry + `,` +
					`"node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz","integrity":"` + lpSRI + `"}}}`,
				"index.js": "const wrap = require('wrap');\nwrap.run('x');\n",
			}
			if tc.copy {
				files["node_modules/wrap/package.json"] = wrapManifest
				files["node_modules/wrap/index.js"] = wrapIndex
			}
			dir := t.TempDir()
			for name, body := range files {
				p := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			rep, _, _ := scanJS(t, dir, "offline", cache, "")
			i := slices.IndexFunc(rep.Advisories, func(f report.AdvisoryFinding) bool { return f.Advisory.ID == "FERRALON-JS-DEP-0001" })
			if i < 0 {
				t.Fatalf("no FERRALON-JS-DEP-0001 row; advisories %+v", rep.Advisories)
			}
			f := rep.Advisories[i]
			if f.Verdict != tc.verdict {
				t.Fatalf("verdict = %s (%s), want %s; finding %+v", f.Verdict, f.UndeterminedReason, tc.verdict, f)
			}
			disclosed := slices.ContainsFunc(f.Annotations, func(a plugin.Annotation) bool { return a.Reason == plugin.AnnotationInstalledCopyUnpinned })
			if disclosed != tc.disclosed {
				t.Errorf("installed-copy assumption on the row = %v, want %v; annotations %+v", disclosed, tc.disclosed, f.Annotations)
			}
			if tc.reasonInScope != "" && !slices.ContainsFunc(rep.Partiality, func(n report.PartialityNote) bool { return n.Reason == tc.reasonInScope }) {
				t.Errorf("no %s note; partiality %+v", tc.reasonInScope, rep.Partiality)
			}

			noted := slices.ContainsFunc(rep.Partiality, func(n report.PartialityNote) bool { return n.Reason == plugin.AnnotationInstalledCopyUnpinned })
			if noted != tc.disclosed {
				t.Errorf("installed-copy assumption in the report's assumptions = %v, want %v; partiality %+v", noted, tc.disclosed, rep.Partiality)
			}
			html, err := projection.ProjectReportHTML(*rep)
			if err != nil {
				t.Fatal(err)
			}
			if got := bytes.Contains(html, []byte("read from the installed copy")); got != tc.disclosed {
				t.Errorf("installed-copy assumption in the HTML report = %v, want %v", got, tc.disclosed)
			}

			doc, err := projection.ProjectReportVEX(*rep)
			if err != nil {
				t.Fatal(err)
			}
			j := slices.IndexFunc(doc.Statements, func(s projection.VEXStatement) bool { return s.Vulnerability.ID == "FERRALON-JS-DEP-0001" })
			if j < 0 {
				t.Fatalf("no OpenVEX statement for FERRALON-JS-DEP-0001")
			}
			s := doc.Statements[j]
			if s.Status != tc.status {
				t.Errorf("OpenVEX status = %s, want %s", s.Status, tc.status)
			}
			if got := strings.Contains(s.StatusNotes, "read from the installed copy"); got != tc.disclosed {
				t.Errorf("OpenVEX statement discloses the assumption = %v, want %v; statement %+v", got, tc.disclosed, s)
			}
		})
	}
}
