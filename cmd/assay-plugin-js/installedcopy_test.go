package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/artifactcache"
	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// npmTarball packs files under npm's "package/" top directory.
func npmTarball(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, name := range []string{"package.json", "lib/index.js", "lib/parse.js"} {
		body, ok := files[name]
		if !ok {
			continue
		}
		if err := tw.WriteHeader(&tar.Header{Name: "package/" + name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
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

// TestInstalledCopyOverTheWire: body-parser's lock entry records no integrity, so its code is read
// from the installed copy. Over the protocol the host speaks, and through the run cache, the path
// it carries to the pinned qs is reported, the limit it leaves is named installed_copy_unpinned,
// and the result discloses the assumption; with no installed copy none of that holds.
func TestInstalledCopyOverTheWire(t *testing.T) {
	qs := npmTarball(t, map[string]string{
		"package.json": `{"name":"qs","version":"6.7.0","main":"lib/index.js"}`,
		"lib/index.js": "const parse = require('./parse');\nmodule.exports = { parse };\n",
		"lib/parse.js": "module.exports = function parse(str, opts) { return {}; };\n",
	})
	sum := sha512.Sum512(qs)
	integrity := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	depCache := t.TempDir()
	dst, err := artifactcache.CanonicalPath(depCache, "sha512:"+base64.StdEncoding.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, qs, 0o644); err != nil {
		t.Fatal(err)
	}

	const sink = "npm:qs@6.7.0#parse"
	tree := map[string]string{
		"package.json": `{"name":"app","version":"1.0.0","dependencies":{"body-parser":"1.19.0"}}`,
		"package-lock.json": `{"name":"app","lockfileVersion":3,"requires":true,"packages":{"":{"name":"app","version":"1.0.0"},` +
			`"node_modules/body-parser":{"version":"1.19.0","resolved":"https://registry.npmjs.org/body-parser/-/body-parser-1.19.0.tgz","dependencies":{"qs":"6.7.0"}},` +
			`"node_modules/qs":{"version":"6.7.0","resolved":"https://registry.npmjs.org/qs/-/qs-6.7.0.tgz","integrity":"` + integrity + `"}}}`,
		"index.js": "const http = require('http');\nconst bodyParser = require('body-parser');\nconst parse = bodyParser.urlencoded({});\n" +
			"http.createServer((req, res) => parse(req, res, () => res.end())).listen(3000);\n",
	}
	installed := map[string]string{
		"node_modules/body-parser/package.json":      `{"name":"body-parser","version":"1.19.0","main":"index.js","dependencies":{"qs":"6.7.0"}}`,
		"node_modules/body-parser/index.js":          "const urlencoded = require('./lib/urlencoded');\nexports.urlencoded = urlencoded;\n",
		"node_modules/body-parser/lib/urlencoded.js": "const qs = require('qs');\nfunction urlencoded(opts) {\n  return function parser(req, res, next) { req.body = qs.parse(req.raw, opts); next(); };\n}\nmodule.exports = urlencoded;\n",
	}

	for _, tc := range []struct {
		name string
		copy bool
	}{
		{"installed_copy", true},
		{"no_installed_copy", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{}
			for k, v := range tree {
				files[k] = v
			}
			if tc.copy {
				for k, v := range installed {
					files[k] = v
				}
			}
			dir := writeTree(t, files)
			t.Setenv(envRunCacheDir, t.TempDir())
			// The second pass reads every graph back from the run cache.
			for pass := range 2 {
				resp := roundTrip(t, plugin.Request{Op: plugin.OpResolveSymbols, ResolveSymbols: &plugin.ResolveSymbolsRequest{BuildDir: dir, GoWork: "go.work",
					PURL: "pkg:npm/qs@6.7.0", Package: "pkg:npm/qs@6.7.0", AdvisorySymbols: []string{"qs.parse"}, DependencyCache: depCache}})
				resolved := slices.ContainsFunc(resp.SymbolResolution.Resolved, func(s plugin.Symbol) bool { return s.SCIP == sink })
				if resolved != tc.copy {
					t.Errorf("pass %d: qs.parse resolved = %v, want %v; got %+v", pass, resolved, tc.copy, resp.SymbolResolution.Resolved)
				}

				resp = roundTrip(t, plugin.Request{Op: plugin.OpReachability, Reachability: &plugin.ReachabilityRequest{BuildDir: dir, VulnID: "GHSA-0000-0000-0001",
					Symbols: []string{sink}, Package: "pkg:npm/qs@6.7.0", DependencyCache: depCache, LibraryEntrypoints: &plugin.LibraryEntrypoints{}}})
				reach := resp.Reachability
				if got := len(reach.Paths) > 0; got != tc.copy {
					t.Errorf("pass %d: path to qs.parse = %v, want %v", pass, got, tc.copy)
				}
				if reach.Refutation != nil {
					t.Errorf("pass %d: refutation %+v; nothing read from an installed copy may refute", pass, reach.Refutation)
				}
				disclosed := slices.ContainsFunc(reach.Annotations, func(a plugin.Annotation) bool {
					return a.Reason == plugin.AnnotationInstalledCopyUnpinned && strings.Contains(a.Detail, "body-parser@1.19.0")
				})
				if disclosed != tc.copy {
					t.Errorf("pass %d: installed-copy assumption = %v, want %v; annotations %+v", pass, disclosed, tc.copy, reach.Annotations)
				}
				named := slices.ContainsFunc(reach.Partiality.Scoped, func(s plugin.ScopedReason) bool {
					return s.Reason == plugin.PartialReasonInstalledCopyUnpinned
				})
				if named != tc.copy {
					t.Errorf("pass %d: installed_copy_unpinned limit = %v, want %v; partiality %+v", pass, named, tc.copy, reach.Partiality)
				}
			}
		})
	}
}
