package jsanalysis

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/ferralon-ai/ferralon-assay/artifactcache"
	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// copyFixture is a first-party program, an npm v3 lock with the given entries, the tarballs of
// the entries that pin one, and the installed copies written under node_modules.
type copyFixture struct {
	dir   string
	blobs map[artifactcache.Ref][]byte
	store artifactcache.Store
}

// copyEntry is one lock entry. A nil tgz records no integrity; installed, when set, is written
// at the entry's path as its installed copy.
type copyEntry struct {
	path, name, version string
	lock                map[string]any
	tgz                 []byte
	installed           map[string]string
}

func newCopyFixture(t *testing.T, app string, entries ...copyEntry) copyFixture {
	t.Helper()
	lockPkgs := map[string]any{"": map[string]any{"name": "app", "version": "1.0.0"}}
	files := map[string]string{"index.js": app, "package.json": `{"name":"app","version":"1.0.0"}`}
	blobs := map[artifactcache.Ref][]byte{}
	for _, e := range entries {
		entry := map[string]any{
			"version":  e.version,
			"resolved": "https://registry.npmjs.org/" + e.name + "/-/" + e.name + "-" + e.version + ".tgz",
		}
		if e.tgz != nil {
			entry["integrity"] = sri(e.tgz)
			blobs[artifactcache.Ref{PURL: makePURL(e.name, e.version), Digest: mapIntegrity(sri(e.tgz))}] = e.tgz
		}
		maps.Copy(entry, e.lock)
		for k, v := range entry {
			if v == nil {
				delete(entry, k)
			}
		}
		lockPkgs[e.path] = entry
		for rel, body := range e.installed {
			files[e.path+"/"+rel] = body
		}
	}
	lock, err := json.Marshal(map[string]any{"name": "app", "lockfileVersion": 3, "requires": true, "packages": lockPkgs})
	if err != nil {
		t.Fatal(err)
	}
	files["package-lock.json"] = string(lock)
	return copyFixture{dir: writeProgram(t, files), blobs: blobs, store: artifactcache.NewMemStore(blobs)}
}

// diskCache writes the pinned tarballs to a dependency cache on disk, as the host hands one over.
func (f copyFixture) diskCache(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for ref, tgz := range f.blobs {
		dst, err := artifactcache.CanonicalPath(root, ref.Digest)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, tgz, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func (f copyFixture) graph(t *testing.T, strict bool) (plugin.CallGraphResult, *loadClosure) {
	t.Helper()
	cg, _, lc, err := callGraphWithOverride(context.Background(), f.dir, f.store, time.Minute, nil, strict)
	if err != nil {
		t.Fatalf("callGraphWithOverride: %v", err)
	}
	return cg, lc
}

func hasCopyAnnotation(cg plugin.CallGraphResult) bool {
	return slices.ContainsFunc(cg.Annotations, func(a plugin.Annotation) bool {
		return a.Reason == plugin.AnnotationInstalledCopyUnpinned
	})
}

// renamed is p with every installed_copy_unpinned limit named uninspectable_package, as it is
// when no copy is read.
func renamed(p plugin.Partiality) plugin.Partiality {
	out := p
	out.Scoped = slices.Clone(p.Scoped)
	for i := range out.Scoped {
		if out.Scoped[i].Reason == plugin.PartialReasonInstalledCopyUnpinned {
			out.Scoped[i].Reason = plugin.PartialReasonUninspectablePackage
		}
	}
	return out
}

// TestInstalledCopy_Read: a lock entry with no integrity is read from its installed copy for
// paths, never for a clear. body-parser calls qs.parse only in code the lock does not pin; every
// row that does not read the copy stays as the lane was before copies were read.
func TestInstalledCopy_Read(t *testing.T) {
	const bpPURL = "pkg:npm/body-parser@1.19.0"
	bp := bodyParserPkg("node_modules/body-parser", "6.7.0").files
	qs := qsPkg("node_modules/qs", "6.7.0")
	qsEntry := copyEntry{path: qs.path, name: qs.name, version: qs.version, tgz: buildTgz(t, qs.files)}
	withManifest := func(manifest string) map[string]string {
		m := maps.Clone(bp)
		m["package.json"] = manifest
		return m
	}
	declaresQs := map[string]any{"dependencies": map[string]string{"qs": "6.7.0"}}
	entry := func(lock map[string]any, tgz []byte, installed map[string]string) copyEntry {
		l := maps.Clone(declaresQs)
		maps.Copy(l, lock)
		return copyEntry{path: "node_modules/body-parser", name: "body-parser", version: "1.19.0", lock: l, tgz: tgz, installed: installed}
	}
	// stub is a pinned body-parser whose code loads nothing: a path to qs.parse can only come
	// from the installed copy.
	stub := buildTgz(t, map[string]string{"package.json": `{"name":"body-parser","version":"1.19.0","main":"index.js"}`, "index.js": "exports.urlencoded = function urlencoded() { return function parser() {}; };\n"})

	for _, tc := range []struct {
		name   string
		bp     copyEntry
		strict bool
		read   bool
		// reaches: the pinned tarball's own path, read from the store.
		reaches bool
		// unloaded: no load resolves to the entry, so no limit is scoped to it.
		unloaded bool
		after    func(t *testing.T, dir string)
	}{
		{name: "copy_read", bp: entry(nil, nil, bp), read: true},
		{name: "no_copy", bp: entry(nil, nil, nil)},
		{name: "version_mismatch", bp: entry(nil, nil, withManifest(`{"name":"body-parser","version":"1.18.0","main":"index.js"}`))},
		{name: "name_mismatch", bp: entry(nil, nil, withManifest(`{"name":"body-parser-fork","version":"1.19.0","main":"index.js"}`))},
		{name: "manifest_absent", bp: entry(nil, nil, func() map[string]string { m := maps.Clone(bp); delete(m, "package.json"); return m }())},
		{name: "link", bp: entry(map[string]any{"link": true, "resolved": "packages/body-parser"}, nil, bp)},
		{name: "git", bp: entry(map[string]any{"resolved": "git+ssh://git@github.com/expressjs/body-parser.git#0123456789abcdef0123456789abcdef01234567"}, nil, bp)},
		{name: "file_resolved", bp: entry(map[string]any{"resolved": "file:../body-parser"}, nil, bp)},
		{name: "file_version", bp: entry(map[string]any{"version": "file:../body-parser"}, nil, bp)},
		{name: "alias", bp: entry(map[string]any{"name": "body-parser-fork"}, nil, bp)},
		{name: "native", bp: entry(nil, nil, func() map[string]string { m := maps.Clone(bp); m["binding.gyp"] = "{}"; return m }())},
		{name: "pinned_with_copy", bp: entry(nil, stub, bp)},
		{name: "pinned_reaches", bp: entry(nil, buildTgz(t, bp), withManifest(`{"name":"body-parser","version":"1.19.0","main":"index.js"}`)), reaches: true},
		{name: "strict", bp: entry(nil, nil, bp), strict: true},
		{name: "traversal", bp: func() copyEntry { e := entry(nil, nil, bp); e.path = "node_modules/../../body-parser"; return e }(), unloaded: true},
		{name: "linked_parent", bp: entry(nil, nil, bp), after: func(t *testing.T, dir string) {
			moved := filepath.Join(t.TempDir(), "node_modules")
			if err := os.Rename(filepath.Join(dir, "node_modules"), moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(moved, filepath.Join(dir, "node_modules")); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCopyFixture(t, bodyParserApp, tc.bp, qsEntry)
			if tc.after != nil {
				tc.after(t, f.dir)
			}
			cg, lc := f.graph(t, tc.strict)
			if got, want := reaches(cg, "qs", "6.7.0"), tc.read || tc.reaches; got != want {
				t.Errorf("path to qs = %v, want %v", got, want)
			}
			if got := hasCopyAnnotation(cg); got != tc.read {
				t.Errorf("installed-copy assumption = %v, want %v; annotations %+v", got, tc.read, cg.Annotations)
			}
			if got := hasScoped(cg.Partiality, plugin.PartialReasonInstalledCopyUnpinned, bpPURL); got != tc.read {
				t.Errorf("installed_copy_unpinned limit on body-parser = %v, want %v; got %+v", got, tc.read, cg.Partiality)
			}
			pinned := tc.bp.tgz != nil
			purl := bpPURL
			if v, ok := tc.bp.lock["version"].(string); ok {
				purl = makePURL("body-parser", v)
			}
			if got, want := hasScoped(cg.Partiality, plugin.PartialReasonUninspectablePackage, purl), !tc.read && !pinned && !tc.unloaded; got != want {
				t.Errorf("uninspectable_package limit on body-parser = %v, want %v; got %+v", got, want, cg.Partiality)
			}
			if !tc.read {
				return
			}
			// The read admits paths only: with the copy's surplus edges removed, the result is
			// the one the lane gives with no copy, its limit renamed.
			bare := tc.bp
			bare.installed = nil
			base, baseLC := newCopyFixture(t, bodyParserApp, bare, qsEntry).graph(t, false)
			if got := renamed(cg.Partiality); !reflect.DeepEqual(got, base.Partiality) {
				t.Errorf("partiality with the copy read\n got %+v\nwant %+v", got, base.Partiality)
			}
			if !reflect.DeepEqual(cg.Roots, base.Roots) {
				t.Errorf("roots with the copy read\n got %+v\nwant %+v", cg.Roots, base.Roots)
			}
			if lc.Complete != baseLC.Complete || !slices.Equal(lc.Loaded, baseLC.Loaded) || !slices.Equal(lc.Vetoes, baseLC.Vetoes) || !slices.Equal(lc.Assumptions, baseLC.Assumptions) {
				t.Errorf("load closure with the copy read\n got %+v\nwant %+v", lc, baseLC)
			}
			for _, e := range base.Edges {
				if !slices.Contains(cg.Edges, e) {
					t.Errorf("edge %s -> %s lost when the copy was read", e.Caller.SCIP, e.Callee.SCIP)
				}
			}
		})
	}
}

// TestInstalledCopy_NeverRefutes: used declares idle but its installed copy never loads it. Read
// as pinned code the copy would refute idle; read from an unpinned copy it must not, exactly as
// when used is not read at all.
// TestInstalledCopy_StrictSymbols: symbol resolution reads a copy only outside strict mode.
// body-parser reaches qs.parse only through its installed copy.
func TestInstalledCopy_StrictSymbols(t *testing.T) {
	qs := qsPkg("node_modules/qs", "6.7.0")
	f := newCopyFixture(t, bodyParserApp,
		copyEntry{path: "node_modules/body-parser", name: "body-parser", version: "1.19.0",
			lock: map[string]any{"dependencies": map[string]string{"qs": "6.7.0"}}, installed: bodyParserPkg("node_modules/body-parser", "6.7.0").files},
		copyEntry{path: qs.path, name: qs.name, version: qs.version, tgz: buildTgz(t, qs.files)})
	cache := f.diskCache(t)
	for _, strict := range []bool{false, true} {
		req := qsAdvisory
		req.BuildDir, req.DependencyCache, req.Strict = f.dir, cache, strict
		res, err := ResolveDependencySymbols(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(res.Resolved) > 0; got == strict {
			t.Errorf("strict=%v: resolved %+v, want a resolution only outside strict mode", strict, res.Resolved)
		}
	}
}

func TestReadInstalledPackage_StaysUnderBuild(t *testing.T) {
	top := t.TempDir()
	build := filepath.Join(top, "build")
	for _, d := range []string{filepath.Join(build, "node_modules", "x"), filepath.Join(top, "x")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{"package.json": `{"name":"x","version":"1.0.0"}`, "index.js": "exports.a = 1;\n"} {
			if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name, path string
		read       bool
	}{
		{name: "installed", path: "node_modules/x", read: true},
		{name: "traversal", path: "node_modules/../../x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &depEntry{path: tc.path, name: "x", version: "1.0.0", purl: "pkg:npm/x@1.0.0", noIntegrity: true}
			pkg, err := readInstalledPackage(context.Background(), build, e)
			if got := err == nil && pkg != nil; got != tc.read {
				t.Errorf("read %s = %v (err %v), want %v", tc.path, got, err, tc.read)
			}
		})
	}
}

func TestInstalledCopy_NeverRefutes(t *testing.T) {
	const app = "const used = require('used');\nused.run();\n"
	idlePkg := closurePkg("idle", nil)
	idle := copyEntry{path: idlePkg.path, name: "idle", version: "1.0.0", tgz: buildTgz(t, idlePkg.files)}
	usedFiles := map[string]string{
		"package.json": `{"name":"used","version":"1.0.0","main":"index.js","dependencies":{"idle":"1.0.0"}}`,
		"index.js":     "exports.run = function run() {};\n",
	}
	used := func(tgz []byte, installed map[string]string) copyEntry {
		return copyEntry{path: "node_modules/used", name: "used", version: "1.0.0", lock: map[string]any{"dependencies": map[string]string{"idle": "1.0.0"}}, tgz: tgz, installed: installed}
	}
	for _, tc := range []struct {
		name    string
		used    copyEntry
		refutes bool
	}{
		{"pinned", used(buildTgz(t, usedFiles), nil), true},
		{"installed_copy", used(nil, usedFiles), false},
		{"unread", used(nil, nil), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, strict := range []bool{false, true} {
				_, lc := newCopyFixture(t, app, tc.used, idle).graph(t, strict)
				if got := lc.refutes("pkg:npm/idle@1.0.0"); got != tc.refutes {
					t.Errorf("strict=%v: refutes idle = %v, want %v; closure %+v", strict, got, tc.refutes, lc)
				}
			}
		})
	}
}

// TestInstalledCopy_ReadBuildOutOfBudget: a read build that runs out of budget adds nothing; the
// result is the gate build's, with no copy's path and no assumption disclosed.
func TestInstalledCopy_ReadBuildOutOfBudget(t *testing.T) {
	qs := qsPkg("node_modules/qs", "6.7.0")
	qsEntry := copyEntry{path: qs.path, name: qs.name, version: qs.version, tgz: buildTgz(t, qs.files)}
	bp := copyEntry{path: "node_modules/body-parser", name: "body-parser", version: "1.19.0", lock: map[string]any{"dependencies": map[string]string{"qs": "6.7.0"}}, installed: bodyParserPkg("node_modules/body-parser", "6.7.0").files}

	prev := readBuildBudget
	t.Cleanup(func() { readBuildBudget = prev })
	readBuildBudget = func(context.Context) context.Context {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx
	}
	cg, _ := newCopyFixture(t, bodyParserApp, bp, qsEntry).graph(t, false)
	if reaches(cg, "qs", "6.7.0") {
		t.Error("path to qs from a read build that ran out of budget")
	}
	if hasCopyAnnotation(cg) {
		t.Errorf("installed-copy assumption from a read build that ran out of budget; annotations %+v", cg.Annotations)
	}
	if !hasScoped(cg.Partiality, plugin.PartialReasonInstalledCopyUnpinned, "pkg:npm/body-parser@1.19.0") {
		t.Errorf("no installed_copy_unpinned limit on body-parser; got %+v", cg.Partiality)
	}
}

// TestInstalledCopy_EmptyGateGraph: the first-party code only loads y, whose lock entry records
// no integrity, so every edge comes from y's installed copy. The gate build's graph is empty and
// not complete, which the host reads as a search that did not run; the result keeps that reading
// with an unbounded installed_copy_unpinned limit on y, and still reports the copy's edges. z is
// pinned and loaded by nothing.
func TestInstalledCopy_EmptyGateGraph(t *testing.T) {
	const yPURL = "pkg:npm/y@1.0.0"
	y := copyEntry{path: "node_modules/y", name: "y", version: "1.0.0", installed: map[string]string{
		"package.json": `{"name":"y","version":"1.0.0","main":"index.js"}`,
		"index.js":     "function helper(s) { return s; }\nfunction run(s) { return helper(s); }\nrun('x');\nexports.run = run;\n",
	}}
	z := copyEntry{path: "node_modules/z", name: "z", version: "1.0.0", tgz: buildTgz(t, map[string]string{
		"package.json": `{"name":"z","version":"1.0.0","main":"index.js"}`,
		"index.js":     "module.exports = function z(s) { return s; };\n",
	})}
	unbounded := func(p plugin.Partiality) bool {
		return slices.ContainsFunc(p.Scoped, func(r plugin.ScopedReason) bool {
			return r.Reason == plugin.PartialReasonInstalledCopyUnpinned && r.Package == yPURL && len(r.Targets) == 0
		})
	}
	for _, tc := range []struct {
		name      string
		app       string
		unbounded bool
	}{
		{name: "copy_edges_only", app: "require('y');\n", unbounded: true},
		{name: "first_party_edges", app: "require('y');\nfunction a() {}\nfunction main() { a(); }\nmain();\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cg, lc := newCopyFixture(t, tc.app, y, z).graph(t, false)
			if len(cg.Edges) == 0 || !hasCopyAnnotation(cg) {
				t.Fatalf("the copy's edges are not reported: %d edges, annotations %+v", len(cg.Edges), cg.Annotations)
			}
			if got := unbounded(cg.Partiality); got != tc.unbounded {
				t.Errorf("unbounded installed_copy_unpinned limit on y = %v, want %v; got %+v", got, tc.unbounded, cg.Partiality)
			}
			if !lc.refutes("pkg:npm/z@1.0.0") {
				t.Errorf("the gate closure no longer refutes z: the fixture does not isolate the empty-graph signal; closure %+v", lc)
			}
		})
	}
}
