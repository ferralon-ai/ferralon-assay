package jsanalysis

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/internal/plugin/scriptsurface"
	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// versionsFixture is a build the version read answers differently for: complete, partial, nested,
// strict-sensitive, lockless or missing.
type versionsFixture struct {
	name  string
	files map[string]string // nil: the build dir does not exist
}

// versionsFixtures covers each shape of version read: a lock that covers the tree and an installed
// copy, an unparseable lock beside it, a nested lockfile, workspaces, install surfaces the answer
// takes to honour the lock or to be inactive (which strict withholds on), an install into a copied
// build output, install surfaces that withhold, no lock at all, and a missing build.
func versionsFixtures() []versionsFixture {
	complete := map[string]string{"package.json": batchPackageJSON, "package-lock.json": batchLock, "index.js": "require('express');\n",
		"node_modules/express/package.json": `{"name":"express","version":"4.18.2"}`}
	with := func(extra map[string]string) map[string]string {
		out := maps.Clone(complete)
		maps.Copy(out, extra)
		return out
	}
	nestedLock := `{"name":"tools","lockfileVersion":3,"requires":true,"packages":{"":{"name":"tools","dependencies":{"qs":"6.5.0"}},` +
		`"node_modules/qs":{"version":"6.5.0","resolved":"https://registry.npmjs.org/qs/-/qs-6.5.0.tgz"}}}`
	return []versionsFixture{
		{name: "complete", files: complete},
		{name: "unparseable lock", files: with(map[string]string{
			"legacy/package.json": `{"name":"legacy","version":"1.0.0"}`,
			"legacy/yarn.lock":    "\x00\x01 this is not a yarn lockfile {{{\n",
		})},
		{name: "nested lockfile", files: with(map[string]string{
			"tools/package.json":      `{"name":"tools","version":"1.0.0","dependencies":{"qs":"6.5.0"}}`,
			"tools/package-lock.json": nestedLock,
		})},
		{name: "workspaces", files: map[string]string{
			"package.json":            `{"name":"app","version":"1.0.0","private":true,"workspaces":["tools","packages/*"],"dependencies":{"express":"^4.18.0"}}`,
			"package-lock.json":       batchWorkspaceLock,
			"tools/package.json":      `{"name":"tool","version":"1.0.0","dependencies":{"express":"^4.18.0"}}`,
			"packages/b/package.json": `{"name":"b","version":"1.0.0"}`,
		}},
		{name: "install surfaces", files: with(map[string]string{
			"Dockerfile":       "FROM node:20\nWORKDIR /app\nCOPY . /app\nRUN npm install\n",
			"scripts/setup.js": "const { execSync } = require('child_process')\nexecSync('npm install express@4.19.2', { stdio: 'inherit' })\n",
		})},
		{name: "build output install", files: with(map[string]string{
			"Dockerfile": "FROM docker.io/node:lts-alpine\nWORKDIR /app\nCOPY dist/api api\nRUN npm install --prefix api\n",
		})},
		{name: "withheld install surfaces", files: with(map[string]string{
			"install.sh":          "npm install express@4.18.2\n",
			"apps/x/project.json": "{\n  \"targets\": {\n    \"setup\": {\n      \"options\": {\"commands\": [\"echo\", \"npm install left-pad@1.0.0\",]},\n    },\n  },\n}\n",
		})},
		{name: "no lock", files: map[string]string{"package.json": batchPackageJSON, "index.js": "require('express');\n"}},
		{name: "missing build"},
	}
}

// versionsFixtureNamed is the fixture of versionsFixtures named name.
func versionsFixtureNamed(t *testing.T, name string) versionsFixture {
	t.Helper()
	for _, f := range versionsFixtures() {
		if f.name == name {
			return f
		}
	}
	t.Fatalf("no versions fixture %q", name)
	return versionsFixture{}
}

// dir writes f under a fresh directory and returns the build dir.
func (f versionsFixture) dir(t *testing.T) string {
	t.Helper()
	if f.files == nil {
		return filepath.Join(t.TempDir(), "build")
	}
	return writeProgram(t, f.files)
}

// versionCoordinates is the coordinates the version ops are asked about: found, multi-version,
// scoped, PURL-shaped, differently cased, a nested lock's own, and not found.
var versionCoordinates = []string{"express", "cookie", "@acme/widget", "pkg:npm/express@4.18.2", "EXPRESS", "qs", "missing"}

// versionOp is one request a version op can be asked for a build.
type versionOp struct {
	name string
	do   func(ctx context.Context, dir string) (any, error)
}

// versionOps is every readVersions caller, asked about each coordinate, strict and not, alone and
// in a batch, so a per-request field that reached the key would show as a second entry.
func versionOps() []versionOp {
	var ops []versionOp
	for _, strict := range []bool{false, true} {
		for _, c := range versionCoordinates {
			ops = append(ops, versionOp{fmt.Sprintf("ResolveDependencyVersions %q strict %v", c, strict), func(ctx context.Context, dir string) (any, error) {
				return ResolveDependencyVersions(ctx, plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: c, Strict: strict})
			}})
		}
		for _, coords := range [][]string{versionCoordinates, batchCoordinates, {"qs"}} {
			ops = append(ops, versionOp{fmt.Sprintf("ResolveDependencyVersionsBatch %d coordinates strict %v", len(coords), strict), func(ctx context.Context, dir string) (any, error) {
				return ResolveDependencyVersionsBatch(ctx, plugin.ResolveVersionsBatchRequest{BuildDir: dir, Coordinates: coords, Strict: strict})
			}})
		}
	}
	return ops
}

// TestVersionTreeRoundTrip pins that the version read survives its run-cache encoding with every
// field intact: a value with every field set, of versionTree and of the lockInfo it holds, so a
// field added to either and not to its encoding fails here, and the read of each fixture build.
func TestVersionTreeRoundTrip(t *testing.T) {
	lock := lockInfo{
		kind:         lockNPM,
		deps:         []plugin.ResolvedDependency{{Coordinate: "express", Version: "4.18.2", Resolved: true, Source: "npm"}},
		names:        map[string]bool{"express": true},
		opaque:       true,
		importers:    map[string]map[string]map[string]string{"": {"dependencies": {"express": "^4.18.0"}}},
		peers:        map[string]map[string]string{"": {"react": "^18"}},
		installed:    map[string]string{"node_modules/express": "4.18.2"},
		descriptors:  map[string]bool{"express@^4.18.0": true},
		rootVersions: map[string]string{"express": "4.18.2"},
		sources:      map[string][]string{"express": {"https://registry.npmjs.org/express/-/express-4.18.2.tgz", ""}},
		refSpecs:     map[string]bool{"widget": true},
	}
	tree := versionTree{
		noLock:         true,
		all:            []plugin.ResolvedDependency{{Coordinate: "express", Resolved: false, Source: "npm", Constraint: "^4.18.0"}},
		copies:         []plugin.ResolvedDependency{{Coordinate: "express", Version: "4.18.2", Resolved: true}},
		parsed:         map[string]lockInfo{"/b/package-lock.json": lock, "/b/yarn.lock": {}},
		parseFailed:    true,
		lockFailed:     true,
		unread:         true,
		scriptWithheld: true,
		unrecognised:   "apps/x/project.json:4",
		inactive:       []scriptsurface.Site{{Path: "scripts/setup.js", Line: 2, Why: "install command"}},
		lockAssumed:    true,
		buildAssumed:   true,
		cause:          "install commands at install.sh may install a package no lockfile read here names",
	}
	for _, v := range []any{lock, tree} {
		rv := reflect.ValueOf(v)
		for i := range rv.NumField() {
			if rv.Field(i).IsZero() {
				t.Errorf("%s.%s is zero in the literal; set it here and carry it in the type's run-cache encoding", rv.Type().Name(), rv.Type().Field(i).Name)
			}
		}
	}
	trees := map[string]versionTree{"literal": tree}
	set := map[string]bool{}
	for _, f := range versionsFixtures() {
		if f.files == nil {
			continue
		}
		got, err := computeVersionTree(context.Background(), f.dir(t))
		if err != nil {
			t.Fatalf("%s: %v", f.name, err)
		}
		trees[f.name] = got
		for i, rv := 0, reflect.ValueOf(got); i < rv.NumField(); i++ {
			if !rv.Field(i).IsZero() {
				set[rv.Type().Field(i).Name] = true
			}
		}
	}
	for i, rt := 0, reflect.TypeOf(versionTree{}); i < rt.NumField(); i++ {
		if n := rt.Field(i).Name; !set[n] {
			t.Errorf("no fixture build sets versionTree.%s; extend versionsFixtures so a real read carries it", n)
		}
	}
	for name, want := range trees {
		b, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		var got versionTree
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s round-trips to\n%+v\nwant\n%+v", name, got, want)
		}
	}
}

// answersOf asks dir every op of ops under ctx.
func answersOf(t *testing.T, ctx context.Context, dir string, ops []versionOp) map[string]any {
	t.Helper()
	out := make(map[string]any, len(ops))
	for _, op := range ops {
		v, err := op.do(ctx, dir)
		if err != nil {
			t.Fatalf("%s: %v", op.name, err)
		}
		out[op.name] = v
	}
	return out
}

// TestVersionsCacheParity pins that every version op answers from a filled run cache as it does
// from a cold one, and reads the build's version read rather than computing its own, whether the
// warm or another op's first read filled it.
func TestVersionsCacheParity(t *testing.T) {
	ops := versionOps()
	fills := []struct {
		name string
		fill func(ctx context.Context, dir string) error
	}{
		{"warm", func(ctx context.Context, dir string) error {
			_, err := WarmRunCache(ctx, plugin.WarmRunCacheRequest{BuildDir: dir})
			return err
		}},
		{"first op", func(ctx context.Context, dir string) error {
			_, err := ResolveDependencyVersions(ctx, plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: "left-pad"})
			return err
		}},
	}
	for _, f := range versionsFixtures() {
		if f.files == nil {
			continue
		}
		dir := f.dir(t)
		for _, fill := range fills {
			t.Run(f.name+", "+fill.name, func(t *testing.T) {
				cold := map[string]any{}
				coldCounts := countComputes(t)
				for _, op := range ops {
					maps.Copy(cold, answersOf(t, WithRunCacheDir(context.Background(), t.TempDir()), dir, []versionOp{op}))
				}
				if coldCounts["versions"] != len(ops) {
					t.Fatalf("the cold ops computed the version read %d times, want once each of %d", coldCounts["versions"], len(ops))
				}

				ctx := WithRunCacheDir(context.Background(), t.TempDir())
				if err := fill.fill(ctx, dir); err != nil {
					t.Fatal(err)
				}
				counts := countComputes(t)
				cached := answersOf(t, ctx, dir, ops)
				if counts["versions"] != 0 {
					t.Errorf("after the %s the ops computed the version read %d times, want 0", fill.name, counts["versions"])
				}
				for _, op := range ops {
					if !reflect.DeepEqual(cached[op.name], cold[op.name]) {
						t.Errorf("%s from the filled cache:\n%+v\nwant, as from a cold cache,\n%+v", op.name, cached[op.name], cold[op.name])
					}
				}
			})
		}
	}
}

// TestVersionsCacheKeyParity pins that the warm and every version op store the build's version read
// under one key, whatever the coordinate, strict and the warm's own scan-wide settings, and that
// the entries they store hold the same bytes.
func TestVersionsCacheKeyParity(t *testing.T) {
	f := versionsFixtureNamed(t, "install surfaces")
	dir := f.dir(t)
	overrides, err := plugin.ParseEntryOverrides("!js:bin:tool")
	if err != nil {
		t.Fatal(err)
	}
	o := overrides[plugin.EntryLaneJS]
	stores := versionOps()
	for _, req := range []plugin.WarmRunCacheRequest{
		{BuildDir: dir},
		{BuildDir: dir, Strict: true},
		{BuildDir: dir, Strict: true, EntryOverride: &o},
		{BuildDir: dir, DependencyCache: t.TempDir()},
	} {
		stores = append(stores, versionOp{fmt.Sprintf("WarmRunCache %+v", req), func(ctx context.Context, _ string) (any, error) {
			return WarmRunCache(ctx, req)
		}})
	}
	var key string
	var entry []byte
	for _, op := range stores {
		cacheDir := t.TempDir()
		if _, err := op.do(WithRunCacheDir(context.Background(), cacheDir), dir); err != nil {
			t.Fatalf("%s: %v", op.name, err)
		}
		names := slices.Sorted(maps.Keys(entriesOf(t, cacheDir, []string{"versions"})))
		if len(names) != 1 {
			t.Fatalf("%s stored version reads %v, want one", op.name, names)
		}
		b, err := os.ReadFile(filepath.Join(cacheDir, names[0]))
		if err != nil {
			t.Fatal(err)
		}
		if key == "" {
			key, entry = names[0], b
			continue
		}
		if names[0] != key {
			t.Errorf("%s stored the version read as %s, the first op as %s", op.name, names[0], key)
		}
		if string(b) != string(entry) {
			t.Errorf("%s stored\n%s\nthe first op\n%s", op.name, b, entry)
		}
	}
}

// TestVersionsCacheKeyedByBuild pins that builds sharing one run cache each get their own version
// read.
func TestVersionsCacheKeyedByBuild(t *testing.T) {
	ops := versionOps()
	ctx := WithRunCacheDir(context.Background(), t.TempDir())
	var dirs []string
	for _, f := range versionsFixtures() {
		if f.files != nil {
			dirs = append(dirs, f.dir(t))
		}
	}
	counts := countComputes(t)
	for _, dir := range dirs {
		got := answersOf(t, ctx, dir, ops)
		want := answersOf(t, context.Background(), dir, ops)
		for _, op := range ops {
			if !reflect.DeepEqual(got[op.name], want[op.name]) {
				t.Errorf("%s of %s from the shared run cache:\n%+v\nwant\n%+v", op.name, dir, got[op.name], want[op.name])
			}
		}
	}
	if counts["versions"] != len(dirs) {
		t.Errorf("computed the version read %d times for %d builds; want each build's computed once", counts["versions"], len(dirs))
	}
}

// TestVersionsCacheFailureStoresNothing pins that a version read that fails stores nothing: every op
// fails each time it is asked, computing the read again, and once the build is there the next op
// computes and stores it.
func TestVersionsCacheFailureStoresNothing(t *testing.T) {
	ops := versionOps()
	dir := filepath.Join(t.TempDir(), "build")
	cacheDir := t.TempDir()
	ctx := WithRunCacheDir(context.Background(), cacheDir)
	counts := countComputes(t)
	for range 2 {
		for _, op := range ops {
			if _, err := op.do(ctx, dir); err == nil {
				t.Fatalf("%s over a missing build: want an error", op.name)
			}
		}
	}
	if res, err := WarmRunCache(ctx, plugin.WarmRunCacheRequest{BuildDir: dir}); err != nil || !slices.Contains(stepsOf(res), "versions=failed") {
		t.Fatalf("warm over a missing build = %v, %v; want its versions step failed", stepsOf(res), err)
	}
	if n := len(entriesOf(t, cacheDir, []string{"versions", "installsurfaces"})); n != 0 {
		t.Errorf("stored %d entries of a failed read", n)
	}
	if want := 2*len(ops) + 1; counts["versions"] != want {
		t.Errorf("computed the version read %d times over %d failed asks; want each to compute", counts["versions"], want)
	}

	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(versionsFixtureNamed(t, "complete").dir(t), dir); err != nil {
		t.Fatal(err)
	}
	before := counts["versions"]
	answersOf(t, ctx, dir, ops)
	if counts["versions"] != before+1 || len(entriesOf(t, cacheDir, []string{"versions"})) != 1 {
		t.Errorf("once the build is there the ops computed the version read %d times; want it computed and stored once", counts["versions"]-before)
	}
}

// TestVersionsCacheUndecodableEntry pins that an entry that does not decode is never replayed: the
// ops answer as from a cold cache, computing the read again, and leave the entry as it was, as for
// the parse products.
func TestVersionsCacheUndecodableEntry(t *testing.T) {
	ops := versionOps()
	dir := versionsFixtureNamed(t, "unparseable lock").dir(t)
	want := answersOf(t, WithRunCacheDir(context.Background(), t.TempDir()), dir, ops)
	cacheDir := t.TempDir()
	ctx := WithRunCacheDir(context.Background(), cacheDir)
	if _, err := versionTreeFor(ctx, dir); err != nil {
		t.Fatal(err)
	}
	corrupt := entriesOf(t, cacheDir, []string{"versions"})
	if len(corrupt) == 0 {
		t.Fatal("the read stored no entry to corrupt")
	}
	for n := range corrupt {
		if err := os.WriteFile(filepath.Join(cacheDir, n), []byte("{not json"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := answersOf(t, ctx, dir, ops)
	for _, op := range ops {
		if !reflect.DeepEqual(got[op.name], want[op.name]) {
			t.Errorf("%s over an undecodable entry:\n%+v\nwant\n%+v", op.name, got[op.name], want[op.name])
		}
	}
	for n := range corrupt {
		if b, err := os.ReadFile(filepath.Join(cacheDir, n)); err != nil || string(b) != "{not json" {
			t.Errorf("the undecodable entry %s now holds %q (read error %v); want it left unchanged", n, b, err)
		}
	}
}

// TestVersionsCacheNeedsRunCacheDir pins that without a run cache nothing is cached: a lock changed
// between two asks shows in the second answer, where with a run cache the second answer replays the
// first.
func TestVersionsCacheNeedsRunCacheDir(t *testing.T) {
	for _, tc := range []struct {
		name     string
		cacheDir func(t *testing.T) string
		replays  bool
	}{
		{name: "no run cache", cacheDir: func(*testing.T) string { return "" }},
		{name: "run cache", cacheDir: func(t *testing.T) string { return t.TempDir() }, replays: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := versionsFixtureNamed(t, "complete").dir(t)
			ctx := WithRunCacheDir(context.Background(), tc.cacheDir(t))
			req := plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: "left-pad"}
			before, err := ResolveDependencyVersions(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(dir, "package-lock.json")); err != nil {
				t.Fatal(err)
			}
			after, err := ResolveDependencyVersions(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			if replayed := reflect.DeepEqual(after, before); replayed != tc.replays {
				t.Errorf("after the lock was removed the answer replayed the first %v, want %v:\n%+v\nthen\n%+v", replayed, tc.replays, before, after)
			}
		})
	}
}

// TestVersionsCacheLossyTreeNotStored pins that a version read whose JSON encoding alters it (a
// lockfile name holding invalid UTF-8, which encoding/json turns into U+FFFD) is never stored: each
// op answers as from a cold cache, computing the read again, and the run cache holds no entry.
func TestVersionsCacheLossyTreeNotStored(t *testing.T) {
	dir := writeProgram(t, map[string]string{
		"package.json": "{\"name\":\"app\",\"version\":\"1.0.0\",\"dependencies\":{\"foo\xff\":\"^1.0.0\"}}",
		"yarn.lock":    "# yarn lockfile v1\n\n\nfoo\xff@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/foo/-/foo-1.0.0.tgz\"\n",
		"index.js":     "require('foo');\n",
	})
	tree, err := computeVersionTree(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(tree)
	if err != nil {
		t.Fatal(err)
	}
	var back versionTree
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(back, tree) {
		t.Fatal("the fixture's version read round-trips intact; it no longer exercises a lossy encoding")
	}

	ops := versionOps()
	for _, strict := range []bool{false, true} {
		for _, c := range []string{"foo\xff", "foo�"} {
			ops = append(ops, versionOp{fmt.Sprintf("ResolveDependencyVersions %q strict %v", c, strict), func(ctx context.Context, dir string) (any, error) {
				return ResolveDependencyVersions(ctx, plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: c, Strict: strict})
			}})
		}
	}
	cold := answersOf(t, context.Background(), dir, ops)
	cacheDir := t.TempDir()
	ctx := WithRunCacheDir(context.Background(), cacheDir)
	counts := countComputes(t)
	for i := range 2 {
		got := answersOf(t, ctx, dir, ops)
		for _, op := range ops {
			if !reflect.DeepEqual(got[op.name], cold[op.name]) {
				t.Errorf("call %d: %s with a run cache:\n%+v\nwant, as with none,\n%+v", i+1, op.name, got[op.name], cold[op.name])
			}
		}
	}
	if want := 2 * len(ops); counts["versions"] != want {
		t.Errorf("computed the version read %d times over %d asks; want each to compute", counts["versions"], want)
	}
	if n := len(entriesOf(t, cacheDir, []string{"versions"})); n != 0 {
		t.Errorf("stored %d version reads whose encoding alters them, want none", n)
	}
}
