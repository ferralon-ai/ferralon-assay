package jsanalysis

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// parseFixture is a build whose parse products carry every field the ops read. With partial set, a
// source and a package.json are symlinks to a directory, so the index and the ingresses are partial
// and the build packages unread.
func parseFixture(t *testing.T, partial bool) *depFixture {
	t.Helper()
	f := newDepFixture(t, map[string]string{
		"index.js":            bodyParserApp,
		"package.json":        `{"name":"app","version":"1.0.0","dependencies":{"body-parser":"1.19.0","express":"4.17.1"}}`,
		"lib/util.ts":         "export function helper(s: string) { return s.trim(); }\nexport class Box { open() { return 1; } }\n",
		"tools/package.json":  `{"name":"tools","version":"1.0.0","devDependencies":{"qs":"6.7.0"}}`,
		"tools/build.js":      "module.exports = function build() { return 0; };\n",
		"routes/api.js":       "const router = require('express').Router();\nrouter.get('/x', (req, res) => res.json({}));\nmodule.exports = router;\n",
		"package-lock.json":   `{"name":"app","lockfileVersion":3,"requires":true,"packages":{"":{"name":"app"},"node_modules/qs":{"version":"6.7.0"}}}`,
		"routes/handlers.mjs": "export const handle = (x) => x;\n",
	}, bodyParserPkg("node_modules/body-parser", "6.7.0"), qsPkg("node_modules/qs", "6.7.0"))
	if partial {
		if err := os.MkdirAll(filepath.Join(f.dir, "target"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, link := range []string{"bad.js", "sub/package.json"} {
			p := filepath.Join(f.dir, filepath.FromSlash(link))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(f.dir, "target"), p); err != nil {
				t.Skipf("symlink: %v", err)
			}
		}
	}
	return f
}

// TestParseProductsRoundTrip pins that each parse product survives its run-cache encoding with
// every field intact, on builds whose products are complete and partial.
func TestParseProductsRoundTrip(t *testing.T) {
	for _, partial := range []bool{false, true} {
		f := parseFixture(t, partial)
		index, err := indexSymbols(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		ingresses, err := findIngresses(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		bp, err := computeBuildPackages(context.Background(), f.dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(index.Symbols) == 0 || len(ingresses.Ingresses) == 0 || len(bp.inTree) == 0 || len(bp.declared) == 0 || len(bp.locked) == 0 {
			t.Fatalf("partial %v: a product is empty; the fixture no longer exercises its fields: %+v %+v %+v", partial, index, ingresses, bp)
		}
		for i, bpv := 0, reflect.ValueOf(bp); i < bpv.NumField(); i++ {
			if partial && bpv.Field(i).IsZero() {
				t.Errorf("buildPackages.%s is zero on the partial fixture; extend the fixture and buildPackagesJSON", bpv.Type().Field(i).Name)
			}
		}
		if partial && (index.Partiality.Complete || len(index.Partiality.Reasons) == 0 || ingresses.Partiality.Complete || !bp.unread) {
			t.Fatalf("the partial fixture's products are complete: %+v %+v unread %v", index.Partiality, ingresses.Partiality, bp.unread)
		}
		for _, tc := range []struct {
			name string
			v    any
		}{
			{"index", index},
			{"ingresses", ingresses},
			{"buildpackages", bp},
		} {
			b, err := json.Marshal(tc.v)
			if err != nil {
				t.Fatal(err)
			}
			got := reflect.New(reflect.TypeOf(tc.v))
			if err := json.Unmarshal(b, got.Interface()); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Elem().Interface(), tc.v) {
				t.Errorf("partial %v: %s round-trips to %+v, want %+v", partial, tc.name, got.Elem().Interface(), tc.v)
			}
		}
	}
}

// TestParseProductsParity pins that each op answers from the warm's parse products as it does from
// a cold cache, and reads them rather than computing its own, with and without a dependency cache.
func TestParseProductsParity(t *testing.T) {
	adv := warmAdvisories[0]
	ops := []struct {
		name  string
		kinds []string
		do    func(ctx context.Context, dir, depCache string) (any, error)
	}{
		{"IndexSymbols", []string{"index"}, func(ctx context.Context, dir, _ string) (any, error) {
			return IndexSymbols(ctx, plugin.IndexSymbolsRequest{BuildDir: dir})
		}},
		{"FindIngresses", []string{"ingresses"}, func(ctx context.Context, dir, _ string) (any, error) {
			return FindIngresses(ctx, plugin.FindIngressesRequest{BuildDir: dir})
		}},
		{"readBuildPackages", []string{"buildpackages"}, func(ctx context.Context, dir, _ string) (any, error) {
			return readBuildPackages(ctx, dir), nil
		}},
		{"ResolveDependencySymbols", []string{"index", "buildpackages"}, func(ctx context.Context, dir, depCache string) (any, error) {
			return ResolveDependencySymbols(ctx, plugin.ResolveSymbolsRequest{BuildDir: dir, VulnID: adv.vulnID, PURL: adv.purl, Package: adv.pkg,
				AdvisorySymbols: []string{adv.symbol}, DependencyCache: depCache})
		}},
		{"Reachability", []string{"ingresses"}, func(ctx context.Context, dir, depCache string) (any, error) {
			return Reachability(ctx, plugin.ReachabilityRequest{BuildDir: dir, VulnID: adv.vulnID, Symbols: []string{adv.sink}, Package: adv.pkg, DependencyCache: depCache})
		}},
		{"ComputeTaint", []string{"ingresses"}, func(ctx context.Context, dir, depCache string) (any, error) {
			return ComputeTaint(ctx, plugin.ComputeTaintRequest{BuildDir: dir, Sinks: []string{adv.sink}, DependencyCache: depCache})
		}},
	}
	for _, partial := range []bool{false, true} {
		f := parseFixture(t, partial)
		for _, depCache := range []string{"", f.diskCache(t)} {
			for _, op := range ops {
				t.Run(op.name, func(t *testing.T) {
					coldCounts := countComputes(t)
					cold, err := op.do(WithRunCacheDir(context.Background(), t.TempDir()), f.dir, depCache)
					if err != nil {
						t.Fatal(err)
					}
					for _, k := range op.kinds {
						if coldCounts[k] < 1 {
							t.Fatalf("partial %v, depCache %q: the cold op computed no %s; the fixture no longer exercises it", partial, depCache, k)
						}
					}

					ctx := WithRunCacheDir(context.Background(), t.TempDir())
					if _, err := WarmRunCache(ctx, plugin.WarmRunCacheRequest{BuildDir: f.dir, DependencyCache: depCache}); err != nil {
						t.Fatal(err)
					}
					counts := countComputes(t)
					warm, err := op.do(ctx, f.dir, depCache)
					if err != nil {
						t.Fatal(err)
					}
					for _, k := range op.kinds {
						if counts[k] != 0 {
							t.Errorf("partial %v, depCache %q: the op computed %s %d times after the warm", partial, depCache, k, counts[k])
						}
					}
					if !reflect.DeepEqual(warm, cold) {
						t.Errorf("partial %v, depCache %q: after the warm the op answers\n%+v\nwant, as from a cold cache,\n%+v", partial, depCache, warm, cold)
					}
				})
			}
		}
	}
}

// TestParseProductsKeyedByBuild pins that builds sharing one run cache each get their own parse
// products.
func TestParseProductsKeyedByBuild(t *testing.T) {
	a := writeProgram(t, map[string]string{"package.json": `{"name":"a","dependencies":{"x":"1"}}`, "a.js": "function alpha() {}\nmodule.exports = alpha;\n"})
	b := writeProgram(t, map[string]string{"package.json": `{"name":"b","dependencies":{"express":"4"}}`,
		"b.js": "const app = require('express')();\napp.get('/', (req, res) => res.end());\nfunction beta() {}\n"})
	ctx := WithRunCacheDir(context.Background(), t.TempDir())
	counts := countComputes(t)
	for _, dir := range []string{a, b} {
		cold := WithRunCacheDir(context.Background(), t.TempDir())
		for _, tc := range []struct {
			name string
			do   func(ctx context.Context) (any, error)
		}{
			{"index", func(ctx context.Context) (any, error) {
				return IndexSymbols(ctx, plugin.IndexSymbolsRequest{BuildDir: dir})
			}},
			{"ingresses", func(ctx context.Context) (any, error) {
				return FindIngresses(ctx, plugin.FindIngressesRequest{BuildDir: dir})
			}},
			{"buildpackages", func(ctx context.Context) (any, error) { return readBuildPackages(ctx, dir), nil }},
		} {
			got, err := tc.do(ctx)
			if err != nil {
				t.Fatal(err)
			}
			want, err := tc.do(cold)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s of %s from the shared run cache is\n%+v\nwant\n%+v", tc.name, filepath.Base(dir), got, want)
			}
		}
	}
	for _, k := range parseKinds {
		if counts[k] != 4 {
			t.Errorf("computed %s %d times; want each build's computed once in the shared cache and once cold", k, counts[k])
		}
	}
}

// TestParseProductsFailureStoresNothing pins that a parse product that fails to compute, or whose
// entry does not decode, is computed again rather than replayed.
func TestParseProductsFailureStoresNothing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
		kinds []string
	}{
		{name: "missing build", kinds: parseKinds},
		{name: "no sources", files: map[string]string{"package.json": `{"name":"a"}`}, kinds: []string{"index", "ingresses"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "build")
			if tc.files != nil {
				dir = writeProgram(t, tc.files)
			}
			cacheDir := t.TempDir()
			ctx := WithRunCacheDir(context.Background(), cacheDir)
			counts := countComputes(t)
			for range 2 {
				_, ierr := IndexSymbols(ctx, plugin.IndexSymbolsRequest{BuildDir: dir})
				_, gerr := FindIngresses(ctx, plugin.FindIngressesRequest{BuildDir: dir})
				_, berr := buildPackagesFor(ctx, dir)
				if ierr == nil || gerr == nil || (berr == nil) == (len(tc.kinds) == len(parseKinds)) {
					t.Fatalf("errors index %v, ingresses %v, build packages %v", ierr, gerr, berr)
				}
			}
			if n := len(entriesOf(t, cacheDir, tc.kinds)); n != 0 {
				t.Errorf("stored %d entries of failed products", n)
			}
			for _, k := range tc.kinds {
				if counts[k] != 2 {
					t.Errorf("computed %s %d times over two calls; want a failure recomputed", k, counts[k])
				}
			}
		})
	}

	t.Run("undecodable entry", func(t *testing.T) {
		dir := writeProgram(t, map[string]string{"package.json": `{"name":"a"}`, "a.js": "function alpha() {}\n"})
		want, err := indexSymbols(dir)
		if err != nil {
			t.Fatal(err)
		}
		cacheDir := t.TempDir()
		ctx := WithRunCacheDir(context.Background(), cacheDir)
		if _, err := IndexSymbols(ctx, plugin.IndexSymbolsRequest{BuildDir: dir}); err != nil {
			t.Fatal(err)
		}
		corrupt := entriesOf(t, cacheDir, []string{"index"})
		if len(corrupt) == 0 {
			t.Fatal("IndexSymbols stored no entry to corrupt")
		}
		for n := range corrupt {
			if err := os.WriteFile(filepath.Join(cacheDir, n), []byte("{not json"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		got, err := IndexSymbols(ctx, plugin.IndexSymbolsRequest{BuildDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("over an undecodable entry IndexSymbols answers %+v, want %+v", got, want)
		}
		for n := range corrupt {
			if b, err := os.ReadFile(filepath.Join(cacheDir, n)); err != nil || string(b) != "{not json" {
				t.Errorf("the undecodable entry %s now holds %q (read error %v); want it left unchanged", n, b, err)
			}
		}
	})
}

// TestParseProductLossyEncodingNotStored pins that a parse product whose JSON encoding alters it is
// returned as computed and never stored, like the version read. No build on disk reaches it here:
// ResolveInventory refuses a lockfile name that is not UTF-8, and encoding/json already replaces
// the bytes in a package.json's names, so the product is built by hand.
func TestParseProductLossyEncodingNotStored(t *testing.T) {
	want := buildPackages{inTree: map[string]bool{"app": true}, declared: map[string]bool{"foo\xff": true}, locked: map[string]bool{"pkg:npm/foo\xff": true}}
	cacheDir := t.TempDir()
	ctx := WithRunCacheDir(context.Background(), cacheDir)
	counts := countComputes(t)
	for i := range 2 {
		got, err := runCachedJSON(ctx, "buildpackages", []string{"/b"}, func() (buildPackages, error) { return want, nil })
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("call %d returned %+v, want %+v as computed", i+1, got, want)
		}
	}
	if counts["buildpackages"] != 2 {
		t.Errorf("computed the build packages %d times over 2 asks; want each to compute", counts["buildpackages"])
	}
	if n := len(entriesOf(t, cacheDir, []string{"buildpackages"})); n != 0 {
		t.Errorf("stored %d build packages whose encoding alters them, want none", n)
	}
}
