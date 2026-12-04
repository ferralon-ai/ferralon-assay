package goanalysis

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

const warmVulnID = "GO-2099-0001"

// warmStream is one package-level finding and no symbol finding for warmVulnID, so the advisory's
// result is a refutation of example.com/vulnmod that the library view checks.
const warmStream = `{"osv":{"id":"GO-2099-0001"}}
{"finding":{"osv":"GO-2099-0001","trace":[{"module":"example.com/vulnmod","version":"v0.0.0","package":"example.com/vulnmod"}]}}
`

// warmCase is a build and the library-entrypoints statement its advisory is assessed under.
type warmCase struct {
	name  string
	tree  map[string]string
	entry string // parsed by plugin.ParseLibraryEntrypoints; "" is auto
	// programViewRuns is whether the advisory's own Reachability runs the program view.
	programViewRuns bool
}

var warmCases = []warmCase{
	{
		// The refutation is checked against a file the build leaves out, which reads the leftout engine,
		// and stands scoped, so the advisory never runs the program view.
		name: "left-out file",
		tree: map[string]string{
			"go.mod":              "module example.com/m\n\ngo 1.22\n\nrequire example.com/vulnmod v0.0.0\n\nreplace example.com/vulnmod => ./_vulnmod\n",
			"main.go":             "package main\n\nimport \"example.com/vulnmod\"\n\nfunc main() { vulnmod.Safe() }\n",
			"prod.go":             "//go:build prod\n\npackage main\n\nimport \"example.com/vulnmod\"\n\nfunc init() { vulnmod.Bad() }\n",
			"_vulnmod/go.mod":     "module example.com/vulnmod\n\ngo 1.22\n",
			"_vulnmod/vulnmod.go": "package vulnmod\n\nfunc Safe() {}\n\nfunc Bad() {}\n",
		},
	},
	{
		// As "left-out file", in a build that ships no program.
		name: "left-out file, no program",
		tree: map[string]string{
			"go.mod":              "module example.com/m\n\ngo 1.22\n\nrequire example.com/vulnmod v0.0.0\n\nreplace example.com/vulnmod => ./_vulnmod\n",
			"lib/lib.go":          "package lib\n\nimport \"example.com/vulnmod\"\n\nfunc Run() { vulnmod.Safe() }\n",
			"lib/prod.go":         "//go:build prod\n\npackage lib\n\nimport \"example.com/vulnmod\"\n\nfunc init() { vulnmod.Bad() }\n",
			"_vulnmod/go.mod":     "module example.com/vulnmod\n\ngo 1.22\n",
			"_vulnmod/vulnmod.go": "package vulnmod\n\nfunc Safe() {}\n\nfunc Bad() {}\n",
		},
	},
	{
		// A declared library whose importable package reaches the module: the library view withholds
		// its refutation and the advisory runs the program view from cmd/tool.
		name: "library escape",
		tree: map[string]string{
			"go.mod":              "module example.com/m\n\ngo 1.22\n\nrequire example.com/vulnmod v0.0.0\n\nreplace example.com/vulnmod => ./_vulnmod\n",
			"_vulnmod/go.mod":     "module example.com/vulnmod\n\ngo 1.22\n",
			"_vulnmod/vulnmod.go": "package vulnmod\n\nfunc Bad() {}\n",
			"pkg/lib/lib.go":      "package lib\n\nimport \"example.com/vulnmod\"\n\nfunc Get() func() { return vulnmod.Bad }\n",
			"cmd/tool/main.go":    "package main\n\nfunc main() {}\n",
		},
		entry:           ".",
		programViewRuns: true,
	},
}

// notWarmed is the kinds WarmRunCache leaves to the advisory: those its own findings call for, and
// those that cost one go command each.
var notWarmed = []string{"govulncheck-programs-", "leftout-", "taint-", "modlist-", "goflagsblock-", "moddownload-", "forkresolve-", "sourceimports-"}

func (c warmCase) entrypoints(t *testing.T) *plugin.LibraryEntrypoints {
	t.Helper()
	if c.entry == "" {
		return nil
	}
	e, err := plugin.ParseLibraryEntrypoints(c.entry)
	if err != nil {
		t.Fatal(err)
	}
	return &e
}

// warmEntries is the run-cache entries in dir by name, lock files and temporaries left out.
func warmEntries(t *testing.T, dir string) map[string]bool {
	t.Helper()
	des, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, de := range des {
		if n := de.Name(); !strings.HasSuffix(n, ".lock") && !strings.HasSuffix(n, ".tmp") {
			out[n] = true
		}
	}
	return out
}

// hasKind reports whether entries holds one of kind. An entry's name is its kind, a dash and a hex
// digest, so the kind is what precedes the last dash.
func hasKind(entries map[string]bool, kind string) bool {
	for n := range entries {
		if i := strings.LastIndex(n, "-"); i >= 0 && n[:i] == kind {
			return true
		}
	}
	return false
}

// seedGovulncheck stores warmStream under the key Reachability reads, so no govulncheck runs.
func seedGovulncheck(t *testing.T, ctx context.Context, dir string) {
	t.Helper()
	if _, err := runCached(ctx, "govulncheck", append([]string{dir}, reachBaseEnv(ctx)...), func() ([]byte, error) {
		return []byte(warmStream), nil
	}); err != nil {
		t.Fatal(err)
	}
}

// advisoryOps runs every op of one advisory against dir that reads the run cache, as the pipeline
// asks for them, and returns its reachability result.
func advisoryOps(t *testing.T, ctx context.Context, dir string, entry *plugin.LibraryEntrypoints) plugin.ReachabilityResult {
	t.Helper()
	if _, err := ResolveDependencySymbols(ctx, plugin.ResolveSymbolsRequest{BuildDir: dir, PURL: "pkg:golang/example.com/vulnmod", AdvisorySymbols: []string{"Bad"}, VulnID: warmVulnID}); err != nil {
		t.Fatalf("ResolveDependencySymbols: %v", err)
	}
	res, err := Reachability(ctx, plugin.ReachabilityRequest{BuildDir: dir, VulnID: warmVulnID, LibraryEntrypoints: entry})
	if err != nil {
		t.Fatalf("Reachability: %v", err)
	}
	if _, err := ComputeTaint(ctx, plugin.ComputeTaintRequest{BuildDir: dir}); err != nil {
		t.Fatalf("ComputeTaint: %v", err)
	}
	return res
}

func stubProgramStream(t *testing.T, stream func() ([]byte, error)) {
	t.Helper()
	prev := programStream
	t.Cleanup(func() { programStream = prev })
	programStream = func(context.Context, string, []string, []string) ([]byte, error) { return stream() }
}

// TestWarmRunCacheKeyParity pins that the warm stores each entry under the key the advisory's own
// ops read it by: after a warm, they store nothing but the kinds the warm leaves to them, every entry
// a cold advisory stores the warm stored too, and the advisory's result is the cold one.
func TestWarmRunCacheKeyParity(t *testing.T) {
	for _, tc := range warmCases {
		t.Run(tc.name, func(t *testing.T) {
			stubProgramStream(t, func() ([]byte, error) { return []byte(warmStream), nil })
			dir := writeTree(t, tc.tree)
			entry := tc.entrypoints(t)

			coldDir := t.TempDir()
			cold := WithRunCacheDir(context.Background(), coldDir)
			seedGovulncheck(t, cold, dir)
			want := advisoryOps(t, cold, dir, entry)

			warmDir := t.TempDir()
			warm := WithRunCacheDir(context.Background(), warmDir)
			seedGovulncheck(t, warm, dir)
			res, err := WarmRunCache(warm, plugin.WarmRunCacheRequest{BuildDir: dir, LibraryEntrypoints: entry})
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range res.Steps {
				if s.Outcome == plugin.WarmFailed {
					t.Errorf("step %s failed: %s", s.Kind, s.Detail)
				}
			}
			warmed := warmEntries(t, warmDir)
			got := advisoryOps(t, warm, dir, entry)
			if (got.Refutation == nil) != (want.Refutation == nil) || (got.ProgramView == nil) != (want.ProgramView == nil) ||
				!slices.Equal(got.Partiality.Reasons, want.Partiality.Reasons) {
				t.Errorf("after the warm: refutation %+v, program view %+v, reasons %q; cold: %+v, %+v, %q",
					got.Refutation, got.ProgramView, got.Partiality.Reasons, want.Refutation, want.ProgramView, want.Partiality.Reasons)
			}
			if (want.ProgramView != nil) != tc.programViewRuns {
				t.Fatalf("program view = %+v, want it run = %v; the fixture no longer exercises it", want.ProgramView, tc.programViewRuns)
			}

			leftToAdvisory := func(n string) bool {
				return slices.ContainsFunc(notWarmed, func(k string) bool { return strings.HasPrefix(n, k) })
			}
			for n := range warmEntries(t, warmDir) {
				if !warmed[n] && !leftToAdvisory(n) {
					t.Errorf("the advisory's ops stored %s after the warm", n)
				}
			}
			coldEntries := warmEntries(t, coldDir)
			for n := range coldEntries {
				if !warmed[n] && !leftToAdvisory(n) {
					t.Errorf("a cold advisory stores %s, which the warm did not", n)
				}
			}
			for _, kind := range []string{"govulncheck", "reconcile", "symbolindex"} {
				if hasKind(coldEntries, kind) && !hasKind(warmed, kind) {
					t.Errorf("the warm stored no %s entry", kind)
				}
			}
		})
	}
}

// TestWarmRunCacheLeavesAdvisoryEntries pins that the warm runs no program view and stores none of
// the entries an advisory's own findings call for: the advisory computes its program view, once.
func TestWarmRunCacheLeavesAdvisoryEntries(t *testing.T) {
	tc := warmCases[2]
	dir := writeTree(t, tc.tree)
	entry := tc.entrypoints(t)
	cacheDir := t.TempDir()
	ctx := WithRunCacheDir(context.Background(), cacheDir)
	seedGovulncheck(t, ctx, dir)

	runs := 0
	stubProgramStream(t, func() ([]byte, error) {
		runs++
		return []byte(warmStream), nil
	})
	res, err := WarmRunCache(ctx, plugin.WarmRunCacheRequest{BuildDir: dir, LibraryEntrypoints: entry})
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, s := range res.Steps {
		kinds = append(kinds, s.Kind)
		if s.Detail == "" {
			t.Errorf("step %s carries no duration", s.Kind)
		}
	}
	if want := []string{"symbolindex", "govulncheck", "reconcile", "entryroots"}; !slices.Equal(kinds, want) {
		t.Errorf("steps = %q, want %q", kinds, want)
	}
	warmed := warmEntries(t, cacheDir)
	for _, kind := range []string{"govulncheck-programs", "leftout", "taint"} {
		if hasKind(warmed, kind) {
			t.Errorf("the warm stored a %s entry", kind)
		}
	}
	if runs != 0 {
		t.Fatalf("the warm ran the program view %d times", runs)
	}
	if got := advisoryOps(t, ctx, dir, entry); runs != 1 || got.ProgramView == nil {
		t.Errorf("the advisory ran the program view %d times (view %+v); want it computed once", runs, got.ProgramView)
	}
}

// TestWarmRunCacheNeedsRunCache pins that a warm without a run cache refuses rather than compute
// what nothing would keep.
func TestWarmRunCacheNeedsRunCache(t *testing.T) {
	if _, err := WarmRunCache(context.Background(), plugin.WarmRunCacheRequest{BuildDir: t.TempDir()}); err == nil {
		t.Fatal("want an error without a run cache")
	}
}
