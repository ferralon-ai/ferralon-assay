package goanalysis

import (
	"context"
	"fmt"
	"runtime"
	"slices"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// notShippedElements are the path elements below the module path that put a main package outside the
// build's shipped programs: examples and tests are run by hand or by the test suite, never shipped.
// Unlike autoExcludedElements, cmd is not one: a program under cmd is the usual shipped binary.
var notShippedElements = []string{"example", "examples", "test", "tests", "testdata"}

// programStream runs govulncheck over the shipped mains for the program view; a test swaps it.
var programStream = govulncheckStream

// shippedMains returns the main packages of pkgs that the build ships: a main package with compiled
// files, in a main module of the build, with no path element in notShippedElements below its module.
func shippedMains(pkgs []*packages.Package) []*packages.Package {
	var mains []*packages.Package
	for _, p := range pkgs {
		if !isMain(p) || p.Module == nil || !p.Module.Main {
			continue
		}
		rel := strings.TrimPrefix(p.PkgPath, p.Module.Path)
		if slices.ContainsFunc(strings.Split(rel, "/"), func(el string) bool { return slices.Contains(notShippedElements, el) }) {
			continue
		}
		mains = append(mains, p)
	}
	slices.SortFunc(mains, func(a, b *packages.Package) int { return strings.Compare(a.PkgPath, b.PkgPath) })
	return mains
}

// programView is the program view of one advisory: the same search as the library view, started only
// from the build's shipped programs, so a caller that imports the build's packages does not count.
// It answers only when the library view holds no refutation (res), because that view's refutation
// already stands for every caller; and only for a library view that has something for the program
// view to rule out: a refutation the library-entry checks withheld, or a path (evidence is the
// library view's result before those checks). The library view's result is never read to change it.
//
// The view is a refutation only when govulncheck, run over the shipped mains alone, finds the module
// and no call to its vulnerable functions, and every check that does not depend on who imports the
// build still passes, for each module the advisory was matched to (programRulesOut): the load is complete and its cgo state known, no file the build left out may
// call into the module, no call reflection makes may reach it, and the run declares no limit that says
// a step did not run (programRunPartial). The library-entry checks (withholdForLibraryEscape,
// withholdForUnsearchedMethods) are what the view leaves out, and the scope it reports says so. Any
// step that cannot be completed leaves the view empty: it never concludes from what it did not run.
func programView(ctx context.Context, res, evidence plugin.ReachabilityResult, scanned vulnScan, g reconcileGraph, buildDir string, env []string, load func() (*LoadResult, error)) *plugin.ProgramView {
	if res.Refutation != nil || scanned.partial != nil || scanned.vulnID == "" || len(scanned.findings) == 0 ||
		evidence.Refutation == nil && len(evidence.Paths) == 0 {
		return nil
	}
	library := moduleRefutation(scanned.findings, env)
	if library == nil {
		return nil
	}
	loaded, err := load()
	if err != nil || loaded.cgoUnresolved || incompleteLoad(loaded.Packages, nil) {
		return nil
	}
	mains := shippedMains(loaded.Packages)
	if len(mains) == 0 || !singleModule(mains) {
		return nil
	}
	patterns := make([]string, len(mains))
	for i, m := range mains {
		patterns[i] = m.PkgPath
	}
	if tracedFromMain(scanned.findings, patterns) && (g.ProgramReach == nil || len(g.ProgramReach.Dead) == 0) {
		return nil
	}
	out, err := runCached(ctx, "govulncheck-programs", append(append([]string{buildDir}, env...), patterns...), func() ([]byte, error) {
		return programStream(ctx, buildDir, env, patterns)
	})
	if err != nil {
		return nil
	}
	prog, err := parseFindings(out, scanned.vulnID)
	if err != nil {
		return nil
	}
	ruled := evidenceResult(prog.findings, g.CallGraph, env)
	reach := g.ReflectReach
	if ruled.Refutation == nil && len(ruled.Paths) > 0 {
		ruled, reach = prunedRefutation(prog.findings, g, env)
	}
	if ruled.Refutation == nil || len(ruled.Paths) > 0 || ruled.Refutation.Package != library.Package ||
		programRunPartial(ruled.Partiality, ruled.Refutation.Package) {
		return nil
	}
	run := ruled.Partiality
	ruled = withholdForLeftOutFiles(ctx, ruled, scanned, loaded.Packages, loaded.buildRelease(), buildDir, env)
	ruled = withholdForReflectReach(ruled, scanned, reach)
	if ruled.Refutation == nil {
		return nil
	}
	// The run found no call into any module, but the refutation names the first alone; every other
	// module the advisory was matched to is ruled out by the same checks, or the view is empty. A
	// module ruled out only for the scanned platform adds its scope to the view's detail.
	var scopes []string
	for _, m := range findingModules(slices.Concat(scanned.findings, prog.findings)) {
		if other := "pkg:golang/" + m; other != library.Package {
			scope, ok := programRulesOut(ctx, ruled, run, other, scanned, loaded, reach, buildDir, env)
			if !ok {
				return nil
			}
			scopes = append(scopes, scope)
		}
	}
	module := mains[0].Module.Path
	binaries := make([]string, len(mains))
	for i, m := range mains {
		binaries[i] = "."
		if rel := strings.TrimPrefix(strings.TrimPrefix(m.PkgPath, module), "/"); rel != "" {
			binaries[i] = rel
		}
	}
	refutation := *ruled.Refutation
	refutation.Detail = "started from the main and init of " + strings.Join(binaries, ", ") + " only: " + refutation.Detail + strings.Join(scopes, "")
	refutation.Assumptions = nil
	return &plugin.ProgramView{Module: module, Binaries: binaries, Refutation: refutation}
}

// programRulesOut reports whether the program view's checks hold for module, another module the
// advisory was matched to than the one ruled refutes: the run declares no limit that says a step did
// not run for it, and neither a file the build left out nor a call reflection makes may reach it.
// When the left-out-file check keeps the refutation only for the scanned platform, it returns the
// scope that check stated, for the view's detail to carry; any other change to the refutation does
// not rule the module out. run is the program run's partiality before those checks ran for the
// refuted module: a scope they kept the refutation with is that module's, not a step the run left
// undone for this one. reach is the bound the view rules reflection's calls out by.
func programRulesOut(ctx context.Context, ruled plugin.ReachabilityResult, run plugin.Partiality, module string, scanned vulnScan, loaded *LoadResult, reach map[string][]string, buildDir string, env []string) (string, bool) {
	if programRunPartial(run, module) {
		return "", false
	}
	r := *ruled.Refutation
	r.Package = module
	one := ruled
	one.Refutation = &r
	one = withholdForLeftOutFiles(ctx, one, scanned, loaded.Packages, loaded.buildRelease(), buildDir, env)
	one = withholdForReflectReach(one, scanned, reach)
	if one.Refutation == nil {
		return "", false
	}
	scope, ok := strings.CutPrefix(one.Refutation.Detail, r.Detail)
	if !ok || scope != "" && !strings.HasPrefix(scope, "; scope: decided for ") {
		return "", false
	}
	return scope, true
}

// inherentReasons are the run-wide limits the program run may declare and still answer: the call
// graph's reflection and interface dispatch, limits of the method on every scan
// (report.ClassifyPartialityReason). What reflection's calls reach is ruled on by
// withholdForReflectReach.
var inherentReasons = []string{plugin.PartialReasonReflection, plugin.PartialReasonDynamicDispatch}

// programRunPartial reports whether the program run's partiality says a step it rests on did not run
// for the refuted module (a PURL): a run-wide reason other than inherentReasons, or a scoped limit that
// is unbounded, or whose package or targets name the module, one it lies under, or one under it. The
// standard library is matched by no module path, so for it every scoped limit counts.
func programRunPartial(p plugin.Partiality, refuted string) bool {
	if slices.ContainsFunc(p.Reasons, func(r string) bool { return !slices.Contains(inherentReasons, r) }) {
		return true
	}
	module := strings.ToLower(packageFromPURL(refuted))
	return slices.ContainsFunc(p.Scoped, func(s plugin.ScopedReason) bool {
		if len(s.Targets) == 0 || module == "" || module == "stdlib" {
			return true
		}
		return slices.ContainsFunc(append([]string{s.Package}, s.Targets...), func(t string) bool {
			path := strings.ToLower(packageFromPURL(t))
			return path != "" && (underModule(path, module) || underModule(module, path))
		})
	})
}

// singleModule reports whether every package is in one module, so the binaries have one module to
// be named under.
func singleModule(pkgs []*packages.Package) bool {
	return !slices.ContainsFunc(pkgs, func(p *packages.Package) bool { return p.Module.Path != pkgs[0].Module.Path })
}

// tracedFromMain reports whether a symbol finding's entry point is in one of the packages: a program
// reaches the advisory's code, so the program view cannot rule it out and need not be run. A finding
// traced from elsewhere says nothing about the programs, since govulncheck reports one path per
// symbol, and a library's path may be the one it chose.
func tracedFromMain(findings []vulnFinding, pkgs []string) bool {
	return slices.ContainsFunc(findings, func(f vulnFinding) bool {
		return len(f.Trace) > 0 && f.Trace[0].Function != "" && slices.Contains(pkgs, f.Trace[len(f.Trace)-1].Package)
	})
}

// prunedRefutation rules on a program run that found call paths when every one of them runs through a
// function that branches on a dead field (g.ProgramReach.Dead): the branch only ever goes the way the
// field's zero value does, so that path may never run. It returns a refutation of the module the run
// matched, and the bound the view must then rule every module out by: everything the programs can
// run past those branches (g.ProgramReach.Symbols), reflection's calls included, in place of what
// reflection's calls alone reach. The view's other checks still apply. It returns no refutation when
// the bound is unknown or a path passes no such function.
func prunedRefutation(findings []vulnFinding, g reconcileGraph, env []string) (plugin.ReachabilityResult, map[string][]string) {
	if g.ProgramReach == nil {
		return plugin.ReachabilityResult{}, nil
	}
	fields, ok := deadOnEveryTrace(findings, g.ProgramReach.Dead)
	if !ok {
		return plugin.ReachabilityResult{}, nil
	}
	r := moduleRefutation(findings, env)
	if r == nil {
		return plugin.ReachabilityResult{}, nil
	}
	module, version := "", ""
	for _, f := range findings {
		if len(f.Trace) > 0 && "pkg:golang/"+f.Trace[0].Module == r.Package {
			module, version = f.Trace[0].Module, f.Trace[0].Version
			break
		}
	}
	named := fields
	if len(named) > 5 {
		named = append(slices.Clone(named[:5]), fmt.Sprintf("%d more", len(fields)-5))
	}
	r.Detail = fmt.Sprintf("govulncheck matched the advisory to %s %s, and every call path it found runs through a branch on %s, which no code in the build sets, so the branch only ever goes the way its zero value (false) does; past those branches, no code the programs can run reaches the vulnerable functions (GOOS=%s GOARCH=%s, %s, tests excluded)",
		module, version, strings.Join(named, ", "), envOr(env, "GOOS", runtime.GOOS), envOr(env, "GOARCH", runtime.GOARCH), tagsDetail(goflagsTags(env)))
	return plugin.ReachabilityResult{Partiality: reconcile(nil, g.CallGraph, false), Refutation: r}, g.ProgramReach.Symbols
}

// deadOnEveryTrace reports whether every symbol finding's trace passes a function that branches on a
// dead field, and returns those fields.
func deadOnEveryTrace(findings []vulnFinding, dead []deadBranch) ([]string, bool) {
	sites := map[string][]string{}
	for _, d := range dead {
		for _, fn := range d.Funcs {
			sites[fn] = append(sites[fn], d.Field)
		}
	}
	used := map[string]bool{}
	traced := false
	for _, f := range findings {
		if len(f.Trace) == 0 || f.Trace[0].Function == "" {
			continue
		}
		traced = true
		hit := false
		for _, fr := range f.Trace {
			for _, field := range sites[frameSymbol(fr)] {
				used[field] = true
				hit = true
			}
		}
		if !hit {
			return nil, false
		}
	}
	return sortedKeys(used), traced
}

// frameSymbol names a trace frame as programReach names a function: its package path, and "F" or
// "T.M" with any pointer and type arguments dropped; a function literal is named for the function
// declaring it.
func frameSymbol(fr vulnFrame) string {
	name, _, _ := strings.Cut(fr.Function, "$")
	if recv := strings.TrimPrefix(fr.Receiver, "*"); recv != "" {
		recv, _, _ = strings.Cut(recv, "[")
		name = recv + "." + name
	}
	return fr.Package + " " + name
}
