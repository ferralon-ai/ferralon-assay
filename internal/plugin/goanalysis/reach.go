package goanalysis

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa/ssautil"
	"golang.org/x/vuln/scan"

	"github.com/ferralon-ai/ferralon-assay/internal/brand"
	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// StackFrame is one frame of a govulncheck call stack, ordered ingress->sink.
// SCIP is the symbol's id emitted by the SAME emitter the call graph uses
// (packages.go / callgraph.go), so a derived trace shares an identity space with
// CallGraph edges by construction. IsEntry marks the frame as a recognized
// program entry point (the top of a complete stack). Package is the frame's import
// path as govulncheck reports it, or "" when it reports none.
type StackFrame struct {
	SCIP    string
	Package string
	IsEntry bool
}

// CallStack is one ordered ingress->sink path govulncheck reports for a vuln.
// Frames[0] is the entry point (when one was identified) and the final frame is
// the vulnerable sink symbol.
type CallStack struct {
	Frames []StackFrame
}

// stacksToReachPaths is the PURE derivation: each call stack -> one ReachPath.
// Sink is the bottom frame, carrying its import path, Ingress is the top frame
// ONLY when it is a recognized entry (otherwise empty, feeding the nil-Ingress
// CandidatePair), and Trace is the ordered SCIP ids ingress->sink. Empty stacks (module/package
// level findings with no symbol trace) produce no path. No I/O — hermetically
// testable with synthetic stacks.
func stacksToReachPaths(stacks []CallStack) []plugin.ReachPath {
	var paths []plugin.ReachPath
	for _, st := range stacks {
		if len(st.Frames) == 0 {
			continue
		}
		trace := make([]plugin.Symbol, len(st.Frames))
		for i, f := range st.Frames {
			trace[i] = sym(f.SCIP)
		}
		top := st.Frames[0]
		var ingress plugin.Symbol
		if top.IsEntry {
			ingress = sym(top.SCIP)
		}
		bottom := st.Frames[len(st.Frames)-1]
		sink := sym(bottom.SCIP)
		sink.Package = bottom.Package
		paths = append(paths, plugin.ReachPath{
			Sink:    sink,
			Ingress: ingress,
			Trace:   trace,
		})
	}
	return paths
}

// reconcile is the (pure) consistency check between the derived ReachPaths and
// the x/tools call graph. It folds in the call graph's own declared partiality,
// then:
//
//   - Every adjacent pair in a Trace must be an edge in the call graph. A trace
//     the broader graph cannot corroborate is an unknown gap, declared with
//     PartialReasonReachabilityUndetermined — never silently accepted.
//   - A ReachPath with no Ingress (reachable sink, no known entry) declares
//     PartialReasonNoIngress — never "not exploitable" (inv.5).
//   - The asymmetry rule (notReachable=true): when govulncheck reported a
//     symbol-level finding but no trace could be derived into a path, we do NOT
//     conclude "safe"/"unreachable". The gap is UNKNOWN, so we declare
//     PartialReasonReachabilityUndetermined (inv.5, §5.3/§6). A module-level-only
//     result is not this case: evidenceResult states it as a refutation.
//
// INVARIANT: reconcile mints no inherent-limit reason of its own. Every reason it
// adds here names something this run could not DETERMINE, and each one is a
// did-not-run disclosure (report.ClassifyPartialityReason). The genuine limits of
// the method — reflection, dynamic dispatch, cgo — are detected structurally by
// classifyFuncPartiality (callgraph.go) and reach this function only by being
// folded in from cg.Partiality.Reasons below. Minting them here instead would file
// an undetermined result under the quiet arm, which renders it as a clean scan.
func reconcile(paths []plugin.ReachPath, cg plugin.CallGraphResult, notReachable bool) plugin.Partiality {
	reasons := map[string]bool{}
	for _, r := range cg.Partiality.Reasons {
		reasons[r] = true
	}
	if !cg.Partiality.Complete {
		// A call graph that is itself partial cannot fully corroborate any trace.
		// Carry its incompleteness even when it listed no explicit reasons — the
		// cause is unknown, which is exactly what the undetermined code says. Scoped
		// limits are a stated cause, carried below.
		if len(cg.Partiality.Reasons) == 0 && len(cg.Partiality.Scoped) == 0 {
			reasons[plugin.PartialReasonReachabilityUndetermined] = true
		}
	}

	edges := make(map[[2]plugin.Symbol]bool, len(cg.Edges))
	for _, e := range cg.Edges {
		edges[[2]plugin.Symbol{e.Caller, e.Callee}] = true
	}

	for _, p := range paths {
		if p.Ingress == (plugin.Symbol{}) {
			reasons[plugin.PartialReasonNoIngress] = true
		}
		for i := 0; i+1 < len(p.Trace); i++ {
			if !edges[[2]plugin.Symbol{p.Trace[i], p.Trace[i+1]}] {
				reasons[plugin.PartialReasonReachabilityUndetermined] = true
				break
			}
		}
	}

	if notReachable {
		reasons[plugin.PartialReasonReachabilityUndetermined] = true
	}

	if len(reasons) == 0 && len(cg.Partiality.Scoped) == 0 {
		return plugin.Complete()
	}
	part := plugin.Partial(sortedKeys(reasons)...)
	part.Scoped = cg.Partiality.Scoped
	return part
}

// Reachability runs govulncheck as a LIBRARY (golang.org/x/vuln/scan) over
// req.BuildDir, parses its -json finding/trace stream, derives ReachPaths, and
// reconciles them against the x/tools call graph built from the same module.
//
// govulncheck's finding/trace types live in x/vuln/internal and are not
// importable, so the stream is decoded into LOCAL structs (vulnMessage/...)
// matching govulncheck's documented -json schema. A govulncheck FAILURE (build
// broke, non-zero exit, timeout) is a HARD error (inv.4) — never a silent empty
// result. ctx governs the run via scan.Command.
//
// When req.GoToolchain names the subject's toolchain, the govulncheck
// child runs under it via GOTOOLCHAIN, so both the advisory range match and the
// stdlib package graph are the SUBJECT's rather than the analyzer's. That request is
// best-effort by design: a toolchain that cannot be fetched, or that cannot build the
// module, falls back to the analyzer's own toolchain and reports what actually ran in
// ScanToolchain. It never fails the scan and never silently claims the subject was
// scanned — the caller decides what an empty path set is evidence of.
func Reachability(ctx context.Context, req plugin.ReachabilityRequest) (plugin.ReachabilityResult, error) {
	ctx, env, scanToolchain, scanned, err := reachScan(ctx, req)
	if err != nil {
		return plugin.ReachabilityResult{}, err
	}
	if req.MatchOnly {
		return matchOnlyResult(scanned, scanToolchain, req.MatchOutsideToolchain), nil
	}

	// The scanned tree is loaded at most once per run: the call graph comes from the run cache when
	// an earlier advisory built it, and otherwise from this load, which a refutation then reuses.
	load := sync.OnceValues(func() (*LoadResult, error) {
		return loadForBuild(ctx, req.BuildDir, req.GoToolchain, req.GoToolchainFloor)
	})
	var entry plugin.LibraryEntrypoints
	if req.LibraryEntrypoints != nil {
		entry = *req.LibraryEntrypoints
	}
	res, err := reconciledResult(ctx, scanned, req.BuildDir, env, load, entry)
	if err != nil {
		return plugin.ReachabilityResult{}, err
	}
	res.ScanToolchain = scanToolchain
	return unversionedOnPartialRun(res, scanned, req.Package), nil
}

// reachScan is Reachability's govulncheck run for req: the context every later step of Reachability
// runs under, the environment and toolchain the run resolved to, and what the run says about
// req.VulnID.
func reachScan(ctx context.Context, req plugin.ReachabilityRequest) (context.Context, []string, string, vulnScan, error) {
	ctx, err := withGoWork(ctx, req.GoWork)
	ctx = withStrict(ctx, req.Strict)
	if err != nil {
		return ctx, nil, "", vulnScan{}, err
	}
	baseEnv := reachBaseEnv(ctx)
	env, scanToolchain, switched := subjectToolchainEnv(ctx, baseEnv, req.BuildDir, req.GoToolchain)

	scanned, err := runGovulncheck(ctx, req, env, !switched)
	if err != nil && switched {
		// The subject's toolchain materialized but could not complete the scan — its stdlib
		// cannot build this module, or the older go command rejects the go.mod. Fall back to
		// the analyzer's toolchain: the scan must still produce a result (an aborted scan
		// would be a worse failure than a disclosed partial one), and ScanToolchain then
		// reports the analyzer's toolchain so no caller mistakes this for a subject scan.
		// The failed switched run is not cached, so every advisory retries it before reading the
		// cached fallback stream; that costs time only, and caching the failure would not be safe.
		env, scanToolchain, switched = baseEnv, goEnvVersion(ctx, req.BuildDir, baseEnv), false
		scanned, err = runGovulncheck(ctx, req, env, true)
	}
	return ctx, env, scanToolchain, scanned, err
}

// matchOnlyResult answers a MatchOnly request from one govulncheck run: AnalyzerMatched when the run
// reported the advisory at any level, since govulncheck reports an advisory only against a module
// version its database calls affected. A partial run still reports what it matched, and says it was
// partial in Partiality, so a caller never reads its silence as an absence. outsideToolchain counts
// only a finding whose vulnerable frame is in a module other than the standard library or the
// toolchain; a finding with no frame still counts.
func matchOnlyResult(scanned vulnScan, scanToolchain string, outsideToolchain bool) plugin.ReachabilityResult {
	res := plugin.ReachabilityResult{Partiality: plugin.Complete(), ScanToolchain: scanToolchain}
	if scanned.partial != nil {
		res.Partiality = plugin.Partial(plugin.PartialReasonToolFailure + ":govulncheck_partial_run")
	}
	res.AnalyzerMatched = slices.ContainsFunc(scanned.findings, func(f vulnFinding) bool {
		return !outsideToolchain || len(f.Trace) == 0 || f.Trace[0].Module != "stdlib" && f.Trace[0].Module != "toolchain"
	})
	return res
}

// reconciledResult turns one govulncheck run into the reachability result: it reconciles the
// findings against the build's call graph and withholds a refutation that files the build left out,
// exported methods govulncheck never searched, a library's callers, or a call reflection makes may
// contradict, and one for a load that could not tell whether the build has cgo on (cgoPinned). load
// supplies the loaded program, and is asked for it only to build the graph or to withhold a
// refutation. entry is the caller's statement of the build's library entry points.
func reconciledResult(ctx context.Context, scanned vulnScan, buildDir string, env []string, load func() (*LoadResult, error), entry plugin.LibraryEntrypoints) (plugin.ReachabilityResult, error) {
	// reconcile reads the graph's edges only to corroborate a path, so a result evidenceResult derives
	// no path for reads the summary instead. A result with a path reads the whole graph, every field
	// of it from the one edges entry.
	graph := reconcileCallGraph
	if len(stacksToReachPaths(findingsToStacks(scanned.findings))) == 0 {
		graph = reconcileSummaryGraph
	}
	g, err := graph(ctx, buildDir, scanned.partial.readImports(), load)
	if err != nil {
		return plugin.ReachabilityResult{}, fmt.Errorf("call graph for reconciliation: %w", err)
	}
	res, err := resultPerModule(ctx, scanned, g, buildDir, env, load, entry)
	if err != nil {
		return res, err
	}
	res = withReceiverGates(res, scanned.findings, g.ReceiverGates)
	return assumePluginsSeparate(statePluginScope(res)), nil
}

// resultFromGraph is reconciledResult over the reconcile graph g, for the first module the findings
// name (resultPerModule judges the others): the library view, and beside it the program view of the
// advisory, which rules on every module the findings name.
func resultFromGraph(ctx context.Context, scanned vulnScan, g reconcileGraph, buildDir string, env []string, load func() (*LoadResult, error), entry plugin.LibraryEntrypoints) (plugin.ReachabilityResult, error) {
	res, evidence, err := libraryView(ctx, scanned, g, buildDir, env, load, entry)
	if err != nil {
		return res, err
	}
	res.ProgramView = programView(ctx, res, evidence, scanned, g, buildDir, env, load)
	return res, nil
}

// libraryView is resultFromGraph without the program view: the result, and the evidence it was
// withheld from (evidenceResult before the library-entry checks). resultPerModule judges each other
// module by it alone, so the program view runs once per advisory.
func libraryView(ctx context.Context, scanned vulnScan, g reconcileGraph, buildDir string, env []string, load func() (*LoadResult, error), entry plugin.LibraryEntrypoints) (res, evidence plugin.ReachabilityResult, err error) {
	evidence = withholdForPartialRun(evidenceResult(scanned.findings, g.CallGraph, env), scanned)
	res = evidence
	if res.Refutation != nil {
		loaded, err := load()
		if err != nil {
			return plugin.ReachabilityResult{}, evidence, fmt.Errorf("load for withholding a refutation: %w", err)
		}
		entrypoints := resolveEntrypoints(loaded.Packages, entry, buildDir, strictFrom(ctx))
		res.EntryRoots = entrypoints.disclosure(loaded.Packages, buildDir)
		if loaded.cgoUnresolved {
			res.Refutation = nil
			res.Partiality = withReason(res.Partiality, plugin.PartialReasonCgoUnresolved)
		} else {
			res = withholdRefutation(ctx, res, scanned, loaded.Packages, loaded.buildRelease(), buildDir, env, entrypoints)
			res = restateNotImported(ctx, res, scanned, loaded.Packages, loaded.buildRelease(), buildDir, env)
			res.LibraryEntrypoints = entrypoints.record()
		}
	} else {
		res = withoutLoad(ctx, res, buildDir, entry, load)
	}
	// Every result passes here: the call graph this lane searches omits reflection's calls, so no
	// refutation and no Searched sink stands that those calls may contradict.
	return withholdForReflectReach(res, scanned, g.ReflectReach), evidence, nil
}

// restateNotImported restates a module refutation the withholds kept as
// analyzer_package_not_imported when no non-test file of the scanned module that `./...` covers (so
// not testdata, nor a directory whose name begins with `_` or `.`), under any build constraint other
// than `ignore` or a Go release the build cannot compile under, imports any of the advisory's
// vulnerable packages of that module:
// govulncheck matched the module alone, the advisory's entries list the module's vulnerable
// packages, the load is complete and holds none of them, and no file the build left out imports one
// (leftOutImporters). With no listed package, a package-level
// finding, an incomplete load, a left-out file that imports one, or a step of that check failing,
// the refutation keeps its basis. The detail names the packages and the load's cgo setting.
func restateNotImported(ctx context.Context, res plugin.ReachabilityResult, scanned vulnScan, pkgs []*packages.Package, release *releaseBound, buildDir string, env []string) plugin.ReachabilityResult {
	r := res.Refutation
	if r == nil || r.Basis != plugin.RefutationAnalyzerSymbolNotReached {
		return res
	}
	module, ok := strings.CutPrefix(r.Package, "pkg:golang/")
	if !ok || slices.ContainsFunc(scanned.findings, func(f vulnFinding) bool { return len(f.Trace) > 0 && f.Trace[0].Package != "" }) {
		return res
	}
	vulnerable := scanned.countingPackages(module)
	if len(vulnerable) == 0 || incompleteLoad(pkgs, scanned.partial.readImports()) {
		return res
	}
	loaded := newModuleReach(pkgs, module, vulnerable).loaded
	if slices.ContainsFunc(vulnerable, func(p string) bool { return loaded[p] != nil }) {
		return res
	}
	if found, failed := leftOutImporters(ctx, pkgs, module, vulnerable, release, buildDir, env); found || failed {
		return res
	}
	// The claim holds with cgo on or off, since the walk covers the files either setting drops. The
	// setting is resolved again only to name it in the detail.
	pinned, err := cgoPinned(ctx, buildDir, env)
	if err != nil {
		return res
	}
	names := vulnerable
	if len(names) > 5 {
		names = append(slices.Clone(names[:5]), fmt.Sprintf("%d more", len(vulnerable)-5))
	}
	restated := *r
	restated.Basis = plugin.RefutationAnalyzerPackageNotImported
	restated.Detail = fmt.Sprintf("%s; the build (CGO_ENABLED=%s) imports none of the advisory's vulnerable packages of %s, and neither does a non-test file it leaves out: %s",
		r.Detail, envOr(pinned, "CGO_ENABLED", ""), module, strings.Join(names, ", "))
	res.Refutation = &restated
	return res
}

// withholdForReflectReach drops a refutation, and every Searched sink, that a call reflection makes
// may contradict. govulncheck follows no such call, so when what those calls can reach (reflectReach)
// holds one of the advisory's vulnerable symbols, or that reach is unknown, the search that found no
// path never covered it. The result then declares reflection:call instead. A refutation that rests on
// the build importing none of the vulnerable packages (restateNotImported) stands whatever the reach:
// reflection calls only code the build compiles in.
func withholdForReflectReach(res plugin.ReachabilityResult, scanned vulnScan, reach map[string][]string) plugin.ReachabilityResult {
	if r := res.Refutation; r != nil && r.Basis != plugin.RefutationAnalyzerPackageNotImported {
		module, ok := strings.CutPrefix(r.Package, "pkg:golang/")
		if !ok || reflectMayReach(reach, scanned, module) {
			res.Refutation = nil
			res.Partiality = withReason(res.Partiality, plugin.PartialReasonReflectiveCall)
		}
	}
	if len(res.Searched) > 0 && searchedReflectMayReach(reach, scanned) {
		res.Searched = nil
		res.Partiality = withReason(res.Partiality, plugin.PartialReasonReflectiveCall)
	}
	return res
}

// reflectMayReach reports whether a call reflection makes may reach one of module's vulnerable
// symbols: the reach holds one, or it is unknown.
func reflectMayReach(reach map[string][]string, scanned vulnScan, module string) bool {
	return reach == nil || reflectReaches(reach, module, scanned.vulnerableSymbols(module))
}

// searchedReflectMayReach reports whether a call reflection makes may reach a vulnerable symbol of
// any module the scan names; with none named, which one a sink lies in is unknown, and it may.
func searchedReflectMayReach(reach map[string][]string, scanned vulnScan) bool {
	modules := map[string]bool{}
	for m := range scanned.imports {
		modules[m] = true
	}
	for _, f := range scanned.findings {
		if len(f.Trace) > 0 && f.Trace[0].Module != "" {
			modules[f.Trace[0].Module] = true
		}
	}
	if len(modules) == 0 {
		return true
	}
	for m := range modules {
		if reflectMayReach(reach, scanned, m) {
			return true
		}
	}
	return false
}

// withholdRefutation withholds res's refutation when files the build left out, exported methods
// govulncheck never searched, or a library's callers may contradict it. release bounds the Go release
// the build compiles under (LoadResult.buildRelease), or is nil when nothing does. entry is the
// build's resolved library entry points.
func withholdRefutation(ctx context.Context, res plugin.ReachabilityResult, scanned vulnScan, pkgs []*packages.Package, release *releaseBound, buildDir string, env []string, entry entrypoints) plugin.ReachabilityResult {
	res = withholdForLeftOutFiles(ctx, res, scanned, pkgs, release, buildDir, env)
	res = withholdForUnsearchedMethods(res, scanned, pkgs, entry)
	return withholdForLibraryEscape(res, scanned, pkgs, entry)
}

// withholdForUnsearchedMethods drops a refutation that exported methods govulncheck never searched
// (unsearchedMethods) may contradict. Only a method a caller of the build can invoke counts: an
// exported method of an exported package-level type, reached through a package of entry's entry
// points (countedMethods). When the package that declares one imports one of the refuted module's
// packages that count (countingPackages), directly or through other packages, the search that found
// no path never covered it.
// Reach is read off the import graph, never the call graph, which is what misses these methods.
// The result then declares unsearched_methods instead, and its Cause names the first such method,
// in package path and source order, and the entry package that made it count.
func withholdForUnsearchedMethods(res plugin.ReachabilityResult, scanned vulnScan, pkgs []*packages.Package, entry entrypoints) plugin.ReachabilityResult {
	r := res.Refutation
	if r == nil {
		return res
	}
	module, ok := strings.CutPrefix(r.Package, "pkg:golang/")
	m, found := unsearchedMethod{}, !ok
	if ok {
		m, found = unsearchedCaller(pkgs, entry, module, scanned.countingPackages(module))
	}
	if !found {
		return res
	}
	res.Refutation = nil
	res.Partiality = withReason(res.Partiality, plugin.PartialReasonUnsearchedMethods)
	if m.fn != nil {
		res.Partiality.Cause = fmt.Sprintf("unsearched method %s, reached through entry package %s, may call into %s", m.fn.FullName(), m.pkg.PkgPath, module)
	}
	return res
}

// countedMethods returns the unsearched methods a caller of the build can invoke: those of an
// exported package-level type of a package in entry's entry points. It filters each type that reaches
// a method, so a method an unexported type also reaches still counts through the exported one.
func countedMethods(pkgs []*packages.Package, entry entrypoints) []unsearchedMethod {
	inEntry := map[*packages.Package]bool{}
	for _, p := range entry.pkgs {
		inEntry[p] = true
	}
	return slices.DeleteFunc(unsearchedMethodsOf(pkgs), func(m unsearchedMethod) bool {
		return !inEntry[m.pkg] || !m.recv.Exported() || m.recv.Parent() != m.pkg.Types.Scope()
	})
}

// unsearchedCaller returns the first counted unsearched method that may call into module's packages that
// count: vulnerable, or every package of module when that is empty. A method whose declaring package
// the load does not hold counts.
func unsearchedCaller(pkgs []*packages.Package, entry entrypoints, module string, vulnerable []string) (unsearchedMethod, bool) {
	reach := newModuleReach(pkgs, module, vulnerable)
	for _, m := range countedMethods(pkgs, entry) {
		decl := reach.loaded[m.fn.Pkg().Path()]
		if decl == nil || reach.reachesModule(decl) {
			return m, true
		}
	}
	return unsearchedMethod{}, false
}

// withholdForLibraryEscape drops a refutation an importer of the build's packages may contradict.
// govulncheck searches only the calls the build's own packages make. A value an entry point hands its
// importer (a function, an interface value, a struct carrying either, through a result, an exported
// var or field, or an embedded type) can still run the module's code once the importer calls it, and
// that call is outside the search. So when any entry point reaches one of the refuted module's
// packages that count (countingPackages), or the entry points or their reach are unknown, the result
// declares library_escape instead. A refutation that stands only because the caller declared a
// package no entry point, or because the build was read as an application (entrypoints.mains), carries
// that as an assumption. A withhold the incomplete load contributes to declares tool_failure beside it.
func withholdForLibraryEscape(res plugin.ReachabilityResult, scanned vulnScan, pkgs []*packages.Package, entry entrypoints) plugin.ReachabilityResult {
	r := res.Refutation
	if r == nil {
		return res
	}
	module, ok := strings.CutPrefix(r.Package, "pkg:golang/")
	if !ok {
		res.Refutation = nil
		res.Partiality = withReason(res.Partiality, plugin.PartialReasonLibraryEscape)
		return res
	}
	vulnerable := scanned.countingPackages(module)
	incomplete := incompleteLoad(pkgs, scanned.partial.readImports())
	if len(entry.unmatchedIncludes()) > 0 || incomplete && !entry.removes() ||
		len(reaching(pkgs, entry.pkgs, incomplete, module, vulnerable)) > 0 {
		res.Refutation = nil
		res.Partiality = withReason(res.Partiality, plugin.PartialReasonLibraryEscape)
		if incomplete {
			res.Partiality = withReason(res.Partiality, plugin.PartialReasonToolFailure)
		}
		return res
	}
	// With the load complete, auto's own exclusions are the inferred rule and need no statement.
	// With it incomplete, auto alone withholds, so what stands rests on the declaration for every
	// importable package outside the entry points.
	left := entry.auto
	if incomplete {
		left = append(slices.Clone(entry.auto), entry.tightened...)
	}
	if left := reaching(pkgs, left, incomplete, module, vulnerable); len(left) > 0 {
		refutation := *r
		refutation.Assumptions = append(slices.Clone(r.Assumptions), entry.assumption(left, incomplete, module))
		res.Refutation = &refutation
	}
	return res
}

// incompleteLoad reports whether a package failed to load or type-check, so that its imports, and
// what reaches through them, may be incomplete. A package in known does not count: it, and every
// package importing it, lies in the partial run's Hidden closure, whose modules' refutations are
// withheld anyway (withholdForPartialRun, and reflectReachOf on why the rest stand).
func incompleteLoad(pkgs []*packages.Package, known []string) bool {
	incomplete := false
	packages.Visit(pkgs, nil, func(p *packages.Package) {
		if (p.Types == nil || len(p.Errors) > 0) && !slices.Contains(known, p.PkgPath) {
			incomplete = true
		}
	})
	return incomplete
}

// reaching returns the packages of set that reach module's packages that count (vulnerable, or every
// package of module when that is empty), or all of set when the load is incomplete.
func reaching(pkgs, set []*packages.Package, incomplete bool, module string, vulnerable []string) []*packages.Package {
	if incomplete || len(set) == 0 {
		return set
	}
	reach := newModuleReach(pkgs, module, vulnerable)
	return slices.DeleteFunc(slices.Clone(set), func(p *packages.Package) bool { return !reach.reachesModule(p) })
}

type strictKey struct{}

// withStrict carries the request's strict mode to the entry-point resolution.
func withStrict(ctx context.Context, strict bool) context.Context {
	return context.WithValue(ctx, strictKey{}, strict)
}

func strictFrom(ctx context.Context) bool {
	v, _ := ctx.Value(strictKey{}).(bool)
	return v
}

// entrypoints is the build's library entry points: the packages code outside the build may import
// and call, resolved from the caller's statement.
type entrypoints struct {
	decl plugin.LibraryEntrypoints
	// pkgs are the entry points.
	pkgs []*packages.Package
	// auto are the entry points auto infers with nothing declared, less those in pkgs: the
	// packages a declaration took out.
	auto []*packages.Package
	// tightened are the importable packages neither in pkgs nor auto: those auto's own rule
	// (autoExcludedElements) leaves out.
	tightened []*packages.Package
	// matched holds each declared path, "!" kept on an exclusion, that matched a package.
	matched map[string]bool
	// mains are the build's application mains (applicationMains) when they alone are the entry
	// points: auto with nothing declared, on a complete load of a build that ships one. Every package
	// auto would otherwise take is then in auto.
	mains []*packages.Package
}

// autoExcludedElements are the path elements below the module path that put a package outside auto's
// entry points: programs, examples and tests, which no importer is expected to build on.
var autoExcludedElements = []string{"cmd", "example", "examples", "test", "tests", "testdata"}

// resolveEntrypoints resolves the caller's statement against the build's packages. Auto's entry
// points are the importable packages (importable) outside autoExcludedElements; with nothing declared,
// a complete load of a build that ships an application main (applicationMains) is read as an
// application instead, and auto takes no package: the mains are the entry points. A declared path is
// matched against the package's directory relative to decl.Base, or buildDir when that is empty,
// and counts as matched only when it covers an importable package. A package whose directory cannot
// be placed there keeps auto's answer, and is an entry point under a path list. strict withholds the
// application reading from auto.
func resolveEntrypoints(pkgs []*packages.Package, decl plugin.LibraryEntrypoints, buildDir string, strict bool) entrypoints {
	e := entrypoints{decl: decl, matched: map[string]bool{}}
	base := decl.Base
	if base == "" {
		base = buildDir
	}
	root, rootErr := filepath.EvalSymlinks(base)
	for _, p := range pkgs {
		if !importable(p) {
			continue
		}
		dir, placed := "", false
		if rootErr == nil {
			dir, placed = relDir(root, p.Dir)
		}
		if placed {
			for _, inc := range decl.Include {
				if plugin.Under(dir, inc) {
					e.matched[inc] = true
				}
			}
			for _, exc := range decl.Exclude {
				if plugin.Under(dir, exc) {
					e.matched["!"+exc] = true
				}
			}
		}
		auto := !autoExcluded(p)
		switch {
		case e.isEntrypoint(dir, placed, auto):
			e.pkgs = append(e.pkgs, p)
		case auto:
			e.auto = append(e.auto, p)
		default:
			e.tightened = append(e.tightened, p)
		}
	}
	// The known packages of a partial run are not excused here: the reading holds for the whole run,
	// so it must not turn on which advisory's search went partial.
	// A strict request reads auto as a library: no clearance rests on the application assumption.
	if !strict && !decl.Declared() && !incompleteLoad(pkgs, nil) {
		if mains := applicationMains(pkgs); len(mains) > 0 {
			e.mains = mains
			e.auto, e.pkgs = append(e.auto, e.pkgs...), nil
		}
	}
	return e
}

// applicationMains returns the shipped mains (shippedMains) that read a build as an application: a
// main at its module's root or under its cmd directory, in a build of one main module. A main
// elsewhere (a benchmark, an interop client, a profiling tool, a generator under internal, hack or
// tools) ships beside a library as often as beside a program, so it leaves the library reading in
// place. So does a workspace of several main modules, where a library module may sit beside a tool's.
// Unlike shippedMains, which the program view can afford to widen, every main counted here makes a
// refutation easier to keep.
func applicationMains(pkgs []*packages.Package) []*packages.Package {
	if !oneMainModule(pkgs) {
		return nil
	}
	var mains []*packages.Package
	for _, p := range shippedMains(pkgs) {
		rel := strings.TrimPrefix(strings.TrimPrefix(p.PkgPath, p.Module.Path), "/")
		if rel == "" || rel == "cmd" || strings.HasPrefix(rel, "cmd/") {
			mains = append(mains, p)
		}
	}
	return mains
}

// oneMainModule reports whether every package of pkgs in a main module is in the same one.
func oneMainModule(pkgs []*packages.Package) bool {
	main := ""
	for _, p := range pkgs {
		switch {
		case p.Module == nil || !p.Module.Main:
		case main == "":
			main = p.Module.Path
		case p.Module.Path != main:
			return false
		}
	}
	return true
}

// isEntrypoint reports whether an importable package in dir is an entry point. auto is auto's answer.
func (e entrypoints) isEntrypoint(dir string, placed, auto bool) bool {
	switch {
	case e.decl.Mode == plugin.LibraryEntrypointsNone:
		return false
	case !placed:
		return auto || e.decl.Mode == plugin.LibraryEntrypointsPaths
	case slices.ContainsFunc(e.decl.Exclude, func(x string) bool { return plugin.Under(dir, x) }):
		return false
	case slices.ContainsFunc(e.decl.Include, func(x string) bool { return plugin.Under(dir, x) }):
		return true
	}
	return auto && e.decl.Mode != plugin.LibraryEntrypointsPaths
}

// relDir returns dir relative to root, slash-separated, when it lies inside root.
func relDir(root, dir string) (string, bool) {
	if dir == "" {
		return "", false
	}
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

// autoExcluded reports whether an element of p's path below its module path is one of
// autoExcludedElements. A package with no module to measure from is not excluded.
func autoExcluded(p *packages.Package) bool {
	if p.Module == nil {
		return false
	}
	rel, ok := strings.CutPrefix(p.PkgPath, p.Module.Path)
	if !ok {
		return false
	}
	return slices.ContainsFunc(strings.Split(rel, "/"), func(el string) bool { return slices.Contains(autoExcludedElements, el) })
}

// removes reports whether the declaration took a package auto infers out of the entry points: none,
// a path list, or an exclusion that matched a package. auto with paths added only adds.
func (e entrypoints) removes() bool {
	switch e.decl.Mode {
	case plugin.LibraryEntrypointsNone, plugin.LibraryEntrypointsPaths:
		return true
	}
	return slices.ContainsFunc(e.decl.Exclude, func(x string) bool { return e.matched["!"+x] })
}

// unmatchedIncludes returns the declared entry-point paths that matched no package: the caller named
// an entry point the build does not hold, so which packages it meant is unknown.
func (e entrypoints) unmatchedIncludes() []string {
	return slices.DeleteFunc(slices.Clone(e.decl.Include), func(p string) bool { return e.matched[p] })
}

// record is the resolved set as the result reports it.
func (e entrypoints) record() *plugin.ResolvedLibraryEntrypoints {
	rec := &plugin.ResolvedLibraryEntrypoints{
		Ecosystem: "golang",
		Source:    plugin.LibraryEntrypointsSourceAuto,
		Input:     e.decl.String(),
		Packages:  pkgPaths(e.pkgs),
		Unmatched: e.unmatchedIncludes(),
	}
	switch {
	case e.decl.Declared():
		rec.Source = plugin.LibraryEntrypointsSourceDeclared
	case len(e.mains) > 0:
		rec.Source = plugin.LibraryEntrypointsSourceMains
	}
	for _, x := range e.decl.Exclude {
		if !e.matched["!"+x] {
			rec.Unmatched = append(rec.Unmatched, "!"+x)
		}
	}
	return rec
}

// assumption states the declaration a refutation rests on: that code outside the build imports none of
// left, the packages outside the entry points that reach module. Read as an application, it names the
// reading, how many mains it rests on, and the statement that reads the build as a library instead.
func (e entrypoints) assumption(left []*packages.Package, incomplete bool, module string) string {
	names := pkgPaths(left)
	if len(names) > 5 {
		names = append(names[:5], fmt.Sprintf("%d more", len(left)-5))
	}
	target := module
	if module == "stdlib" {
		target = "a vulnerable standard-library package"
	}
	verb := "reach"
	if incomplete {
		verb = "may reach (the load is incomplete)"
	}
	if len(e.mains) > 0 {
		noun := "main packages"
		if len(e.mains) == 1 {
			noun = "main package"
		}
		return fmt.Sprintf("library-entrypoints %q: treated as an application: %d %s; no code outside the build imports %s, which %s %s; library mode: go:library=.",
			e.decl.String(), len(e.mains), noun, strings.Join(names, ", "), verb, target)
	}
	return fmt.Sprintf("library-entrypoints %q: no code outside the build imports %s, which %s %s",
		e.decl.String(), strings.Join(names, ", "), verb, target)
}

// pkgPaths returns the sorted import paths of pkgs.
func pkgPaths(pkgs []*packages.Package) []string {
	paths := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		paths = append(paths, p.PkgPath)
	}
	slices.Sort(paths)
	return paths
}

// importable reports whether code outside the build's module can import p: it is not a main
// package, and no element of its path below the module path is internal, which only the module's
// own packages can import. Those callers are the build's mains, whose calls govulncheck searches.
// An internal element in the module path itself still admits importers from other modules under
// its parent, so it does not count.
func importable(p *packages.Package) bool {
	if isMain(p) {
		return false
	}
	rel := p.PkgPath
	if p.Module != nil {
		rel = strings.TrimPrefix(rel, p.Module.Path)
	}
	return !slices.Contains(strings.Split(rel, "/"), "internal")
}

// isMain reports whether p is a main package with files the build compiles; a directory holding
// only a test in package main is no program.
func isMain(p *packages.Package) bool {
	return p.Name == "main" && len(p.GoFiles) > 0
}

// withholdForLeftOutFiles drops a refutation that files the build left out may contradict: a file
// for another GOOS or GOARCH, or behind a build tag, that may call into the advisory's vulnerable
// packages in the refuted module (countingPackages) was never traced, so the refutation holds only
// for builds that leave it out. The result then declares excluded_files instead, or the
// localisations of it naming the assembly, //go:linkname, cgo #include or unresolved name the file
// reaches, and
// tool_failure beside it when the check withholds because one of its own steps failed. An advisory
// that lists no vulnerable package in the module, or lists the module once with none, makes every
// package of it count. When every such file is one that build constraints alone leave out and the
// check traced each with nothing failing closed, the refutation is kept with its scope stated and
// the result declares excluded_files:build_constraint instead (see leftOutCallers).
func withholdForLeftOutFiles(ctx context.Context, res plugin.ReachabilityResult, scanned vulnScan, pkgs []*packages.Package, release *releaseBound, buildDir string, env []string) plugin.ReachabilityResult {
	r := res.Refutation
	if r == nil {
		return res
	}
	module, ok := strings.CutPrefix(r.Package, "pkg:golang/")
	if !ok {
		res.Refutation = nil
		res.Partiality = withReason(res.Partiality, plugin.PartialReasonExcludedFiles)
		return res
	}
	counts, reasons, failed, constrained := leftOutCallers(ctx, pkgs, module, scanned.countingPackages(module), scanned.vulnerableSymbols(module), release, buildDir, env)
	if !counts {
		if constrained == 0 {
			return res
		}
		// Every file that may call into the module is one the scan's build configuration leaves out by
		// its build constraints, and the engine traced each with nothing failing closed. The refutation
		// stands for the scanned platform: it keeps, saying so, and the limit is declared beside it for
		// a caller that accepts that scope to clear.
		kept := *r
		kept.Detail = fmt.Sprintf("%s; scope: decided for GOOS=%s GOARCH=%s with %s only, and %d file(s) built only for other platforms or build tags may call into %s and were not analyzed, so other platforms were not checked",
			r.Detail, envOr(env, "GOOS", runtime.GOOS), envOr(env, "GOARCH", runtime.GOARCH), tagsDetail(goflagsTags(env)), constrained, module)
		res.Refutation = &kept
		res.Partiality = withReason(res.Partiality, plugin.PartialReasonExcludedFilesBuildConstraint)
		return res
	}
	res.Refutation = nil
	if len(reasons) == 0 {
		reasons = []string{plugin.PartialReasonExcludedFiles}
	}
	for _, reason := range reasons {
		res.Partiality = withReason(res.Partiality, reason)
	}
	if failed {
		res.Partiality = withReason(res.Partiality, plugin.PartialReasonToolFailure)
	}
	return res
}

// evidenceResult turns one advisory's govulncheck findings into the reachability result.
//
// govulncheck's findings for one advisory are cumulative: a module finding when the build
// requires an affected version, a package finding when it imports a vulnerable package, a symbol
// finding (with a trace) when a vulnerable function is reachable. So the finding levels say how
// far it got:
//
//   - no finding at all: govulncheck has nothing to say about this advisory here. It may not know
//     the advisory, may disagree that the version is affected, or may never have analyzed the
//     module (a test-only or tool dependency is outside the graph it loads). Its silence is not a
//     search, so the result declares advisory_unknown_to_analyzer.
//   - module/package findings and no symbol finding: it matched the advisory to the build and
//     traced no call to the vulnerable functions — a refutation of that module, valid for the
//     platform and build tags it ran under, which the Detail names. Reachability withholds it
//     when files the build left out may call into the module.
//   - symbol findings it could not turn into a path: unknown, never "safe".
func evidenceResult(findings []vulnFinding, cg plugin.CallGraphResult, env []string) plugin.ReachabilityResult {
	stacks := findingsToStacks(findings)
	paths := stacksToReachPaths(stacks)
	symbolLevel := len(stacks) > 0

	res := plugin.ReachabilityResult{
		Partiality: reconcile(paths, cg, symbolLevel && len(paths) == 0),
		Paths:      paths,
	}
	switch {
	case len(findings) == 0:
		res.Partiality = withReason(res.Partiality, plugin.PartialReasonAdvisoryUnknownToAnalyzer)
	case !symbolLevel:
		res.Refutation = moduleRefutation(findings, env)
	}
	return res
}

// moduleRefutation states govulncheck's module-level evidence as a refutation of the module it
// matched. An advisory spanning several modules refutes the first in path order; resultPerModule
// refutes the others, and the gate matches each against the packages the advisory names.
func moduleRefutation(findings []vulnFinding, env []string) *plugin.Refutation {
	modules := findingModules(findings)
	if len(modules) == 0 {
		return nil
	}
	return moduleRefutationOf(findings, findings, modules[0], env)
}

// moduleRefutationOf states govulncheck's module-level evidence as a refutation of module, one of
// the modules matched: the version the first of matched states, whether a vulnerable package is
// imported in the run that found imports, and the platform and build tags the run used.
func moduleRefutationOf(matched, imports []vulnFinding, module string, env []string) *plugin.Refutation {
	imported := slices.ContainsFunc(imports, func(f vulnFinding) bool {
		return len(f.Trace) > 0 && f.Trace[0].Module == module && f.Trace[0].Package != ""
	})
	use := "a vulnerable package is not imported"
	if imported {
		use = "a vulnerable package is imported"
	}
	return &plugin.Refutation{
		Basis:   plugin.RefutationAnalyzerSymbolNotReached,
		Package: "pkg:golang/" + module,
		Detail: fmt.Sprintf("govulncheck matched the advisory to %s %s and found no call path to its vulnerable functions; %s %s",
			module, matchedVersion(matched, module), use, platformDetail(env)),
	}
}

// matchedVersion is the first version findings state for module, or "".
func matchedVersion(findings []vulnFinding, module string) string {
	for _, f := range findings {
		if len(f.Trace) > 0 && f.Trace[0].Module == module && f.Trace[0].Version != "" {
			return f.Trace[0].Version
		}
	}
	return ""
}

// platformDetail names the platform and build tags a run used.
func platformDetail(env []string) string {
	return fmt.Sprintf("(GOOS=%s GOARCH=%s, %s, tests excluded)", envOr(env, "GOOS", runtime.GOOS), envOr(env, "GOARCH", runtime.GOARCH), tagsDetail(goflagsTags(env)))
}

// tagsDetail names the build tags a run used.
func tagsDetail(tags []string) string {
	if len(tags) == 0 {
		return "default build tags"
	}
	return "build tags from GOFLAGS: " + strings.Join(tags, ",")
}

// withReason adds reason to p, which then is no longer complete.
func withReason(p plugin.Partiality, reason string) plugin.Partiality {
	for _, r := range p.Reasons {
		if r == reason {
			return p
		}
	}
	reasons := append(append([]string(nil), p.Reasons...), reason)
	slices.Sort(reasons)
	out := plugin.Partial(reasons...)
	out.Scoped = p.Scoped
	out.Cause = p.Cause
	return out
}

// envOr returns the last value env assigns to key, else def.
func envOr(env []string, key, def string) string {
	for i := len(env) - 1; i >= 0; i-- {
		if v, ok := strings.CutPrefix(env[i], key+"="); ok && v != "" {
			return v
		}
	}
	return def
}

// reachBaseEnv is the child environment every govulncheck run starts from.
//
// govulncheck loads packages via go/packages, which spawns `go list` with THIS Env
// (x/vuln passes cfg.env straight through to packages.Config.Env). The analyzed module
// loads under the build's own workspace (withGoWork), NEVER one the plugin process happens
// to sit inside — e.g. an enclosing repository's go.work when assessing an in-repo corpus
// repro — mirroring LoadProgram (packages.go). GOWORK is set LOCALLY here rather than left to
// the process-global GOWORK=off set at plugin entry (cmd/assay-plugin-go/main.go): an unset
// cmd.Env would default to os.Environ() and lose the build's workspace.
func reachBaseEnv(ctx context.Context) []string {
	return analyzerEnv(ctx)
}

// subjectToolchainEnv resolves the child environment for a run the caller wants executed under
// the subject's toolchain `wanted`, returning that environment, the toolchain the run will
// actually execute under, and whether a toolchain switch is in effect.
//
// Four outcomes, and the distinction between the middle two is why this is not a bare env append:
//
//   - No request (`wanted` empty — the flag is off, the subject's toolchain is only a lower bound,
//     or this is any lane other than Go): return the base environment verbatim and an EMPTY
//     scanToolchain. Empty is what makes the caller unable to read the run as a subject scan, and
//     no `go env` probe is performed, so a flag-off run is byte-identical to today's.
//   - The analyzer is ALREADY on the subject's toolchain: return the base environment untouched.
//     Pinning GOTOOLCHAIN would be a needless behavior change — it also disables the auto
//     switch-UP that a go.mod requiring a newer release depends on — and the run is already a
//     full-fidelity subject scan, so there is nothing to buy.
//   - The toolchain switch works: return the pinned environment. `go env GOVERSION` under the
//     candidate environment is both the probe and the fetch — Go downloads the toolchain on
//     demand — so a version that cannot be fetched fails here rather than mid-scan, and the
//     switch is CONFIRMED to have taken effect rather than assumed.
//   - Anything else (no network, no such release, a `go` that cannot run): return the base
//     environment and the analyzer's own toolchain. Not an error: the caller's contract is that
//     an unhonored request degrades to a disclosed partial, never to a failed scan.
func subjectToolchainEnv(ctx context.Context, baseEnv []string, buildDir, wanted string) (env []string, scanToolchain string, switched bool) {
	if wanted == "" {
		return baseEnv, "", false
	}
	local := goEnvVersion(ctx, buildDir, baseEnv)
	// Sameness is checked BEFORE loadability on purpose: an analyzer already running on the
	// subject's toolchain is a full-fidelity subject scan whatever that toolchain is, because the
	// loader is then running under itself.
	if sameGoToolchain(local, wanted) {
		return baseEnv, wanted, false
	}
	release, ok := parseGoRelease(wanted)
	if !ok || !release.loadable() {
		// Nothing to try. Below the loader floor the fetch would succeed and the scan would then
		// fail anyway, so declining here saves a ~60MB download whose only outcome is this same
		// fallback.
		return baseEnv, local, false
	}
	candidate := make([]string, len(baseEnv), len(baseEnv)+1)
	copy(candidate, baseEnv)
	candidate = append(candidate, "GOTOOLCHAIN="+release.toolchain())
	if got := goEnvVersion(ctx, buildDir, candidate); sameGoToolchain(got, wanted) {
		return candidate, wanted, true
	}
	return baseEnv, local, false
}

// govulncheckEnv is env with GOVERSION set to the release the go command uses in buildDir.
// govulncheck matches standard-library advisories against GOVERSION, and without one in its
// environment asks `go env GOVERSION` in the process's working directory, not in buildDir: under
// GOTOOLCHAIN=auto that is the installed release, while the packages it loads are the ones the
// module's go and toolchain lines select. Setting it keeps the advisory match and the loaded
// standard library on one release. When the release cannot be resolved env is returned as is; the
// load then fails for the same reason.
func govulncheckEnv(ctx context.Context, buildDir string, env []string) []string {
	v := goEnvVersion(ctx, buildDir, env)
	if v == "" {
		return env
	}
	return append(slices.Clip(env), "GOVERSION="+v)
}

// goEnvVersion reports `go env GOVERSION` for buildDir under env — the release the go command
// would actually use there, which under the default GOTOOLCHAIN=auto depends on the module's own
// directives and is therefore a property of the directory, not of the installed binary. Any
// failure (no go on PATH, an unfetchable pinned toolchain, a cancelled context) yields "": an
// unknown toolchain, never a guess.
func goEnvVersion(ctx context.Context, buildDir string, env []string) string {
	cmd := exec.CommandContext(ctx, "go", "env", "GOVERSION")
	cmd.Dir = buildDir
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// loadForBuild loads dir for reconciling its findings. toolchain, when set, is the subject's own
// Go toolchain and so the build's; floor, when set, is a release no build of the subject is below.
func loadForBuild(ctx context.Context, dir, toolchain, floor string) (*LoadResult, error) {
	loaded, err := LoadProgram(ctx, dir)
	if err == nil {
		loaded.buildGoVersion = toolchain
		loaded.buildGoFloor = floor
	}
	return loaded, err
}

// sameGoToolchain reports whether two Go version strings name the same release. It compares
// NORMALIZED forms because the same release has two spellings in the wild — a pre-1.21 initial
// release reports "go1.17" where the toolchain fact carries "go1.17.0" — and a string compare
// would call those different and fetch a toolchain that is already installed.
func sameGoToolchain(a, b string) bool {
	ra, oka := parseGoRelease(a)
	rb, okb := parseGoRelease(b)
	return oka && okb && ra == rb
}

// goRelease is a plain Go release version. It exists because the same release has three different
// spellings that all matter here: the canonical three-segment form the toolchain fact carries, the
// form `go env GOVERSION` prints, and the form that names a downloadable toolchain.
type goRelease struct{ major, minor, patch int }

// parseGoRelease parses a Go release version ("go1.17", "go1.21.3"). ok is false for anything with
// no release identity — a devel or prerelease build ("devel go1.27-abc123", "go1.22rc1"), or junk —
// so such a toolchain is never declared equal to a requested release, and is never requested.
//
// This is deliberately a LOCAL parser rather than a reach into pipeline's version package: the
// analyzer subprocess owns its own comparisons (inv.8 keeps the dependency edge pointing this way),
// and what it needs — release equality and a download spelling — is not what the U7 comparator needs.
func parseGoRelease(s string) (goRelease, bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), "go")
	if !ok || rest == "" {
		return goRelease{}, false
	}
	segs := strings.Split(rest, ".")
	if len(segs) < 2 || len(segs) > 3 {
		return goRelease{}, false
	}
	nums := make([]int, 3)
	for i, seg := range segs {
		n, err := strconv.Atoi(seg)
		if err != nil || n < 0 {
			return goRelease{}, false
		}
		nums[i] = n
	}
	return goRelease{major: nums[0], minor: nums[1], patch: nums[2]}, true
}

// less reports whether r is an earlier release than o.
func (r goRelease) less(o goRelease) bool {
	if r.major != o.major {
		return r.major < o.major
	}
	if r.minor != o.minor {
		return r.minor < o.minor
	}
	return r.patch < o.patch
}

// loaderMinMinor is the oldest Go 1.x minor whose `go list` the bundled go/packages loader can
// drive, and therefore the oldest subject toolchain this analysis can run under. Below it the
// toolchain fetch succeeds and the scan then fails on a flag the older go command does not have,
// which is a fallback with a large download attached rather than a different outcome.
//
// Verified empirically against the loader in this module rather than inferred from release notes:
//
//	go1.22.12, go1.21.0, go1.20.14, go1.20.9  →  scan completes
//	go1.19                                    →  "flag provided but not defined: -pgo"
//	go1.18.10, go1.17.1                       →  `invalid boolean value "Name,ImportPath,…" for -json`
//
// Raising the vendored x/tools does not lower this floor; only a loader that stops emitting those
// flags would. If that ever happens, the constant moves and nothing else does.
const loaderMinMinor = 20

// loadable reports whether the bundled package loader can drive this release's `go list`.
func (r goRelease) loadable() bool {
	if r.major != 1 {
		// Go 2 does not exist. If it ever does, assume its go command is at least as capable as
		// the floor rather than silently refusing every subject on it.
		return r.major > 1
	}
	return r.minor >= loaderMinMinor
}

// toolchain renders the release as a GOTOOLCHAIN value that names a real downloadable toolchain.
//
// The wrinkle it exists for: Go changed release naming in 1.21. The initial release of a pre-1.21
// minor is "go1.20", NOT "go1.20.0" — there is no golang.org/toolchain module version by the latter
// name, so pinning the canonical three-segment form would ask for a toolchain that cannot exist and
// degrade a perfectly scannable subject to a fallback. From 1.21 on the ".0" IS the release name.
func (r goRelease) toolchain() string {
	if r.patch == 0 && r.major == 1 && r.minor < 21 {
		return fmt.Sprintf("go%d.%d", r.major, r.minor)
	}
	return fmt.Sprintf("go%d.%d.%d", r.major, r.minor, r.patch)
}

// runGovulncheck performs one govulncheck run under env and returns what it says about req.VulnID.
// A govulncheck FAILURE (build broke, non-zero exit, timeout) is a HARD error (inv.4) — never a
// silent empty result; only the caller may decide that a failure under a switched toolchain is
// retryable. settle lets the run cache keep a settled failure; the caller withholds it for a run it
// may retry. A settled failure is answered by a partial run when one can be made
// (govulncheckOrPartial); the result says so in its partial field.
func runGovulncheck(ctx context.Context, req plugin.ReachabilityRequest, env []string, settle bool) (vulnScan, error) {
	out, partial, err := govulncheckOrPartial(ctx, req.BuildDir, env, settle, func() ([]byte, error) {
		return govulncheckStream(ctx, req.BuildDir, env, []string{"./..."})
	}, func(failure error) ([]byte, error) {
		return partialGovulncheck(ctx, req.BuildDir, env, failure)
	})
	if err != nil {
		return vulnScan{}, err
	}

	scanned, err := parseFindings(out, req.VulnID)
	if err != nil {
		return vulnScan{}, fmt.Errorf("parse govulncheck json: %w", err)
	}
	scanned.partial = partial
	scanned.stream = out
	return scanned, nil
}

// govulncheckCached returns the govulncheck stream for buildDir under env, running stream only when
// the run cache holds neither the stream nor, when settle is set, a settled failure. The scan covers
// every advisory govulncheck knows for the tree; the advisory is selected only when the stream is
// parsed. So one stream per tree and environment answers every advisory, and a failure that tree and
// environment reproduce fails every advisory with the same error.
func govulncheckCached(ctx context.Context, buildDir string, env []string, settle bool, stream func() ([]byte, error)) ([]byte, error) {
	key := append([]string{buildDir}, env...)
	return runCached(ctx, "govulncheck", key, func() ([]byte, error) {
		if !settle {
			return stream()
		}
		if err := replayGovulncheckFailure(ctx, buildDir, key); err != nil {
			return nil, err
		}
		out, err := stream()
		var failed *govulncheckError
		if errors.As(err, &failed) && failed.settled {
			recordGovulncheckFailure(ctx, key, failed)
		}
		return out, err
	})
}

// govulncheckError is a govulncheck run that failed after it started. settled marks a failure that
// every later run over the same tree and environment in this scan reproduces (see
// settledLoadFailure), so the run cache may answer those runs with it. The text need not repeat
// exactly — cgo compiles a package's files in parallel and reports whichever fails first — so a
// replay carries the settling run's text, one of the texts a fresh run could have produced.
type govulncheckError struct {
	buildDir string
	cause    error
	stderr   string
	settled  bool
	perrs    []packages.Error // a replay's package errors, which its cause no longer carries
}

func (e *govulncheckError) Error() string {
	return fmt.Sprintf("govulncheck failed (%q): %v: %s", e.buildDir, e.cause, e.stderr)
}

func (e *govulncheckError) Unwrap() error { return e.cause }

// govulncheckFailureKind names the run cache entry that holds a settled govulncheck failure. It is
// a separate entry from the stream under the same key, so a stream is never read as a failure nor a
// failure as a stream.
const govulncheckFailureKind = "govulncheck-failure"

// govulncheckFailureMarker identifies a settled failure record; an entry without it is no record.
// A record under an earlier marker carries no package errors, so a replay of it could not rebuild
// the partial run; it is no record either, and the next run settles the failure afresh.
const govulncheckFailureMarker = "govulncheck-settled-failure/v2"

type govulncheckFailureRecord struct {
	Marker        string                 `json:"marker"`
	Cause         string                 `json:"cause"`
	Stderr        string                 `json:"stderr"`
	PackageErrors []recordedPackageError `json:"package_errors"`
}

// recordedPackageError is what a partial run reads of a package error (unloadablePackages).
type recordedPackageError struct {
	Pos string `json:"pos"`
	Msg string `json:"msg"`
}

// recordGovulncheckFailure stores a settled failure for key with the package errors that bound its
// partial run. A failure without them is not stored, since its replay could bound no partial run. A
// record that cannot be written only costs the next run its replay.
func recordGovulncheckFailure(ctx context.Context, key []string, failed *govulncheckError) {
	dir := RunCacheDir(ctx)
	perrs := failurePackageErrors(failed)
	if dir == "" || len(perrs) == 0 {
		return
	}
	rec := govulncheckFailureRecord{Marker: govulncheckFailureMarker, Cause: failed.cause.Error(), Stderr: failed.stderr}
	for _, pe := range perrs {
		rec.PackageErrors = append(rec.PackageErrors, recordedPackageError{Pos: pe.Pos, Msg: pe.Msg})
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	writeRunCacheEntry(dir, govulncheckFailureKind, runCachePath(dir, govulncheckFailureKind, key), b)
}

// replayGovulncheckFailure returns the settled failure stored for key, carrying the message and the
// package errors of the run that settled it, or nil when none is stored. A record that carries no
// package errors is none.
func replayGovulncheckFailure(ctx context.Context, buildDir string, key []string) error {
	dir := RunCacheDir(ctx)
	if dir == "" {
		return nil
	}
	b, err := os.ReadFile(runCachePath(dir, govulncheckFailureKind, key))
	if err != nil {
		return nil
	}
	var rec govulncheckFailureRecord
	if json.Unmarshal(b, &rec) != nil || rec.Marker != govulncheckFailureMarker || len(rec.PackageErrors) == 0 {
		return nil
	}
	failed := &govulncheckError{buildDir: buildDir, cause: errors.New(rec.Cause), stderr: rec.Stderr, settled: true}
	for _, pe := range rec.PackageErrors {
		failed.perrs = append(failed.perrs, packages.Error{Pos: pe.Pos, Msg: pe.Msg})
	}
	return failed
}

// failurePackageErrors returns the package errors of a govulncheck failure: those its load reported,
// or, for a replayed failure, those its record kept.
func failurePackageErrors(err error) []packages.Error {
	if perrs := loadPackageErrors(err); len(perrs) > 0 {
		return perrs
	}
	var failed *govulncheckError
	if errors.As(err, &failed) {
		return failed.perrs
	}
	return nil
}

// goVulnDBEnv names the vulnerability database govulncheck reads, passed as its -db: a URL such as
// file:///path/to/db. Unset or empty, govulncheck reads its default, https://vuln.go.dev. It is read
// from the run's env, which is also the run cache key, so runs against different databases never
// share a stream.
const goVulnDBEnv = brand.EnvPrefix + "_GO_VULN_DB"

// govulncheckArgs is govulncheck's command line over patterns in buildDir under env.
func govulncheckArgs(buildDir string, env, patterns []string) []string {
	args := []string{"-C", buildDir, "-json", "-mode=source", "-scan=symbol"}
	if db := envValue(env, goVulnDBEnv); db != "" {
		args = append(args, "-db", db)
	}
	return append(args, patterns...)
}

// envValue is the value env gives key, the last setting winning as it does for a process; "" when
// env does not set it.
func envValue(env []string, key string) string {
	for i := len(env) - 1; i >= 0; i-- {
		if k, v, ok := strings.Cut(env[i], "="); ok && k == key {
			return v
		}
	}
	return ""
}

// govulncheckStream runs govulncheck over patterns in buildDir under env and returns its -json
// stream.
func govulncheckStream(ctx context.Context, buildDir string, env, patterns []string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := scan.Command(ctx, govulncheckArgs(buildDir, env, patterns)...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Env = govulncheckEnv(ctx, buildDir, env)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("govulncheck start (%q): %w", buildDir, err)
	}
	if err := cmd.Wait(); err != nil {
		// govulncheck signals "vulnerabilities found" via an error with
		// ExitCode()==3, and a clean scan via ExitCode()==0 — both are SUCCESS;
		// the findings are in stdout. Any other ExitCode, or a plain error
		// (build broke, ctx cancelled, DB unreachable), is a HARD failure
		// (inv.4) — never a silent empty result.
		var ec interface{ ExitCode() int }
		if !errors.As(err, &ec) || (ec.ExitCode() != 0 && ec.ExitCode() != 3) {
			return nil, &govulncheckError{
				buildDir: buildDir,
				cause:    err,
				stderr:   strings.TrimSpace(stderr.String()),
				settled:  settledLoadFailure(ctx, err) && packagesResolveOffline(ctx, buildDir, env),
			}
		}
	}
	return stdout.Bytes(), nil
}

// settledLoadFailure reports whether err is a govulncheck failure whose cause lies in the packages
// themselves: the package load ran to completion and go/packages reported errors on the loaded
// packages (a cgo header that is missing, a type error). govulncheck loads before it makes any
// vulnerability database request, so no database answer is part of such a failure. Excluded are a
// cancelled or expired ctx, anything killed by a signal or starved of a machine resource, and any
// load that did not complete — a go command that failed outright reaches govulncheck as a plain
// error, not as package errors.
func settledLoadFailure(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	var ec interface{ ExitCode() int }
	if errors.As(err, &ec) && ec.ExitCode() == -1 {
		return false
	}
	perrs := loadPackageErrors(err)
	if len(perrs) == 0 {
		return false
	}
	for _, pe := range perrs {
		msg := strings.ToLower(pe.Msg)
		for _, transient := range transientLoadFaults {
			if strings.Contains(msg, transient) {
				return false
			}
		}
	}
	return true
}

// transientLoadFaults are texts in a package error that name a fault of the machine rather than of
// the packages, so the same load could succeed on a retry. They are lower case: a message is
// lowered before matching, since cc and ld report errno in libc's capitalised form.
var transientLoadFaults = []string{
	"signal: ",
	"resource temporarily unavailable",
	"no space left on device",
	"too many open files",
	"cannot allocate memory",
	"out of memory",
}

var packageErrorsType = reflect.TypeFor[[]packages.Error]()

// loadPackageErrors returns the package errors a failed govulncheck load carries in err's chain.
// x/vuln reports them in a type it does not export, as its Errors field; nothing else in the chain
// has that field.
func loadPackageErrors(err error) []packages.Error {
	for ; err != nil; err = errors.Unwrap(err) {
		v := reflect.ValueOf(err)
		if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
			continue
		}
		if f := v.Elem().FieldByName("Errors"); f.IsValid() && f.Type() == packageErrorsType && f.CanInterface() {
			return f.Interface().([]packages.Error)
		}
	}
	return nil
}

// packagesResolveOffline reports whether every package a govulncheck load of buildDir reads
// resolves from local files: `go list` of the same packages under env, with module fetching turned
// off, reports no error. A package error of the failed load then cannot be a module fetch that a
// later run might complete; what remains (cgo, type checking) reads only files already on disk. An
// error that only says a //go:embed pattern matched no file is not one a fetch completes either
// (onlyEmbedPatternMisses).
func packagesResolveOffline(ctx context.Context, buildDir string, env []string) bool {
	cmd := exec.CommandContext(ctx, "go", "list", "-e", "-deps", "-f", "{{with .Error}}{{.Err}}{{end}}", "./...")
	cmd.Dir = buildDir
	cmd.Env = append(slices.Clone(env), "GOPROXY=off")
	out, err := cmd.Output()
	return err == nil && onlyEmbedPatternMisses(out)
}

// reconcileGraph is the call graph Reachability reconciles paths against, with what reflection's
// calls reach (reflectReach) by package path and symbol name. ReflectReach is nil when it is unknown.
type reconcileGraph struct {
	CallGraph    plugin.CallGraphResult `json:"call_graph"`
	ReflectReach map[string][]string    `json:"reflect_reach"`
	// ReceiverGates are the build's interface call edges into a receiver only code behind a branch
	// on a never-written field makes interface values of (receiverGatesOf).
	ReceiverGates []receiverGate `json:"receiver_gates,omitempty"`
}

// reconcileSummary is the part of a reconcileGraph a result with no path reads: reconcile reads
// edges only to corroborate a path. ID names the compute that wrote it; the reconcile marker entry
// holds the same ID only after that compute stored an edges entry of this key. A later compute may
// replace that edges entry, so a trusted summary relies on every compute of a key building the same
// graph, as every reader of the edges entry already does.
type reconcileSummary struct {
	ID           string              `json:"id"`
	Partiality   plugin.Partiality   `json:"partiality"`
	ReflectReach map[string][]string `json:"reflect_reach"`
}

// reconcileKey is the run-cache key of every reconcile entry for buildDir under known, which is as
// reflectReachOf takes it. The program load reads the process environment and the build's GOWORK,
// so that is part of it.
func reconcileKey(ctx context.Context, buildDir string, known []string) []string {
	return append([]string{buildDir, "known=" + strings.Join(known, ",")}, analyzerEnv(ctx)...)
}

// reconcileCallGraph returns the call graph Reachability reconciles paths against, built from load
// once per tree per scan through the run cache. Reflection's calls are bounded per advisory
// (withholdForReflectReach), so the graph does not declare them run-wide. The compute that stores the
// graph then stores its summary (reconcileSummaryGraph): the edges entry, then the marker, then the
// summary, each through a rename and each only once the one before it is stored. known is as
// reflectReachOf takes it. As in runCached, one process at a time computes a key: the scan's warm
// builds the graph while the advisory passes run, and two cold builds hold two program loads.
func reconcileCallGraph(ctx context.Context, buildDir string, known []string, load func() (*LoadResult, error)) (reconcileGraph, error) {
	dir := RunCacheDir(ctx)
	key := reconcileKey(ctx, buildDir, known)
	if dir != "" {
		path := runCachePath(dir, "reconcile", key)
		if b, err := os.ReadFile(path); err == nil {
			return decodeReconcileGraph(b)
		}
		if unlock := lockRunCacheEntry(ctx, path); unlock != nil {
			defer unlock()
			if b, err := os.ReadFile(path); err == nil {
				return decodeReconcileGraph(b)
			}
		} else if err := ctx.Err(); err != nil {
			return reconcileGraph{}, err
		}
	}
	b, err := computeReconcileGraph(load, known)
	if err != nil {
		return reconcileGraph{}, err
	}
	if dir == "" {
		return decodeReconcileGraph(b)
	}
	return storeReconcileGraph(dir, key, b)
}

// storeReconcileGraph decodes the graph one compute encoded as b and stores it in the run cache in
// dir under key: the edges entry, then its summary.
func storeReconcileGraph(dir string, key []string, b []byte) (reconcileGraph, error) {
	g, err := decodeReconcileGraph(b)
	if err != nil {
		return reconcileGraph{}, err
	}
	if writeRunCacheEntry(dir, "reconcile", runCachePath(dir, "reconcile", key), b) {
		storeReconcileSummary(dir, key, g)
	}
	return g, nil
}

// computeReconcileGraph builds the reconcile graph from load and encodes it as the edges entry holds it.
func computeReconcileGraph(load func() (*LoadResult, error), known []string) ([]byte, error) {
	loaded, err := load()
	if err != nil {
		return nil, err
	}
	cg, err := callGraphDeclaring(loaded, "vta", declaredRunWide)
	if err != nil {
		return nil, err
	}
	// The whole program, dependencies' bodies included, is built once for both of its readers.
	sp, err := buildSSAWith(loaded, ssautil.AllPackages)
	if err != nil {
		return nil, err
	}
	reasons, reach := reflectReachIn(sp, loaded, known)
	for _, r := range reasons {
		if declaredRunWide(r) {
			cg.Partiality = withReason(cg.Partiality, r)
		}
	}
	return json.Marshal(reconcileGraph{CallGraph: cg, ReflectReach: reach, ReceiverGates: receiverGatesOf(sp, loaded, known)})
}

func decodeReconcileGraph(b []byte) (reconcileGraph, error) {
	var g reconcileGraph
	if err := json.Unmarshal(b, &g); err != nil {
		return reconcileGraph{}, fmt.Errorf("decode cached call graph: %w", err)
	}
	return g, nil
}

// storeReconcileSummary stores g's summary under a fresh compute id: the marker first, then the
// summary, so a summary the marker names was written after the edges entry of the same compute.
func storeReconcileSummary(dir string, key []string, g reconcileGraph) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return
	}
	id := hex.EncodeToString(raw[:])
	s, err := json.Marshal(reconcileSummary{ID: id, Partiality: g.CallGraph.Partiality, ReflectReach: g.ReflectReach})
	if err != nil {
		return
	}
	if writeRunCacheEntry(dir, "reconcile-marker", runCachePath(dir, "reconcile-marker", key), []byte(id)) {
		writeRunCacheEntry(dir, "reconcile-summary", runCachePath(dir, "reconcile-summary", key), s)
	}
}

// reconcileSummaryGraph returns the reconcile graph without its edges, for a result with no path.
// It reads the summary when the marker names it and the edges entry is present, and otherwise falls
// back to the whole graph.
func reconcileSummaryGraph(ctx context.Context, buildDir string, known []string, load func() (*LoadResult, error)) (reconcileGraph, error) {
	if dir := RunCacheDir(ctx); dir != "" {
		if s, ok := readReconcileSummary(dir, reconcileKey(ctx, buildDir, known)); ok {
			return reconcileGraph{CallGraph: plugin.CallGraphResult{Partiality: s.Partiality}, ReflectReach: s.ReflectReach}, nil
		}
	}
	return reconcileCallGraph(ctx, buildDir, known, load)
}

// readReconcileSummary returns the cached summary for key, and whether it can be trusted: it decodes,
// the marker holds its id, and the edges entry is present.
func readReconcileSummary(dir string, key []string) (reconcileSummary, bool) {
	b, err := os.ReadFile(runCachePath(dir, "reconcile-summary", key))
	if err != nil {
		return reconcileSummary{}, false
	}
	var s reconcileSummary
	if err := json.Unmarshal(b, &s); err != nil {
		return reconcileSummary{}, false
	}
	marker, err := os.ReadFile(runCachePath(dir, "reconcile-marker", key))
	if err != nil || s.ID == "" || string(marker) != s.ID {
		return reconcileSummary{}, false
	}
	if _, err := os.Stat(runCachePath(dir, "reconcile", key)); err != nil {
		return reconcileSummary{}, false
	}
	return s, true
}

// --- LOCAL structs for govulncheck's -json stream schema ---
// Field names/tags mirror x/vuln/internal/govulncheck (Message/Finding/Frame)
// verbatim; that package is internal and cannot be imported.

type vulnMessage struct {
	OSV     *vulnOSV     `json:"osv,omitempty"`
	Finding *vulnFinding `json:"finding,omitempty"`
}

type vulnOSV struct {
	ID       string         `json:"id,omitempty"`
	Aliases  []string       `json:"aliases,omitempty"`
	Affected []vulnAffected `json:"affected,omitempty"`
}

// vulnAffected is one OSV affected entry: a module and the vulnerable packages it lists.
type vulnAffected struct {
	Package struct {
		Name string `json:"name"`
	} `json:"package"`
	EcosystemSpecific struct {
		Imports []struct {
			Path    string   `json:"path"`
			Symbols []string `json:"symbols"`
		} `json:"imports"`
	} `json:"ecosystem_specific"`
}

// vulnScan is what one govulncheck run says about an advisory: its findings at every level, the
// vulnerable package paths its OSV entries list for each module, the vulnerable symbols they list
// for each package (none listed: every function in it), and the modules an OSV entry lists with no
// packages at all, which makes every package of the module vulnerable.
type vulnScan struct {
	findings    []vulnFinding
	imports     map[string][]string
	symbols     map[string][]string
	wholeModule map[string]bool
	// partial is the partial run the stream came from, or nil for a run over the whole build.
	partial *partialRun
	// vulnID is the advisory id the scan was read for, or "" when a caller built the scan by hand.
	vulnID string
	// stream is the govulncheck output the scan was read from, which holds every advisory's findings.
	stream []byte
}

// vulnerableSymbols returns module's vulnerable packages (vulnerablePackages), each with the symbols
// the advisory lists for it; a package it lists none for, or knows only from a finding, maps to none,
// which stands for every function in it.
func (s vulnScan) vulnerableSymbols(module string) map[string][]string {
	pkgs := s.vulnerablePackages(module)
	out := make(map[string][]string, len(pkgs))
	for _, p := range pkgs {
		out[p] = s.symbols[p]
	}
	return out
}

// countingPackages returns the packages of module whose reach withholds a refutation of it: its
// vulnerable packages (vulnerablePackages), or none, standing for every package of module, when an
// OSV entry lists module with no packages or no entry lists it at all. Findings alone name only the
// packages the build traced, never all the vulnerable ones.
func (s vulnScan) countingPackages(module string) []string {
	if s.wholeModule[module] || len(s.imports[module]) == 0 {
		return nil
	}
	return s.vulnerablePackages(module)
}

// vulnerablePackages returns the advisory's vulnerable packages in module: those its OSV entries
// list and those a package-level finding names, sorted. It is empty when neither names one.
func (s vulnScan) vulnerablePackages(module string) []string {
	pkgs := slices.Clone(s.imports[module])
	for _, f := range s.findings {
		if len(f.Trace) > 0 && f.Trace[0].Module == module && f.Trace[0].Package != "" {
			pkgs = append(pkgs, f.Trace[0].Package)
		}
	}
	slices.Sort(pkgs)
	return slices.Compact(pkgs)
}

type vulnFinding struct {
	OSV   string      `json:"osv,omitempty"`
	Trace []vulnFrame `json:"trace,omitempty"`
}

// vulnFrame mirrors govulncheck's Frame. Per the schema, Finding.Trace is sorted
// starting from the vulnerable symbol (sink) and ending at the entry point — the
// REVERSE of our ingress->sink CallStack order.
type vulnFrame struct {
	Module   string `json:"module"`
	Version  string `json:"version,omitempty"`
	Package  string `json:"package,omitempty"`
	Function string `json:"function,omitempty"`
	Receiver string `json:"receiver,omitempty"`
}

// parseFindings decodes the newline-delimited JSON message stream and returns the findings, at
// every level (module, package, symbol), for the requested vulnID, with the vulnerable packages its
// osv entries list. A finding is keyed by its GO- id; when vulnID is another id (CVE/GHSA), the
// stream's osv entries map it to the GO- ids that list it as an alias. An empty vulnID keeps all
// findings.
func parseFindings(out []byte, vulnID string) (vulnScan, error) {
	dec := json.NewDecoder(bufio.NewReader(bytes.NewReader(out)))
	ids := map[string]bool{vulnID: true}
	var all []vulnFinding
	var osvs []*vulnOSV
	for dec.More() {
		var msg vulnMessage
		if err := dec.Decode(&msg); err != nil {
			return vulnScan{}, err
		}
		if o := msg.OSV; o != nil {
			osvs = append(osvs, o)
			if slices.Contains(o.Aliases, vulnID) {
				ids[o.ID] = true
			}
		}
		if msg.Finding != nil {
			all = append(all, *msg.Finding)
		}
	}
	scanned := vulnScan{imports: map[string][]string{}, symbols: map[string][]string{}, wholeModule: map[string]bool{}, vulnID: vulnID}
	everySymbol := map[string]bool{}
	for _, f := range all {
		if vulnID == "" || ids[f.OSV] {
			scanned.findings = append(scanned.findings, f)
		}
	}
	for _, o := range osvs {
		if vulnID != "" && !ids[o.ID] {
			continue
		}
		for _, a := range o.Affected {
			if len(a.EcosystemSpecific.Imports) == 0 {
				scanned.wholeModule[a.Package.Name] = true
			}
			for _, imp := range a.EcosystemSpecific.Imports {
				scanned.imports[a.Package.Name] = append(scanned.imports[a.Package.Name], imp.Path)
				if len(imp.Symbols) == 0 {
					everySymbol[imp.Path] = true
				}
				scanned.symbols[imp.Path] = append(scanned.symbols[imp.Path], imp.Symbols...)
			}
		}
	}
	for p := range everySymbol {
		delete(scanned.symbols, p)
	}
	for p, syms := range scanned.symbols {
		slices.Sort(syms)
		scanned.symbols[p] = slices.Compact(syms)
	}
	return scanned, nil
}

// findingsToStacks converts symbol-level findings to ingress->sink CallStacks.
// A finding's Trace is sink-first, so we reverse it. Module/package-level
// findings (no Function in any frame) carry no symbol trace and are dropped.
//
// The stacks come back in compareStacks order, not stream order: govulncheck emits findings in a
// different order from run to run, and the report cites the first path, so stream order would make
// identical scans produce different reports.
func findingsToStacks(findings []vulnFinding) []CallStack {
	var stacks []CallStack
	for _, f := range findings {
		if len(f.Trace) == 0 || f.Trace[0].Function == "" {
			continue
		}
		frames := make([]StackFrame, 0, len(f.Trace))
		// Reverse: govulncheck sink-first -> our ingress-first.
		for i := len(f.Trace) - 1; i >= 0; i-- {
			fr := f.Trace[i]
			if fr.Function == "" {
				continue
			}
			frames = append(frames, StackFrame{
				SCIP:    frameSCIP(fr),
				Package: fr.Package,
				IsEntry: i == len(f.Trace)-1,
			})
		}
		if len(frames) == 0 {
			continue
		}
		stacks = append(stacks, CallStack{Frames: frames})
	}
	slices.SortFunc(stacks, compareStacks)
	return stacks
}

// compareStacks orders call stacks shortest first, then frame by frame on every field of the frame,
// a recognized entry before the same frame unrecognized. It compares the whole CallStack value, so
// stacks it calls equal are identical and their relative order cannot show in any output.
func compareStacks(a, b CallStack) int {
	if c := cmp.Compare(len(a.Frames), len(b.Frames)); c != 0 {
		return c
	}
	for i := range a.Frames {
		fa, fb := a.Frames[i], b.Frames[i]
		if c := strings.Compare(fa.SCIP, fb.SCIP); c != 0 {
			return c
		}
		if c := strings.Compare(fa.Package, fb.Package); c != 0 {
			return c
		}
		if fa.IsEntry != fb.IsEntry {
			if fa.IsEntry {
				return -1
			}
			return 1
		}
	}
	return 0
}

// frameSCIP emits a SCIP id for a govulncheck frame using the SAME grammar as
// the SCIPString/scipFromPackage emitter (packages.go) so derived traces share
// an identity space with the call graph. Methods carry a Receiver (stripped of
// any pointer marker, matching receiverTypeName); package-level funcs do not.
func frameSCIP(fr vulnFrame) string {
	module := fr.Module
	if module == "" {
		module = "stdlib"
	}
	version := fr.Version
	if version == "" {
		version = "."
	}
	pkgPath := fr.Package
	if pkgPath == "" {
		pkgPath = "."
	}

	desc := fr.Function + "()."
	if fr.Receiver != "" {
		recv := strings.TrimPrefix(fr.Receiver, "*")
		desc = recv + "#" + fr.Function + "()."
	}
	return fmt.Sprintf("scip-go gomod %s %s %s/%s", module, version, pkgPath, desc)
}
