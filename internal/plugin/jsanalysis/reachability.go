package jsanalysis

import (
	"context"
	"slices"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// Reachability derives reachable (ingress, sink, path) pairs for the requested vulnerable
// symbols over the EXISTING lexical call graph — the JS analog of the Go path's
// govulncheck-reconciled reachability, but built from this engine's own source-level CPG
// (CallGraph) and discovered ingresses (FindIngresses) rather than a vuln database.
//
// For each requested sink symbol it walks the call graph from every discovered ingress
// (and from call-graph roots, which the JS CallGraph records for ingress handlers) to the
// sink, emitting one ReachPath per reachable sink with the ordered ingress→sink trace —
// the SAME ReachPath evidence shape the Go path emits, in the SAME SCIP identity space
// (CallGraph, FindIngresses, and ResolveDependencySymbols all use scipSymbol).
//
// Partiality is declared, never overclaimed (inv.5):
//   - The call graph's own partiality (dynamic_dispatch for unresolved/ambiguous lexical
//     callees, tool_failure for read errors, unsupported for skipped constructs) is folded
//     in. Because the lexical scanner never resolves dynamic dispatch, dynamic
//     require()/import(), or computed member calls, a non-trivial program is honestly
//     declared-partial here — the lexer cannot SEE every edge, so it never claims it did.
//   - A requested sink that is NOT a node in the call graph, or that no ingress/root
//     reaches, declares no_known_ingress (NEVER "not reachable"/"safe"): the lexer's miss
//     is UNKNOWN, never a confident not-affected.
//
// A load failure is a hard error (inv.4).
func Reachability(ctx context.Context, req plugin.ReachabilityRequest) (plugin.ReachabilityResult, error) {
	override, err := entryOverrideOf(req.EntryOverride)
	if err != nil {
		return plugin.ReachabilityResult{}, err
	}
	cg, closure, err := callGraphAndClosure(ctx, req.BuildDir, req.DependencyCache, override, req.Strict)
	if err != nil {
		return plugin.ReachabilityResult{}, err
	}
	var entryRoots *plugin.EntryRootRecord
	switch {
	case closure != nil && closure.Entry != nil:
		entryRoots = closure.Entry
	default:
		// No closure was read to apply the statement to; it is recorded all the same, default or
		// not, so a stored record of another statement is never carried over it.
		entryRoots = unlistedRecord(override)
	}
	ing, err := FindIngresses(ctx, plugin.FindIngressesRequest{BuildDir: req.BuildDir})
	if err != nil {
		return plugin.ReachabilityResult{}, err
	}

	adj := buildAdjacency(cg.Edges)
	nodes := graphNodes(cg.Edges)
	sources := entrySymbols(ing.Ingresses, cg.Roots)
	ingressSources := entrySymbols(ing.Ingresses, nil)

	reasons := map[string]bool{}
	for _, r := range cg.Partiality.Reasons {
		reasons[r] = true
	}
	if !cg.Partiality.Complete && len(cg.Partiality.Reasons) == 0 && len(cg.Partiality.Scoped) == 0 {
		reasons[plugin.PartialReasonDynamicDispatch] = true
	}

	// A package no module of a complete load closure loads never runs, so a symbol of it that
	// nothing reaches is refuted, not unknown.
	notLoaded := req.Package != "" && closure.refutes(req.Package)
	var paths []plugin.ReachPath
	for _, s := range req.Symbols {
		sink := sym(s)
		trace, ingress := ingressFirstPath(adj, ingressSources, sources, sink)
		if trace == nil && notLoaded {
			continue
		}
		if trace == nil {
			// A sink the lexical graph cannot connect to any ingress is UNKNOWN, never
			// "safe": the sink may be absent from the source graph (library/dynamic) or
			// reachable only through an edge the lexer could not resolve.
			if !nodes[sink] {
				reasons[plugin.PartialReasonDynamicDispatch] = true
			}
			reasons[plugin.PartialReasonNoIngress] = true
			continue
		}
		paths = append(paths, plugin.ReachPath{
			Sink:    sink,
			Ingress: ingress,
			Trace:   trace,
		})
	}

	var refutation *plugin.Refutation
	if notLoaded && len(paths) == 0 {
		refutation = &plugin.Refutation{
			Basis:   plugin.RefutationPackageNotLoaded,
			Package: req.Package,
			// A clear from a closure that holds a computed load rests on its bound.
			Assumptions: closure.Assumptions,
			Detail:      "no installed copy of the package is loaded by a parsed first-party module, by a binary or module a package.json script or launch file names, or by anything those load",
		}
	}
	if refutation != nil && closure != nil && len(closure.Removed) > 0 {
		// The closure was built without the roots the caller removed, so the clear rests on that
		// statement as well as on the load bound.
		refutation.Assumptions = append(slices.Clone(refutation.Assumptions), overrideAssumption(override.Input, closure.Removed))
	}
	if len(reasons) == 0 && len(cg.Partiality.Scoped) == 0 {
		return plugin.ReachabilityResult{Partiality: plugin.Complete(), Paths: paths, Refutation: refutation, EntryRoots: entryRoots, Annotations: cg.Annotations}, nil
	}
	part := plugin.Partial(sortedReasons(reasons)...)
	part.Scoped = cg.Partiality.Scoped
	return plugin.ReachabilityResult{Partiality: part, Paths: paths, Refutation: refutation, EntryRoots: entryRoots, Annotations: cg.Annotations}, nil
}

// ingressFirstPath finds the shortest path to sink from a discovered ingress, falling back
// to any call-graph root. Roots include module top-level frames and escape roots, which are
// searched so no callback edge hides a sink but are not attacker ingresses: the returned
// ingress is set only when the path starts at one.
func ingressFirstPath(adj map[plugin.Symbol][]plugin.Symbol, ingresses, sources []plugin.Symbol, sink plugin.Symbol) ([]plugin.Symbol, plugin.Symbol) {
	if trace := shortestPath(adj, ingresses, sink); trace != nil {
		return trace, trace[0]
	}
	return shortestPath(adj, sources, sink), plugin.Symbol{}
}

// entrySymbols is the set of static-reachability entry points: every discovered ingress
// handler symbol plus every call-graph root (which the JS CallGraph populates with
// resolved ingress handlers). Empty symbols are dropped.
func entrySymbols(ingresses []plugin.Ingress, roots []plugin.Symbol) []plugin.Symbol {
	seen := map[plugin.Symbol]bool{}
	var out []plugin.Symbol
	add := func(s plugin.Symbol) {
		if s == (plugin.Symbol{}) || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, in := range ingresses {
		add(in.Symbol)
	}
	for _, r := range roots {
		add(r)
	}
	return out
}

// graphNodes returns the set of symbols that appear as a caller or callee in the graph —
// the symbols the lexical analysis actually resolved.
func graphNodes(edges []plugin.CallEdge) map[plugin.Symbol]bool {
	nodes := make(map[plugin.Symbol]bool, len(edges))
	for _, e := range edges {
		nodes[e.Caller] = true
		nodes[e.Callee] = true
	}
	return nodes
}
