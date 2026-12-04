package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/mod/modfile"

	"github.com/ferralon-ai/ferralon-assay/assessment"
	"github.com/ferralon-ai/ferralon-assay/checkout"
	"github.com/ferralon-ai/ferralon-assay/internal/gomod"
	"github.com/ferralon-ai/ferralon-assay/pipeline"
	"github.com/ferralon-ai/ferralon-assay/plugin"
	"github.com/ferralon-ai/ferralon-assay/report"
	"github.com/ferralon-ai/ferralon-assay/trigger"
)

// --- The work set -------------------------------------------------------------------------
//
// THE WORK SET IS THE SET OF ADVISORY IDS A SCAN PASS EVALUATES. It is a different thing from the
// advisory FACT source: a fact source answers "what do you know about this id" (AdvisorySource.Lookup),
// a work set decides which ids get asked about at all.
//
// A scan pass's work set is the opted-in house canaries (houseCanaries in acquire.go; empty unless
// -include-house-canaries) plus the advisories chosen against the repository's REAL dependencies.
// The binary carries no advisory membership of its own, so without a choice the set is empty and
// the run halts (errEmptyWorkSet). There are two ways to choose, and which one runs is decided by
// whether the run DECLARES an advisory policy (-advisory-corpus-policy):
//
//   - POLICY (a policy is declared and the corpus reader can enumerate its ids). The corpus was
//     selected by that policy, and the policy is the statement of what to scan. Every id it carries whose
//     affected package matches a dependency this repository declares is admitted; nothing else is
//     asked, and OSV.dev is never queried. Matching is by package identity, on the same keys
//     codebase_inventory resolves a dependency version by (pipeline.AffectedPackageKeys); whether
//     the resolved version falls in the affected range is decided per advisory by the
//     disqualification stage, exactly as for every other id in the set.
//
//   - OSV (no policy declared, and the OSV widening explicitly switched on). A corpus configured
//     without a declared policy is a fact source only and does not change the work set. OSV.dev is asked
//     which advisories affect the repository's dependencies, and the answer is intersected with the
//     ids the fact source can resolve. OSV supplies the QUESTIONS; the advisory source supplies the
//     ANSWERS.
//
// Three properties are load-bearing in both modes, in descending order of how badly their loss would
// hurt:
//
//  1. THE OPTED-IN CANARIES ARE A FLOOR, NEVER A CEILING. The chosen work set is a UNION with them,
//     so no canary can stop being evaluated — whatever the policy carries, whatever OSV says,
//     whatever the network does. They are first-party FERRALON-* fixtures no public feed has heard
//     of; replace-by instead of union-with would silently delete them.
//
//  2. A WORK SET THAT COULD NOT BE DETERMINED IS ANALYSIS THAT DID NOT HAPPEN. When the repository's
//     dependencies cannot be read, OSV is unreachable, or a declared policy's corpus cannot enumerate, the
//     pass still runs, but it emits a PartialityNote saying the work set is narrower than the
//     configuration asked for. A narrower-than-intended scan must never render as a clean one. This
//     is the same doctrine as the corpus require-gate in run.go, applied at the other end of the pipe.
//
//  3. AN ID THE PASS CANNOT ASSESS IS DISCLOSED, NEVER DROPPED. An id with no facts resolves nothing
//     and analyzes nothing, so admitting it would spend a full S1–S6 pass (a whole call graph, per
//     advisory) to produce an empty finding. It is left out of the set and named in a PartialityNote
//     instead: an OSV-reported id the fact source cannot resolve, a policy id whose record fails to
//     resolve, and a policy id that names no affected package to match against.
//
// Admission is cheap by construction: one fact lookup per candidate id, never a pipeline stage. A
// `full` policy carries ~110k ids and a scan evaluates only the handful this repository depends on.

// Partiality reason codes this file declares. The PartialityNote.Reason vocabulary is explicitly
// OPEN (see report.PartialityNote), so these extend it without touching the report schema.
const (
	// reasonWorkSetNotWidened: the OSV work-set query did not complete, so the pass evaluated only
	// the opted-in house canaries. The scan is narrower than the configuration asked for.
	reasonWorkSetNotWidened = "work_set_not_widened"
	// reasonWorkSetNoInventory: the repository's dependency coordinates could not be read, so there
	// was nothing to ask OSV about. Distinct from "OSV said nothing affects you".
	reasonWorkSetNoInventory = "work_set_no_inventory"
	// reasonAdvisoryFactsUnavailable: OSV reported advisories against this repository's dependencies
	// that the advisory source has no facts for. They were NOT evaluated. A by-name stdlib query
	// contributes every stdlib id OSV records, so the count can include advisories that do not
	// affect the subject's Go release.
	reasonAdvisoryFactsUnavailable = "advisory_facts_unavailable"
	// reasonWorkSetPolicyNotEnumerable: a policy is declared, but the corpus reader cannot list the
	// ids it carries, so the policy could not define the work set. The pass
	// fell back to the opted-in house canaries (widened by OSV only if that was switched on) and used the corpus for
	// facts alone.
	reasonWorkSetPolicyNotEnumerable = "work_set_policy_not_enumerable"
	// reasonPolicyAdvisoryNoCoordinates: advisories in the selected policy name no affected package,
	// so there is nothing to match against this repository's dependencies. They were NOT evaluated.
	// A limit of the corpus data, so the report classes it inherent: disclosed in full, never
	// qualifying the headline.
	reasonPolicyAdvisoryNoCoordinates = plugin.PartialReasonPolicyAdvisoryNoCoordinates
	// reasonPolicyAdvisoryUnresolvable: advisories in the selected policy whose corpus record could
	// not be resolved to facts (digest mismatch, malformed or unrecognized record). They were NOT
	// evaluated.
	reasonPolicyAdvisoryUnresolvable = "policy_advisory_unresolvable"
	// reasonWorkSetDependencyUnresolved: a declared dependency has no resolved version, so OSV.dev
	// was not asked about it and the advisories against it were NOT assessed. One note per
	// dependency, scoped by Package. Unclassified, so the report puts it in the loud arm.
	reasonWorkSetDependencyUnresolved = "work_set_dependency_unresolved"
	// reasonWorkSetDependencyUnreadable: the reader failed when asked for one declared
	// dependency's version, so the inventory is incomplete for it. Distinct from
	// reasonWorkSetDependencyUnresolved, where the reader answered and withheld. The dependency
	// is still admitted by name; OSV.dev was not asked about it. One note per dependency, scoped
	// by Package, and unclassified like reasonWorkSetNoInventory, so it lands in the loud arm.
	reasonWorkSetDependencyUnreadable = "work_set_dependency_unreadable"
	// reasonWorkSetDependencyNotFound: the manifest pins a dependency the reader's per-coordinate
	// read doesn't find, so the inventory and the reader disagree about it. Distinct from
	// reasonWorkSetDependencyUnresolved (found, version withheld) and from
	// reasonWorkSetDependencyUnreadable (the read failed). The dependency is still admitted by
	// name; OSV.dev was not asked about it. One note per dependency, scoped by Package, and
	// unclassified, so it lands in the loud arm.
	reasonWorkSetDependencyNotFound = "work_set_dependency_not_found"
)

// workSetSourceCanariesUnionOSV names a work set that is the opted-in house canaries UNIONED with
// the ids an OSV.dev query over the repository's real dependencies returned. It extends the open
// report.WorkSet* vocabulary; report.WorkSetOSVQuery names the same pass with no canaries.
const workSetSourceCanariesUnionOSV = "house_canaries_union_osv_query"

// workSetSourceCanariesUnionPolicy names a work set that is the opted-in house canaries UNIONED
// with the ids of the configured advisory policy whose affected package matches one of the
// repository's own dependencies; report.WorkSetPolicy names the same pass with no canaries.
const workSetSourceCanariesUnionPolicy = "house_canaries_union_policy"

// chosenSource names a pass whose work set was chosen against the repository's dependencies by
// mode (report.WorkSetPolicy or report.WorkSetOSVQuery), unioned with the floor when it is not
// empty.
func chosenSource(floor []assessment.VulnRef, mode string) string {
	if len(floor) == 0 {
		return mode
	}
	switch mode {
	case report.WorkSetPolicy:
		return workSetSourceCanariesUnionPolicy
	default:
		return workSetSourceCanariesUnionOSV
	}
}

// workSet is the resolved set of advisory ids one scan pass will evaluate, together with the
// disclosure of how it was chosen and what it could not cover.
type workSet struct {
	// advisories is the evaluated set: the opted-in house canaries first, in its original order, then the
	// OSV-derived additions sorted for determinism.
	advisories []assessment.VulnRef
	// source is the report.IntelProvenance.WorkSetSource value describing how the set was chosen.
	source string
	// partiality is the set of limits to disclose on the Report. Never nil-checked by callers; an
	// empty slice means the work set is exactly what the configuration asked for.
	partiality []report.PartialityNote
	// widened is how many ids OSV contributed beyond the floor. Reporting-only.
	widened int
	// unresolved is every id OSV reported against this repository's dependencies that no fact
	// source could resolve, sorted. These advisories were NOT evaluated by this pass. A by-name
	// stdlib query contributes every stdlib id OSV records, so this can include advisories that do
	// not affect the subject's Go release.
	//
	// It exists so the number and the identities survive to a surface instead of dying inside
	// resolveWorkSet. It is rendered at the terminal by describe(), and carried into the Report —
	// and from there to every sink — by the Detail slot of the reasonAdvisoryFactsUnavailable entry
	// in partiality.
	unresolved []string
	// noCoordinates is every policy id that names no affected package, sorted. Not evaluated;
	// disclosed through the reasonPolicyAdvisoryNoCoordinates note and describe().
	noCoordinates []string
	// policyUnresolvable is every policy id whose corpus record did not resolve to facts, sorted.
	// Not evaluated; disclosed through the reasonPolicyAdvisoryUnresolvable note and describe().
	policyUnresolvable []string
	// unversioned is every declared dependency the OSV query skipped for having no resolved version,
	// sorted. Disclosed through one reasonWorkSetDependencyUnresolved note each and describe().
	unversioned []string
	// unreadable is every declared dependency whose version read failed, and notFound every pinned
	// one the dependency reader does not find, each sorted. Neither is asked of OSV; each is disclosed
	// through its own note (reasonWorkSetDependencyUnreadable, reasonWorkSetDependencyNotFound) and
	// describe().
	unreadable []string
	notFound   []string
	// ecosystem is the dependency ecosystem the widening queried, for the CLI summary line.
	ecosystem string
}

// cutWorkSet discloses a work set the scan stopped choosing. The stop, not the repository, is why
// the inventory read, the per-dependency reads or the OSV query failed, so their notes give way to
// one scan_cut_short note: advisories the widening or the policy would have added may be missing,
// and the cut-short count covers only the advisories chosen before the stop.
func cutWorkSet(ws workSet, cause error) workSet {
	kept := make([]report.PartialityNote, 0, len(ws.partiality)+1)
	for _, n := range ws.partiality {
		switch n.Reason {
		case reasonWorkSetNoInventory, reasonWorkSetNotWidened, reasonWorkSetDependencyUnreadable:
			continue
		}
		kept = append(kept, n)
	}
	ws.partiality = append(kept, report.PartialityNote{
		Reason:    report.ReasonScanCutShort,
		Ecosystem: ws.ecosystem,
		Detail:    "the scan stopped while choosing advisories, so some it would have assessed may be missing: " + cause.Error(),
	})
	ws.unreadable = nil
	return ws
}

// selectWorkSet resolves the work set for a scan-path run from what the run configured.
//
// corpus is the configured advisory corpus's own reader (nil when none is configured) — NOT the
// chain the pass resolves facts through, which puts the opted-in house canaries behind the corpus
// and does not enumerate. facts is that chain (nil when there is no fact source at all), which the
// OSV mode admits against. policy is the declared
// advisory policy id, "" when none: only a declared policy lets the corpus define the work set, so a
// corpus configured without one leaves the work set exactly as it is with no corpus: the canaries. osvEnabled is
// whether the OSV widening was switched on; it is consulted only when the policy does not define
// the work set.
//
// Like resolveWorkSet it never fails: every degraded path returns a work set carrying a note.
func selectWorkSet(ctx context.Context, acq *acquired, corpus, facts pipeline.AdvisorySource, policy string, osvEnabled bool, osv trigger.OSVClient) workSet {
	declared := policy != "" && corpus != nil
	if declared {
		if en, ok := corpus.(pipeline.AdvisoryEnumerator); ok {
			return resolvePolicyWorkSet(ctx, acq, corpus, en)
		}
	}
	ws := floorWorkSet(acq.advisories)
	if osvEnabled {
		ws = resolveWorkSet(ctx, acq, osv, facts)
	}
	if declared {
		ws.partiality = append(ws.partiality, report.PartialityNote{
			Reason:    reasonWorkSetPolicyNotEnumerable,
			Ecosystem: ecosystemForLanguage(acq.language),
		})
	}
	return ws
}

// resolvePolicyWorkSet widens the opted-in house canaries with every id the declared policy carries
// whose affected package this repository depends on. It makes no network call.
//
// corpus resolves each candidate's facts; en lists the candidates. They are the same reader.
func resolvePolicyWorkSet(ctx context.Context, acq *acquired, corpus pipeline.AdvisorySource, en pipeline.AdvisoryEnumerator) workSet {
	ws := floorWorkSet(acq.advisories)
	ws.ecosystem = ecosystemForLanguage(acq.language)

	// Admission is by name, so an unresolved dependency is admitted like a resolved one: its
	// advisories get rows, and with no version to compare the version check fails open downstream.
	resolved, unresolved, notes := dependencyInventory(ctx, acq)
	ws.partiality = append(ws.partiality, notes...)
	pkgs := append(resolved, unresolved...)
	isRoot := rootMatcher(ctx, acq)
	if len(pkgs) == 0 && isRoot == nil {
		return ws
	}

	admitted, noCoords, unresolvable := admitByInventory(en.KnownIDs(), acq.advisories, corpus, ws.ecosystem, pkgs, isRoot)
	ws.noCoordinates, ws.policyUnresolvable = noCoords, unresolvable
	if len(noCoords) > 0 {
		ws.partiality = append(ws.partiality, report.PartialityNote{
			Reason:    reasonPolicyAdvisoryNoCoordinates,
			Ecosystem: ws.ecosystem,
			Detail:    noCoordinatesDetail(noCoords),
		})
	}
	if len(unresolvable) > 0 {
		ws.partiality = append(ws.partiality, report.PartialityNote{
			Reason:    reasonPolicyAdvisoryUnresolvable,
			Ecosystem: ws.ecosystem,
			Detail:    policyUnresolvableDetail(unresolvable),
		})
	}

	ws.source = chosenSource(acq.advisories, report.WorkSetPolicy)
	if len(admitted) > 0 {
		ws.advisories = append(append([]assessment.VulnRef{}, acq.advisories...), admitted...)
		ws.widened = len(admitted)
	}
	return ws
}

// admitByInventory returns the policy ids whose affected package is one of the repository's
// dependencies (sorted, floor-deduplicated), plus the ids that could not be judged either way: those
// naming no affected package, and those whose record did not resolve. Both are sorted.
//
// A package matches when its name is a dependency name in pkgs, compared as pipeline.CanonicalName
// compares them, and its ecosystem is the repository's, or is unknown (no parseable PURL) — the
// same fail-open direction the intake ecosystem guard takes. It also matches when isRoot (nil when the project declares no package
// identity) says it names the scanned project itself. A package in another ecosystem, or one the
// repository neither is nor declares, is a real answer ("does not apply here") and is neither
// admitted nor disclosed.
func admitByInventory(policyIDs []string, floor []assessment.VulnRef, corpus pipeline.AdvisorySource, ecosystem string, pkgs []report.Package, isRoot func(pipeline.PackageKey) bool) (additions []assessment.VulnRef, noCoordinates, unresolvable []string) {
	inFloor := make(map[string]struct{}, len(floor))
	for _, a := range floor {
		inFloor[a.ID] = struct{}{}
	}
	purlType := purlTypeForEcosystem(ecosystem)
	deps := make(map[string]struct{}, len(pkgs))
	for _, p := range pkgs {
		deps[pipeline.CanonicalName(purlType, p.Name)] = struct{}{}
	}

	// A floor id is evaluated whatever the policy says about it, so it is neither looked up nor
	// disclosed here.
	candidates := make([]string, 0, len(policyIDs))
	for _, id := range policyIDs {
		if _, dup := inFloor[id]; !dup {
			candidates = append(candidates, id)
		}
	}

	pipeline.LookupEach(corpus, candidates, func(id string, facts pipeline.AdvisoryFacts, ok bool) {
		if !ok {
			unresolvable = append(unresolvable, id)
			return
		}
		keys := pipeline.AffectedPackageKeys(facts)
		if len(keys) == 0 {
			noCoordinates = append(noCoordinates, id)
			return
		}
		for _, k := range keys {
			if k.Ecosystem != "" && k.Ecosystem != purlType {
				continue
			}
			if _, hit := deps[pipeline.CanonicalName(purlType, k.Name)]; hit || (isRoot != nil && isRoot(k)) {
				additions = append(additions, assessment.VulnRef{ID: id, Source: "osv"})
				return
			}
		}
	})

	sort.Slice(additions, func(i, j int) bool { return additions[i].ID < additions[j].ID })
	sort.Strings(noCoordinates)
	sort.Strings(unresolvable)
	return additions, noCoordinates, unresolvable
}

// rootMatcher returns whether an advisory package key names the scanned project itself, judged
// exactly as codebase_inventory judges it, or nil when the project declares no package identity.
func rootMatcher(ctx context.Context, acq *acquired) func(pipeline.PackageKey) bool {
	dir := manifestDir(acq)
	root, ok := pipeline.ReadRootPackage(ctx, dir, acq.language)
	if !ok {
		return nil
	}
	var goWork pipeline.GoWorkspace
	if root.PURLType == "golang" {
		goWork, _ = goWorkspace(ctx, acq, dir)
	}
	return func(k pipeline.PackageKey) bool {
		if k.Ecosystem != "" && k.Ecosystem != root.PURLType {
			return false
		}
		var ok bool
		if root.PURLType == "golang" {
			_, ok = root.Matches(dir, goWork, k.Name, "", "")
		} else {
			_, ok = root.Matches(dir, goWork, "", k.Name, "")
		}
		return ok
	}
}

// goWorkspace resolves the go.work the build of the Go module at dir runs under, as
// codebase_inventory resolves it; ok is false when it cannot be resolved. That fails
// codebase_inventory for every advisory admitted, so the module's go.mod alone decides admission:
// it reads as no workspace.
func goWorkspace(ctx context.Context, acq *acquired, dir string) (ws pipeline.GoWorkspace, ok bool) {
	ws, err := pipeline.ResolveGoWorkspace(ctx, dir, acq.buildDir, acq.goWork)
	if err != nil {
		return pipeline.GoWorkspace{}, false
	}
	return ws, true
}

// manifestDir is the directory the work set reads the project's own manifest from. For Go that is
// the module root checkout.FindGoModuleRoot picks, the same root codebase_inventory re-roots to, so
// a module nested below the checkout root is read rather than reported missing.
func manifestDir(acq *acquired) string {
	if acq.language == checkout.LangGo {
		if root, ok := checkout.FindGoModuleRoot(acq.buildDir); ok {
			return root
		}
	}
	return acq.buildDir
}

// purlTypeForEcosystem maps an OSV ecosystem name (the inventory's vocabulary) onto the PURL type an
// advisory's packages carry (pipeline.PackageKey's vocabulary).
func purlTypeForEcosystem(ecosystem string) string {
	switch ecosystem {
	case ecosystemGo:
		return "golang"
	case ecosystemMaven:
		return "maven"
	case ecosystemNPM:
		return "npm"
	case ecosystemPyPI:
		return "pypi"
	case ecosystemNuGet:
		return "nuget"
	default:
		return ""
	}
}

// floorWorkSet returns the opted-in house canaries with no widening attempted (report.WorkSetNone
// when there are none). It is what cve-watch uses (that mode does its own OSV query against the
// stored SBOM and must not be changed) and what the scan path uses when no policy defines the work
// set and the OSV widening is off, as well as what a widening that was asked for and failed
// degrades to.
func floorWorkSet(advisories []assessment.VulnRef) workSet {
	if len(advisories) == 0 {
		return workSet{source: report.WorkSetNone}
	}
	return workSet{advisories: advisories, source: report.WorkSetHouseCanaries}
}

// resolveWorkSet widens the opted-in house canaries with the advisories OSV.dev reports against the
// repository's real dependencies.
//
// It NEVER returns an error. Every failure — no dependency manifest, an unreachable OSV, a plugin
// that cannot enumerate — degrades to the floor plus a PartialityNote. A scan that fails to widen is
// a narrower scan, not a failed one; the caller must still produce a Report, and that Report must
// say so. (Contrast the corpus require-gate in run.go, which DOES hard-fail: there the operator
// declared an expectation, and silently scanning without one would misrepresent which facts were
// used. Here nothing is misrepresented as long as the note is emitted.)
// src is the SAME AdvisorySource the pass will resolve facts through, nil when it has none; with
// none, OSV's answer is disclosed whole as unresolved and nothing is admitted. Admission asks the
// real fact source whether it can answer for an id.
func resolveWorkSet(ctx context.Context, acq *acquired, osv trigger.OSVClient, src pipeline.AdvisorySource) workSet {
	ws := floorWorkSet(acq.advisories)
	ws.ecosystem = ecosystemForLanguage(acq.language)

	pkgs, unversioned, notes := dependencyInventory(ctx, acq)
	ws.partiality = append(ws.partiality, notes...)
	// OSV answers a versionless query with every advisory ever recorded against the package, so an
	// unresolved dependency is not queried. It is named instead: skipping it silently would read
	// as OSV having found nothing.
	//
	// The Go standard library is the exception, and is queried by name. Its advisories are settled
	// against the subject's toolchain fact, which the pipeline resolves whether or not it is exact,
	// so every one the fact source can answer for is admitted and adjudicated there. A version short
	// of exact (a go.mod directive) would be a guessed query point that drops the advisories of
	// every other release the build may run.
	purlType := purlTypeForEcosystem(ws.ecosystem)
	pinned := make(map[string][]string, len(pkgs))
	for _, p := range pkgs {
		pinned[p.Name] = append(pinned[p.Name], p.Version)
	}
	// A coordinate whose read failed, or that the reader didn't find, already carries its own note.
	named := make(map[string]string)
	for _, n := range notes {
		if n.Reason == reasonWorkSetDependencyUnreadable || n.Reason == reasonWorkSetDependencyNotFound {
			named[n.Package] = n.Reason
		}
	}
	for _, u := range unversioned {
		if u.Ecosystem == ecosystemGo && u.Name == goStdlibPackage {
			pkgs = append(pkgs, u)
			continue
		}
		switch named[versionlessPURL(purlType, u.Name)] {
		case reasonWorkSetDependencyUnreadable:
			ws.unreadable = append(ws.unreadable, u.Name)
			continue
		case reasonWorkSetDependencyNotFound:
			ws.notFound = append(ws.notFound, u.Name)
			continue
		}
		detail := u.Name + " has no resolved version, so OSV.dev was not asked about it; advisories against it were NOT assessed"
		if vs := pinned[u.Name]; len(vs) > 0 {
			detail = u.Name + " has no single resolved version, so OSV.dev was asked only about its pinned copies (" +
				strings.Join(vs, ", ") + "); advisories against any other copy were NOT assessed"
		}
		ws.unversioned = append(ws.unversioned, u.Name)
		ws.partiality = append(ws.partiality, report.PartialityNote{
			Reason:    reasonWorkSetDependencyUnresolved,
			Ecosystem: ws.ecosystem,
			Package:   versionlessPURL(purlType, u.Name),
			Detail:    detail,
		})
	}
	// The project's own published package is queried too, so OSV answers for advisories against
	// the repository itself. Only a versioned one: OSV answers an unversioned query with every
	// advisory ever recorded against the package.
	if root, ok := pipeline.ReadRootPackage(ctx, manifestDir(acq), acq.language); ok && root.Version != "" {
		pkgs = append(pkgs, report.Package{Ecosystem: ws.ecosystem, Name: root.Name, Version: root.Version, Root: true})
	}
	if len(pkgs) == 0 {
		return ws
	}

	res, err := osv.QueryBatch(ctx, pkgs)
	if err != nil {
		ws.partiality = append(ws.partiality, report.PartialityNote{
			Reason:    reasonWorkSetNotWidened,
			Ecosystem: ws.ecosystem,
		})
		return ws
	}

	admitted, unresolved := admitByFacts(res.IDs(), acq.advisories, src)
	ws.unresolved = unresolved
	if len(unresolved) > 0 {
		// Detail carries the IDENTITIES of the advisories this pass did not assess into the Report,
		// and from there into every sink that renders Detail (projection/report_sarif.go,
		// resultsink/github/tier0_summary.go). Without it the note fires with a bare reason code:
		// still not a silent clean scan, but a reader is told that something went unassessed
		// without being told what, which is the question they will actually ask.
		//
		// Class is left unset on purpose. Builder.AddPartiality stamps it from Reason
		// (report.ClassifyPartialityReason), which is the single place the taxonomy is applied —
		// and an unrecognized reason lands in the LOUD arm, which is where every code this file
		// mints belongs. Setting it here would fork the taxonomy.
		ws.partiality = append(ws.partiality, report.PartialityNote{
			Reason:    reasonAdvisoryFactsUnavailable,
			Ecosystem: ws.ecosystem,
			Detail:    unresolvedDetail(unresolved),
		})
	}
	if len(admitted) == 0 {
		// The widening RAN and added nothing. That is a real, complete answer — this repository's
		// dependencies carry no advisory we hold facts for beyond the canaries — so it is reported
		// as a widened pass with zero additions, not as a canaries-only pass.
		ws.source = chosenSource(acq.advisories, report.WorkSetOSVQuery)
		return ws
	}

	ws.advisories = append(append([]assessment.VulnRef{}, acq.advisories...), admitted...)
	ws.source = chosenSource(acq.advisories, report.WorkSetOSVQuery)
	ws.widened = len(admitted)
	return ws
}

// admitByFacts intersects the ids OSV returned with the ids the advisory source can actually
// resolve facts for, and returns the additions (sorted, floor-deduplicated) plus THE IDS in the OSV
// answer that no fact source could resolve — sorted, so both halves of the return are deterministic.
//
// The unresolved half is ids rather than a count on purpose. These are advisories OSV says affect
// this repository and that this pass therefore did NOT evaluate; a user who asks "which ones did
// you not assess?" is asking for exactly this list, and a count cannot answer them. A caller that
// needs only the count takes len(). Discarding it is the silent-unassessed-advisory defect, so it
// is threaded onto workSet rather than consumed here.
//
// Admission is a bare Lookup on the id OSV answered with. A fact source that keys an advisory under
// a different id than the one OSV reports (a CVE where OSV answers with the GO- or GHSA- alias)
// does not admit it, and the id is disclosed as unresolved.
func admitByFacts(osvIDs []string, floor []assessment.VulnRef, src pipeline.AdvisorySource) (additions []assessment.VulnRef, unresolvable []string) {
	inFloor := make(map[string]struct{}, len(floor))
	for _, a := range floor {
		inFloor[a.ID] = struct{}{}
	}

	seen := make(map[string]struct{})
	var ids []string
	for _, id := range osvIDs {
		if src == nil {
			unresolvable = append(unresolvable, id)
			continue
		}
		if _, ok := src.Lookup(id); !ok {
			unresolvable = append(unresolvable, id)
			continue
		}
		if _, ok := inFloor[id]; ok {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}

	sort.Strings(ids)
	for _, id := range ids {
		additions = append(additions, assessment.VulnRef{ID: id, Source: "osv"})
	}
	sort.Strings(unresolvable)
	return additions, unresolvable
}

// dependencyInventory reads the repository's REAL dependency coordinates — every package it
// declares, not merely the ones some advisory already names.
//
// This is the piece the scan path did not have. report.SBOM is ADVISORY-KEYED: trigger.ResolveSBOM
// walks the work set and asks the pipeline which package each advisory resolves to, so a dependency
// no advisory mentions contributes nothing. Querying OSV with that SBOM would be circular — it could
// only ever return advisories about packages the existing work set already named, which is precisely
// the set we are trying to grow beyond. Widening needs an inventory built from the manifest instead.
//
// Go is read here from go.mod, or under a go.work from the workspace's build list (the Go analyzer
// plugin declares resolve_versions Unsupported — Go dependency versions are resolved in-pipeline). Every other language reuses its
// plugin's existing whole-manifest parse: ResolveDependencyVersions already parses every
// manifest/lockfile under the build dir into DependencyVersionResult.All and only then selects the
// requested coordinate, so an EMPTY coordinate returns the full inventory with no plugin change.
//
// resolved holds every distinct resolved (coordinate, version); unresolved is every coordinate with at
// least one declaration that carries no resolved version, Version empty (inv.5 — a version is never
// guessed). A coordinate can sit in both: its resolved versions are still queried, and the unresolved
// copy is still disclosed, because the pipeline's version match treats any unresolved copy as
// unresolved. Both are sorted. The inventory is absent only when neither holds anything.
//
// All is evidence; the per-coordinate Match is the reader's decision. A reader can withhold a
// coordinate whose every declaration in All is pinned (an unread surface may hold another copy, or
// copies disagree), and a copy it reads outside All (an installed distribution) can settle the
// version. So every coordinate with a pinned copy is checked against its Match: a withheld Match
// moves the coordinate to unresolved and none of its pins is queried; a resolved Match's version is
// queried with the declared pins.
func dependencyInventory(ctx context.Context, acq *acquired) (resolved, unresolved []report.Package, notes []report.PartialityNote) {
	eco := ecosystemForLanguage(acq.language)
	if eco == "" {
		return nil, nil, nil
	}

	if acq.language == checkout.LangGo {
		return goDependencyInventory(ctx, acq)
	}

	// No analyzer plugin means no manifest parser for this language. That is an absent inventory,
	// not a crash: the pass degrades to the floor and discloses it, like every other failure here.
	if acq.plugin == nil {
		return nil, nil, []report.PartialityNote{{Reason: reasonWorkSetNoInventory, Ecosystem: eco}}
	}

	res, err := acq.plugin.ResolveDependencyVersions(ctx, plugin.ResolveVersionsRequest{BuildDir: acq.buildDir, Strict: acq.strict})
	if err != nil {
		return nil, nil, []report.PartialityNote{{Reason: reasonWorkSetNoInventory, Ecosystem: eco}}
	}

	seen := make(map[report.Package]struct{}, len(res.All))
	for _, d := range res.All {
		if d.Coordinate == "" {
			continue
		}
		p := report.Package{Ecosystem: eco, Name: d.Coordinate}
		if d.Resolved && d.Version != "" {
			p.Version = d.Version
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		if p.Version == "" {
			unresolved = append(unresolved, p)
		} else {
			resolved = append(resolved, p)
		}
	}

	resolved, unresolved, notes = confirmByMatch(ctx, acq, eco, resolved, unresolved)

	if len(resolved) == 0 && len(unresolved) == 0 {
		notes = append(notes, report.PartialityNote{Reason: reasonWorkSetNoInventory, Ecosystem: eco})
	}
	sortPackages(resolved)
	sortPackages(unresolved)
	return resolved, unresolved, notes
}

// confirmByMatch asks the reader for the Match of every coordinate that has a pinned copy. A
// withheld Match moves the coordinate to unresolved. So do a failed call and a coordinate the
// reader doesn't find, so both are still admitted by name; but a failed call is an incomplete
// inventory and a coordinate not found is a disagreement between the pins and the reader, not an
// unresolved version, so each gets its own note (reasonWorkSetDependencyUnreadable,
// reasonWorkSetDependencyNotFound) and no reasonWorkSetDependencyUnresolved one. A coordinate that
// also has an unresolved copy keeps only the unresolved note: it is admitted and named either way.
func confirmByMatch(ctx context.Context, acq *acquired, eco string, resolved, unresolved []report.Package) ([]report.Package, []report.Package, []report.PartialityNote) {
	named := make(map[string]bool, len(unresolved))
	for _, u := range unresolved {
		named[u.Name] = true
	}
	withheld := make(map[string]bool)
	have := make(map[report.Package]bool, len(resolved))
	seen := make(map[string]bool, len(resolved))
	var names []string
	for _, r := range resolved {
		have[r] = true
		if !seen[r.Name] {
			seen[r.Name] = true
			names = append(names, r.Name)
		}
	}
	var extra []report.Package
	var notes []report.PartialityNote
	batch := batchedMatches(ctx, acq, names)
	for _, name := range names {
		vr, err := versionMatch(ctx, acq, batch, name)
		if err != nil && !named[name] {
			notes = append(notes, report.PartialityNote{
				Reason:    reasonWorkSetDependencyUnreadable,
				Ecosystem: eco,
				Package:   versionlessPURL(purlTypeForEcosystem(eco), name),
				Detail:    name + "'s version could not be read (" + err.Error() + "), so the dependency inventory is incomplete for it; OSV.dev was not asked about it and advisories against it were NOT assessed",
			})
		}
		if err == nil && !vr.Found && !named[name] {
			notes = append(notes, report.PartialityNote{
				Reason:    reasonWorkSetDependencyNotFound,
				Ecosystem: eco,
				Package:   versionlessPURL(purlTypeForEcosystem(eco), name),
				Detail:    name + " is pinned in the manifest but the dependency reader does not find it, so its version is not settled; OSV.dev was not asked about it and advisories against it were NOT assessed",
			})
		}
		if err != nil || !vr.Found || !vr.Match.Resolved || vr.Match.Version == "" {
			withheld[name] = true
			if !named[name] {
				named[name] = true
				unresolved = append(unresolved, report.Package{Ecosystem: eco, Name: name})
			}
			continue
		}
		if p := (report.Package{Ecosystem: eco, Name: name, Version: vr.Match.Version}); !have[p] {
			have[p] = true
			extra = append(extra, p)
		}
	}
	kept := resolved[:0]
	for _, r := range resolved {
		if !withheld[r.Name] {
			kept = append(kept, r)
		}
	}
	return append(kept, extra...), unresolved, notes
}

// batchedMatches asks the plugin for every name's Match from one read of the build files, or
// returns nil when the plugin cannot: it has no batch op (an older binary, another lane), the call
// failed, or the answer leaves a name out. The caller then asks per name, as it did before the
// batch existed, so a name's answer and error are the same either way.
func batchedMatches(ctx context.Context, acq *acquired, names []string) map[string]plugin.DependencyVersionMatch {
	b, ok := acq.plugin.(plugin.VersionsBatcher)
	if !ok || len(names) == 0 {
		return nil
	}
	res, err := b.ResolveDependencyVersionsBatch(ctx, plugin.ResolveVersionsBatchRequest{BuildDir: acq.buildDir, Coordinates: names, Strict: acq.strict})
	if err != nil {
		return nil
	}
	for _, name := range names {
		if _, ok := res.Matches[name]; !ok {
			return nil
		}
	}
	return res.Matches
}

// versionMatch is name's Found and Match: from batch when it holds them, else from a call of its own.
func versionMatch(ctx context.Context, acq *acquired, batch map[string]plugin.DependencyVersionMatch, name string) (plugin.DependencyVersionResult, error) {
	if m, ok := batch[name]; ok {
		return plugin.DependencyVersionResult{Found: m.Found, Match: m.Match}, nil
	}
	return acq.plugin.ResolveDependencyVersions(ctx, plugin.ResolveVersionsRequest{BuildDir: acq.buildDir, Coordinate: name, Strict: acq.strict})
}

// versionlessPURL renders a dependency coordinate as the versionless PURL a PartialityNote's Package
// carries, or "" for an ecosystem with no PURL type.
func versionlessPURL(purlType, name string) string {
	switch purlType {
	case "":
		return ""
	case "maven":
		name = strings.Replace(name, ":", "/", 1)
	case "npm":
		if rest, ok := strings.CutPrefix(name, "@"); ok {
			name = "%40" + rest
		}
	default:
		name = pipeline.CanonicalName(purlType, name)
	}
	return "pkg:" + purlType + "/" + name
}

// goDependencyInventory reads every module go.mod requires, plus the Go standard library.
//
// Indirect requires are INCLUDED: a transitive dependency is a real dependency, and on a modern go
// directive the indirect block is the resolved build list — the closest thing to a true SBOM the
// module graph offers without a network fetch.
//
// The standard library is a dependency too, and OSV tracks it as the "stdlib" package of the Go
// ecosystem. It matters disproportionately here: go-toolchain advisories are real advisories no
// repository's go.mod will ever name, so without this the widening cannot reach them. It is
// resolved at the subject's toolchain when that is exact (stdlibVersion), and is
// otherwise unresolved: named, with no version.
//
// The module is the one at the module root (manifestDir), the module the pipeline analyzes, under
// the go.work its build runs under (goWorkspace), as codebase_inventory resolves both. Under a
// go.work no go.mod states what the build holds, so the build list decides instead
// (pipeline.GoWorkspaceModules): each module at the version the build selects, a module replaced by
// a fork or a directory at the version the build list selects before the replacement, the closest
// named release, with its version axis left open downstream; and unresolved, so admitted by name but
// never queried by version, every module the workspace uses, and every module when the go command
// cannot compute the list. When the workspace cannot be read at
// all, go.mod's requires are unresolved too: under a workspace's MVS a require is a lower bound,
// not the version built. When the build's workspace cannot be resolved (a declared go.work that is
// missing, does not parse or does not use the module), nothing says what the build holds or which
// go lines bind its toolchain, so go.mod's requires and the standard library are all unresolved.
// Without a go.work, go.mod's requires are read, each at the version the build holds: a same-module
// replace names it, and a fork or directory replace keeps the require version as a query point, the
// closest named release, with the module's version axis left open downstream. A tree with no go.mod
// within that search gets a no_manifest note.
func goDependencyInventory(ctx context.Context, acq *acquired) (resolved, unresolved []report.Package, notes []report.PartialityNote) {
	dir := manifestDir(acq)
	ws, wsOK := goWorkspace(ctx, acq, dir)
	if !wsOK || ws.File != "" {
		var pinned map[string]string
		var unpinned []string
		listed := false
		if wsOK {
			var err error
			pinned, unpinned, err = pipeline.GoWorkspaceModules(ctx, dir, ws)
			listed = err == nil
		}
		if !listed {
			mf, ok := readGoMod(dir)
			if !ok {
				return nil, nil, []report.PartialityNote{{Reason: plugin.PartialReasonNoManifest, Ecosystem: ecosystemGo}}
			}
			pinned, unpinned = nil, nil
			for _, r := range mf.Require {
				if r != nil && r.Mod.Path != "" {
					unpinned = append(unpinned, r.Mod.Path)
				}
			}
		}
		for name, version := range pinned {
			resolved = append(resolved, report.Package{Ecosystem: ecosystemGo, Name: name, Version: version})
		}
		var forked map[string]string
		if listed {
			forked = pipeline.GoWorkspaceReplacedVersions(ctx, dir, ws)
		}
		for _, name := range unpinned {
			if version, ok := forked[name]; ok {
				resolved = append(resolved, report.Package{Ecosystem: ecosystemGo, Name: name, Version: version})
				continue
			}
			unresolved = append(unresolved, report.Package{Ecosystem: ecosystemGo, Name: name})
		}
		stdlib := ""
		if wsOK {
			stdlib = stdlibVersion(ctx, acq, dir, ws)
		}
		if stdlib != "" {
			resolved = append(resolved, report.Package{Ecosystem: ecosystemGo, Name: goStdlibPackage, Version: stdlib})
		} else {
			unresolved = append(unresolved, report.Package{Ecosystem: ecosystemGo, Name: goStdlibPackage})
		}
		sortPackages(resolved)
		sortPackages(unresolved)
		return resolved, unresolved, nil
	}
	mf, ok := readGoMod(dir)
	if !ok {
		return nil, nil, []report.PartialityNote{{Reason: plugin.PartialReasonNoManifest, Ecosystem: ecosystemGo}}
	}

	seen := make(map[report.Package]struct{}, len(mf.Require)+1)
	add := func(name, version string) {
		if name == "" || version == "" {
			return
		}
		p := report.Package{Ecosystem: ecosystemGo, Name: name, Version: version}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		resolved = append(resolved, p)
	}

	for _, r := range mf.Require {
		if r == nil {
			continue
		}
		t, replaced := gomod.Replacement(mf, r.Mod.Path, r.Mod.Version)
		if !replaced {
			add(r.Mod.Path, r.Mod.Version)
			continue
		}
		// The build holds the replacement's version, not the require's. A fork or a directory holds
		// no release's source, so the require version is only the closest named release: it is
		// queried, and the pipeline holds the module's rows to an open version axis (source_unpinned).
		if v, ok := t.Pinned(r.Mod.Path); ok {
			add(r.Mod.Path, v)
		} else {
			add(r.Mod.Path, r.Mod.Version)
		}
	}
	if v := stdlibVersion(ctx, acq, dir, ws); v != "" {
		add(goStdlibPackage, v)
	} else {
		unresolved = append(unresolved, report.Package{Ecosystem: ecosystemGo, Name: goStdlibPackage})
	}

	sortPackages(resolved)
	return resolved, unresolved, nil
}

// readGoMod parses the go.mod at dir; ok is false when it cannot be read or does not parse.
func readGoMod(dir string) (*modfile.File, bool) {
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return nil, false
	}
	mf, err := modfile.Parse("go.mod", data, nil)
	return mf, err == nil
}

// stdlibVersion returns the subject's Go toolchain in the form OSV's Go ecosystem expects for the
// "stdlib" package — a bare semver, NO "go" prefix — when the toolchain fact resolves EXACT, and ""
// otherwise. The fact is pipeline.ResolveToolchain over the caller's declared and observed versions
// and the go and toolchain lines the build runs under (goDirectives), the fact the version axis
// adjudicates stdlib advisories against. A directive is never exact, so directives alone yield "".
//
// The prefix is not cosmetic. OSV cannot parse "go1.21.0" as a version and answers the query with
// every stdlib advisory it has ever recorded instead of those that affect that release — an
// unfiltered firehose that reads exactly like a real answer.
//
// The analyzer's resolved build toolchain is read only under trust, the only state in which the
// resolution consults it. Its build manifest is read at dir, the module root, under ws, as the
// pipeline reads it: a workspace's go line can select a different toolchain than the module's.
func stdlibVersion(ctx context.Context, acq *acquired, dir string, ws pipeline.GoWorkspace) string {
	goLine, toolchain := goDirectives(dir, ws)
	in := pipeline.ToolchainCandidates{
		SubjectDeclared:    acq.goToolchain.declared,
		CIObserved:         acq.goToolchain.observed,
		TrustCIObserved:    acq.goToolchain.trustObserved,
		BazelWorkspace:     pipeline.BazelWorkspaceAbove(dir),
		GoDirective:        goLine,
		ToolchainDirective: toolchain,
	}
	if in.TrustCIObserved && acq.plugin != nil {
		if mani, err := acq.plugin.BuildManifest(ctx, plugin.BuildManifestRequest{BuildDir: dir, GoWork: ws.File}); err == nil {
			if rt, ok := mani.PrimaryRuntime(); ok {
				in.BuildResolved = rt.Resolved
			}
		}
	}
	fact := pipeline.ResolveToolchain(in)
	if fact.Bound != pipeline.ToolchainBoundExact {
		return ""
	}
	return strings.TrimPrefix(fact.Version, "go")
}

// goDirectives returns the go and toolchain lines the build of the Go module at dir runs under: the
// go.work's under a workspace (ws), which a workspace build obeys in place of its modules' own, and
// otherwise the go.mod's at dir. A line not declared, or a file that cannot be read, is "".
func goDirectives(dir string, ws pipeline.GoWorkspace) (goLine, toolchain string) {
	if ws.File != "" {
		return ws.Directives()
	}
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return "", ""
	}
	mf, err := modfile.Parse("go.mod", data, nil)
	if err != nil {
		return "", ""
	}
	if mf.Go != nil {
		goLine = mf.Go.Version
	}
	if mf.Toolchain != nil {
		toolchain = mf.Toolchain.Name
	}
	return goLine, toolchain
}

// Ecosystem tags, matching both report.Package.Ecosystem and OSV.dev's ecosystem vocabulary (they
// agree, which is why the same strings serve the SBOM and the query).
const (
	ecosystemGo    = "Go"
	ecosystemMaven = "Maven"
	ecosystemNPM   = "npm"
	ecosystemPyPI  = "PyPI"
	ecosystemNuGet = "NuGet"

	// goStdlibPackage is OSV's package name for the Go standard library.
	goStdlibPackage = "stdlib"
)

// ecosystemForLanguage maps a detected source language to its dependency ecosystem, or "" for a
// language with no inventory path.
func ecosystemForLanguage(language string) string {
	switch language {
	case checkout.LangGo:
		return ecosystemGo
	case checkout.LangJava:
		return ecosystemMaven
	case checkout.LangKotlin:
		return ecosystemMaven // Kotlin/JVM artifacts are Maven-keyed in OSV regardless of source language (A2).
	case checkout.LangJS:
		return ecosystemNPM
	case checkout.LangPython:
		return ecosystemPyPI
	case checkout.LangDotNet:
		return ecosystemNuGet
	default:
		return ""
	}
}

// sortPackages orders an inventory deterministically, so the OSV request body — and therefore the
// positional response mapping — is reproducible for a given tree.
func sortPackages(pkgs []report.Package) {
	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].Name != pkgs[j].Name {
			return pkgs[i].Name < pkgs[j].Name
		}
		return pkgs[i].Version < pkgs[j].Version
	})
}

// describe renders a one-line human summary of how the work set was chosen, for the CLI's run
// output. The Report carries the machine-readable form (report.IntelProvenance + Partiality).
//
// A DEGRADED run says so here too. The Report's PartialityNote is the durable disclosure, but the
// terminal is where an operator actually looks, and "9 advisories" reads like a complete answer
// unless the line admits the widening did not happen.
func (w workSet) describe() string {
	return w.describeSet() + w.describeUnassessed()
}

// describeUnassessed appends the unassessed-advisory disclosure to the terminal line, or "" when
// every id OSV named was resolvable.
//
// It is a SEPARATE clause from describeSet because the two answer different questions and can both
// be true at once: describeSet says how wide the pass was, this says what the pass was told about
// and skipped anyway. Folding it into the switch would let one suppress the other.
func (w workSet) describeUnassessed() string {
	var out string
	if len(w.unresolved) > 0 {
		out += "\n  " + unresolvedDetail(w.unresolved)
	}
	if len(w.noCoordinates) > 0 {
		out += "\n  " + noCoordinatesDetail(w.noCoordinates)
	}
	if len(w.policyUnresolvable) > 0 {
		out += "\n  " + policyUnresolvableDetail(w.policyUnresolvable)
	}
	if len(w.unversioned) > 0 {
		out += "\n  " + boundedIDDetail("dependency(ies) have no resolved version, so OSV.dev was not asked about them and advisories against them were NOT assessed", w.unversioned)
	}
	if len(w.unreadable) > 0 {
		out += "\n  " + boundedIDDetail("dependency(ies) could not have their version read, so the inventory is incomplete; OSV.dev was not asked about them and advisories against them were NOT assessed", w.unreadable)
	}
	if len(w.notFound) > 0 {
		out += "\n  " + boundedIDDetail("dependency(ies) are pinned in the manifest but the dependency reader does not find them; OSV.dev was not asked about them and advisories against them were NOT assessed", w.notFound)
	}
	return out
}

func (w workSet) describeSet() string {
	switch {
	case hasNote(w.partiality, reasonWorkSetNotWidened):
		return fmt.Sprintf("%d advisories (house canaries only — OSV.dev unreachable, so the work set was NOT widened; this scan is narrower than configured)", len(w.advisories))
	case hasNote(w.partiality, reasonWorkSetNoInventory), hasNote(w.partiality, plugin.PartialReasonNoManifest):
		return fmt.Sprintf("%d advisories (house canaries only — no dependency manifest resolved, so there was nothing to widen from)", len(w.advisories))
	case (w.source == report.WorkSetHouseCanaries || w.source == report.WorkSetNone) && len(w.unversioned)+len(w.unreadable)+len(w.notFound) > 0:
		return fmt.Sprintf("%d advisories (house canaries only — no dependency has a version OSV.dev can be asked about, so OSV.dev was asked nothing; this scan is narrower than configured)", len(w.advisories))
	case hasNote(w.partiality, reasonWorkSetPolicyNotEnumerable):
		return fmt.Sprintf("%d advisories (the advisory corpus cannot list its advisories, so the declared policy did NOT define the work set; this scan is narrower than configured)", len(w.advisories))
	case w.source == report.WorkSetHouseCanaries, w.source == report.WorkSetNone:
		return fmt.Sprintf("%d advisories (house canaries)", len(w.advisories))
	case w.source == report.WorkSetPolicy, w.source == workSetSourceCanariesUnionPolicy:
		if w.widened == 0 {
			return fmt.Sprintf("%d advisories (the advisory policy matched nothing in this repository's %s dependencies)", len(w.advisories), w.ecosystem)
		}
		if canaries := len(w.advisories) - w.widened; canaries > 0 {
			return fmt.Sprintf("%d advisories (%d house canaries + %d from the advisory policy matched against %s dependencies)",
				len(w.advisories), canaries, w.widened, w.ecosystem)
		}
		return fmt.Sprintf("%d advisories (from the advisory policy matched against %s dependencies)", len(w.advisories), w.ecosystem)
	case w.widened == 0:
		return fmt.Sprintf("%d advisories (OSV reported nothing we hold facts for)", len(w.advisories))
	case len(w.advisories) > w.widened:
		return fmt.Sprintf("%d advisories (%d house canaries + %d from OSV over %s dependencies)",
			len(w.advisories), len(w.advisories)-w.widened, w.widened, w.ecosystem)
	default:
		return fmt.Sprintf("%d advisories (from OSV over %s dependencies)", len(w.advisories), w.ecosystem)
	}
}

// unresolvedDetailCap bounds how many ids unresolvedDetail names before it summarizes. A Report
// note is read by a human in a job summary or a SARIF property; 12 ids is about as much as one
// sentence can carry, and the count that precedes them is exact regardless.
const unresolvedDetailCap = 12

// unresolvedDetail renders the unassessed-advisory disclosure: the exact count always, plus as many
// of the identities as a single note can reasonably carry.
//
// The count is never elided, because the count is what makes the gap auditable — a user who sees
// "102 not assessed" knows to ask for the rest even when the note names only twelve of them. It
// returns "" for an empty input so a caller can assign it unconditionally.
func unresolvedDetail(unresolved []string) string {
	return boundedIDDetail("advisory id(s) reported against this repository's dependencies had no facts available and were NOT assessed", unresolved)
}

// noCoordinatesDetail renders the disclosure for policy ids that name no affected package: the exact
// count, plus as many identities as unresolvedDetailCap allows.
func noCoordinatesDetail(ids []string) string {
	return boundedIDDetail("advisory id(s) in the selected policy name no affected package, so they could not be matched against this repository's dependencies and were NOT assessed", ids)
}

// policyUnresolvableDetail renders the disclosure for policy ids whose corpus record did not resolve
// to facts.
func policyUnresolvableDetail(ids []string) string {
	return boundedIDDetail("advisory id(s) in the selected policy have a corpus record that failed validation, so they were NOT assessed", ids)
}

// boundedIDDetail renders "<count> <what>: <ids>[, and N more]", naming at most unresolvedDetailCap
// ids. The count is never elided. It returns "" for an empty input.
func boundedIDDetail(what string, ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	shown := ids
	suffix := ""
	if len(shown) > unresolvedDetailCap {
		shown = shown[:unresolvedDetailCap]
		suffix = fmt.Sprintf(", and %d more", len(ids)-unresolvedDetailCap)
	}
	return fmt.Sprintf("%d %s: %s%s", len(ids), what, strings.Join(shown, ", "), suffix)
}

// hasNote reports whether the given partiality reason was declared.
func hasNote(notes []report.PartialityNote, reason string) bool {
	for _, n := range notes {
		if n.Reason == reason {
			return true
		}
	}
	return false
}
