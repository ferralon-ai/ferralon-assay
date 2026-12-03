package trigger

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ferralon-ai/ferralon-assay/artifact"
	"github.com/ferralon-ai/ferralon-assay/assessment"
	"github.com/ferralon-ai/ferralon-assay/pipeline"
	"github.com/ferralon-ai/ferralon-assay/plugin"
	"github.com/ferralon-ai/ferralon-assay/report"
	"github.com/ferralon-ai/ferralon-assay/statestore"
)

// ErrNoBaseline is returned by RunPRInherit / RunCVEWatch when no baseline Report has
// been stored yet. A PR-inherit has nothing to diff against and CVE-watch has no SBOM
// to query until a baseline run has populated the state.
var ErrNoBaseline = errors.New("trigger: no baseline report in state (run a baseline first)")

// readForUpdate reads the current State to capture the CAS token before a Write,
// translating ErrNotFound (fresh repo, no ref) into an empty create-if-absent State.
// This is the Read→mutate→Write protocol the statestore contract requires.
func readForUpdate(ctx context.Context, store statestore.StateStore) (*statestore.State, error) {
	state, err := store.Read(ctx)
	if err != nil {
		if errors.Is(err, statestore.ErrNotFound) {
			return &statestore.State{}, nil
		}
		return nil, err
	}
	return state, nil
}

// packageSignature captures every axis of a package that can change which advisories
// apply to it (§4.1 / §8 checkbox 12 "relevant dependency ... changes"): its exact
// version, whether it is a direct or transitive dependency, whether the build installs
// it, and its immediate neighbourhood in the selected graph. It is the relevance predicate this cycle makes
// explicit — a change in any field is a relevant change that forces re-analysis of the
// package's advisories; nothing else is.
//
// The one deliberate suppression: neighbours are recorded by version-independent
// ecosystem+name, not by Package.Key() (which embeds version). So a *descendant's*
// version bump does not change this package's signature — that descendant re-runs on
// its own version delta, and re-running its parent as well would evaluate the same
// advisories against the same coordinate for no applicability change. This is the only
// churn a whole-graph diff introduces that the rule quiets, and it is quieted by an
// advisory-applicability argument, never by latency (C2). Every other delta — an added
// or removed edge, a direct/transitive flip, a version change — falls through to
// "changed", so the rule's failure direction is re-analysis, never inheritance.
type packageSignature struct {
	version      string
	direct       bool
	notInstalled bool
	parents      string // sorted \x00-joined ecosystem+name of immediate parents
	children     string // sorted \x00-joined ecosystem+name of immediate children
}

// changedPackages returns the ecosystem\x00name keys of packages whose signature
// differs between the baseline and the candidate SBOM — added, removed, version-,
// direct/transitive-, installed-, or parent/child-edge-changed. The result is sorted and
// de-duplicated. An empty result is the PR-inherit fast-path condition (nothing
// relevant changed). Relationship changes are now visible: before this cycle the
// comparison was keyed on {ecosystem, name} → version alone and a package that became
// direct, or whose parent edge moved, inherited a stale Report silently.
//
// A name is compared over every copy the SBOM carries of it, as a multiset: one name may
// be installed at several versions (npm nests them), and a PR that moves one copy while
// another stays put has changed the package. Comparing one signature per name let the
// last copy stand for the rest, so lodash {4.17.10, 4.17.21} → {4.17.4, 4.17.21} read as
// unchanged and inherited the baseline's verdicts for a version the PR replaced.
func changedPackages(baseline, candidate report.SBOM) []string {
	base := indexSignatures(baseline)
	cand := indexSignatures(candidate)

	changed := make(map[string]struct{})
	for key, bsigs := range base {
		if csigs, ok := cand[key]; !ok || !slices.Equal(csigs, bsigs) {
			changed[key] = struct{}{}
		}
	}
	for key := range cand {
		if _, ok := base[key]; !ok {
			changed[key] = struct{}{}
		}
	}

	out := make([]string, 0, len(changed))
	for key := range changed {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

// indexSignatures builds the relevance signature of every copy of every package in an
// SBOM, keyed by ecosystem+name and sorted so two SBOMs listing the same copies compare
// equal in any order. It resolves the relationship edges (keyed by Package.Key()) onto
// version-independent ecosystem+name neighbour lists. An edge whose endpoint names no
// package in this SBOM is dropped here exactly as report.Validate rejects it at build
// time, so a validated SBOM loses no edge.
func indexSignatures(s report.SBOM) map[string][]packageSignature {
	keyToName := make(map[string]string, len(s.Packages))
	for _, p := range s.Packages {
		keyToName[p.Key()] = p.Ecosystem + "\x00" + p.Name
	}

	parents := make(map[string][]string)
	children := make(map[string][]string)
	for _, e := range s.Relationships {
		pn, pok := keyToName[e.Parent]
		cn, cok := keyToName[e.Child]
		if !pok || !cok {
			continue
		}
		children[pn] = append(children[pn], cn)
		parents[cn] = append(parents[cn], pn)
	}

	sigs := make(map[string][]packageSignature, len(s.Packages))
	for _, p := range s.Packages {
		name := p.Ecosystem + "\x00" + p.Name
		sigs[name] = append(sigs[name], packageSignature{
			version:      p.Version,
			direct:       p.Direct,
			notInstalled: p.NotInstalled,
			parents:      joinSortedUnique(parents[name]),
			children:     joinSortedUnique(children[name]),
		})
	}
	for _, copies := range sigs {
		slices.SortFunc(copies, func(a, b packageSignature) int {
			return cmp.Or(
				strings.Compare(a.version, b.version),
				compareBool(a.direct, b.direct),
				compareBool(a.notInstalled, b.notInstalled),
				strings.Compare(a.parents, b.parents),
				strings.Compare(a.children, b.children),
			)
		})
	}
	return sigs
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// joinSortedUnique sorts, de-duplicates, and \x00-joins neighbour names so the
// signature is order-stable regardless of edge emission order.
func joinSortedUnique(names []string) string {
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	out := names[:0]
	var last string
	for i, n := range names {
		if i == 0 || n != last {
			out = append(out, n)
			last = n
		}
	}
	return strings.Join(out, "\x00")
}

// inheritBaseline produces the PR-inherit fast-path Report: it re-emits the baseline's
// findings/SBOM verbatim for the PR head's subject, carrying a Baseline pointer back
// to the baseline it inherited (so a reader knows the inherited rows were not re-derived).
// fresh, notes and cause are assessUnrowed's rows, limits and stop for the advisories the
// baseline holds no row for; those rows were derived on this run, and a fresh row stands in
// for the baseline's scan_cut_short row for its advisory, if any. The fresh rows are
// validated, as the slow path's are; the inherited rows are re-emitted as the baseline held
// them, so a stored row that today's Validate would reject does not fail the run.
func inheritBaseline(baseline *report.Report, req PRInheritRequest, state *statestore.State, fresh []report.AdvisoryFinding, notes []report.PartialityNote, cause string) (*report.Report, error) {
	b := report.NewBuilder(report.Subject{
		Repo:           req.Subject.Repo,
		Revision:       req.Subject.Revision,
		ResolvedCommit: req.Subject.ResolvedCommit,
	})
	b.AddPackages(baseline.SBOM.Packages...)
	// Forward the whole-graph relationships (PLAN-100 added them to report.SBOM; the
	// re-emit paths deferred forwarding them to this cycle). Without this the inherited
	// SBOM would silently flatten to packages-only, and the next PR diff against it
	// would see every relationship as newly-absent.
	b.SetRelationships(baseline.SBOM.Relationships)
	b.SetGoBuildList(baseline.SBOM)
	b.SetJSLaunchDigest(baseline.SBOM)
	b.WithMode(runMode(req.AssessOptions, req.ModeSource))
	// A baseline row a fresh row stands in for (a scan_cut_short row unrowedAdvisories skipped) is
	// dropped. The head's inventory limits apply to the inherited rows as to fresh ones: a package
	// the head could not inventory may be installed where the baseline's analysis never looked.
	freshKeys, freshIDs := findingKeys(fresh)
	rows := make([]report.AdvisoryFinding, 0, len(baseline.Advisories)+len(fresh))
	for i := range baseline.Advisories {
		f := baseline.Advisories[i]
		if _, ok := freshKeys[f.Advisory.ID+"\x00"+f.Advisory.Source]; ok || supersededByFresh(f, freshIDs) {
			continue
		}
		rows = append(rows, withInventoryLimits(f, inheritedLimits(req.DiffLimits, baseline), nil))
	}
	rows = append(rows, fresh...)
	for _, f := range rows {
		b.AddFinding(f)
	}
	b.AddPartiality(notes...)
	// Disclose, on the inherited fast path, what the head-SBOM resolution could not
	// resolve — so a diff that inherited because a lane's inventory was unavailable is
	// distinguishable in the Report from one that inherited because nothing changed
	// (C3). Same precedent as WorkSetLimits: an inherited Report is still a Report about
	// THIS run, and a comparison it could not fully perform must be visible.
	b.AddPartiality(req.DiffLimits...)
	// The diff compared dependencies but not build context (§8 checkbox 12's second
	// clause is unimplemented — see the note's doc). A build-context-only change would
	// take this very fast path and inherit a stale Report silently, so the gap is
	// disclosed HERE, on the inherited path, as a quiet inherent_limit (C6). Declaring
	// it is the honest state; claiming the checkbox without it is the failure.
	b.AddPartiality(buildContextNotComparedNote())
	// The inherited rows' verdicts were not re-derived, so the baseline's coverage limits
	// are still exactly the limits of what this Report asserts. Dropping them here
	// would make an inherited partial scan render clean on the PR surface.
	b.AddPartiality(withoutRecounted(baseline.Partiality)...)
	if note, ok := recountCutShort(rows, baseline.Partiality, cause); ok {
		b.AddPartiality(note)
	}
	if note, ok := recountCapped(rows, advisoryTimeLimit(req.Analysis)); ok {
		b.AddPartiality(note)
	}
	// THIS run's work-set limits too. Inheriting findings does not inherit the reason the
	// PR run's own work set was narrower than intended.
	b.AddPartiality(req.WorkSetLimits...)
	// The inherited refutations' assumptions rest on the baseline's entry points.
	b.WithLibraryEntrypoints(baseline.LibraryEntrypoints...)
	b.WithEntryRoots(baseline.Entrypoints...)
	b.WithSubjectToolchain(baseline.SubjectToolchain)
	b.WithProvenance(withSignals(report.Provenance{
		CommitSHA:       req.Subject.ResolvedCommit,
		AnalyzerVersion: analyzerOr(req.AnalyzerVersion),
		AdvisoryCursor:  cursorOr(req.Cursor, baseline.Provenance.AdvisoryCursor),
		Timestamp:       time.Now().UTC(),
	}, req.Signals))
	b.WithBaseline(baselinePointer(baseline, state))
	rankWith(b, req.Signals, req.Advisories, pipeline.AdvisorySourceOf(req.AssessOptions...))
	rep := b.Build()
	if err := validateRows(rep, freshKeys); err != nil {
		return nil, err
	}
	return &rep, nil
}

// findingKeys returns the rows' (id, source) merge keys and their ids, the shapes
// supersededByFresh and its callers look a row up by.
func findingKeys(rows []report.AdvisoryFinding) (keys, ids map[string]struct{}) {
	keys = make(map[string]struct{}, len(rows))
	ids = make(map[string]struct{}, len(rows))
	for _, f := range rows {
		keys[f.Advisory.ID+"\x00"+f.Advisory.Source] = struct{}{}
		ids[f.Advisory.ID] = struct{}{}
	}
	return keys, ids
}

// validateRows runs Validate over the rows of rep whose merge key is in keys, as built (ranked)
// and alone: no other row, nor the SBOM, which on the fast path is the baseline's. A Report
// with none of them is not validated.
func validateRows(rep report.Report, keys map[string]struct{}) error {
	if len(keys) == 0 {
		return nil
	}
	only := report.Report{SchemaVersion: rep.SchemaVersion}
	for _, f := range rep.Advisories {
		if _, ok := keys[f.Advisory.ID+"\x00"+f.Advisory.Source]; ok {
			only.Advisories = append(only.Advisories, f)
		}
	}
	return only.Validate()
}

// unrowedAdvisories returns the work-set advisories the baseline holds no row for, each once,
// in work-set order. A row is looked up as reanalyzeSlice looks it up: by (id, source) and, for
// a migrated v1 row with no source, by id. A scan_cut_short row is no row: it says nothing, so
// its advisory is assessed like one the baseline never held, or it would stay cut short on
// every later run.
func unrowedAdvisories(baseline *report.Report, advisories []assessment.VulnRef) []assessment.VulnRef {
	rows := make(map[string]struct{}, len(baseline.Advisories))
	for _, f := range baseline.Advisories {
		if noVerdictRow(f) {
			continue
		}
		rows[f.Advisory.ID+"\x00"+f.Advisory.Source] = struct{}{}
	}
	var out []assessment.VulnRef
	for _, adv := range advisories {
		_, ok := rows[adv.ID+"\x00"+adv.Source]
		if !ok {
			_, ok = rows[adv.ID+"\x00"]
		}
		if ok {
			continue
		}
		rows[adv.ID+"\x00"+adv.Source] = struct{}{}
		out = append(out, adv)
	}
	return out
}

// assessUnrowed runs S1–S6 for the fast path's unrowed advisories, building each row as
// reanalyzeSlice builds a fresh one: against the PR head's SBOM and its Go module list. The
// baseline's would not do, though the fast path found no package changed: changedPackages
// does not compare a replace directive, the main module or the build-list source, and each
// of those changes the module list a row is checked against. A failed assessment gets an
// undetermined row and a note naming it, so no advisory comes back without a row. The
// assessments run under req.Analysis, as the slow path's do: an advisory the scan stopped
// before assessing gets a scan_cut_short row, and cause is that stop (ownStop), "" when the
// pass cut none.
func assessUnrowed(ctx context.Context, req PRInheritRequest, baseline *report.Report, advisories []assessment.VulnRef) (findings []report.AdvisoryFinding, notes []report.PartialityNote, cause string) {
	analysis, stopScan := analysisOr(req.Analysis, ctx)
	defer stopScan()
	assessOpts := scanOptions(req.AssessOptions)
	cut := 0
	advisories = cappedLast(bySignal(advisories, req.Advisories, baseline.Advisories, req.Signals, pipeline.AdvisorySourceOf(req.AssessOptions...)), baseline.Advisories)
	passes := newAdvisoryPasses(analysis, requestsFor(advisories, req.Codebase), assessOpts)
	defer passes.close()
	for i, adv := range advisories {
		areq := assessment.Request{Vulnerability: adv, Codebase: req.Codebase}
		st, assessmentID, stopped, err := passes.assess(i)
		if stopped {
			findings = append(findings, cutShortFinding(adv, pipeline.AdvisorySourceOf(req.AssessOptions...)))
			cut++
			continue
		}
		if limit, ok := cappedBy(err); ok {
			findings = append(findings, cappedFinding(adv, pipeline.AdvisorySourceOf(req.AssessOptions...), limit))
			continue
		}
		if err != nil {
			findings = append(findings, assessFailureFinding(adv, pipeline.AdvisorySourceOf(req.AssessOptions...), err))
			notes = append(notes, assessFailureNote(adv, err))
			continue
		}
		notes = append(notes, partialityNotes(st, assessmentID)...)
		advisory, pkg := advisoryFromArtifacts(st, assessmentID, areq, req.PRSBOM.Packages)
		f := withInventoryLimits(findingInBuild(st, assessmentID, advisory, pkg, goModulesOf(req.PRSBOM, req.DiffLimits)), req.DiffLimits, pipeline.AdvisoryPackagePURLs(st, assessmentID))
		if note, ok := limitNoteFor(f); ok {
			notes = append(notes, note)
		}
		findings = append(findings, f)
	}
	return findings, notes, ownStop(analysis, cut)
}

// reanalyzeSlice re-runs S1–S6 for the advisories whose package changed, then merges
// those fresh findings over the inherited baseline findings (changed advisories take
// the new verdict; unchanged advisories inherit the baseline's; an advisory the baseline
// holds no row for takes the new one, so it is never left rowless). The PR head's SBOM
// becomes the Report SBOM. The Report carries a Baseline pointer.
func reanalyzeSlice(ctx context.Context, baseline *report.Report, req PRInheritRequest, state *statestore.State, changed []string) (*report.Report, error) {
	changedSet := make(map[string]struct{}, len(changed))
	for _, c := range changed {
		ecosystem, name, _ := strings.Cut(c, "\x00")
		changedSet[canonicalKey(ecosystem, name)] = struct{}{}
	}
	// The advisories the baseline holds a row for, by merge key and, for a migrated v1 row
	// with no source, by id (supersededByFresh's shape). Only those have a row to inherit.
	// A scan_cut_short row says nothing, so it has no claim to stand over a fresh finding.
	baselineRows := make(map[string]struct{}, len(baseline.Advisories))
	for _, f := range baseline.Advisories {
		if noVerdictRow(f) {
			continue
		}
		baselineRows[f.Advisory.ID+"\x00"+f.Advisory.Source] = struct{}{}
	}

	// Every advisory is re-run. A failed or limit-bearing fresh finding always replaces the
	// baseline's row; any other replaces it only where that row cannot stand (below).
	reFindings := make(map[string]report.AdvisoryFinding)
	freshIDs := make(map[string]struct{})
	var notes []report.PartialityNote
	var entrypoints []plugin.ResolvedLibraryEntrypoints
	var entryRecords []plugin.EntryRootRecord
	var toolchains []*report.SubjectToolchain
	analysis, stopScan := analysisOr(req.Analysis, ctx)
	defer stopScan()
	assessOpts := scanOptions(req.AssessOptions)
	// The baseline's rows were reached under its entry-point statement; under another they are
	// assessed again, not inherited.
	entryChanged := restated(baseline, req.AssessOptions)
	// Under another strictness no baseline row stands: each advisory in the work set is assessed
	// again with its sibling instances, as a baseline assesses it, and a baseline row the pass does
	// not assess again is dropped.
	remoded := baseline.ModeOf() != modeStrictness(req.AssessOptions)
	var siblings []report.AdvisoryFinding
	// Its js rows were reached from the baseline's JS launch surface; under another they
	// are assessed again, not inherited.
	launchChanged := relaunched(baseline.SBOM, req.PRSBOM)
	cut := 0
	advisories := cappedLast(bySignal(req.Advisories, req.Advisories, baseline.Advisories, req.Signals, pipeline.AdvisorySourceOf(req.AssessOptions...)), baseline.Advisories)
	passes := newAdvisoryPasses(analysis, requestsFor(advisories, req.Codebase), assessOpts)
	defer passes.close()
	for i, adv := range advisories {
		areq := assessment.Request{Vulnerability: adv, Codebase: req.Codebase}
		st, assessmentID, stopped, err := passes.assess(i)
		if stopped {
			reFindings[adv.ID+"\x00"+adv.Source] = cutShortFinding(adv, pipeline.AdvisorySourceOf(req.AssessOptions...))
			freshIDs[adv.ID] = struct{}{}
			cut++
			continue
		}
		if limit, ok := cappedBy(err); ok {
			reFindings[adv.ID+"\x00"+adv.Source] = cappedFinding(adv, pipeline.AdvisorySourceOf(req.AssessOptions...), limit)
			freshIDs[adv.ID] = struct{}{}
			continue
		}
		if err != nil {
			// A failed re-run replaces the baseline's row whatever package that row is on: the
			// head may select a different package, and the failure resolved none.
			notes = append(notes, assessFailureNote(adv, err))
			reFindings[adv.ID+"\x00"+adv.Source] = assessFailureFinding(adv, pipeline.AdvisorySourceOf(req.AssessOptions...), err)
			freshIDs[adv.ID] = struct{}{}
			continue
		}
		// Harvested before the skips below: a limit observed on this head commit is
		// true whether or not the re-run finding replaced the baseline's — and the
		// commonest limit (no manifest) is itself why pkg comes back nil.
		notes = append(notes, partialityNotes(st, assessmentID)...)
		entrypoints = append(entrypoints, libraryEntrypoints(st, assessmentID)...)
		entryRecords = append(entryRecords, entryRoots(st, assessmentID)...)
		toolchains = append(toolchains, subjectToolchain(st, assessmentID))
		advisory, pkg := advisoryFromArtifacts(st, assessmentID, areq, req.PRSBOM.Packages)
		mods := goModulesOf(req.PRSBOM, req.DiffLimits)
		f := withInventoryLimits(findingInBuild(st, assessmentID, advisory, pkg, mods), req.DiffLimits, pipeline.AdvisoryPackagePURLs(st, assessmentID))
		if remoded {
			sibs, sibNotes := siblingInstanceFindings(analysis, areq, st, assessmentID, assessOpts, req.PRSBOM.Packages, mods, req.DiffLimits)
			for _, sf := range sibs {
				if sf.UndeterminedReason == report.ReasonScanCutShort {
					cut++
				}
			}
			siblings = append(siblings, sibs...)
			notes = append(notes, sibNotes...)
		}
		// An undetermined toolchain advisory is keyed in like any other fresh finding, so it
		// REPLACES the baseline's row below. It has to be harvested ahead of the two skips: a
		// toolchain advisory carries no SBOM package, so `pkg == nil` would drop it and leave
		// the baseline's stale verdict standing — which is exactly the claim this pass declines
		// to make.
		if note, ok := limitNoteFor(f); ok {
			notes = append(notes, note)
			reFindings[advisory.ID+"\x00"+advisory.Source] = f
			freshIDs[advisory.ID] = struct{}{}
			continue
		}
		// An advisory new to the work set has no baseline row, so skipping its fresh finding would
		// leave it with no row at all, whatever its package. Otherwise the baseline's row stands only
		// when no package the advisory affects changed: the selected package is one of them, but
		// another affected package the PR moved, or removed, changes the verdict just as well.
		_, inherited := baselineRows[advisory.ID+"\x00"+advisory.Source]
		if !inherited {
			_, inherited = baselineRows[advisory.ID+"\x00"]
		}
		if inherited && !entryChanged && !(launchChanged && onJSLane(pkg)) && !affectedPackageChanged(st, assessmentID, pkg, changedSet) {
			continue
		}
		reFindings[advisory.ID+"\x00"+advisory.Source] = f
		freshIDs[advisory.ID] = struct{}{}
	}

	b := report.NewBuilder(report.Subject{
		Repo:           req.Subject.Repo,
		Revision:       req.Subject.Revision,
		ResolvedCommit: req.Subject.ResolvedCommit,
	})
	b.AddPackages(req.PRSBOM.Packages...)
	// The re-analyzed Report's SBOM is the PR head's — carry its relationships too, so
	// the stored head SBOM stays a whole graph and the next diff has edges to compare.
	b.SetRelationships(req.PRSBOM.Relationships)
	b.SetGoBuildList(req.PRSBOM)
	b.SetJSLaunchDigest(req.PRSBOM)
	b.WithMode(runMode(req.AssessOptions, req.ModeSource))

	var rows []report.AdvisoryFinding
	for i := range baseline.Advisories {
		f := baseline.Advisories[i]
		if remoded || supersededByFresh(f, freshIDs) {
			continue
		}
		key := f.Advisory.ID + "\x00" + f.Advisory.Source
		if re, ok := reFindings[key]; ok {
			rows = append(rows, re)
			delete(reFindings, key)
			continue
		}
		rows = append(rows, withInventoryLimits(f, inheritedLimits(req.DiffLimits, baseline), nil))
	}
	for _, re := range reFindings {
		rows = append(rows, re)
	}
	rows = append(rows, siblings...)
	for _, f := range rows {
		b.AddFinding(f)
	}
	// described is what the report carries from the baseline's description of its run. Under
	// another strictness no baseline row stands, so none of it does: its notes describe the
	// baseline's SBOM and rows, its entry points and toolchain the analysis behind those rows. The
	// head inventory's own limits stand in for the baseline's.
	described := baseline
	if remoded {
		described = otherModeRun(baseline, nil)
		b.AddPartiality(req.DiffLimits...)
	}
	// Baseline limits apply to the findings inherited verbatim; the fresh notes apply
	// to the re-analyzed slice. Build de-duplicates the union.
	b.AddPartiality(withoutRecounted(described.Partiality)...)
	b.AddPartiality(notes...)
	// The head's entry points for each ecosystem this pass resolved them on, else the baseline's,
	// which the inherited refutations rest on.
	b.WithLibraryEntrypoints(entrypoints...)
	b.WithEntryRoots(headEntryRoots(entryRecords, entrypoints, described.LibraryEntrypoints)...)
	b.WithLibraryEntrypoints(described.LibraryEntrypoints...)
	b.WithEntryRoots(described.Entrypoints...)
	carryToolchain(b, toolchains, described)
	b.AddPartiality(req.WorkSetLimits...)
	if note, ok := recountCutShort(rows, described.Partiality, ownStop(analysis, cut)); ok {
		b.AddPartiality(note)
	}
	if note, ok := recountCapped(rows, advisoryTimeLimit(analysis)); ok {
		b.AddPartiality(note)
	}

	b.WithProvenance(withSignals(report.Provenance{
		CommitSHA:       req.Subject.ResolvedCommit,
		AnalyzerVersion: analyzerOr(req.AnalyzerVersion),
		AdvisoryCursor:  cursorOr(req.Cursor, baseline.Provenance.AdvisoryCursor),
		Timestamp:       time.Now().UTC(),
	}, req.Signals))
	b.WithBaseline(baselinePointer(baseline, state))
	rankWith(b, req.Signals, req.Advisories, pipeline.AdvisorySourceOf(req.AssessOptions...))

	rep, err := b.BuildValidated()
	if err != nil {
		return nil, err
	}
	return &rep, nil
}

// affectedPackageChanged reports whether any package the advisory affects is in the changed set:
// the package the head selected (pkg, nil when it selected none) and every package the normalized
// advisory names, its scalar primary and each affected_packages[] element. Those are named as
// advisoryFromArtifacts names the selected one, under the assessment's ecosystem; with no
// ecosystem on record a name matches in any. Names compare under canonicalKey, since the changed
// set carries the SBOM's spelling and the advisory keeps its own. An advisory whose package set
// cannot be read cannot be shown unchanged, so it counts as changed: so does one with a nameless
// affected_packages[] element, or one naming no package at all.
func affectedPackageChanged(store artifact.Store, assessmentID string, pkg *report.Package, changedSet map[string]struct{}) bool {
	if pkg != nil {
		if _, ok := changedSet[canonicalKey(pkg.Ecosystem, pkg.Name)]; ok {
			return true
		}
	}
	arts, err := store.Query(assessmentID, artifact.TypeNormalizedAdvisory)
	if err != nil || len(arts) == 0 {
		return true
	}
	type named struct {
		Module     string `json:"module"`
		Coordinate string `json:"coordinate"`
	}
	var adv struct {
		named
		AffectedPackages []named `json:"affected_packages"`
	}
	if err := json.Unmarshal(arts[0].Payload, &adv); err != nil {
		return true
	}
	ecosystem := ""
	if pkg != nil {
		ecosystem = pkg.Ecosystem
	} else if inv, ok := inventory(store, assessmentID); ok && inv.Language != "" {
		ecosystem = ecosystemFor(inv.Language)
	}
	for _, p := range adv.AffectedPackages {
		if cmp.Or(p.Module, p.Coordinate) == "" {
			return true
		}
	}
	anyNamed := false
	for _, p := range append(adv.AffectedPackages, adv.named) {
		name := cmp.Or(p.Module, p.Coordinate)
		if name == "" {
			continue
		}
		anyNamed = true
		if ecosystem != "" {
			if _, ok := changedSet[canonicalKey(ecosystem, name)]; ok {
				return true
			}
			continue
		}
		for key := range changedSet {
			if eco, _, _ := strings.Cut(key, "\x00"); canonicalKey(eco, name) == key {
				return true
			}
		}
	}
	return !anyNamed
}

// restated reports whether the run states a go library entry-point statement other than the one the
// stored Report's refutations rest on, so the rows it holds were reached under another one. A Report
// that records no golang set is read as auto: the lane records library_entrypoints only on an
// assessment that judged a refutation, so a baseline of path-only or cgo-unresolved rows holds none
// (its entrypoints[] record is not read: those rows do not rest on the statement).
// A recorded statement that does not parse counts as another.
//
// The js lane's statement is compared the same way, from the js record of entrypoints[]: every js
// assessment records its statement (a JavaScript refutation is judged against the override, so the
// record is the statement the rows rest on, whether or not an override removed anything). A report
// with no js record reads as auto. A scan of another language states the default for js, so a
// stored js record that removed something reads as restated: the rows were reached under a removal
// this run does not state.
//
// A stored Report whose strictness (Report.ModeOf) differs from the run's reads as restated too: its
// rows were reached under another mode, so none stands.
func restated(stored *report.Report, opts []pipeline.AssessOption) bool {
	if stored.ModeOf() != modeStrictness(opts) {
		return true
	}
	was := plugin.LibraryEntrypoints{Mode: plugin.LibraryEntrypointsAuto}
	for _, r := range stored.LibraryEntrypoints {
		if r.Ecosystem != "golang" {
			continue
		}
		var err error
		if was, err = plugin.ParseLibraryEntrypoints(r.Input); err != nil {
			return true
		}
	}
	if !pipeline.SameLibraryStatement(was, pipeline.LibraryStatementOf(opts...)) {
		return true
	}
	return jsRestated(stored, opts)
}

// relaunched reports whether the head's JS launch surface (jsanalysis.LaunchDigest) differs from
// the one the stored SBOM was resolved from. A stored SBOM written before the digest was recorded
// has none, so it differs from any head with a JS project.
func relaunched(stored, head report.SBOM) bool {
	return stored.JSLaunchDigest != head.JSLaunchDigest
}

// onJSLane reports whether a row on pkg rests on the js lane's entry points: an npm package's, or
// one the head selected no package for, whose baseline row may be on one.
func onJSLane(pkg *report.Package) bool {
	return pkg == nil || pkg.Ecosystem == "npm"
}

// jsRestated reports whether the run states a js entry-point override other than the one the stored
// Report's js record was resolved from.
func jsRestated(stored *report.Report, opts []pipeline.AssessOption) bool {
	var was *plugin.EntryOverride
	for _, r := range stored.Entrypoints {
		if r.Lane != plugin.EntryLaneJS {
			continue
		}
		parsed, err := plugin.ParseEntryOverrides(r.Input)
		if err != nil {
			return true
		}
		if o, ok := parsed[plugin.EntryLaneJS]; ok {
			was = &o
		}
	}
	return !plugin.SameEntryOverride(was, pipeline.JSStatementOf(opts...))
}

// restatedRetry is the stored rows a cve-watch run assesses again because the entry-point statement
// changed since they were reached: every row not already assessed this run (by retry or as a new
// advisory). A row withheld as dependency_not_fetched is left to notFetchedRetry, whose conditions
// it keeps.
func restatedRetry(prior *report.Report, newIDs []string, retry []report.AdvisoryFinding) []report.AdvisoryFinding {
	done := map[string]bool{}
	for _, f := range retry {
		done[f.Advisory.ID+"\x00"+f.Advisory.Source] = true
	}
	for _, f := range prior.Advisories {
		key := f.Advisory.ID + "\x00" + f.Advisory.Source
		if done[key] || f.UndeterminedReason == report.ReasonDependencyNotFetched || (f.Advisory.Source == osvSource && slices.Contains(newIDs, f.Advisory.ID)) {
			continue
		}
		done[key] = true
		retry = append(retry, f)
	}
	return retry
}

// canonicalKey is the changed-set key under the ecosystem's name-equivalence rule.
func canonicalKey(ecosystem, name string) string {
	switch ecosystem {
	case "PyPI":
		name = pipeline.CanonicalName("pypi", name)
	case "NuGet":
		name = pipeline.CanonicalName("nuget", name)
	}
	return ecosystem + "\x00" + name
}

// cutOnlyKeys is the keys, advisory ID and source, under which prior holds a scan_cut_short row and
// no other row. A key that also holds a completed row is a sibling instance's, which a completed
// parent already fanned out.
func cutOnlyKeys(prior *report.Report) map[string]bool {
	out := map[string]bool{}
	for _, f := range prior.Advisories {
		key := f.Advisory.ID + "\x00" + f.Advisory.Source
		if !noVerdictRow(f) {
			out[key] = false
		} else if _, ok := out[key]; !ok {
			out[key] = true
		}
	}
	return out
}

// osvSource is the advisory source a cve-watch run assesses OSV's newly-relevant advisories under.
const osvSource = "osv"

// earnestRun is the CVE-watch overlap path: re-run S1–S6 for the advisories in newIDs (the
// newly-relevant ones OSV.dev flagged) and for the stored rows in retry (those RunCVEWatch assesses
// again, each under its own source and package), merge the fresh findings over the prior Report's
// findings, and build a Report stamped with the new cursor. The prior Report's SBOM
// is reused (CVE-watch does not re-resolve dependencies — only advisories changed).
//
// It also returns what a DependencyFetchUpdate sees of the run, Held aside: the advisories whose
// re-assessment completed, sorted by ID, the packages each concerns, and the IDs with a fresh
// finding that is undetermined, cut short or failed included. The cursor is held,
// the stored one written to provenance, when newCursor already is the stored one, when an
// advisory was cut short, or when req.Hold, consulted after every re-assessment, says so.
func earnestRun(ctx context.Context, state *statestore.State, req CVEWatchRequest, osvResult OSVResult, newIDs []string, retry []report.AdvisoryFinding, newCursor string) (*report.Report, DependencyFetchRun, error) {
	prior := state.Report

	newSet := make(map[string]struct{}, len(newIDs))
	for _, id := range newIDs {
		newSet[id] = struct{}{}
	}

	reFindings := make(map[string]report.AdvisoryFinding)
	freshIDs := make(map[string]struct{})
	var notes []report.PartialityNote
	// The pass assesses the newly-relevant advisories, but it is asked about the run's whole work set:
	// both claim, and so do the prior rows it inherits.
	workSet := append([]assessment.VulnRef(nil), req.Advisories...)
	var entrypoints []plugin.ResolvedLibraryEntrypoints
	var entryRecords []plugin.EntryRootRecord
	var toolchains []*report.SubjectToolchain
	analysis, stopScan := analysisOr(req.Analysis, ctx)
	defer stopScan()
	assessOpts := scanOptions(req.AssessOptions)
	cut := 0
	var assessed []report.Advisory
	packages := map[string][]string{}
	undetermined := map[string]bool{}
	// What is assessed, in order: the newly-relevant advisories, then each stored row to retry that
	// no earlier assessment already keys.
	// Every row is labelled with the instance its assessment adjudicated, as a baseline's is: not the
	// OSV query's package, which can be another instance of the advisory, and not a stored row's,
	// which cannot say which of a key's rows is that instance.
	type watched struct {
		ref assessment.VulnRef
		key string
		// fan assesses the sibling instances a baseline assesses with the advisory: a newly-relevant
		// advisory, or a stored scan_cut_short row whose key holds only cut rows.
		fan bool
	}
	var todo []watched
	cutKeys := cutOnlyKeys(prior)
	// Under another strictness than the prior report's, every retried advisory is assessed with its
	// sibling instances and all of its key's stored rows give way, whatever the retry's outcome: a
	// stored sibling row was reached under the other mode.
	remoded := prior.ModeOf() != modeStrictness(req.AssessOptions)
	keyed := map[string]struct{}{}
	for _, a := range osvResult.Advisories {
		if _, ok := newSet[a.ID]; !ok {
			continue
		}
		key := a.ID + "\x00" + osvSource
		if _, ok := keyed[key]; ok {
			continue
		}
		todo = append(todo, watched{assessment.VulnRef{ID: a.ID, Source: osvSource}, key, true})
		keyed[key] = struct{}{}
	}
	for _, f := range retry {
		key := f.Advisory.ID + "\x00" + f.Advisory.Source
		if _, ok := keyed[key]; ok {
			continue
		}
		todo = append(todo, watched{assessment.VulnRef{ID: f.Advisory.ID, Source: f.Advisory.Source}, key, cutKeys[key] || remoded})
		keyed[key] = struct{}{}
	}
	// Most likely exploited first, so a stop reaches the least likely last, and a retry of a capped
	// row after every other (cappedLast). A stable sort: with no signals todo keeps the order above.
	refs := make([]assessment.VulnRef, len(todo))
	for i, w := range todo {
		refs[i] = w.ref
	}
	prios := signalPriorities(refs, append(slices.Clone(req.Advisories), refs...), prior.Advisories, req.Signals, pipeline.AdvisorySourceOf(req.AssessOptions...))
	order := make([]int, len(todo))
	for i := range order {
		order[i] = i
	}
	reasons := noVerdictReasons(prior.Advisories)
	capped := func(i int) bool { return reasons[todo[i].key] == report.ReasonAdvisoryTimeLimit }
	sort.SliceStable(order, func(a, b int) bool {
		if capped(order[a]) != capped(order[b]) {
			return !capped(order[a])
		}
		return prios[order[a]].before(prios[order[b]])
	})
	sorted := make([]watched, len(todo))
	for i, j := range order {
		sorted[i] = todo[j]
	}
	todo = sorted
	reqs := make([]assessment.Request, len(todo))
	for i, w := range todo {
		reqs[i] = assessment.Request{Vulnerability: w.ref, Codebase: req.Codebase}
	}
	passes := newAdvisoryPasses(analysis, reqs, assessOpts)
	defer passes.close()
	invNotes := inventoryLimits(prior.Partiality)
	mods := goModulesOf(prior.SBOM, invNotes)
	// siblings are the rows for the other instances of an assessed advisory, whether a retried
	// cut row or a new one; they key under the parent's key, so they are appended beside the rows
	// the parent replaces.
	var siblings []report.AdvisoryFinding
	// adjudicated is the instance an assessment's first pass selected, known even when its analysis
	// then stopped or failed.
	adjudicated := map[string]*report.Package{}
	// fannedOut is each key whose sibling-instance pass ran, so its rows stand for every instance.
	fannedOut := map[string]bool{}
	// assess assesses todo[i] and keys the finding under its key, the row it replaces.
	assess := func(i int) {
		ref, key := todo[i].ref, todo[i].key
		areq := reqs[i]
		workSet = append(workSet, ref)
		if sst, sid := passes.settledStore(i); sst != nil {
			_, adjudicated[key] = advisoryFromArtifacts(sst, sid, areq, prior.SBOM.Packages)
		}
		st, assessmentID, stopped, err := passes.assess(i)
		if stopped {
			reFindings[key] = cutShortFinding(ref, pipeline.AdvisorySourceOf(req.AssessOptions...))
			freshIDs[ref.ID] = struct{}{}
			undetermined[ref.ID] = true
			cut++
			return
		}
		if limit, ok := cappedBy(err); ok {
			reFindings[key] = cappedFinding(ref, pipeline.AdvisorySourceOf(req.AssessOptions...), limit)
			freshIDs[ref.ID] = struct{}{}
			undetermined[ref.ID] = true
			return
		}
		if err != nil {
			notes = append(notes, assessFailureNote(ref, err))
			reFindings[key] = assessFailureFinding(ref, pipeline.AdvisorySourceOf(req.AssessOptions...), err)
			freshIDs[ref.ID] = struct{}{}
			undetermined[ref.ID] = true
			return
		}
		notes = append(notes, partialityNotes(st, assessmentID)...)
		entrypoints = append(entrypoints, libraryEntrypoints(st, assessmentID)...)
		entryRecords = append(entryRecords, entryRoots(st, assessmentID)...)
		toolchains = append(toolchains, subjectToolchain(st, assessmentID))
		advisory, pkg := advisoryFromArtifacts(st, assessmentID, areq, prior.SBOM.Packages)
		f := withInventoryLimits(findingInBuild(st, assessmentID, advisory, pkg, mods), invNotes, pipeline.AdvisoryPackagePURLs(st, assessmentID))
		if note, ok := limitNoteFor(f); ok {
			notes = append(notes, note)
		}
		reFindings[key] = f
		freshIDs[advisory.ID] = struct{}{}
		assessed = append(assessed, advisory)
		packages[advisory.ID] = append(packages[advisory.ID], assessedPackages(st, assessmentID, f.Package)...)
		if f.Verdict == report.VerdictUndetermined {
			undetermined[advisory.ID] = true
		}
		if todo[i].fan {
			fannedOut[key] = true
			sibs, sibNotes := siblingInstanceFindings(analysis, areq, st, assessmentID, assessOpts, prior.SBOM.Packages, mods, invNotes)
			for _, sf := range sibs {
				if sf.UndeterminedReason == report.ReasonScanCutShort {
					cut++
				}
				if sf.Verdict == report.VerdictUndetermined {
					undetermined[advisory.ID] = true
				}
			}
			siblings = append(siblings, sibs...)
			notes = append(notes, sibNotes...)
		}
	}
	for i := range todo {
		assess(i)
	}

	b := report.NewBuilder(report.Subject{
		Repo:           req.Subject.Repo,
		Revision:       req.Subject.Revision,
		ResolvedCommit: stateCommit(prior, req.Subject.ResolvedCommit),
	})
	b.AddPackages(prior.SBOM.Packages...)
	// CVE-watch re-resolves no dependencies; the prior whole-graph SBOM (packages AND
	// relationships, the Go build list and the JS launch digest) is reused verbatim, so the
	// stored inventory does not flatten across scheduled watches and still describes one tree.
	b.SetRelationships(prior.SBOM.Relationships)
	b.SetGoBuildList(prior.SBOM)
	b.SetJSLaunchDigest(prior.SBOM)
	b.WithMode(runMode(req.AssessOptions, req.ModeSource))

	// A fresh row replaces the prior rows of its own instance. Under a retried cut row's key, which
	// holds only cut rows, that is all of them (the parent's and its siblings', which siblings
	// re-assesses), and under a newly-relevant advisory's key once its sibling pass ran.
	// Under any other key the retry names the instance by its package (the one its first pass
	// adjudicated, or the fresh row's), and a prior row is the instance's when:
	//   - it is the key's only row;
	//   - it names that package;
	//   - it names none, the retry named a package that no stored row names, and the key's
	//     package-less rows all record the same thing (a failure is a failure whoever's it is), in
	//     which case the first is taken. A parent whose retry stopped or failed leaves a package-less
	//     row, and a failed or cut sibling is one too, so package-less rows that differ cannot say
	//     whose is whose;
	//   - the retry stopped with no package, and the key's one packaged row sits among cut rows.
	// Every other row stays, a sibling's the run did not reach or one the stored rows cannot tell
	// from the instance's. A retry that names no package beside a row that does keeps that row, bar
	// the last rule: a failed sibling stored above its parent looks the same as a failed parent
	// stored above its sibling. The merge reads no row's position in the stored order.
	fanned := map[string]bool{}
	instance := map[string]string{}
	for _, w := range todo {
		// A cut-only key's rows all give way, whatever the retry's outcome. A newly-relevant
		// advisory's do once its sibling pass ran; a parent that stopped or failed before it
		// replaces only its own row, as a retry's does.
		fanned[w.key] = remoded || cutKeys[w.key] || fannedOut[w.key]
		instance[w.key] = packageInstance(adjudicated[w.key])
	}
	for key, re := range reFindings {
		if re.Package != nil {
			instance[key] = packageInstance(re.Package)
		}
	}
	type shape struct {
		rows, packaged, cuts int
		// named: a stored row names the key's instance; anyNamed: a stored row names a package.
		named, anyNamed bool
		// alike: every package-less row records the same reason, reason; taken: one of them was
		// taken as the instance's.
		alike, taken bool
		reason       string
		unnamed      int
	}
	shapes := map[string]*shape{}
	freshCut := map[string]bool{}
	for key, re := range reFindings {
		freshCut[key] = noVerdictRow(re)
	}
	for _, f := range prior.Advisories {
		key := f.Advisory.ID + "\x00" + f.Advisory.Source
		sh := shapes[key]
		if sh == nil {
			sh = &shape{}
			shapes[key] = sh
		}
		sh.rows++
		if noVerdictRow(f) {
			sh.cuts++
		}
		switch {
		case f.Package != nil:
			sh.packaged++
			sh.anyNamed = true
			sh.named = sh.named || (instance[key] != "" && packageInstance(f.Package) == instance[key])
		case sh.unnamed == 0:
			sh.alike, sh.reason = true, f.UndeterminedReason
			sh.unnamed++
		default:
			sh.alike = sh.alike && f.UndeterminedReason == sh.reason
			sh.unnamed++
		}
	}
	theirs := func(f report.AdvisoryFinding, key string) bool {
		sh, known := shapes[key], instance[key] != ""
		switch {
		case sh.rows == 1:
			return true
		case f.Package != nil && known:
			return packageInstance(f.Package) == instance[key]
		case f.Package != nil:
			// A retry that stopped with no package, beside one row naming a package and otherwise
			// cut rows: the packaged row is taken as the parent's. Were it a sibling's, the key
			// returns to cut-only and the next run reassesses it.
			return freshCut[key] && sh.packaged == 1 && sh.cuts == sh.rows-1
		case !sh.alike || sh.taken || (known && sh.named) || (!known && sh.anyNamed):
			return false
		}
		sh.taken = true
		return true
	}
	var rows []report.AdvisoryFinding
	for _, f := range prior.Advisories {
		if supersededByFresh(f, freshIDs) {
			continue
		}
		key := f.Advisory.ID + "\x00" + f.Advisory.Source
		if _, ok := reFindings[key]; ok && (fanned[key] || theirs(f, key)) {
			continue
		}
		rows = append(rows, f)
	}
	for _, w := range todo {
		if re, ok := reFindings[w.key]; ok {
			rows = append(rows, re)
		}
	}
	rows = append(rows, siblings...)
	for _, f := range rows {
		b.AddFinding(f)
	}
	// CVE-watch re-resolves no dependencies, so the prior pass's limits still bound
	// every inherited finding; the fresh notes cover the newly-relevant advisories. That holds
	// for a stored tool_failure:dependency_code_unavailable too, even when this run read all the
	// dependency code: the note covers every row the run that fell back reached, and this run
	// replaces only the rows it assessed. Only a baseline, which rebuilds every row, drops it.
	//
	// Under another strictness only a dependency_not_fetched row of the prior report stands, and it
	// carries no verdict, so the prior's description of its run is carried only where it describes
	// what this report keeps: the stored SBOM, whose inventory limits still bound this pass's rows.
	described := prior
	if remoded {
		described = otherModeRun(prior, describesStoredSBOM)
	}
	b.AddPartiality(withoutRecounted(described.Partiality)...)
	b.AddPartiality(notes...)
	b.WithLibraryEntrypoints(entrypoints...)
	b.WithEntryRoots(headEntryRoots(entryRecords, entrypoints, described.LibraryEntrypoints)...)
	b.WithLibraryEntrypoints(described.LibraryEntrypoints...)
	b.WithEntryRoots(described.Entrypoints...)
	carryToolchain(b, toolchains, described)
	if note, ok := recountCutShort(rows, described.Partiality, ownStop(analysis, cut)); ok {
		b.AddPartiality(note)
	}
	if note, ok := recountCapped(rows, advisoryTimeLimit(analysis)); ok {
		b.AddPartiality(note)
	}
	if cut > 0 || (req.Hold != nil && req.Hold(state.DepFetch)) {
		// The advisories this pass did not assess, or assessed without inputs it needed, must
		// stay new, so the next run assesses them.
		newCursor = state.Cursor
	}

	b.WithProvenance(withSignals(report.Provenance{
		CommitSHA:       stateCommit(prior, req.Subject.ResolvedCommit),
		AnalyzerVersion: analyzerOr(req.AnalyzerVersion),
		AdvisoryCursor:  newCursor,
		Timestamp:       time.Now().UTC(),
	}, req.Signals))
	if prior.Baseline != nil {
		b.WithBaseline(*prior.Baseline)
	}
	rankWith(b, req.Signals, workSet, pipeline.AdvisorySourceOf(req.AssessOptions...))

	rep, err := b.BuildValidated()
	if err != nil {
		return nil, DependencyFetchRun{}, err
	}
	return &rep, DependencyFetchRun{Assessed: sortedAdvisories(assessed), Packages: packages, Undetermined: undetermined}, nil
}

// packageInstance identifies the package instance a row concerns: ecosystem, name and version, empty
// for a row that names none.
func packageInstance(p *report.Package) string {
	if p == nil {
		return ""
	}
	return p.Ecosystem + "\x00" + p.Name + "\x00" + p.Version
}

// assessedPackages names every package an assessment concerns, as DependencyFetchRun.Packages
// spells them: the finding's package (pkg, nil when it names none) and every package the
// normalized advisory names.
func assessedPackages(store artifact.Store, assessmentID string, pkg *report.Package) []string {
	var purls []string
	if pkg != nil {
		switch {
		case pkg.PURL != "":
			purls = append(purls, pkg.PURL)
		case pkg.Ecosystem == "npm" && pkg.Name != "":
			purls = append(purls, "pkg:npm/"+pkg.Name)
		default:
			purls = append(purls, "")
		}
	}
	purls = append(purls, pipeline.AdvisoryPackagePURLs(store, assessmentID)...)
	if !pipeline.AdvisoryListsAffectedPackages(store, assessmentID) {
		purls = append(purls, "")
	}
	return purls
}

// sortedAdvisories is advs sorted by ID, keeping the first of each ID; nil when empty.
func sortedAdvisories(advs []report.Advisory) []report.Advisory {
	if len(advs) == 0 {
		return nil
	}
	out := slices.Clone(advs)
	slices.SortStableFunc(out, func(a, b report.Advisory) int { return strings.Compare(a.ID, b.ID) })
	return slices.CompactFunc(out, func(a, b report.Advisory) bool { return a.ID == b.ID })
}

// supersededByFresh reports whether an inherited finding must yield to this pass's fresh
// finding for the same advisory even though the (id, source) merge key cannot match it.
//
// It exists for exactly one shape: an `undetermined` row produced by report.Upgrade from a
// stored tegron.report.v1 document. A v1 partiality note named the withheld id alone, so the
// migrated row carries NO source (inventing the advisory database it came from would be a
// fabricated fact) — and without this, a re-analysis would emit both the migrated row and its
// own fresh row for one advisory. Every other inherited finding merges on the full key.
func supersededByFresh(f report.AdvisoryFinding, freshIDs map[string]struct{}) bool {
	if f.Verdict != report.VerdictUndetermined || f.Advisory.Source != "" {
		return false
	}
	_, ok := freshIDs[f.Advisory.ID]
	return ok
}

// buildContextNotComparedNote is the standing disclosure that the PR-inherit diff does
// not compare build context (§8 checkbox 12 second clause, C6). PLAN-004's WorkspacePlan
// exists but is not persisted into report.SBOM — the object the diff compares — so a
// build-context-only change is undetectable and would inherit silently. It is an
// inherent_limit (quiet arm): a permanent methodology gap, not a failed run step, so it
// discloses without firing the headline qualifier. Class is set explicitly so the note
// stays quiet regardless of the reason classifier's default.
func buildContextNotComparedNote() report.PartialityNote {
	return report.PartialityNote{
		Reason: report.ReasonBuildContextNotCompared,
		Detail: "PR-inherit compared the dependency set; build-context changes " +
			"(project/language/target/runtime/root) were not compared (unimplemented)",
		Class: report.PartialityInherentLimit,
	}
}

func baselinePointer(baseline *report.Report, state *statestore.State) report.BaselineRef {
	ref := report.BaselineRef{CommitSHA: baseline.Provenance.CommitSHA}
	if baseline.Baseline != nil && baseline.Baseline.StateRef != "" {
		ref.StateRef = baseline.Baseline.StateRef
	}
	if state.CommitSHA != "" {
		ref.CommitSHA = baseline.Provenance.CommitSHA
	}
	return ref
}

func cursorSet(cursor string) map[string]struct{} {
	set := make(map[string]struct{})
	for _, id := range strings.Split(cursor, ",") {
		id = strings.TrimSpace(id)
		if id != "" {
			set[id] = struct{}{}
		}
	}
	return set
}

func analyzerOr(v string) string {
	if v == "" {
		return AnalyzerVersion
	}
	return v
}

func cursorOr(primary, fallback string) string {
	if primary != "" {
		return primary
	}
	return fallback
}

func stateCommit(prior *report.Report, fallback string) string {
	if fallback != "" {
		return fallback
	}
	return prior.Subject.ResolvedCommit
}
