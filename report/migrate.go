package report

import (
	"fmt"
	"strings"

	"github.com/ferralon-ai/ferralon-assay/verdict"
)

// Upgrade brings a decoded Report up to the current SchemaVersion, returning an error
// for any schema_version it does not recognize. It is the migration path required by
// the contract's §11 bump rules, and it is the ONLY place a stored document's version
// is interpreted.
//
// Each older version upgrades through every later step in order (v1 → v2 → v3), and a
// document already at the current version passes through untouched.
//
// Readers upgrade on read: nothing in the tree rewrites stored state to migrate it, so
// a StateStore written before a bump is upgraded every time it is read, and the
// document on the ref is only replaced when a run writes state for its own reasons. A
// read-only consumer therefore never has to know v1 or v2 existed.
//
// Every recognized version also gets entrypoints[] derived from its library_entrypoints when the
// document carries none, so a report read back states both fields as a fresh build does.
//
// Every recognized version also gets backfillDisqualBasis: a disqualification written before
// every disqualification carried a basis reads with the basis its detail names, at any version.
//
// Refusing an unrecognized version is deliberate and is what the contract requires of
// every reader: a document from a FUTURE schema may have changed the meaning of a field
// this code reads, and guessing at it is how a reader silently reports a verdict the
// producer did not emit.
func Upgrade(r Report) (Report, error) {
	switch r.SchemaVersion {
	case SchemaVersion:
		return backfillEntrypoints(backfillDisqualBasis(r)), nil
	case SchemaVersionV2:
		return backfillEntrypoints(backfillDisqualBasis(upgradeV2(r))), nil
	case SchemaVersionV1:
		return backfillEntrypoints(backfillDisqualBasis(upgradeV2(upgradeV1(r)))), nil
	case "":
		return Report{}, fmt.Errorf("report: document carries no schema_version (uninterpretable)")
	default:
		return Report{}, fmt.Errorf("report: unrecognized schema_version %q (this reader understands %q, %q and %q)",
			r.SchemaVersion, SchemaVersion, SchemaVersionV2, SchemaVersionV1)
	}
}

// upgradeV1 converts the v1 withholding shape into v2's first-class rows: each id in a
// partiality[].advisories list becomes one undetermined finding carrying that note's
// reason, and the note's list empties.
//
// The note itself survives with its reason and ecosystem. That is not residue — it is the
// only carrier of the limit's ECOSYSTEM scope (an undetermined row has no ecosystem field:
// its Package is nil, because the Go toolchain is not an SBOM dependency), and it is what a
// freshly-produced v2 report emits beside the same rows. Upgrading and re-producing the
// same scan therefore converge on one shape.
//
// An id that somehow appears BOTH as an existing row and in a withheld list is not
// duplicated: the row wins and the id is dropped from the list. v1's producer could not
// emit that combination, but this is a boundary over documents written by other versions,
// so it is checked rather than assumed.
func upgradeV1(r Report) Report {
	out := r
	out.SchemaVersion = SchemaVersionV2

	present := make(map[string]struct{}, len(r.Advisories))
	for i := range r.Advisories {
		present[r.Advisories[i].Advisory.ID] = struct{}{}
	}

	advisories := append([]AdvisoryFinding(nil), r.Advisories...)
	notes := make([]PartialityNote, 0, len(r.Partiality))
	for _, n := range r.Partiality {
		// A limit that named itself nothing still withheld real advisories, and Validate forbids
		// carrying an empty reason onto the rows. Substituting an explicit code is the only option
		// that keeps the advisory nameable without either failing validation downstream or
		// silently dropping it — see ReasonUnspecifiedLimit for why both alternatives are worse.
		reason := n.Reason
		if reason == "" {
			reason = ReasonUnspecifiedLimit
		}
		for _, id := range n.Advisories {
			if id == "" {
				continue
			}
			if _, ok := present[id]; ok {
				continue
			}
			present[id] = struct{}{}
			advisories = append(advisories, AdvisoryFinding{
				// Source is left empty: a v1 note carried the id alone, and inventing the
				// advisory database it came from would be a fabricated fact.
				Advisory:           Advisory{ID: id},
				Verdict:            VerdictUndetermined,
				UndeterminedReason: reason,
				Evidence:           EvidenceSummary{Detail: UndeterminedDetail(reason)},
			})
		}
		n.Advisories = nil
		notes = append(notes, n)
	}

	sortFindings(advisories)
	out.Advisories = advisories
	out.Partiality = notes
	return out
}

// goToolchainUnresolvedRemedy and goToolchainNotScannedRemedy name the setting that resolves each Go
// toolchain reason, so a reader of the row learns what to set rather than only what was missing. A
// stated release can still end in either reason (one that does not parse; one below the go.mod
// minimum, with reachability off, or that the analysis could not run under), so each says what to
// check once it is stated.
const (
	goToolchainUnresolvedRemedy = "; state the exact Go release this codebase builds with (for example go1.22.5) in the Action input subject-go-version (CLI -subject-go-version), or, if one is stated, check that it is a valid Go release"
	goToolchainNotScannedRemedy = "; to get a verdict, state the exact Go release this codebase builds with (for example go1.22.5), at or above its go.mod minimum, in the Action input subject-go-version (CLI -subject-go-version) and leave subject-toolchain-reachability on; if both are already in place, the analysis could not run under that release (for example, the toolchain could not be fetched or could not load the module)"
)

// UndeterminedDetail is the neutral one-line grounds-free explanation for an undetermined
// finding, keyed by reason code. It states what was not established and never implies the
// codebase is unaffected. An unrecognized code falls through to the raw code rather than to
// silence: the vocabulary is open, and a row whose reason renders as nothing is the silent
// suppression the verdict exists to end.
func UndeterminedDetail(reason string) string {
	switch reason {
	case ReasonGoToolchainUnresolved:
		return "the Go toolchain version this codebase builds with could not be determined, so no verdict was established for an advisory affecting the toolchain itself" + goToolchainUnresolvedRemedy
	case ReasonGoToolchainNotScanned:
		return "the analysis did not run under this codebase's own Go toolchain version, so no verdict was established for an advisory affecting the toolchain itself" + goToolchainNotScannedRemedy
	case ReasonAnalysisDidNotRun:
		return "the analysis steps that would locate this advisory's code in what this repository builds did not run, so no verdict was established: finding no path is a fact about the analysis here, not about this codebase"
	case ReasonPackageVersionUnresolved:
		return "the installed version of the affected package could not be resolved, so no verdict was established"
	case ReasonOwnReleaseVersionUnknown:
		return "this advisory is on this repository's own code, and the release version of this checkout could not be established, so nothing places it inside or outside the advisory's affected versions and no verdict was established. A Go module's release version is read from a full semver tag on the checked-out commit itself (prefixed with the module's directory for a nested module), so an untagged commit has none; other ecosystems read it from a version the manifest states outright. Other steps of the analysis may also have been limited; the scan's limits list them"
	case ReasonAdvisorySymbolAbsent:
		return "the advisory names no vulnerable function to search for, so no verdict was established"
	case ReasonVulnerableSymbolUnresolved:
		return "the advisory's vulnerable functions were not all located inside the affected package and searched, so no verdict was established"
	case ReasonAdvisorySymbolsUnvetted:
		return "no path reaches the vulnerable functions this advisory lists, but the list was not declared by the advisory database or curated, so it may leave out the vulnerable code and no verdict was established"
	case ReasonAdvisoryUnknownToAnalyzer:
		return "the analyzer that traces calls to this advisory's vulnerable functions reported nothing about the advisory (it may not know the advisory, or may not analyze the affected module), so no verdict was established"
	case ReasonRefutationWithheld:
		return "the analysis ran and found no path to this advisory's vulnerable code, but code that search did not cover may reach it, so no verdict was established"
	case ReasonAdvisoryRangeAbsent:
		return "a path reaches this advisory's vulnerable code, but the advisory records no affected version range that can be checked against the installed version, so no verdict was established for it"
	case ReasonReceiverBehindUnsetField:
		return "a path reaches this advisory's vulnerable code, but only through an interface call into a type the build makes into an interface value only behind a branch on a struct field no code in the build sets, so no verdict was established for it"
	case ReasonScanCutShort:
		return "the scan stopped before this advisory was assessed, so no verdict was established"
	case ReasonAdvisoryTimeLimit:
		return "this advisory's analysis ran past the per-advisory time limit and was stopped, so no verdict was established; a later run assesses it again"
	case ReasonDependencyNotFetched:
		return "the run that last assessed this advisory did not read all the dependency code its lockfile pins, so the verdict it reached is not kept and no verdict was established; a run that reads that code assesses the advisory again"
	case ReasonUnspecifiedLimit:
		return "no verdict was established for this advisory, and the stored report this row was migrated from did not record which limit prevented it"
	default:
		return "no verdict was established for this advisory (" + reason + ")"
	}
}

// upgradeV2 is the v2 → v3 step. v2 dated its priority values by one report-wide priority.snapshot,
// wrote kev_listed and the EPSS fields even with no value, and had no stamped not-listed KEV
// observation or provenance.intel.signals_digest; v3 removed the snapshot and stamps every priority
// value itself. So a v2 Priority dated only by the snapshot is dropped (dropUnstampedPriority).
// Every other v2 field reads unchanged in v3.
func upgradeV2(r Report) Report {
	out := dropUnstampedPriority(r)
	out.SchemaVersion = SchemaVersion
	return out
}

// dropUnstampedPriority removes every Priority that does not carry its stamps. A v2 Report written
// before priority values carried their own stamps holds EPSS/KEV values dated only by a report-wide
// snapshot field that no longer exists; read today, those values would claim no age at all. They
// are dropped rather than refused: priority is ranking context, never part of a verdict, and every
// run that re-emits a stored finding re-derives its Priority from that run's own signals
// (Builder.WithPriority), so nothing is lost.
func dropUnstampedPriority(r Report) Report {
	var out []AdvisoryFinding
	for i := range r.Advisories {
		p := r.Advisories[i].Priority
		if p == nil || p.validate() == nil {
			continue
		}
		if out == nil {
			out = append([]AdvisoryFinding(nil), r.Advisories...)
		}
		out[i].Priority = nil
	}
	if out != nil {
		r.Advisories = out
	}
	return r
}

// disqualDetailBasis pairs each fixed intake-disqualification detail line with the basis it
// records. These are the only disqualifications released scanners wrote without a basis; a version
// or symbol disqualification always carried its basis, so a stored one without it is refused rather
// than handed the strongest grounds. The lines are the scanner's own (trigger's disqualDetail),
// duplicated here because report cannot import trigger; a trigger test holds the two in step.
var disqualDetailBasis = []struct {
	detail string
	basis  verdict.NonExploitableBasis
}{
	{"the advisory targets a different ecosystem than this codebase; no version or symbol comparison was performed", verdict.BasisAdvisoryEcosystemMismatch},
	{"the advisory's package is not installed by the build: its dependency manifest or build graph has no entry for it; no version or symbol comparison was performed", verdict.BasisNoManifestEntry},
	// The no-manifest-entry line as v0.2 through v0.5 wrote it.
	{"the advisory's package is absent from this codebase's dependency manifest; no version or symbol comparison was performed", verdict.BasisNoManifestEntry},
}

// DisqualBasisFromDetail returns the basis a disqualification's detail line names, or BasisNone
// when the detail is not one the scanner writes. It matches on prefix: the scanner may append the
// advisory source it relied on after the fixed line.
func DisqualBasisFromDetail(detail string) verdict.NonExploitableBasis {
	for _, d := range disqualDetailBasis {
		if strings.HasPrefix(detail, d.detail) {
			return d.basis
		}
	}
	return verdict.BasisNone
}

// backfillDisqualBasis gives every disqualified finding with no basis the basis its detail names.
// Scanners through v0.6.0 wrote intake disqualifications (ecosystem mismatch, no manifest entry) with
// an empty basis and the grounds only in the detail; Validate now requires the basis, so without
// this a StateStore written by those versions would not read. A detail the scanner never writes
// stays without a basis and Validate rejects the row: guessing the grounds of a disqualification is
// the one thing this must not do. A not_exploitable is never backfilled; no released scanner wrote
// one without a basis.
func backfillDisqualBasis(r Report) Report {
	var out []AdvisoryFinding
	for i := range r.Advisories {
		f := r.Advisories[i]
		if f.Verdict != VerdictDisqualified || f.Evidence.Basis != verdict.BasisNone {
			continue
		}
		b := DisqualBasisFromDetail(f.Evidence.Detail)
		if b == verdict.BasisNone {
			continue
		}
		if out == nil {
			out = append([]AdvisoryFinding(nil), r.Advisories...)
		}
		out[i].Evidence.Basis = b
	}
	if out != nil {
		r.Advisories = out
	}
	return r
}

// backfillEntrypoints derives entrypoints[] from library_entrypoints when the document carries no
// entrypoints, by the derivation Build uses.
func backfillEntrypoints(r Report) Report {
	if r.Entrypoints == nil {
		r.Entrypoints = entrypointRecords(r.LibraryEntrypoints)
	}
	return r
}
