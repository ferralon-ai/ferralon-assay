package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ferralon-ai/ferralon-assay/assessment"
	"github.com/ferralon-ai/ferralon-assay/internal/brand"
	"github.com/ferralon-ai/ferralon-assay/internal/intel"
	"github.com/ferralon-ai/ferralon-assay/internal/resultsink/ferralon"
	"github.com/ferralon-ai/ferralon-assay/pipeline"
	"github.com/ferralon-ai/ferralon-assay/plugin"
	"github.com/ferralon-ai/ferralon-assay/projection"
	"github.com/ferralon-ai/ferralon-assay/report"
	"github.com/ferralon-ai/ferralon-assay/resultsink"
	"github.com/ferralon-ai/ferralon-assay/resultsink/github"
	"github.com/ferralon-ai/ferralon-assay/statestore"
	"github.com/ferralon-ai/ferralon-assay/trigger"
)

// Env var names for the flag/env-dual-channel run inputs (advisory corpus dir and requirement,
// OSV work-set widening, declared and observed subject Go toolchain). Brand-derived so a
// rebranded fork's --help output and action.yml env mapping carry its own prefix (see
// brand.EnvPrefix). This command is the only place they are read; the library packages take the
// resolved values as explicit options.
const (
	// envAdvisoryCorpusDir keeps its _DIR name for compatibility; like -advisory-corpus it accepts a
	// corpus directory or a corpus bundle file (corpusSourceFor).
	envAdvisoryCorpusDir = brand.EnvPrefix + "_ADVISORY_CORPUS_DIR"
	// envAdvisoryCorpusRequired declares that this run EXPECTS a corpus — see
	// advisoryCorpusRequired for why the declaration has to come from somewhere OTHER than the
	// corpus path itself.
	envAdvisoryCorpusRequired = brand.EnvPrefix + "_ADVISORY_CORPUS_REQUIRED"
	// envAdvisoryCorpusPolicy declares the advisory policy the corpus was selected by — see
	// advisoryCorpusPolicy. Declaring one is what makes the corpus define the work set.
	envAdvisoryCorpusPolicy = brand.EnvPrefix + "_ADVISORY_CORPUS_POLICY"
	// envAdvisoryCorpusSignerIdentity and envAdvisoryCorpusSignerIssuer carry the signer the
	// Action's bundle route verified the corpus release against — see advisoryCorpusSigner. Env
	// only: they report a check made before the scanner ran, not a knob.
	envAdvisoryCorpusSignerIdentity = brand.EnvPrefix + "_ADVISORY_CORPUS_SIGNER_IDENTITY"
	envAdvisoryCorpusSignerIssuer   = brand.EnvPrefix + "_ADVISORY_CORPUS_SIGNER_ISSUER"
	// envAdvisorySignals is the env channel for -advisory-signals: the EPSS/KEV signals file the run
	// ranks its findings with (see resolveSignals).
	envAdvisorySignals = brand.EnvPrefix + "_ADVISORY_SIGNALS"
	// envOSVWorkSet is the second channel for the OSV work-set widening (see osvWorkSetEnabled).
	// The widening is off by default, so this is normally an opt-IN; it also carries an explicit
	// off for an operator whose orchestrator would otherwise turn it on.
	envOSVWorkSet       = brand.EnvPrefix + "_OSV_WORK_SET"
	envSubjectGoVersion = brand.EnvPrefix + "_SUBJECT_GO_VERSION"
	envCIGoVersion      = brand.EnvPrefix + "_CI_GO_VERSION"
	// envSubjectGoWork is the env channel for -subject-gowork.
	envSubjectGoWork = brand.EnvPrefix + "_SUBJECT_GOWORK"
	// envSubjectJavaVersion is the env channel for -subject-java-version.
	envSubjectJavaVersion = brand.EnvPrefix + "_SUBJECT_JAVA_VERSION"
	// envSubjectMavenProfiles is the env channel for -subject-maven-profiles.
	envSubjectMavenProfiles = brand.EnvPrefix + "_SUBJECT_MAVEN_PROFILES"
	// envEntrypoints is the env channel for -entrypoints.
	envEntrypoints = brand.EnvPrefix + "_ENTRYPOINTS"
	// envLibraryEntrypoints is the env channel for -library-entrypoints.
	envLibraryEntrypoints = brand.EnvPrefix + "_LIBRARY_ENTRYPOINTS"
	// envBuildGraphTool is the env channel for -build-graph-tool.
	envBuildGraphTool = brand.EnvPrefix + "_BUILD_GRAPH_TOOL"
)

// envTrustObservedGo carries the caller's assertion, set in the env of the step that runs the Action,
// that the Go installed when the Action started is the toolchain the SCANNED repository builds with. True in a
// same-job setup that ran actions/setup-go (or otherwise provisioned its build toolchain) ahead of
// the scan; false in a dedicated scan workflow, where the observed Go is the hosted runner image's
// and says nothing about the subject. Brand-derived for the same reason as
// envAdvisoryCorpusDir/envSubjectGoVersion/envCIGoVersion.
const envTrustObservedGo = brand.EnvPrefix + "_TRUST_OBSERVED_GO"

// selectSinks composes the ACTIVE set of ResultSinks for a run, deterministically,
// from the detected GitHub Actions Env snapshot and the local output directory.
//
// Policy (sinks are published in this order; see publishAll for the error contract):
//
//   - Local is ALWAYS first. It writes report.json + the projections into outDir,
//     which is also what the SARIF-upload and Pages workflow steps read. A purely
//     local / non-Actions run gets ONLY this sink.
//   - Tier 0 (NewTier0Summary) is added whenever the run is inside GitHub Actions
//     (env.InActions). It is zero-permission (job summary + ::warning:: annotations)
//     and therefore survives forked PRs.
//   - Tier 1 is gated per-surface on the detected capabilities: SARIF when
//     caps.CanSARIF, PR comment when caps.CanComment, pinned Issue when caps.CanIssue and
//     the run may write it (onDefault; see issueRun): a non-PR run on the default branch.
//     The dashboard Issue is repository-wide, so a branch or PR run never opens or rewrites
//     it: a setup branch's first push would otherwise open it before anyone merged anything.
//     Each of these three surfaces is now individually toggle-gated (default-on,
//     opt-out via ASSAY_CODE_SCANNING / ASSAY_PR_COMMENT / ASSAY_ISSUE), while
//     Pages stays opt-in. Every toggle is AND-ed with write capability inside Detect,
//     so on a forked PR (read-only token) all three are absent regardless of the
//     toggles — a forked PR composes only Tier 0 + Local, the forked-PR safety
//     guarantee. A push build has CanComment=false (no PR), so it gets SARIF, plus the
//     Issue on the default branch, but no PR comment.
//   - Tier 2 (NewTier2Pages) is added only when caps.CanPages (ASSAY_PAGES opt-in
//     AND a write token).
//   - The Ferralon run-snapshot sink (runSnapshot, resolved by the caller from
//     FERRALON_RUNS_URL plus the canonical-ref pair) is appended when non-nil. It is the
//     only sink in the set that contacts Ferralon: it pushes the run's report to the backend
//     /runs endpoint so the console can render a live assessment. It is gated OUTSIDE
//     the selector (canonical ref + URL — selectRunSnapshotSink) and only reached inside the
//     InActions block, so a local / forked-PR run, and any run that assessed a ref other than
//     the repository's canonical one, never files a run.
//
// The selector reads no live environment: every decision flows from the passed Env,
// so it is pure and unit-testable (construct an Env literal, assert the composition).
func selectSinks(env github.Env, outDir string, onDefault bool, runSnapshot resultsink.ResultSink) []resultsink.ResultSink {
	sinks := []resultsink.ResultSink{resultsink.NewLocal(outDir)}

	if !env.InActions {
		return sinks
	}

	caps := github.Detect(env)

	sinks = append(sinks, github.NewTier0Summary(env))

	if caps.CanSARIF {
		sinks = append(sinks, github.NewTier1SARIF(outDir))
	}
	if caps.CanComment {
		sinks = append(sinks, github.NewTier1PRComment(env, nil))
	}
	if caps.CanIssue && onDefault {
		sinks = append(sinks, github.NewTier1Issue(env, nil))
	}
	if caps.CanPages {
		sinks = append(sinks, github.NewTier2Pages(env))
	}
	if runSnapshot != nil {
		sinks = append(sinks, runSnapshot)
	}

	return sinks
}

// canonicalDeliveryRefs derives the two refs the delivery gate compares: the ref this run
// actually ANALYZED, and the CANONICAL ref of this repository — the one whose assessment the
// repository asked Ferralon Assay to carry.
//
// analyzeRef is the repository-owned .github/ferralon.yml `analyze.ref` AS ACTUALLY RESOLVED by
// acquireTarget. It is empty on every path where no redirect happened: no config file, a config
// naming no ref, or a remote-URL target (the config is read only from a local checked-out tree).
// refName is the TRIGGERING ref (GITHUB_REF_NAME) and defaultBranch the repository default
// (FERRALON_DEFAULT_BRANCH).
//
//   - No analyze.ref — the scan inventories the tree CI checked out, so the analyzed ref IS the
//     triggering ref, and the canonical ref is the repository's default branch. The comparison
//     the gate then makes is refName == defaultBranch: the pre-TEG-060 gate, unchanged, on
//     every input.
//   - analyze.ref resolved — the scan analyzed THAT ref (acquire.provenance records the same
//     pair on the Report's subject, so the delivered assessment and this decision agree by
//     construction), and that ref is by definition the canonical one, because the repository
//     itself designated it in a file it owns.
//
// Worth stating plainly, because it follows from that second case: the config is read from the
// tree CI checked out, so the canonical ref is whatever THIS run's checked-out ferralon.yml
// names. A branch carrying a modified ferralon.yml therefore designates — and delivers — its own
// choice of ref. That is the same trust boundary the analyze.ref redirect itself already sits on
// (a writer who can change that file can already change what is scanned), and narrowing it would
// mean reading the default branch's copy of the config, which is a change to what is READ, not to
// delivery selection. Out of scope here; recorded so it is a decision and not an oversight.
// That boundary covers the run snapshot only. The dashboard Issue does not follow it: issueRun
// ignores analyze.ref and requires a non-PR run on the default branch.
func canonicalDeliveryRefs(analyzeRef, refName, defaultBranch string) (analyzed, canonical string) {
	if analyzeRef != "" {
		return analyzeRef, analyzeRef
	}
	return refName, defaultBranch
}

// selectRunSnapshotSink decides whether this run pushes a run snapshot to the backend
// /runs endpoint, returning the sink or nil. It is the load-bearing gate:
// the push fires ONLY when (a) a run-snapshot URL resolved non-empty (resolveEndpoint in
// link.go — the caller opted in via link-to-console AND the release carries or overrides a
// runs endpoint; empty on the OSS/dogfood path and on an explicit opt-out) AND (b) THIS RUN
// ANALYZED THE REPOSITORY'S CANONICAL REF (analyzedRef == canonicalRef, both non-empty), the
// pair canonicalDeliveryRefs derives from the run's environment.
//
// The question is "did this run assess the ref the repository asked to see", NOT "was this run
// TRIGGERED on the default branch". For a repository with no analyze.ref the two questions have
// the same answer on every run — analyzed ref is the triggering ref, canonical ref is the
// default branch — so this is a STRICT SUPERSET of the pre-TEG-060 gate: identical delivery for
// a plain repository (TestPlainRepoDeliveryEquivalence pins that against a verbatim transcript
// of the old condition), and it only ever ADDS delivery, for an analyze.ref repository whose
// designated ref was assessed by a run triggered somewhere else. A run that assessed some other
// ref returns nil and stays stateless — it never files a report_run, mirroring how the
// StateStore -repo persistence is default-branch-gated by the caller.
// It is pure (env is read by the caller) so the gate is unit-testable.
func selectRunSnapshotSink(url, analyzedRef, canonicalRef string, token ferralon.TokenSource) resultsink.ResultSink {
	if url == "" {
		return nil
	}
	if !onCanonicalRef(analyzedRef, canonicalRef) {
		return nil
	}
	return ferralon.NewRunSnapshot(url, token)
}

// onCanonicalRef reports whether this run analyzed the repository's canonical ref, the pair
// canonicalDeliveryRefs derives. Both must be known.
func onCanonicalRef(analyzedRef, canonicalRef string) bool {
	return analyzedRef != "" && canonicalRef != "" && analyzedRef == canonicalRef
}

// issueRun reports whether this run may open or rewrite the dashboard Issue: a run that is not a
// pull request, triggered on the repository's default branch, both refs known.
//
// It deliberately ignores analyze.ref, so the Issue does NOT follow the run snapshot's
// self-designation trust boundary (canonicalDeliveryRefs). analyze.ref is read from the
// checked-out ferralon.yml, so on any branch it makes the run canonical, and a setup branch
// carrying one would open the Issue before its PR merged. A default-branch run of an analyze.ref
// repository still analyzed the designated ref.
//
// Pull-request events are excluded by name: a pull_request_target run's ref is the base branch.
// A schedule run's payload carries no repository, so the default branch arrives empty; GitHub
// runs schedules on the default branch (GITHUB_REF), so the triggering ref stands in for it.
func issueRun(eventName, refName, defaultBranch string) bool {
	switch eventName {
	case "pull_request", "pull_request_target":
		return false
	case "schedule":
		if defaultBranch == "" {
			defaultBranch = refName
		}
	}
	return refName != "" && defaultBranch != "" && refName == defaultBranch
}

// deliveryRefs is what the delivery gates read about this run: the triggering ref
// (GITHUB_REF_NAME), the repository default (FERRALON_DEFAULT_BRANCH) and the resolved analyze.ref.
type deliveryRefs struct {
	refName, defaultBranch, analyzeRef string
}

// composeSinks resolves both delivery gates and composes the sinks. The run snapshot follows the
// canonical ref (selectRunSnapshotSink); the dashboard Issue follows issueRun. It reads no live
// environment, so the two gates are testable together.
func composeSinks(env github.Env, outDir, runsURL string, refs deliveryRefs, token ferralon.TokenSource) []resultsink.ResultSink {
	analyzedRef, canonicalRef := canonicalDeliveryRefs(refs.analyzeRef, refs.refName, refs.defaultBranch)
	runSnapshot := selectRunSnapshotSink(runsURL, analyzedRef, canonicalRef, token)
	return selectSinks(env, outDir, issueRun(env.EventName, refs.refName, refs.defaultBranch), runSnapshot)
}

// publishResult renders the projections once and publishes the Result to every sink
// the selector composed for the current environment.
//
// intel is stamped onto the Report first (stampIntel), so every sink and every projection carries
// the disclosure of which work set and which advisory facts this pass actually used. It is stamped
// HERE rather than inside the trigger because the trigger knows nothing about how the entrypoint
// resolved its sources — this is the only place both facts are in hand. The one input the trigger
// does hold, the signals file it ranked with, it records itself; stampIntel keeps that.
//
// analyzeRef is the resolved .github/ferralon.yml analyze.ref (acquired.analyzeRef; empty on the
// default path). It reaches the delivery gate IN PROCESS — the redirect is decided by acquireTarget
// in this same binary, so nothing about the analyzed ref needs to travel through the environment.
// It is the ONLY thing it is used for here: it selects the delivery channel and changes neither
// what was analyzed nor what is published on any other sink.
func publishResult(ctx context.Context, outDir string, rep *report.Report, intel report.IntelProvenance, analyzeRef string, graph *jvmGraph, deps *depCodeRun, clock *runClock) error {
	stampIntel(rep, intel)
	rep.Provenance.Timings = clock.timings()
	rep.BuildGraph = graph.record()
	deps.stamp(rep)
	a := report.AssumptionsOf(*rep)
	rep.RunAssumptions = &a
	res, err := buildResult(rep)
	if err != nil {
		return err
	}
	res.DependencyFetch = deps.fetchNotes()
	runsURL := resolveEndpoint(linkedToConsole(), os.Getenv(envRunsURL), bakedRunsURL)
	refs := deliveryRefs{refName: os.Getenv(envRefName), defaultBranch: os.Getenv(envDefaultBranch), analyzeRef: analyzeRef}
	env := github.DetectEnv(surfaceToggles())
	return publishAll(ctx, composeSinks(env, outDir, runsURL, refs, resolveOIDCToken), res, env.StepSummaryPath, os.Stderr)
}

// stampIntel sets rep's Provenance.Intel to intel, the entrypoint's disclosure block. Its
// SignalsDigest is not the entrypoint's to set: trigger.Run* recorded which signals file ranked the
// rows when it built rep, so that value is carried over rather than stamped a second time here.
func stampIntel(rep *report.Report, intel report.IntelProvenance) {
	intel.SignalsDigest = ""
	if ranked := rep.Provenance.Intel; ranked != nil {
		intel.SignalsDigest = ranked.SignalsDigest
	}
	rep.Provenance.Intel = &intel
}

// runClock times one run mode for the Report's provenance: end to end, and per pipeline stage
// through the StageTimer it puts on the run's context.
type runClock struct {
	start  time.Time
	stages *pipeline.StageTimer
}

// startRunClock starts timing a run mode and returns the context its pipeline runs must use.
func startRunClock(ctx context.Context) (context.Context, *runClock) {
	c := &runClock{start: time.Now(), stages: pipeline.NewStageTimer()}
	return pipeline.WithStageTimer(ctx, c.stages), c
}

func (c *runClock) timings() *report.RunTimings {
	if c == nil {
		return nil
	}
	t := &report.RunTimings{WallSeconds: time.Since(c.start).Seconds()}
	for _, st := range c.stages.Stages() {
		t.Stages = append(t.Stages, report.StageTiming{Stage: st.Stage, Runs: st.Runs, Seconds: st.Total.Seconds()})
	}
	return t
}

// Env var names for the per-surface GitHub output toggles, mapped from the action's inputs in
// action.yml. Pages is an opt-IN; the other three are opt-OUT (on unless explicitly "false"/"0").
const (
	envPages        = brand.EnvPrefix + "_PAGES"
	envCodeScanning = brand.EnvPrefix + "_CODE_SCANNING"
	envPRComment    = brand.EnvPrefix + "_PR_COMMENT"
	envIssue        = brand.EnvPrefix + "_ISSUE"
	// envReportArtifact names the artifact the workflow's own upload step puts the report files
	// under, so the surfaces can point to it. Unset or empty, they link the run and name no artifact.
	envReportArtifact = brand.EnvPrefix + "_REPORT_ARTIFACT"
)

// surfaceToggles reads the output-surface toggles for github.DetectEnv.
func surfaceToggles() github.Toggles {
	return github.Toggles{
		Pages:               github.OptIn(os.Getenv(envPages)),
		DisableCodeScanning: github.OptedOut(os.Getenv(envCodeScanning)),
		DisablePRComment:    github.OptedOut(os.Getenv(envPRComment)),
		DisableIssue:        github.OptedOut(os.Getenv(envIssue)),
		ReportArtifact:      os.Getenv(envReportArtifact),
	}
}

// buildResult renders the three projections from rep into a resultsink.Result.
func buildResult(rep *report.Report) (resultsink.Result, error) {
	vex, err := projection.MarshalReportVEX(*rep)
	if err != nil {
		return resultsink.Result{}, fmt.Errorf("project OpenVEX: %w", err)
	}
	sarif, err := projection.MarshalReportSARIF(*rep)
	if err != nil {
		return resultsink.Result{}, fmt.Errorf("project SARIF: %w", err)
	}
	html, err := projection.MarshalReportHTML(*rep)
	if err != nil {
		return resultsink.Result{}, fmt.Errorf("project HTML: %w", err)
	}
	return resultsink.Result{
		Report:      *rep,
		Projections: resultsink.Projections{OpenVEX: vex, SARIF: sarif, HTML: html},
	}, nil
}

// publishAll publishes res to every sink in order. It attempts ALL sinks even if an
// earlier one fails, so a Tier-1 surface outage never suppresses the always-on Local
// + Tier-0 deposit, and returns the joined errors of the load-bearing sinks (nil when
// they all succeeded).
//
// A best-effort surface (bestEffortSurface) never decides the result. Its failure is
// reported as a ::warning:: on warn and a note appended to the job summary at
// summaryPath (when set), and the run carries on: by then Local and Tier 0 have
// deposited the scan result, and a repository that cannot accept a comment or a
// dashboard Issue (Issues disabled, a token without the permission) says nothing about
// that result.
func publishAll(ctx context.Context, sinks []resultsink.ResultSink, res resultsink.Result, summaryPath string, warn io.Writer) error {
	var errs []error
	var notes []string
	for _, s := range sinks {
		err := s.Publish(ctx, res)
		if err == nil {
			continue
		}
		sf, ok := bestEffortSurface(s)
		if !ok {
			errs = append(errs, err)
			continue
		}
		note := surfaceFailureNote(sf, err)
		notes = append(notes, note)
		fmt.Fprintf(warn, "::warning title=%s::%s\n", brand.Name, escapeWorkflowData(note+" ("+err.Error()+")"))
	}
	if len(notes) > 0 && summaryPath != "" {
		if err := appendSurfaceFailures(summaryPath, notes); err != nil {
			fmt.Fprintf(warn, "%s: %v\n", brand.Name, err)
		}
	}
	return errors.Join(errs...)
}

// surface names a best-effort result surface for a failure report: what it is called,
// the likely reason GitHub refuses it, and the Action input that turns it off.
type surface struct {
	name    string
	refusal string
	input   string
}

// bestEffortSurface reports whether a failure of s is best-effort, and which surface it
// is. The best-effort set is exactly the two Tier 1 surfaces that write to the
// repository through the GitHub REST API: the sticky PR comment and the dashboard
// Issue. They are views of a result already deposited elsewhere, and whether GitHub
// accepts them depends on repository settings and token scope, not on the scan.
//
// Every other sink stays load-bearing. Local writes the output directory every later
// workflow step reads; Tier 0 is the zero-permission summary that always lands; the
// SARIF and Pages sinks write local files a workflow step uploads, so a failure there is
// the runner's disk, not GitHub's say-so. The run-snapshot push is fail-open on its own.
func bestEffortSurface(s resultsink.ResultSink) (surface, bool) {
	switch s.(type) {
	case *github.Tier1PRComment:
		return surface{
			name:    "pull request comment",
			refusal: "The workflow token may lack `pull-requests: write`",
			input:   "pr-comment",
		}, true
	case *github.Tier1Issue:
		return surface{
			name:    "dashboard Issue",
			refusal: "Issues may be disabled on this repository, or the workflow token may lack `issues: write`",
			input:   "issue",
		}, true
	}
	return surface{}, false
}

// surfaceFailureNote is the one-line, user-facing account of a best-effort surface that
// could not be written, with the remedy when GitHub refused the write outright.
func surfaceFailureNote(sf surface, err error) string {
	var se *github.StatusError
	if !errors.As(err, &se) {
		return fmt.Sprintf("The %s could not be updated; the next run tries again.", sf.name)
	}
	switch se.Status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusGone:
		return fmt.Sprintf("GitHub refused the %s write (HTTP %d). %s; set the Action input `%s: false` to turn this surface off.",
			sf.name, se.Status, sf.refusal, sf.input)
	}
	if se.Status >= 400 && se.Status < 500 {
		return fmt.Sprintf("GitHub rejected the %s write (HTTP %d).", sf.name, se.Status)
	}
	return fmt.Sprintf("GitHub could not take the %s write (HTTP %d); the next run tries again.", sf.name, se.Status)
}

// appendSurfaceFailures appends the best-effort surface failures to the job summary,
// under the scan headline Tier 0 already wrote there.
func appendSurfaceFailures(summaryPath string, notes []string) error {
	var b strings.Builder
	b.WriteString("\n### Surfaces not updated\n\n")
	b.WriteString("The scan finished and its result above stands. These GitHub surfaces could not be written:\n\n")
	for _, n := range notes {
		b.WriteString("- " + n + "\n")
	}
	f, err := os.OpenFile(summaryPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open step summary: %w", err)
	}
	if _, err := f.WriteString(b.String()); err != nil {
		_ = f.Close()
		return fmt.Errorf("write step summary: %w", err)
	}
	return f.Close()
}

// escapeWorkflowData escapes a GitHub Actions workflow-command message.
func escapeWorkflowData(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

// runConfig holds the resolved shared inputs for the pr-inherit / cve-watch run modes:
// the selected StateStore, the neutral subject/codebase coordinates, the language-scoped
// advisory corpus, the Assess pipeline seams, and the local output directory. cleanup
// releases any transient resource — the temp clone dir when -target is a remote URL, a
// no-op when it is a local directory.
type runConfig struct {
	store         statestore.StateStore
	subject       trigger.Subject
	codebase      assessment.CodebaseRef
	workSet       workSet
	advisories    []assessment.VulnRef
	assessOptions []pipeline.AssessOption
	outDir        string
	cleanup       func()

	// analyzeRef is the resolved .github/ferralon.yml analyze.ref (empty on the default path),
	// carried from acquireTarget so publishResult can gate delivery on the canonical ref.
	analyzeRef string
	// modeSource is where the run's strictness was stated, for the Report's mode.
	modeSource string
	// graph is the JVM scan's build graph; nil for every other language.
	graph *jvmGraph
	// deps is the JS scan's dependency code acquisition; nil for every other language.
	deps *depCodeRun
}

// runFlags registers the flags common to the pr-inherit / cve-watch modes. It reuses
// the StateStore-selection flags (registerStateStoreFlags) so every run mode selects a
// store the same way the `state` subcommands do.
type runFlags struct {
	fs               *flag.FlagSet
	sf               *stateStoreFlags
	target           *string
	outDir           *string
	repo             *string
	revision         *string
	commit           *string
	plugin           *string
	advisoryCorpus   *string
	corpusPolicy     *string
	requireCorpus    *bool
	houseCanaries    *bool
	osvWorkSet       *bool
	subjectGo        *string
	subjectGoWork    *string
	subjectJava      *string
	subjectMvnProf   *string
	libEntrypoints   *string
	entrypoints      *string
	buildGraph       *string
	buildGraphTool   *string
	depCode          *string
	depCache         *string
	depUncredCache   *string
	depNPMRCEnv      *string
	depTimeout       *string
	scanTimeoutRaw   *string
	perAdvisoryRaw   *string
	strictness       *string
	repoStrictness   string      // the strictness key of .github/ferralon.yml; "" when none — set from the acquired target
	resolvedMode     report.Mode // the run's strictness and its source — set by strictnessOption
	depRun           *depCodeRun // set by dependencyCodeOption
	resolvedFacts    string      // FactSource* — set by advisoryCorpusOption
	resolvedCorpus   pipeline.CorpusInfo
	resolvedCorpusOK bool
	resolvedSource   pipeline.AdvisorySource // the chain the pass resolves facts through
	corpusReader     pipeline.AdvisorySource // the configured corpus's own reader; nil when none
	resolvedPolicy   string                  // the declared advisory policy id; "" when none
	resolvedSigner   *report.CorpusSigner    // the verified corpus signer; nil when none
	corpusTree       string                  // the configured corpus path when it is a directory; "" otherwise
	signalsPath      *string
	signalsMaxAge    *time.Duration
	resolvedSignals  *intel.Signals // the signals file the run ranks with; nil when none — set by resolveSignals
	signalsOrigin    string         // where resolvedSignals came from, or why there are none
}

// osvWorkSetDefault is whether a scan-path run (baseline / pr-inherit) widens its work set by
// querying OSV.dev, when neither -osv-work-set nor ASSAY_OSV_WORK_SET says otherwise.
//
// THIS IS THE SINGLE LINE THAT DECIDES WHETHER A SCAN-PATH RUN CONTACTS api.osv.dev. Flip it to
// true and every baseline and pr-inherit run POSTs the repository's dependency coordinates there;
// nothing else has to change for the widening to take effect.
//
// It is NOT the line between the scanner and every third party. A default scan already contacts
// https://vuln.go.dev on every run — the Go analyzer's reachability stage runs govulncheck with no
// -db flag by default, so it resolves golang.org/x/vuln's default database uncached
// (internal/plugin/goanalysis/reach.go) — and proxy.golang.org when it resolves the subject's module graph.
// README.md ("Network egress") is the authoritative enumeration.
//
// It is FALSE because api.osv.dev is the one host the customer-facing surface commits to keeping
// off the scan path. The scaffolded workflow never sets `mode`, so it runs `baseline`; the workflow
// committed into a customer's repository enumerates the endpoints the run contacts; and the Action
// exposes no input that could turn a third-party query off. A default that silently adds a
// counterparty the shipped, auditable disclosure does not name is the wrong default regardless of
// how useful the capability is — so the capability ships intact and dormant.
//
// Flipping this to true REQUIRES, in the same change: an `osv-work-set` input on the Action, that
// input written into the scaffold's `with:` block, and the OUTBOUND paragraph in the scaffolded
// workflow + bootstrap PR body rewritten to name api.osv.dev and say what is sent to it (package
// coordinates; never source, never analysis results).
const osvWorkSetDefault = false

func registerRunFlags(fs *flag.FlagSet) *runFlags {
	return &runFlags{
		fs:             fs,
		sf:             registerStateStoreFlags(fs),
		target:         fs.String("target", ".", "local path to a source tree to scan, or a remote repo URL / module path to clone (git)"),
		outDir:         fs.String("out", brand.Name+"-out", "directory to write report.json / report.html / SARIF into"),
		repo:           fs.String("subject-repo", "", "neutral repository identity recorded on the Report (default: target basename)"),
		revision:       fs.String("revision", "", "revision recorded on the Report (e.g. a PR head branch)"),
		commit:         fs.String("commit", "", "resolved commit SHA recorded on the Report"),
		plugin:         fs.String("plugin-go", "", "explicit path to the analyzer binary for the detected language (assay-plugin-<lang>; default: PATH lookup)"),
		advisoryCorpus: fs.String("advisory-corpus", "", "path to the advisory corpus the scan resolves advisory facts from: a directory (manifest.json + digest-pinned per-advisory JSON) or a compressed corpus bundle file (<policy>.jsonl.gz). With -advisory-corpus-policy it also defines what is scanned; without one it supplies facts only, and the work set comes from -osv-work-set. Overrides "+envAdvisoryCorpusDir),
		// corpusPolicy declares which advisory policy the corpus was selected by. Declaring one makes
		// the corpus define the work set (selectWorkSet); without it the corpus is fact scope only.
		corpusPolicy: fs.String("advisory-corpus-policy", "", "the advisory policy -advisory-corpus was selected by (e.g. published-7d, full). When set, the work set is every advisory in the corpus whose affected package is one of the repository's dependencies (plus the house canaries, when included), and no OSV.dev query is made; requires -advisory-corpus; overrides "+envAdvisoryCorpusPolicy),
		// signalsPath is the EPSS/KEV signals file findings are ranked with. The scanner holds no
		// signals of its own and fetches none: without one, no finding carries a priority.
		signalsPath:   fs.String("advisory-signals", "", "path to an EPSS/KEV signals file (signals.json or signals.json.gz, signals_version 1.x) used to rank findings; each value is reported with its own date. Default: the signals.json of an -advisory-corpus directory, when it has one. Without signals no finding carries EPSS/KEV priority; overrides "+envAdvisorySignals),
		signalsMaxAge: fs.Duration("advisory-signals-max-age", defaultSignalsMaxAge, "warn in the run summary when the newest EPSS value in the signals file, or over half of its EPSS values, are older than this (the file still loads)"),
		// requireCorpus declares that this run EXPECTS a corpus. Without it, an absent corpus
		// path is indistinguishable from a corpus fetch that failed and left the path empty.
		requireCorpus: fs.Bool("require-advisory-corpus", false, "fail the run when no advisory corpus resolves, even when -include-house-canaries would give it work; overrides "+envAdvisoryCorpusRequired),
		// houseCanaries opts the first-party house canaries (the FERRALON-APP-* Go application-sink
		// advisories and the synthetic Java/Kotlin/JS/Python/.NET advisories) into the work set. OFF by
		// default so a customer/investor scan never evaluates them; the Ferralon demo scan sets it
		// so the DOS canary surfaces as a reachable_candidate.
		houseCanaries: fs.Bool("include-house-canaries", false, "include the first-party house-canary advisories in the work set, with their facts behind any corpus (off by default; the Ferralon demo scan sets this)"),
		// osvWorkSet widens the scan's work set with the advisories OSV.dev reports against the
		// repository's real dependencies. OPT-IN — see osvWorkSetDefault for why, and
		// envOSVWorkSet for the second channel that switches it on.
		osvWorkSet: fs.Bool("osv-work-set", osvWorkSetDefault, "query OSV.dev over the repository's dependencies to choose the advisory work set, unless -advisory-corpus-policy defines it; an id is admitted only when -advisory-corpus (or an included house canary) holds its facts (off by default: it sends this repository's dependency coordinates to a third party); overrides "+envOSVWorkSet),
		// subjectGoWork is the GOWORK the build runs under; a caller statement, never the scanner's own.
		subjectGoWork: fs.String("subject-gowork", "", "the GOWORK the SCANNED repository's Go build runs under: off, auto (find the go.work as when unset), or the path of its go.work relative to the scanned directory (-target). A go.work that does not exist, does not parse or does not use the scanned module withholds every verdict. Overrides "+envSubjectGoWork+" (default: the go.work the go command finds from the module, searched no higher than the repository; one that does not use the module is not the build's)"),
		subjectGo:     fs.String("subject-go-version", "", "the Go toolchain version the SCANNED repository builds with, e.g. go1.21.3 — an exact statement, not the scanner's own toolchain; overrides "+envSubjectGoVersion+" (default: the target's go.mod directives; an observed CI toolchain counts only when "+envCIGoVersion+" is set and "+envTrustObservedGo+"=true)"),

		// subjectJava is the JDK the build graph must be resolved on; a caller statement, never looked up.
		subjectJava: fs.String("subject-java-version", "", "the java.version of the JDK the SCANNED repository's program runs on, which must be the major version its build runs on (what `mvn -v` or `gradle -v` reports, e.g. 17.0.12 or 1.8.0_382; not the compile target). Leave it unstated when the program runs on another JDK than the build. A toolchain the build graph records on another major version withholds the JDK's own method table from bytecode reachability. With -build-graph auto, a build tool running on another major version fails the run; with a graph file, the file must record the same statement; with off it is unused. Overrides "+envSubjectJavaVersion+" (default: unstated, and the graph records the JVM the tool ran on)"),

		// subjectMvnProf is the build's explicit Maven profile selection; a caller statement, never looked up.
		// buildGraph is where a Java or Kotlin scan's dependency graph comes from (D7: no static fallback).
		buildGraph: fs.String("build-graph", buildGraphAuto, "where a Java or Kotlin scan's dependency graph comes from: auto runs the repository's own Maven or Gradle with this job's environment and JDK; a path reads a graph resolved ahead of the scan (`"+brand.Name+" resolve-graph`); off scans without one and records that. A graph that cannot be had fails the run once the Report is published"),

		// buildGraphTool is which build the graph is resolved from; a caller statement, never guessed.
		buildGraphTool: fs.String("build-graph-tool", "", "which build tool the build graph comes from: auto, maven or gradle. auto takes the one whose build files are at the repository root, and when both are it resolves both and reads their union, keeping one tool's graph, marked partial, when the other fails; with a graph file, a stated tool must be the one that resolved it; with off it is unused. Overrides "+envBuildGraphTool+" (default: auto)"),

		subjectMvnProf: fs.String("subject-maven-profiles", "", "the explicit Maven profile selection of the SCANNED repository's build, in -P syntax, e.g. \"release,!docs\". With -build-graph auto it is passed to Maven as -P, and stating one for a Gradle build fails the run; with a graph file, the file must record the same selection; with off it is unused. Overrides "+envSubjectMavenProfiles+" (default: unstated, and Maven activates profiles as the build does)"),
		entrypoints:    fs.String("entrypoints", "", "which entry points the SCANNED repository's analysis starts from, per lane: auto (inferred; for go, a fully loaded build of one module that ships a main package at its module root or under its cmd directory is read as an application, with no library entry points, and go:library=. reads it as a library), or clauses of the form <lane>:<selector>, <lane>:none, !<lane>:<selector> and <lane>:<kind>=<selector>, separated by commas or whitespace, e.g. \"go:library=none\" or \"go:library=pkg/api,!go:library=pkg/api/internal\". The go lane takes any clause for its library entry points, and the js lane takes only !js: removals of a script binary or script file it inferred, named by npm: or bin:, e.g. \"!js:bin=bin:storybook\"; any other clause that asks for something fails the run, and one that says auto changes nothing. A refutation a declaration or the application reading lets stand carries it on the report as an assumption. -library-entrypoints is the alias for go:library=. Overrides "+envEntrypoints+" (default: auto)"),
		libEntrypoints: fs.String("library-entrypoints", "", "which of the SCANNED repository's packages code outside the build may import: auto (inferred; a package under cmd/, examples/ or a test directory is not one, and a fully loaded build of one module that ships a main package at its module root or under its cmd directory is read as an application, with none; . reads it as a library), none (the build ships programs only), or paths relative to the repository root, e.g. \"pkg/api,!pkg/api/internal\", where !path takes a path out and naming no path keeps auto for the rest. A refutation a declaration or the application reading lets stand carries it on the report as an assumption. Overrides "+envLibraryEntrypoints+" (default: auto)"),

		depCode:        fs.String("dependency-code", "", "whether a JS scan reads its dependencies' code: fetch, which fetches each lock-pinned tarball by name and version from the configured registry (the repository's .npmrc, NPM_CONFIG_USERCONFIG, NPM_CONFIG_REGISTRY) and verifies it against the lock's integrity hash; offline, which reads only an operator-seeded -dependency-cache; or off. A package whose fetch fails is not read: when its registry served this build other packages the scan reads those and withholds each one it could not fetch, otherwise it reads no dependency code and says so on the report. A registry that refuses a token the scan sent (an expired or wrong token, or a curation proxy blocking a package) fails the run. On cve-watch, a registry answering a transient error, or one that has served this repository and now serves nothing, holds the advisory cursor, and the run fails once that hold has lasted "+fmt.Sprintf("%d runs and %d hours", stallRuns, int(stallAge.Hours()))+". A cve-watch run that read less than the lock pins reports each disqualified or not_exploitable verdict it reached on an advisory affecting a package it could not fetch, or one it cannot tie to the packages it fetched, as undetermined (dependency_not_fetched), and the next cve-watch run assesses those advisories again, along with any it left undetermined; a run with off stops that. Overrides "+envDependencyCode+" (default: fetch)"),
		depCache:       fs.String("dependency-cache", "", "the content-addressed directory dependency tarballs are verified into and read from; required for -dependency-code=offline. Overrides "+envDependencyCache+" (default for fetch: the user cache directory)"),
		depUncredCache: fs.String("dependency-uncredentialed-cache", "", "a directory apart from -dependency-cache that only ever holds tarballs from a registry with no auth entry in the npm configuration, fetched without presenting a credential; each is linked into -dependency-cache, which the scan reads. A tarball from a registry with an auth entry is never written here, and one found here is removed. Set it to persist dependency tarballs where a credentialed one must not go. Overrides "+envDependencyUncredCache+" (default: unset, one directory)"),
		depNPMRCEnv:    fs.String("dependency-npmrc-env", "", "comma-separated environment variables a .npmrc ${VAR} reference may read, beyond NPM_CONFIG_USERCONFIG, NPM_CONFIG_REGISTRY, NODE_AUTH_TOKEN and NPM_TOKEN; any other reference reads as unset. Overrides "+envDependencyNPMRCEnv),
		depTimeout:     fs.String("dependency-timeout", "", "how long dependency acquisition may run before the packages still pending are recorded unread. Overrides "+envDependencyTimeout+" (default: 15m)"),
		strictness:     fs.String("strictness", "", "how the analysis treats an assumption it inferred: practical, which may clear a row under an assumption the row names, or strict, which clears no row that rests on an assumption it inferred. Overrides the strictness key of .github/ferralon.yml and "+envStrictness+" (default: practical)"),
		scanTimeoutRaw: fs.String("scan-timeout", "", "how long the whole scan may run, counted from start. Analysis stops early enough to publish the report, and every advisory not yet assessed is reported as not assessed. 0 sets no limit. Overrides "+envScanTimeout+" (default: no limit)"),
		perAdvisoryRaw: fs.String("advisory-timeout", "", "how long the analysis stages of each package instance an advisory is assessed on may run; the matching stages every advisory runs first are not under it, and each sibling major-version instance gets a limit of its own. An advisory that runs past it is stopped and reported undetermined (advisory_time_limit), naming the limit, and the scan goes on to the next; a later cve-watch run assesses it again. 0 sets no limit. Overrides "+envAdvisoryTimeout+" (default: a third of -scan-timeout, no limit when the scan has none)"),
	}
}

// osvWorkSetEnabled reports whether this run widens its work set by querying OSV.dev over the
// repository's real dependencies. It is OFF unless explicitly switched on (osvWorkSetDefault).
//
// PRECEDENCE. The flag wins over the env var, and the Visit is what makes that true in BOTH
// directions: without it an unset flag is indistinguishable from one explicitly set to the default,
// so -osv-work-set=false could not override ASSAY_OSV_WORK_SET=1. Asking the FlagSet which flags
// were actually named keeps the flag authoritative whichever way it points.
//
// An unparseable env value is an ERROR, never a default, on the same reasoning as
// advisoryCorpusRequired: a typo must not silently change what the scan covers.
//
// NOT SWITCHING IT ON IS NOT A PARTIALITY. A run that never asked to widen is a supported
// configuration — the default one — and its Report says so plainly (WorkSetSource stays
// house_canaries, or the run was given no work and halts). A widening that was asked for and FAILED is different and does emit a
// note; the distinction is intent, exactly as with the corpus require gate. What is disclosed is
// the gap between what was asked for and what happened.
func (f *runFlags) osvWorkSetEnabled() (bool, error) {
	explicit := false
	f.fs.Visit(func(fl *flag.Flag) {
		if fl.Name == "osv-work-set" {
			explicit = true
		}
	})
	if explicit {
		return *f.osvWorkSet, nil
	}
	raw := os.Getenv(envOSVWorkSet)
	if raw == "" {
		return *f.osvWorkSet, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%s=%q is not a boolean (want 1/0, true/false): refusing to guess whether the OSV work-set query is enabled", envOSVWorkSet, raw)
	}
	return v, nil
}

// stageWorkSet names the work-set phase in the Report stage timings.
const stageWorkSet = "work_set"

// scanWorkSet resolves the work set for a SCAN-path run (baseline / pr-inherit): the opted-in house
// canaries, widened with the ids of the declared advisory policy that match the repository's own
// dependencies when a policy is declared, or otherwise OPTIONALLY with the advisories OSV.dev
// reports against those dependencies (selectWorkSet). The OSV widening is off unless it is
// explicitly switched on (osvWorkSetDefault) and never runs when the policy defines the work set, so
// by default this makes no network call.
//
// cve-watch deliberately does NOT call this. That mode already drives its analysis from an OSV query
// (against the stored SBOM, diffed against a cursor) and its behaviour is unchanged here.
//
// A RUN GIVEN NO WORK HALTS. This is the one place that judgement is made, and it is made HERE
// rather than at acquisition because the canaries are not the set the pass evaluates: the widening
// above takes the acquired target as input and can populate a set that started empty.
//
// "No work" means no input that chooses advisories was supplied: no corpus with a declared policy,
// no OSV widening, and no house canary for the detected language. A corpus configured without a
// policy is a fact source only and chooses nothing. When a work-set input WAS supplied and resolved
// to zero advisories — the policy or OSV holds nothing for this repository's dependencies — that is
// an assessed answer, and the run publishes its Report: the intel block records the source and a
// work set of zero, and any degraded selection (an unenumerable policy, an OSV query that failed)
// carries its partiality note.
//
// It is a HARD error, not a warning, on the precedent this CLI already sets for a degraded advisory
// input: advisoryCorpusOption hard-fails a wholly-unusable -advisory-corpus rather than silently
// scanning without it (decisions.md #1), and a tree whose language is not recognized is refused at
// checkout ("not a recognized source tree", checkout/vendored.go). Both refuse to produce a Report
// the inputs cannot support. (A detected language whose analyzer is not installed never gets here:
// acquireTarget stops first. Outside the release's languages the run publishes a Report that says
// nothing was assessed — publishAnalyzerMissing; for a release language it fails as an install
// fault.) A run given no work is the worst-consequence member of that family: it would succeed, exit
// 0, and publish a findings-free Report a reader cannot distinguish from an assessed all-clear.
//
// The condition is never a language. An ecosystem that resolves nothing today stops failing the
// moment an input populates its work set, with no code change and nothing to remove.
func (f *runFlags) scanWorkSet(ctx context.Context, acq *acquired) (workSet, error) {
	enabled, err := f.osvWorkSetEnabled()
	if err != nil {
		return workSet{}, err
	}
	acq.goToolchain = f.subjectGoToolchain()
	mode, err := f.resolveMode()
	if err != nil {
		return workSet{}, err
	}
	acq.strict = mode.Strictness == report.StrictnessStrict
	stopTimer := pipeline.TimeStage(ctx, stageWorkSet)
	ws := selectWorkSet(ctx, acq, f.corpusReader, f.resolvedSource, f.resolvedPolicy, enabled, &trigger.HTTPOSVClient{})
	stopTimer()
	if ctx.Err() != nil {
		if len(ws.advisories) == 0 {
			return workSet{}, fmt.Errorf("the scan stopped while choosing advisories, before any was chosen: %w", context.Cause(ctx))
		}
		ws = cutWorkSet(ws, context.Cause(ctx))
	}
	if len(ws.advisories) == 0 {
		if !f.choosesWork(enabled) {
			return workSet{}, errEmptyWorkSet(acq.language)
		}
		// A corpus input chooses by dependency ecosystem; for a language with none, nothing could
		// have matched, so an empty set is no work rather than a clean match.
		if ecosystemForLanguage(acq.language) == "" {
			return workSet{}, errNoAdvisoryEcosystem(acq.language)
		}
	}
	return ws, nil
}

// choosesWork reports whether the run supplied an input that chooses advisories beyond the house
// canaries: an advisory corpus together with a declared policy or the OSV widening (osvEnabled).
// The widening admits only what the corpus holds facts for, so without a corpus it chooses nothing.
func (f *runFlags) choosesWork(osvEnabled bool) bool {
	return f.corpusReader != nil && (f.resolvedPolicy != "" || osvEnabled)
}

// errEmptyWorkSet is the run-halting error for a run given no input that chooses advisories, whose
// work set is therefore empty.
//
// The message states the fact and names every input that populates a work set, flatly, on both
// surfaces a run is configured from (the command line and the GitHub Action). It does NOT branch on
// which input was supplied: the inputs combine, and a remedy decision tree would have to be unpicked
// each time one changes.
func errEmptyWorkSet(language string) error {
	return fmt.Errorf("no work: the run was given no input that chooses advisories for the detected %s ecosystem, so the scan would emit a findings-free Report without having assessed anything, which reads as an all-clear it did not establish. "+
		"The scanner carries no advisories of its own; a work set comes from an advisory corpus: -advisory-corpus with -advisory-corpus-policy (or %s and %s; in the GitHub Action, the advisory-corpus or advisory-corpus-repo input with advisory-corpus-policy), "+
		"or -osv-work-set (%s) to choose advisories from OSV.dev, which admits only those the corpus holds facts for. -include-house-canaries adds the first-party demo canaries",
		language, envAdvisoryCorpusDir, envAdvisoryCorpusPolicy, envOSVWorkSet)
}

// errNoAdvisoryEcosystem is the run-halting error for a run whose corpus input could choose nothing
// because the detected language has no advisory ecosystem to match its dependencies in.
func errNoAdvisoryEcosystem(language string) error {
	return fmt.Errorf("no work: the advisory corpus has no advisory ecosystem for this repository's language (%s), so no advisory could match its dependencies and the scan would emit a findings-free Report without having assessed anything. "+
		"Corpus advisories are chosen by dependency ecosystem (Go, Maven, npm, PyPI, NuGet); -include-house-canaries adds the first-party demo canaries for languages that have them",
		language)
}

// errNoFactSource is the run-halting error for a cve-watch run with no advisory corpus: every
// advisory OSV.dev reports against the stored SBOM would be assessed with no facts, so the run
// would publish findings it could not ground. The house canaries do not count: they answer only
// for their own demo ids, never for what OSV reports.
func errNoFactSource() error {
	return fmt.Errorf("no advisory fact source: the scanner carries no advisories of its own, and cve-watch assesses the advisories OSV.dev reports against facts from an advisory corpus. "+
		"Set -advisory-corpus (or %s; in the GitHub Action, the advisory-corpus or advisory-corpus-repo input). -include-house-canaries does not stand in for one: the canaries answer only for their own demo ids",
		envAdvisoryCorpusDir)
}

// advisoryCorpusOption resolves the corpus AssessOption for a run, realizing the flag > env
// precedence (decisions.md #3): the -advisory-corpus flag wins; absent it, the envAdvisoryCorpusDir
// env var (the orchestrator's channel) is consulted. This is the CLI half of the system-wide "both
// flag + env, flag wins" surface.
//
// The fact source is the corpus, with the house canaries behind it when the run opted them in
// (pipeline.NewChainSource; first hit wins, no merging across sources). With no corpus it is the
// canaries alone, and with neither there is no fact source: it returns (nil, nil), leaves
// f.resolvedSource nil, and the run, given no work, halts.
//
// The resolved path is either a corpus directory or a corpus bundle file (corpusSourceFor); both
// readers carry the same Validate/Describe contract, so everything below is shape-agnostic.
//
// A resolved path is preflight-Validated and a wholly-unusable corpus HARD-FAILS the run
// (decisions.md #1) with a descriptive error, so a broken corpus is loud, never silently scanned
// around. When the run declares that it EXPECTS a corpus, an ABSENT one hard-fails too — see
// advisoryCorpusRequired. It also records what it resolved on f, so the run can put its intel
// provenance on the Report.
func (f *runFlags) advisoryCorpusOption() (pipeline.AssessOption, error) {
	f.resolvedFacts = report.FactSourceNone
	f.resolvedCorpus, f.resolvedCorpusOK = pipeline.CorpusInfo{}, false
	// Recorded so the work-set widener can ask the REAL fact source what it can answer for.
	f.resolvedSource = nil
	f.corpusReader = nil
	f.resolvedPolicy = ""
	f.resolvedSigner = nil
	f.corpusTree = ""

	required, err := f.advisoryCorpusRequired()
	if err != nil {
		return nil, err
	}
	policy, err := f.advisoryCorpusPolicy()
	if err != nil {
		return nil, err
	}
	signer, err := advisoryCorpusSigner()
	if err != nil {
		return nil, err
	}
	var canaries pipeline.AdvisorySource
	if *f.houseCanaries {
		canaries = pipeline.NewHouseCanarySource()
	}

	dir := *f.advisoryCorpus
	if dir == "" {
		dir = os.Getenv(envAdvisoryCorpusDir)
	}
	if dir == "" && policy != "" {
		return nil, fmt.Errorf("advisory corpus policy %q is declared (-advisory-corpus-policy / %s) but no corpus path resolved: a policy names the advisories of a corpus, so it needs -advisory-corpus or %s",
			policy, envAdvisoryCorpusPolicy, envAdvisoryCorpusDir)
	}
	if dir == "" {
		if required {
			return nil, fmt.Errorf("advisory corpus is required for this run (-require-advisory-corpus / %s) but no corpus path resolved:"+
				" neither -advisory-corpus nor %s is set. A corpus fetch step that failed leaves exactly this state. Fix the fetch",
				envAdvisoryCorpusRequired, envAdvisoryCorpusDir)
		}
		if canaries == nil {
			return nil, nil
		}
		f.resolvedFacts = report.FactSourceHouseCanaries
		f.resolvedSource = canaries
		return pipeline.WithAdvisorySource(canaries), nil
	}

	src := corpusSourceFor(dir)
	if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
		f.corpusTree = dir
	}
	if v, ok := src.(pipeline.CorpusValidator); ok {
		if err := v.Validate(); err != nil {
			return nil, fmt.Errorf("advisory corpus %q is unusable: %w", dir, err)
		}
	}
	if d, ok := src.(pipeline.CorpusDescriber); ok {
		f.resolvedCorpus, f.resolvedCorpusOK = d.Describe()
	}
	// An EMPTY corpus is a fetch that "succeeded" and delivered nothing. Under a declared
	// requirement that is the same failure as an absent one: the run would resolve no facts while
	// reporting a corpus digest.
	if required && f.resolvedCorpusOK && f.resolvedCorpus.Records == 0 {
		return nil, fmt.Errorf("advisory corpus %q is required for this run but contains zero records", dir)
	}

	facts := src
	f.resolvedFacts = report.FactSourceCorpus
	if canaries != nil {
		facts = pipeline.NewChainSource(src, canaries)
		f.resolvedFacts = report.FactSourceCorpusThenHouseCanaries
	}
	f.resolvedSource = facts
	f.corpusReader = src
	f.resolvedPolicy = policy
	f.resolvedSigner = signer
	return pipeline.WithAdvisorySource(facts), nil
}

// advisoryCorpusSigner returns the signer the corpus release was verified against, from
// envAdvisoryCorpusSignerIdentity and envAdvisoryCorpusSignerIssuer, or nil when neither is set.
//
// action.yml sets the pair only from the bundle step's outputs, which scripts/fetch-corpus-bundle.sh
// writes only after cosign verified the release's bundles.json for exactly that identity and issuer
// and the bundle passed the digest chain. So a non-nil value is what was verified, never the
// corpus-signer-* inputs echoed back; a route that verified nothing leaves both unset and the Report
// carries no signer at all, rather than an empty one.
//
// Exactly one of the two set is an ERROR: a signer is an identity AS CERTIFIED BY an issuer, and
// recording half of it would claim a verification that cannot have happened.
func advisoryCorpusSigner() (*report.CorpusSigner, error) {
	id := os.Getenv(envAdvisoryCorpusSignerIdentity)
	issuer := os.Getenv(envAdvisoryCorpusSignerIssuer)
	switch {
	case id == "" && issuer == "":
		return nil, nil
	case id == "" || issuer == "":
		return nil, fmt.Errorf("%s and %s must be set together (got identity %q, issuer %q): refusing to record half of a verified corpus signer",
			envAdvisoryCorpusSignerIdentity, envAdvisoryCorpusSignerIssuer, id, issuer)
	}
	return &report.CorpusSigner{Identity: id, Issuer: issuer}, nil
}

// corpusSourceFor picks the reader for a resolved -advisory-corpus path. The path names one of two
// on-disk corpus shapes, and the shape is told apart by what is on disk rather than by a second flag:
//
//   - a DIRECTORY is a corpus tree (manifest.json + digest-pinned per-advisory JSON) →
//     pipeline.NewArtifactSource;
//   - a REGULAR FILE is a compressed corpus bundle (<policy>.jsonl.gz, one gzip stream of JSONL
//     records) → pipeline.NewBundleSource.
//
// A path that does not exist is routed by name: a ".gz" suffix is plainly a bundle, and anything
// else stays on the directory reader, whose Validate error explains a missing tree. Either way
// the caller's preflight Validate hard-fails it — routing never decides whether a broken corpus is
// loud, only which reader explains why.
//
// Anything else that exists (a socket, a device) also goes to the directory reader, which rejects
// it. Nothing here opens or reads the corpus; both constructors are free, and the one-time load
// happens in Validate.
func corpusSourceFor(path string) pipeline.AdvisorySource {
	fi, err := os.Stat(path)
	switch {
	case err == nil && fi.Mode().IsRegular():
		return pipeline.NewBundleSource(path)
	case err != nil && strings.HasSuffix(path, ".gz"):
		return pipeline.NewBundleSource(path)
	default:
		return pipeline.NewArtifactSource(path)
	}
}

// corpusPolicyPattern is the shape of an advisory policy id — the same check action.yml and
// scripts/fetch-corpus-bundle.sh apply to the advisory-corpus-policy input.
var corpusPolicyPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// advisoryCorpusPolicy returns the advisory policy this run declares its corpus was selected by, or
// "" when none is declared. The -advisory-corpus-policy flag wins; absent it, envAdvisoryCorpusPolicy
// is consulted.
//
// The declaration is what makes the corpus define the work set. A corpus with no declared policy —
// a whole-corpus fetch, or a bundle handed over with no policy named — stays a fact source only, so
// a run's work set never changes because of what shape of corpus happened to be on disk.
//
// A malformed id is an ERROR, never ignored: silently dropping it would quietly turn a policy run
// back into a fact-scope run.
func (f *runFlags) advisoryCorpusPolicy() (string, error) {
	policy := *f.corpusPolicy
	if policy == "" {
		policy = os.Getenv(envAdvisoryCorpusPolicy)
	}
	if policy == "" {
		return "", nil
	}
	if !corpusPolicyPattern.MatchString(policy) {
		return "", fmt.Errorf("advisory corpus policy %q is not a policy id (lowercase letters, digits, '-')", policy)
	}
	return policy, nil
}

// advisoryCorpusRequired reports whether this run declares that it EXPECTS an advisory corpus.
//
// THE PROBLEM IT SOLVES. "No corpus was configured" and "the corpus fetch failed, so no corpus was
// configured" are byte-identical at this seam: both are an empty path. The first is a legitimate
// zero-config local scan (which halts as given no work unless it opted in the house canaries); the second is analysis that did not happen, and scanning the canaries alone without
// saying so renders a failed scan as a clean one. Distinguishing them needs a signal that does
// NOT come from the corpus path, because the corpus path is the thing that went missing.
//
// THE MECHANISM. An explicit declaration, from the caller that knows a corpus was supposed to be
// there: the -require-advisory-corpus flag or envAdvisoryCorpusRequired. It is deliberately
// INDEPENDENT of the fetch's outcome — a CI step that only exports its result on success cannot
// express this, which is the whole failure mode. The declaration is a property of the workflow's
// configuration, not of the run's success.
//
// An unparseable value is an ERROR, not a default. A typo in the requirement flag must not silently
// disable the requirement — that would reintroduce the exact silent downgrade this gate closes.
func (f *runFlags) advisoryCorpusRequired() (bool, error) {
	if *f.requireCorpus {
		return true, nil
	}
	raw := os.Getenv(envAdvisoryCorpusRequired)
	if raw == "" {
		return false, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%s=%q is not a boolean (want 1/0, true/false): refusing to guess whether an advisory corpus is required", envAdvisoryCorpusRequired, raw)
	}
	return v, nil
}

// intelProvenance renders what this run resolved into the Report's disclosure block: which set of
// advisory ids the pass evaluated and how that set was chosen (ws), and which fact sources it
// resolved them through (f). The two are deliberately separate — even when a declared policy makes
// the corpus choose the work set, the set is the corpus advisories that match the repository, not
// the corpus, and conflating them is what let "72 records" read as "72 advisories evaluated".
//
// The signals file is not recorded here: trigger.Run* stamps its digest on the Report it returns,
// and stampIntel keeps it.
func (f *runFlags) intelProvenance(ws workSet) report.IntelProvenance {
	p := report.IntelProvenance{
		WorkSetSource: ws.source,
		WorkSetSize:   len(ws.advisories),
		FactSource:    f.resolvedFacts,
	}
	if f.resolvedCorpusOK {
		p.CorpusDigest = f.resolvedCorpus.Digest
		p.CorpusRecords = f.resolvedCorpus.Records
		if m := f.resolvedCorpus.Manifest; m != (pipeline.ManifestProvenance{}) {
			p.CorpusManifest = &report.CorpusManifestProvenance{
				GeneratedAt:          m.GeneratedAt,
				Generator:            m.Generator,
				PolicyID:             m.PolicyID,
				PolicyQuery:          m.PolicyQuery,
				SourceCorpusDigest:   m.SourceCorpusDigest,
				SelectionIndexDigest: m.SelectionIndexDigest,
			}
		}
	}
	p.CorpusPolicy = f.resolvedPolicy
	if f.resolvedCorpusOK && f.resolvedSigner != nil {
		signer := *f.resolvedSigner
		p.CorpusSigner = &signer
	}
	return p
}

// subjectToolchainOption resolves the two candidate subject-toolchain sources — the caller's
// declaration and the CI runner's observation — and the observation's trust into an AssessOption, or
// nil when none is present — in which case the fact falls back to the target's go.mod floors, which
// is the normal local-CLI case. Trust alone still produces an option: it also admits the toolchain
// the analyzer resolves for a build whose go.mod does not bound it.
//
// The DECLARED value follows this CLI's usual flag > env precedence (-subject-go-version, then
// envSubjectGoVersion). The OBSERVED value is env-only (envCIGoVersion) on purpose: it
// is a measurement of the CI runner's installed Go that the caller supplies, not a knob a human
// sets, and giving it a flag would invite passing the scanner's own toolchain as if it were the
// subject's. Neither value is validated here — an unorderable version resolves nothing in the
// pipeline rather than failing the scan.
//
// The observation's TRUST is env-only for the same reason and read from the same channel as the
// measurement it qualifies (envTrustObservedGo, the caller-set env var). It fails closed exactly
// like FERRALON_LINK_TO_CONSOLE: anything but an explicit true leaves the observation out of
// resolution, so a typo degrades to the go.mod floors rather than to a stronger claim than the
// operator asserted.
func (f *runFlags) subjectToolchainOption() pipeline.AssessOption {
	tc := f.subjectGoToolchain()
	if tc == (subjectGoToolchain{}) {
		return nil
	}
	return pipeline.WithSubjectToolchain(tc.declared, tc.observed, tc.trustObserved)
}

// subjectGoToolchain is the caller's statement of the subject's Go toolchain, unvalidated.
type subjectGoToolchain struct {
	declared      string
	observed      string
	trustObserved bool
}

// subjectGoToolchain reads the declared value (-subject-go-version, then envSubjectGoVersion), the
// observed value (envCIGoVersion) and the observation's trust (envTrustObservedGo).
func (f *runFlags) subjectGoToolchain() subjectGoToolchain {
	declared := *f.subjectGo
	if declared == "" {
		declared = os.Getenv(envSubjectGoVersion)
	}
	return subjectGoToolchain{declared: declared, observed: os.Getenv(envCIGoVersion), trustObserved: trustObservedGo()}
}

// declaredGoWork is -subject-gowork, then envSubjectGoWork. The scanner's own GOWORK is never read.
func (f *runFlags) declaredGoWork() string {
	if v := strings.TrimSpace(*f.subjectGoWork); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv(envSubjectGoWork))
}

// subjectJavaVersion is -subject-java-version, then envSubjectJavaVersion.
func (f *runFlags) subjectJavaVersion() string {
	if v := strings.TrimSpace(*f.subjectJava); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv(envSubjectJavaVersion))
}

// subjectMavenProfiles is -subject-maven-profiles, then envSubjectMavenProfiles.
func (f *runFlags) subjectMavenProfiles() string {
	if v := strings.TrimSpace(*f.subjectMvnProf); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv(envSubjectMavenProfiles))
}

// entrypointsOptions is the entry-point statement of the run as AssessOptions, or nil when none is
// stated: -entrypoints, then envEntrypoints, and the alias -library-entrypoints, then
// envLibraryEntrypoints, which says exactly go:library=<its value>. language is the language the
// scan runs. A statement that does not parse, or that no lane can honour yet (pipeline.RouteEntrypoints),
// fails the run: it bounds what the scan may refute. The values are handed in, never fetched.
//
// The two inputs agree when they state the same go library scope: the same mode and the same paths in
// any order. An input that states auto (the Action's default for library-entrypoints) states
// nothing, so it never conflicts. Both stating a different scope fails the run, naming both.
func (f *runFlags) entrypointsOptions(language string) ([]pipeline.AssessOption, error) {
	var opts []pipeline.AssessOption
	var routed *plugin.LibraryEntrypoints
	raw := stated(*f.entrypoints, os.Getenv(envEntrypoints))
	if v := raw; v != "" {
		overrides, err := plugin.ParseEntryOverrides(v)
		if err != nil {
			return nil, err
		}
		if routed, err = pipeline.RouteEntrypoints(overrides, language); err != nil {
			return nil, err
		}
		if len(overrides) > 0 {
			opts = append(opts, pipeline.WithEntrypoints(overrides))
		}
	}
	if v := stated(*f.libEntrypoints, os.Getenv(envLibraryEntrypoints)); v != "" {
		alias, err := plugin.ParseLibraryEntrypoints(v)
		if err != nil {
			return nil, err
		}
		switch {
		case routed == nil || !routed.Declared():
			routed = &alias
		case alias.Declared() && !pipeline.SameLibraryStatement(alias, *routed):
			return nil, fmt.Errorf("entrypoints %q and library-entrypoints %q state different go library entry points; library-entrypoints is the alias for go:library=, so give one of them", raw, v)
		}
	}
	if routed != nil {
		opts = append(opts, pipeline.WithLibraryEntrypoints(*routed))
	}
	return opts, nil
}

// checkEntrypoints refuses an entry-point statement that is malformed, that no lane can honour, or
// whose two inputs disagree. It needs no scan, so it runs before the target is acquired: a bad
// value stops the run before any clone, dependency resolution or published Report, whatever
// language the tree turns out to be. Only a bare "none" depends on the detected language, and
// entrypointsOptions checks that once the language is known.
func (f *runFlags) checkEntrypoints() error {
	_, err := f.entrypointsOptions("")
	return err
}

// stated is the trimmed flag value, else the trimmed environment value.
func stated(flagValue, envValue string) string {
	if v := strings.TrimSpace(flagValue); v != "" {
		return v
	}
	return strings.TrimSpace(envValue)
}

// baselineAssessOptions assembles baseline's Assess options after the plugin seam: the advisory
// corpus, the subject Go toolchain, and the subject-toolchain reachability gate.
func (f *runFlags) baselineAssessOptions(withPlugin pipeline.AssessOption, language string) ([]pipeline.AssessOption, error) {
	strictOpt, err := f.strictnessOption()
	if err != nil {
		return nil, err
	}
	opts := []pipeline.AssessOption{withPlugin, pipeline.WithSubjectGoWork(f.declaredGoWork()), strictOpt}
	opt, err := f.advisoryCorpusOption()
	if err != nil {
		return nil, err
	}
	if opt != nil {
		opts = append(opts, opt)
	}
	if opt := f.subjectToolchainOption(); opt != nil {
		opts = append(opts, opt)
	}
	if opt := subjectToolchainReachOption(); opt != nil {
		opts = append(opts, opt)
	}
	depOpt, err := f.dependencyCodeOption()
	if err != nil {
		return nil, err
	}
	if depOpt != nil {
		opts = append(opts, depOpt)
	}
	entryOpts, err := f.entrypointsOptions(language)
	if err != nil {
		return nil, err
	}
	opts = append(opts, entryOpts...)
	return opts, nil
}

// runAssessOptions assembles the run path's Assess options after the plugin seam: the advisory
// corpus, the subject Go toolchain, and the subject-toolchain
// reachability gate.
func (f *runFlags) runAssessOptions(withPlugin pipeline.AssessOption, language string) ([]pipeline.AssessOption, error) {
	strictOpt, err := f.strictnessOption()
	if err != nil {
		return nil, err
	}
	opts := []pipeline.AssessOption{withPlugin, pipeline.WithSubjectGoWork(f.declaredGoWork()), strictOpt}
	opt, err := f.advisoryCorpusOption()
	if err != nil {
		return nil, err
	}
	if opt != nil {
		opts = append(opts, opt)
	}
	if opt := f.subjectToolchainOption(); opt != nil {
		opts = append(opts, opt)
	}
	if opt := subjectToolchainReachOption(); opt != nil {
		opts = append(opts, opt)
	}
	depOpt, err := f.dependencyCodeOption()
	if err != nil {
		return nil, err
	}
	if depOpt != nil {
		opts = append(opts, depOpt)
	}
	entryOpts, err := f.entrypointsOptions(language)
	if err != nil {
		return nil, err
	}
	opts = append(opts, entryOpts...)
	return opts, nil
}

// trustObservedGo reports whether the observed runner toolchain may be treated as a statement about
// the subject. Fails closed: any value that is not an explicit true reads as untrusted.
func trustObservedGo() bool {
	trusted, err := strconv.ParseBool(strings.TrimSpace(os.Getenv(envTrustObservedGo)))
	return err == nil && trusted
}

// envSubjectToolchainReach turns off running the Go reachability analysis under the SUBJECT's
// toolchain rather than the scanner's. It is env-only, no flag: the Action input is its surface, and
// action.yml exports it (see subject-toolchain-reachability).
const envSubjectToolchainReach = brand.EnvPrefix + "_SUBJECT_TOOLCHAIN_REACHABILITY"

// subjectToolchainReachOption resolves the setting into an AssessOption, or nil when the caller
// turned it off. It is on by default: a scan that knows the subject's exact toolchain analyzes
// under it, so a stdlib advisory gets a verdict about the subject's Go. Off, the analysis runs
// under the scanner's toolchain and a stdlib advisory it could not adjudicate is withheld and
// disclosed.
func subjectToolchainReachOption() pipeline.AssessOption {
	if envDisabled(os.Getenv(envSubjectToolchainReach)) {
		return nil
	}
	return pipeline.WithSubjectToolchainReachability(true)
}

// envDisabled reads a boolean env setting that is on by default. Only the negative spellings turn
// it off; anything else, including empty or junk, leaves the default.
func envDisabled(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "false", "no", "off":
		return true
	default:
		return false
	}
}

// resolve materializes the target (local dir in place, or a GitCheckout clone for a remote
// URL), selects the language-matched analyzer plugin + advisory corpus (acquireTarget),
// selects the StateStore, and assembles the neutral subject/codebase coordinates plus the
// Assess pipeline seam (WithPlugin). The codebase_inventory stage inventories the resolved
// BuildDir as a vendored_repro path, so no Checkout seam is injected — the acquisition
// already happened here.
// widen selects whether this run's work set is widened by an OSV query over the repository's real
// dependencies (the scan path) or is the opted-in house canaries alone (cve-watch, which drives its own
// OSV query against the stored SBOM and must be left alone).
// ctx is the run's analysis context.
func (f *runFlags) resolve(ctx context.Context, widen bool) (*runConfig, error) {
	if err := f.checkEntrypoints(); err != nil {
		return nil, err
	}
	if err := f.checkStrictness(); err != nil {
		return nil, err
	}
	acq, err := acquireTarget(ctx, *f.target, *f.revision, *f.repo, *f.plugin, *f.houseCanaries, f.graphRequest())
	if err != nil {
		return nil, err
	}
	acq.goWork = f.declaredGoWork()
	f.repoStrictness = acq.cfgStrictness

	store, err := f.sf.resolve()
	if err != nil {
		acq.cleanup()
		return nil, err
	}

	assessOptions, err := f.runAssessOptions(pipeline.WithPlugin(acq.plugin), acq.language)
	if err != nil {
		acq.cleanup()
		return nil, err
	}
	// After runAssessOptions, which resolves the corpus tree the signals default to.
	if err := f.resolveSignals(); err != nil {
		acq.cleanup()
		return nil, err
	}

	// Resolved AFTER runAssessOptions, which configures the corpus. A cve-watch run (widen false)
	// assesses whatever OSV reports against the stored SBOM, so its facts must come from a corpus;
	// the house canaries answer only for their own ids and do not count. The scan path's widener
	// consults the same fact source when admitting an OSV-reported id.
	ws := floorWorkSet(acq.advisories)
	if !widen && f.corpusReader == nil {
		acq.cleanup()
		return nil, errNoFactSource()
	}
	if widen {
		if ws, err = f.scanWorkSet(ctx, acq); err != nil {
			acq.cleanup()
			return nil, err
		}
	}

	revision, commit := acq.provenance(*f.revision, *f.commit)
	return &runConfig{
		workSet: ws,
		store:   store,
		subject: trigger.Subject{Repo: acq.repo, Revision: revision, ResolvedCommit: commit},
		codebase: assessment.CodebaseRef{
			Repo:        acq.repo,
			Revision:    revision,
			Acquisition: assessment.Acquisition{Mode: "vendored_repro", Path: acq.buildDir},
		},
		advisories:    ws.advisories,
		assessOptions: assessOptions,
		outDir:        *f.outDir,
		cleanup:       acq.cleanup,
		analyzeRef:    acq.analyzeRef,
		modeSource:    f.resolvedMode.Source,
		graph:         acq.graph,
		deps:          f.depRun.forLanguage(acq.language),
	}, nil
}

// runPRInherit runs the `pr-inherit` mode: it diffs the PR head's resolved SBOM
// against the stored baseline and either inherits the baseline Report (fast path) or
// re-analyzes the affected advisory slice (slow path), then publishes through the
// env-driven sink selector.
//
// A baseline must already exist in the selected StateStore. Absent one, the trigger
// returns ErrNoBaseline and we exit non-zero with a clear "run a baseline first"
// message — a PR run has nothing to inherit until the default branch is scanned once.
//
// PR-head SBOM resolution: the SBOM is resolved locally from -target by resolving the
// codebase's whole dependency inventory (pipeline.ResolveCodebaseInventory, no analysis),
// then diffed against the stored baseline SBOM — deps unchanged → the inherit fast path;
// else the affected advisory slice is re-analyzed. No PR adapter and no GitHub API; and no
// OSV query unless the work-set widening is explicitly switched on, which osvWorkSetDefault
// means it is not. That is not the same as offline: resolving the inventory may contact the
// ecosystem's resolver, and re-analysis runs the Go reachability stage, which contacts
// vuln.go.dev (see the Rung 0 doc on package trigger).
// -target is the PR head tree already on disk (vendored_repro). Post-PLAN-100 the SBOM is
// INVENTORY-keyed, so "unchanged" means "no resolved dependency changed" — whether or not any
// advisory names it. A target with no dependencies (or whose inventory could not be resolved,
// yielding a declared-partial empty SBOM on both sides) takes the inherit fast path.
func runPRInherit(args []string) error {
	fs := flag.NewFlagSet("pr-inherit", flag.ContinueOnError)
	f := registerRunFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}

	timeout, perAdvisory, err := f.scanLimits()
	if err != nil {
		return err
	}
	budget := startScanBudget(timeout)
	defer budget.release()
	timer := &phaseTimer{w: os.Stderr}
	stages, clock := startRunClock(budget.analysis)
	ctx, analysis := budget.flush, trigger.WithAdvisoryTimeLimit(trigger.WithAdvisoryTiming(trigger.WithTiming(stages, timer.observe), timer.observeAdvisory), perAdvisory)

	cfg, err := f.resolve(analysis, true)
	var missing *analyzerMissingError
	if errors.As(err, &missing) {
		return f.publishAnalyzerMissing(ctx, "pr-inherit", missing)
	}
	if err != nil {
		return markIfStopped(analysis, err)
	}
	defer cfg.cleanup()

	prSBOM, sbomLimits, err := trigger.ResolveSBOM(analysis, trigger.ResolveSBOMRequest{
		Codebase:      cfg.codebase,
		AssessOptions: cfg.assessOptions,
	})
	if err != nil {
		return fmt.Errorf("resolve pr head sbom: %w", err)
	}

	res, err := trigger.RunPRInherit(ctx, cfg.store, trigger.PRInheritRequest{
		ModeSource:    cfg.modeSource,
		Subject:       cfg.subject,
		Codebase:      cfg.codebase,
		PRSBOM:        prSBOM,
		Advisories:    cfg.advisories,
		WorkSetLimits: cfg.workSet.partiality,
		// The head inventory's own partiality bounds the diff — disclosed on the fast
		// path so an inherit forced by an unresolvable head SBOM is not read as "clean".
		DiffLimits:    sbomLimits,
		AssessOptions: cfg.assessOptions,
		Signals:       f.resolvedSignals,
		Analysis:      analysis,
	})
	if errors.Is(err, trigger.ErrNoBaseline) {
		return fmt.Errorf("no baseline in state at the selected StateStore — run `%s baseline` against the default branch first", brand.Name)
	}
	if err != nil {
		return err
	}
	timer.logAdvisories()
	writeScanTruncated(scanTruncated(res.Report), os.Stderr)

	fmt.Fprintf(os.Stdout, "%s pr-inherit complete\n", brand.Name)
	if res.Inherited {
		fmt.Fprintf(os.Stdout, "  path:       inherited baseline (dependency set unchanged)\n")
		if len(res.AssessedAdvisories) > 0 {
			fmt.Fprintf(os.Stdout, "  assessed:   %s (no usable baseline row)\n", strings.Join(res.AssessedAdvisories, ", "))
		}
		if len(res.CutShortAdvisories) > 0 {
			fmt.Fprintf(os.Stdout, "  cut short:  %s (no usable baseline row; the scan stopped before assessing them)\n", strings.Join(res.CutShortAdvisories, ", "))
		}
		if len(res.CappedAdvisories) > 0 {
			fmt.Fprintf(os.Stdout, "  capped:     %s (no usable baseline row; the analysis ran past the per-advisory time limit)\n", strings.Join(res.CappedAdvisories, ", "))
		}
	} else {
		fmt.Fprintf(os.Stdout, "  path:       re-analyzed affected slice\n")
		changed := strings.Join(res.ChangedPackages, ", ")
		if changed == "" {
			changed = "no package (the entry-point statement or the JS launch surface differs from the baseline's)"
		}
		fmt.Fprintf(os.Stdout, "  changed:    %s\n", changed)
	}
	rescan := rescanFromEnv()
	publishStart := time.Now()
	if err := publishResult(ctx, cfg.outDir, res.Report, f.intelProvenance(cfg.workSet), cfg.analyzeRef, cfg.graph, cfg.deps, clock); err != nil {
		return err
	}
	logPhase(os.Stderr, "publish", time.Since(publishStart))
	printSummary(cfg.outDir, res.Report, f.publishedSignalsSummary(res.Report, time.Now()))
	printRescanContext(rescan)
	postScan(ctx, cfg.store, cfg.subject, rescan)
	return runExit(cfg.graph, cfg.deps)
}

// runCVEWatch runs the scheduled `cve-watch` mode: it queries OSV.dev for advisories
// now affecting the stored SBOM, diffs them against the stored cursor, and either
// heartbeats (no new advisories — no scan Report to publish) or runs an earnest
// re-analysis scoped to the newly-relevant advisories and publishes its Report.
//
// The OSVClient is trigger.HTTPOSVClient (OSV.dev querybatch, Rung 0). At the shipped
// defaults this is the only call to api.osv.dev the tool makes: the scan path can query
// the same endpoint over the repository's live dependencies, but only when the work-set
// widening is explicitly switched on, and osvWorkSetDefault is false. It is not the only
// outbound call — every run mode also contacts vuln.go.dev and proxy.golang.org (see the
// Rung 0 doc on package trigger).
//
// A baseline must already exist; absent one the trigger
// returns ErrNoBaseline and we exit non-zero with a clear message.
func runCVEWatch(args []string) error {
	fs := flag.NewFlagSet("cve-watch", flag.ContinueOnError)
	f := registerRunFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}

	timeout, perAdvisory, err := f.scanLimits()
	if err != nil {
		return err
	}
	budget := startScanBudget(timeout)
	defer budget.release()
	timer := &phaseTimer{w: os.Stderr}
	stages, clock := startRunClock(budget.analysis)
	ctx, analysis := budget.flush, trigger.WithAdvisoryTimeLimit(trigger.WithAdvisoryTiming(trigger.WithTiming(stages, timer.observe), timer.observeAdvisory), perAdvisory)

	// widen=false: cve-watch's work set is the OSV query it makes below, against the STORED SBOM and
	// diffed against a cursor. That mechanism is the one the scan path now borrows; re-widening the
	// acquisition here would query OSV twice and change a mode whose behaviour is deliberately fixed.
	cfg, err := f.resolve(analysis, false)
	var missing *analyzerMissingError
	if errors.As(err, &missing) {
		return f.publishAnalyzerMissing(ctx, "cve-watch", missing)
	}
	if err != nil {
		return markIfStopped(analysis, err)
	}
	defer cfg.cleanup()

	osv := &trigger.HTTPOSVClient{}

	req := cveWatchRequest(cfg, f.resolvedSignals)
	req.Analysis = analysis
	res, err := trigger.RunCVEWatch(ctx, cfg.store, osv, req)
	if errors.Is(err, trigger.ErrNoBaseline) {
		return fmt.Errorf("no baseline in state at the selected StateStore — run `%s baseline` against the default branch first", brand.Name)
	}
	if err != nil {
		return err
	}
	timer.logAdvisories()
	writeScanTruncated(res.Truncated, os.Stderr)

	rescan := rescanFromEnv()
	if res.Heartbeat {
		fmt.Fprintf(os.Stdout, "%s cve-watch heartbeat\n", brand.Name)
		if res.NoInventory {
			fmt.Fprintf(os.Stdout, "  the stored SBOM is empty; no advisories were queried, nothing republished\n")
		} else {
			fmt.Fprintf(os.Stdout, "  no new advisories affect the stored SBOM; cursor bumped, nothing republished\n")
		}
		warnNoInventory(os.Stderr, res)
		warnUnqueried(os.Stdout, os.Stderr, res)
		fmt.Fprintf(os.Stdout, "  cursor:     %s\n", res.Cursor)
		// A scheduled heartbeat still beacons: an uninstall must be detected even when
		// no advisory moved, since a dormant repo may only ever run on this cadence.
		postScan(ctx, cfg.store, cfg.subject, rescan)
	} else {
		fmt.Fprintf(os.Stdout, "%s cve-watch — earnest re-analysis\n", brand.Name)
		if len(res.NewAdvisories) > 0 {
			fmt.Fprintf(os.Stdout, "  new:        %s\n", strings.Join(res.NewAdvisories, ", "))
		}
		if len(res.Reassessed) > 0 {
			fmt.Fprintf(os.Stdout, "  reassessed: %s (last assessed without their dependency code)\n", strings.Join(res.Reassessed, ", "))
		}
		fmt.Fprintf(os.Stdout, "  cursor:     %s\n", res.Cursor)
		publishStart := time.Now()
		if err := publishResult(ctx, cfg.outDir, res.Report, f.intelProvenance(cfg.workSet), cfg.analyzeRef, cfg.graph, cfg.deps, clock); err != nil {
			return err
		}
		logPhase(os.Stderr, "publish", time.Since(publishStart))
		printSummary(cfg.outDir, res.Report, f.publishedSignalsSummary(res.Report, time.Now()))
		printRescanContext(rescan)
		postScan(ctx, cfg.store, cfg.subject, rescan)
	}
	// Heartbeat or earnest, a run without its build graph exits red.
	return runExit(cfg.graph, cfg.deps)
}

// cveWatchRequest is the run's cve-watch request. It carries the run's work set, whose advisories
// claim their aliases when the report is ranked. A failed build graph holds the cursor, so the
// advisories this run assessed without it are assessed again on the next; it failed before the
// run, so HoldCursor carries it. The dependency-code policy's hold depends on fetches the
// re-assessments make, so Hold consults it after them.
func cveWatchRequest(cfg *runConfig, signals *intel.Signals) trigger.CVEWatchRequest {
	return trigger.CVEWatchRequest{
		ModeSource:      cfg.modeSource,
		Subject:         cfg.subject,
		Codebase:        cfg.codebase,
		AssessOptions:   cfg.assessOptions,
		Signals:         signals,
		Advisories:      cfg.advisories,
		HoldCursor:      cfg.graph.err() != nil,
		Hold:            cfg.deps.holds,
		DependencyFetch: cfg.deps.fetchUpdate(),
		Disclose:        cfg.deps.disclose(),
	}
}
