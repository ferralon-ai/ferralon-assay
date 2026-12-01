# Operator guide

The [README](../README.md) gets a scan running. This page is for after that: how to read what a
`Report` tells you, how persisted state and the three run modes fit together, and which GitHub
surfaces a run publishes to under which permissions. The Action's own inputs are documented in
[`action.yml`](../action.yml); network egress is covered in the README's
[Network egress](../README.md#network-egress) section and in [threat-model.md](threat-model.md).

## Reading the Report

Every finding carries one of five verdicts: `reachable_candidate`, `not_exploitable`, `disqualified`,
`malicious_package_present` and `undetermined`. [Language support](language-support.md#verdicts)
defines each. The rest of this section is the evidence that sits next to the verdict. None of it
changes the verdict; it tells you which findings to look at first.

### `not_exploitable` grounds

A `not_exploitable` row stands on named grounds in every ecosystem. It needs an admitted package with a
resolved version, and either every advisory symbol resolved inside that package and searched from the
entry points, or a positive refutation of the package. In Go it can also rest on the build itself: no
module in the build holds the advisory's package, and none of the build's modules declares an advisory
symbol, or the module is in the build and no non-test file of the scanned module that `./...` covers
(so not `testdata`, nor a directory whose name begins with `_` or `.`), under any build constraint
other than `ignore` or a Go release the build cannot compile under, imports any of the advisory's
vulnerable packages of it (`vulnerable_symbol_absent`; the detail names the packages). The row's
`evidence.basis` and `evidence.detail` state which. Anything short of that is `undetermined`, with
the missing ground as its reason.

In Go, a refutation also has to hold for code outside the build that imports your packages. The
`entrypoints` input (`-entrypoints`, `ASSAY_ENTRYPOINTS`) says which packages those are, with the
clause `go:library=...`: `auto` (the default) takes every importable package outside a `cmd`,
`example`, `examples`, `test`, `tests` or `testdata` path element, `go:library=none` says the build
ships programs only, and a list of paths relative to the repository root names them, with
`!go:library=path` taking a path out. A bare `auto` reads a build as an application when its packages
all loaded and type-checked, it has one main module, and it ships a `main` package at that module's
root or under its `cmd` directory (outside `example(s)`, `test(s)` and `testdata`): it then takes no
library package, and a refutation that holds because of that carries the assumption "treated as an
application", naming how many of those main packages the build ships; the PR comment names them. A
`main` anywhere else (a benchmark, an interop client, a generator under `internal`, `hack` or `tools`)
leaves the library reading in place. `go:library=.` reads the build as a library instead, taking every importable package, `cmd`,
example and test paths included, so it is wider than `auto`'s library reading of a build with no `main`. `library-entrypoints` (`-library-entrypoints`,
`ASSAY_LIBRARY_ENTRYPOINTS`) is the alias for those clauses and takes the same statement without the
prefix: `library-entrypoints: none` is `entrypoints: go:library=none`. Give both only when they say the
same thing, the same mode over the same paths; two different statements stop the run before it
analyses anything, naming both. A value you pass is handed to Assay and read as given. Assay never
fetches one and looks for no configuration file. When one of the packages reaches the advisory's
vulnerable package, the row is `undetermined` with `refutation_withheld`. A `not_exploitable` that
holds only because of what you declared carries that declaration on the report as an assumption, and
the Report lists the sets under `library_entrypoints`. On every Go report whose packages loaded,
`entrypoints[]` also records the library packages Assay treats as callable from outside the build
(`effective`, which a refutation is judged against), whether that set was inferred (`source`
`auto`), read as an application's (`mains`) or declared (`declared`), what it inferred with nothing declared
(`inferred`: the importable library packages and the build's `main` packages) and the `!` selectors
that took a library package out (`denied`), so you can read the guess before you override it. The
search roots every `main`'s `main` and `init` and the exported API of every package `./...` matches,
`!`-denied packages included, so `entrypoints` narrows or extends only the library packages a
refutation is judged against and never a main; a partial run searches only the roots its limit
names.

`entrypoints` takes clauses of the form `<lane>:<selector>` or `<lane>:<kind>=<selector>`, over the
lanes `go`, `java`, `kotlin`, `js`, `python` and `dotnet`. A bare `auto` changes nothing, and neither
does `<lane>:auto` or `<lane>:<kind>=auto` on its own, for any lane and any kind. The Go library entry
points read every clause. The JavaScript lane reads `!` clauses that remove an entry point it inferred
from `package.json` scripts: `!js:bin=bin:<name>` takes out a binary a script runs, and
`!js:bin=npm:<package>/<file>` or `!js:script=npm:<package>/<file>` takes out the file a binary or a
script starts. A `package_not_loaded` clear that holds only because of a removal carries it on the
report as an assumption, and on a JavaScript report `entrypoints[]` records what the lane inferred,
what stands and the `!` selectors that removed something. A `!` selector, with a kind or without,
must start with `npm:` or `bin:`, since a bare path names no script entry point and would never
match; it stops the run. A first-party module is always an entry point, so `js:module`
clauses, and `js:` clauses that add or say `none`, stop the run. Any other clause
that asks for something, for another lane, for the Go lane as a whole or for its mains and handlers,
stops the run before it analyses anything: `lane java does not accept entry-point overrides yet`. A bare `none` names every lane, so it binds the lane the scan runs
and must be one that can drop all of its roots; on a Go scan it stops the run and asks for
`go:library=none`, and on a scan of a language the lanes above do not cover it changes nothing, and a `go:library` clause
on a scan of another language is read by no lane. The check of the value runs before the repository is
cloned or its dependencies resolved, so a value that does not parse, or that no lane can honour, stops
the run with the reason first, for a language with no analyzer in the release as well; only a bare
`none` waits for the detected language.

In Go, the call-graph search does not follow calls made through `reflect` or a template's `Execute`,
so Assay bounds them per advisory. From the build's entry points it collects every type the program
converts to an interface, closed over the types those are built from (fields, elements, map keys and
values, and the parameters and results of function and interface method signatures). A method of
those types counts as callable when a reachable interface call can select it, and every exported one
does once a reachable reflective or template call can name methods. A function the program uses as a
value counts as callable when a reachable call of its signature through a function value exists, and
every one does once a reachable reflective or template call can call functions. Whatever those
callables reach is followed in turn. When that set reaches one of the
advisory's vulnerable symbols, or cannot be computed because a package does not type-check, the row
is `undetermined` and the scan-level notes carry `reflection:call`. The bound holds under these
assumptions:

- no `unsafe` conversion produces a value of a type the program never converts to an interface;
- no `//go:linkname` or assembly calls Go functions;
- no cgo callback calls into Go;
- the runtime calls no Go function on its own other than finalizers;
- no `plugin.Open` loads code at run time. A reachable one is declared as `plugin_load`. In a build
  with cgo off it loads nothing, and is declared as `plugin_load:cgo_off`: a `not_exploitable` row
  beside it says in its detail that it holds for `CGO_ENABLED=0` and that a build with cgo on was
  not checked. With cgo on, a `not_exploitable` row resting on the build importing none of the
  advisory's vulnerable packages carries the assumption that plugins are separate builds and were
  not assessed. On a platform that has no plugins nothing is declared;
- the analyzed program has the same packages and build configuration as the one govulncheck loads.

A build with cgo off compiles none of its cgo files. Each one is read for calls into the advisory's
module, and a file that may make one leaves the row `undetermined` (`excluded_files`). When none
does, the scan-level notes carry `cgo:files_dropped`, and a `not_exploitable` row says in its detail
that it holds for `CGO_ENABLED=0` and that a build with cgo on was not checked.

### `undetermined` reasons

An `undetermined` row is an open question, never a clean bill. Its `undetermined_reason` names what
the scan did not establish. A `refutation_withheld` or `analysis_did_not_run` row also lists, in
`withheld_by`, the limits that withheld the verdict: each one's reason code and, when the limit is
scoped to part of the build, the package and path holding the code the analysis could not see and the
packages that code could reach. A row lists in full up to eight scoped limits of one reason that name
its package, and those that count against it without naming it while there are three or fewer. The
rest of that reason are one entry whose `others` is their number; the scan-level `partiality` notes
carry the package and path of each, not its targets. The row's detail names the same limits. An `analysis_did_not_run` row
whose analysis failed or produced no call graph has no limit that says so, so its list can be empty,
and a limit it does list is not the reason the analysis did not run.

| Reason | What was missing |
|---|---|
| `analysis_did_not_run` | A step the verdict rests on failed or did not run. The scan-level `partiality` notes name the step; when the step failed outright, the row's detail also carries the redacted error. |
| `package_version_unresolved` | The package's installed version was not resolved, so nothing establishes which code the build carries. A Go module your `replace` directive sends to a fork or a local directory has no release version, and the fork's own version string is never compared with the advisory's affected versions. The row's detail names the replacement, why the advisory was not judged on that code, and what would settle it. |
| `own_release_version_unknown` | The advisory is on your repository's own code, and the release version of this checkout was not established, so nothing places it inside or outside the advisory's affected versions. For a Go module the version is read from a full semver tag on the checked-out commit itself (`sub/v1.2.3` for a module in directory `sub`), so it is known only when the scan runs on a tagged release commit with its tags fetched (`fetch-tags: true` on `actions/checkout`). A pull request's merge commit, or any untagged commit, has no release version. A Go project with no release version can still be placed when the advisory names the commit that fixed it and the checkout's history contains that commit; a shallow checkout (the `actions/checkout` default) cannot show whether it does, so the row says so and names the remedy, `fetch-depth: 0`. It can also be placed by the highest release tag in the checked-out commit's history: when every affected range closed at or before that release, the row is `not_exploitable` with the assumption named in its evidence, that the advisory's fix was not reverted between that tag and the checked-out commit. A release in the history only clears a row, and never places the commit inside a range; it does not clear one whose advisory names a fix commit that the complete history lacks. A shallow checkout without tags (the `actions/checkout` default) has no release in its history; `fetch-depth: 0` with `fetch-tags: true` supplies them. Other ecosystems read it from a version the manifest states outright. Other limits the scan lists may still apply once the version is known. |
| `advisory_symbol_absent` | The advisory names no vulnerable symbol, so there was nothing to search for. |
| `vulnerable_symbol_unresolved` | The advisory names vulnerable symbols, and not every one was located in the affected package and searched. |
| `advisory_unknown_to_analyzer` | The analyzer reported nothing about the advisory at all. |
| `refutation_withheld` | The analysis ran and found no path, but code the search did not cover may reach the vulnerable code: files left out of this build, methods the search never started from, importers of a library package, or calls made through reflection. The scan-level `partiality` notes name which. |
| `advisory_range_absent` | A path reaches the advisory's code, but the advisory records no version range the scan can bound. The path stays as evidence, and `advisory_bounds` records what the advisory does state. |
| `receiver_behind_unset_field` | Go: every path found reaches the advisory's code through an interface call into a type your build turns into an interface value only behind a branch on a `bool` struct field that no code in the build sets (for example, a connection type a library builds only when `Config.SinglePort` is true, and you never set it). The path stays as evidence and the detail names the call, the type, the field and the branch. The scan does not treat the branch as dead: if code outside the build sets the field (a program that uses your module as a library), the path can run. A field any code in the build writes, takes the address of, reaches through `unsafe` or hands to reflection (decoding configuration into it, for example) is never counted as unset. |
| `go_toolchain_unresolved`, `go_toolchain_not_scanned` | A Go standard-library advisory could not be adjudicated against your toolchain; see [the Go toolchain](#the-go-toolchain-your-repository-builds-with). |

To close a row, supply the missing fact: resolve the version, state the build condition, or fix the
failing step.

### Reachability grade

A `reachable_candidate` can carry a grade describing how strong its reachability evidence is:

- `attacker_tainted` — the call path to the vulnerable symbol passes through an attacker-controllable
  ingress, for example an HTTP route or an RPC handler. The strongest candidate signal a scan emits.
- `control_flow_only` — a call path to the symbol exists, but no attacker-controllable ingress lies on
  it: it starts from an internal entry point such as `main` or a CLI command, or from one the analyzer
  could not classify.

The grade is decided by which entry points lie on the call path, not by tracking data values along it.
The path is the one the language's taint analysis reported, else the one the reachability search
found. Go's taint analysis follows values through SSA from an ingress parameter to the sink's
argument; every other language reports call-graph path presence from an ingress to the sink. So
`attacker_tainted` says an entry point an attacker can call leads to the symbol. On its own it does
not say attacker-supplied data reaches the symbol.

A graded candidate also reports its **entry point** — the symbol, its kind (`http_route`, `rpc`,
`cli`, `test` or `unknown`), and whether that kind is attacker-controllable — and, when the analyzer
resolved them, the **call path** frames from entry point to sink. Either grade is still a candidate:
neither proves the code can be exploited.

### EPSS and KEV

A finding may carry a `priority` block when the run was given an EPSS/KEV **signals file** and that
file has a value for the advisory's id or one of its aliases:

- **EPSS** — FIRST.org's probability-of-exploitation score and percentile, with `epss_as_of`, the
  EPSS model date they come from.
- **KEV** — whether the CVE was in CISA's Known Exploited Vulnerabilities catalog (and the date it was
  added), with `kev_catalog_version` and `kev_date_released`, the catalog it was read from. A KEV stamp
  without `kev_listed` means the CVE was not in **that** catalog, released at that time — not that it
  is unlisted today.

Every value carries its own date because the values are captures of different ages; there is no
report-wide "as of" date. `provenance.intel.signals_digest` names the signals file once. Assay
recomputes that digest from the file's payload when it loads the file, and refuses a file whose
stated `signals_digest` does not match, so the digest a report names is one the scan verified. It
also refuses a file with a key the digest and the loader would read differently: a key repeated in
one object, two keys that differ only in case, or a field's name spelled in another case (`"Score"`
for `"score"`), so every value a report ranks by is one the digest covered.

The scanner holds no EPSS or KEV data of its own and never contacts FIRST or CISA. Signals are a
provided input, read from, in order:

1. `-advisory-signals <path>` — a `signals.json` or `signals.json.gz` (gzip is detected from the
   content);
2. the `ASSAY_ADVISORY_SIGNALS` environment variable;
3. the `signals.json` at the root of an `-advisory-corpus` **directory**, when it has one.

The Action supplies the first of these on its bundle route (`advisory-corpus-repo` with
`advisory-corpus-policy`, reading a `corpus-*` release): it downloads the release's `signals.json.gz`
only after verifying the release's signed `bundles.json`, checks the asset's sha256 against the
`signals` object there, and passes it as `-advisory-signals`. A release that cannot supply verified
signals — a `bundles.json` older than `bundle_version` 1.1.0, no `signals` object, no asset, or a
sha256 mismatch — fails the run. With an `advisory-corpus` directory the Action passes nothing, so
the directory's own `signals.json` applies.

The file is the corpus's signals sidecar (`signals_version` 1.x — see the vulnerability corpus's
`CONSUMING.md`, "The signals sidecar"). Any other `signals_version`, or a file that is malformed or
carries a value without its stamp, fails the run: a broken signals file never turns silently into no
priority. A corpus directory without a `signals.json` is not an error.

Every run summary has a `signals:` line. With no signals source it says so, and **no finding carries a
`priority` block**: a run without signals reports no priority rather than an old one. When the newest
EPSS `as_of` in the file is older than `-advisory-signals-max-age` (default `168h`, 7 days), the line
carries a warning naming its age; the file still loads.

Every run re-ranks every finding with its own signals, including findings a PR run inherits from the
baseline, so no row keeps a value from a signals file this run did not read.

EPSS and KEV describe how often a CVE is exploited in the wild, across all software. They say nothing
about whether this codebase calls the vulnerable code — that is what the verdict and grade are for.
Nothing that decides a verdict reads them; they only order the findings.

### Ordering

Findings are sorted most-actionable first, and every projection keeps that order:

1. `reachable_candidate`
2. `undetermined` — unassessed, so it owes you an action a refuted advisory does not
3. KEV-listed
4. `attacker_tainted` over `control_flow_only`
5. higher EPSS score, then higher EPSS percentile
6. advisory id, then source, as a stable tiebreak

### Where the evidence shows up

| Output | What it carries |
|---|---|
| `report.json` | The full `evidence` block (grade, entry point, call path) and the `priority` block. See [sample-report.md](sample-report.md) for the shape. |
| `report.sarif.json` | Under each result's `properties.scanner`: `reachability_grade`, `entry_point`, `attacker_controllable`, `epss_score`, `epss_percentile` and `epss_as_of` when there is an EPSS value, and `kev_listed`, `kev_date_added`, `kev_catalog_version` and `kev_date_released` when there is a KEV observation. The SARIF `rank` is the EPSS percentile × 100, and KEV-listed findings get a `CISA-KEV` tag. |
| `report.html` | Grade and EPSS/KEV badges, each with its own date, the call path, and a note on where the intel came from. |
| PR comment and pinned Issue | The grade and EPSS/KEV columns, each value with its own date, and a one-line reminder that neither is an exploitability claim. |
| `openvex.json` | No priority data. OpenVEX has no field for it, so none is projected. |

## Strictness

Strictness decides which clearances stand.

- `strict`: no clearance rests on an assumption Assay inferred.
- `practical` (the default): a row may clear under an assumption only when the row names it.

The first of these decides the mode:

1. The `strictness` Action input, the `-strictness` flag or `ASSAY_STRICTNESS` (the flag wins over
   the variable). Values are lowercase `practical` or `strict`; empty states nothing, and any other
   value fails the run before the target is acquired.
2. The `strictness` key of `.github/ferralon.yml`, `strictness: practical` or `strictness: strict`.
   A value of any other type or spelling fails the run. A remote URL target has no checkout to read
   it from, so only the input applies there.
3. `practical`.

The report records the mode in `mode` as `{"strictness": ..., "source": "input" | "ferralon.yml" |
"default"}`, and the job summary, PR comment, pinned issue and CLI summary print it. See
[sample-report.md](sample-report.md#mode-and-run-assumptions) for the field and the
`run_assumptions` block beside it.

A report never carries a row produced under the other mode. When the stored baseline's mode differs
from the run's (a baseline with no `mode` field reads as practical):

- `pr-inherit` analyses every advisory in the PR's work set again, including the instances under
  other Go major versions of the same module, and drops every baseline row outside the work set. If
  a stop cut the work set short, a `scan_cut_short` note says the work set may be incomplete, and
  each advisory the pass stopped before has its own `scan_cut_short` row. An advisory whose analysis
  ran past the per-advisory time limit has its own `advisory_time_limit` row.
- `cve-watch` analyses every stored advisory again, and every stored row of an advisory it retries
  gives way to the new analysis. A row withheld as `dependency_not_fetched` carries no verdict and
  is not retried for the mode change. It stays until a run that records the dependency code it
  fetched assesses it again, as under either mode.
- When two runs store at once, the stored state keeps the later report's rows alone if their modes
  differ.

The report's description of the run is this run's alone too. `subject_toolchain`, the entry points
and the partiality notes are not carried from a report of the other mode, so a run that finishes no
Go assessment states no toolchain rather than the stored one. `cve-watch` keeps the stored SBOM,
and with it the notes that describe that SBOM.

Set `strictness` in `.github/ferralon.yml` rather than in a workflow's Action input, so the push,
PR and scheduled `cve-watch` workflows run under the same mode. The push workflow's `baseline` and
`cve-watch` both store state: if they disagree, each run finds the other's report under another
mode and analyses everything again. A PR run only reads the baseline, so a PR workflow under
another mode analyses its whole work set again on every run.

## The Go toolchain your repository builds with

For a Go standard-library advisory, the question is about the Go **you** build with, which is not
necessarily the Go the scanner analyzes with. The scan resolves your toolchain as one fact. Steps 1
and 2 are tried in order, and the first that yields a usable version is taken. When that is not a
declaration, step 3 can raise step 2's minimum, or supply one when step 2 yields none:

1. **Your declaration** — `-subject-go-version` on the CLI (for example `go1.21.3`), the
   `ASSAY_SUBJECT_GO_VERSION` environment variable, or the Action input `subject-go-version`. Exact.
2. **Your `go.mod` `go` line** — a **minimum**, not an exact version. Every go command from 1.21 on
   refuses to build your module with an older Go, whatever `GOTOOLCHAIN` says. A go command before
   1.21 does not enforce the `go` line, so `go 1.17` may have been built by go1.16.5. The `go` line
   is therefore a minimum only when the module also has a `toolchain` line, or when the `go` line is
   three-part (`go 1.21.0`) at 1.21.0 or later — go commands before 1.21 reject both. A two-part `go`
   line (`go 1.21`, `go 1.22`) is not a minimum, and neither is a `go` line below 1.21 without a
   `toolchain` line. Such a `go` line is left out.

   A `toolchain` line raises the minimum to at least go1.21.0, because no older go command can read
   your `go.mod`.
3. **Your `go.mod` `toolchain` line**, when it names a full release (`toolchain go1.22.5`) above the
   minimum from step 2, or when step 2 yields none — a **minimum that rests on an assumption**.
   Under `GOTOOLCHAIN=auto`, the go command's default, the build switches to that release or newer,
   so it cannot run anything older. Under `GOTOOLCHAIN=local` or a pinned `GOTOOLCHAIN` the go
   command ignores the line, and `actions/setup-go` sets `GOTOOLCHAIN=local`. An advisory cleared
   only because of this line is reported `not_exploitable` with the assumption named in its
   evidence: the build runs under `GOTOOLCHAIN=auto`, so on the toolchain line's release or newer.
   Declare `subject-go-version` when that does not hold for your build; a declaration replaces the
   assumption. With `go 1.21.0` and `toolchain go1.22.5`, the minimum is go1.22.5 under the
   assumption and go1.21.0 without it. Under a `go.work`, its own lines are read in place of the
   module's.
4. Otherwise, unresolved.

A declaration below your own `go.mod` floor is discarded in favor of the floor, because a module
cannot build with a Go older than its directives require. A stale `subject-go-version` therefore
weakens the fact to a minimum rather than letting the scan rely on a version your repository has
already moved past. A declaration at or above the minimum is kept, even when it is below your
`toolchain` line.

The difference between exact and minimum matters. A minimum is enough to disqualify an advisory when
even your floor is past the fix. It is not enough to conclude anything from a vulnerable symbol being
absent, because the analysis did not run on your toolchain.

### `subject-toolchain-reachability`

When your toolchain resolved **exactly**, the reachability analysis runs under that Go release,
downloading it if the runner doesn't already have it. Its results are ordinary verdicts about your
Go: an absent symbol can be reported `not_exploitable`, and a present one becomes a
`reachable_candidate`.

When it did not resolve exactly, the analysis runs under the scanner's toolchain, so its "the
vulnerable symbol is not present" result is evidence about the scanner's Go, not yours.
Standard-library advisories it cannot otherwise settle are reported `undetermined`, with
`undetermined_reason` set to `go_toolchain_not_scanned` (or `go_toolchain_unresolved` when no
toolchain fact resolved at all), and OpenVEX carries them as `under_investigation`.

This is on by default. Set the Action input `subject-toolchain-reachability: "false"` (or
`ASSAY_SUBJECT_TOOLCHAIN_REACHABILITY=false` on the CLI) to always run under the scanner's
toolchain. What to know:

- **Findings appear that a scan under the scanner's Go does not show.** A repository on an older Go
  has standard-library vulnerabilities a newer Go does not have.
- **It needs an exact toolchain.** `go.mod` floors are not enough. In the Action, set the input
  `subject-go-version` (for example `go1.22.5`); an `ASSAY_SUBJECT_GO_VERSION` in the `env:` of the
  step that runs the Action also works, and the input wins when both are set.
  Without an exact toolchain the analysis runs under the scanner's, and that is not an error.
- **It never fails the scan.** If the toolchain can't be downloaded or can't load your module, the
  analysis falls back to the scanner's toolchain and the advisory stays `undetermined`. The report
  never claims your toolchain was scanned when it was not.
- **Go 1.20 is the floor.** The analyzer cannot drive an older `go` command; below 1.20 the advisory
  stays `undetermined`.
- **The first run is slower.** It downloads a Go toolchain from the module proxy.

### Observed CI toolchain

The CLI also reads `ASSAY_CI_GO_VERSION`, the Go the CI runner has installed. The scan uses it as a
toolchain source only when you also set `ASSAY_TRUST_OBSERVED_GO=true`, which asserts that the
observed Go is the one your repository builds with: true in a job that ran `actions/setup-go` ahead
of the scan, false in a dedicated scan workflow where the observed Go is the runner image's. The
observation must be the Go that actually builds: under `GOTOOLCHAIN=auto`, sample `go version` from
your module directory, so it reports the toolchain the go command switches to, not the Go installed
before the switch. Any
other value leaves the observation out and resolution falls back to your `go.mod` directives. When
trusted, it counts as an exact toolchain, ranked after your declaration and above your `go.mod`
directives. The same assertion lets the scan use the Go its own `go` command resolves for your
module when your `go.mod` sets no minimum (no `toolchain` line, and no three-part `go` line at 1.21.0
or later), ranked after the observation; without the assertion that toolchain is left out and the fact
is unresolved. That resolved toolchain settles which advisory versions apply, but it is never the
release `subject-toolchain-reachability` runs under: that needs your declaration or the trusted
observation. The Action sets neither variable; set them in the `env:` of the step that runs it. These,
like `ASSAY_SUBJECT_GO_VERSION`, take effect in every scan mode, `baseline` included.

## Subject build conditions for Java and Maven

With `-build-graph auto` (the default) the scan runs your repository's own Maven or Gradle with the
job's JDK, and Maven activates profiles as your build does; the graph records the JVM the build tool
ran on and each module's active profiles. State the JDK and the profile selection when your build runs
under conditions the job does not reproduce:

| What you state | CLI flag | Environment variable |
|---|---|---|
| The `java.version` of the JDK your program runs on, the same major version as the JVM that runs your build, as `mvn -v` reports it (for example `17.0.12` or `1.8.0_382`) | `-subject-java-version` | `ASSAY_SUBJECT_JAVA_VERSION` |
| The build's explicit profile selection in `-P` syntax: its `-P` list together with `settings.xml` `<activeProfiles>` (for example `release,!docs`, or `,` for none) | `-subject-maven-profiles` | `ASSAY_SUBJECT_MAVEN_PROFILES` |

The flag wins over the environment variable. The Action has no inputs for these; set the variables in
the `env:` of the step that runs it. With `-build-graph auto`, a
stated profile selection is passed to Maven as `-P`, and stating one for a Gradle build fails the run.
With a graph file, the file must record the same statements.

The Java version you state is also the JDK your program runs on. It must be the same major version
as the JVM that runs the build, or the run fails. When your program runs on another JDK than the build,
including a runtime image newer than the build JDK, leave the version unstated. Don't state the build's
JDK in its place: the scan checks the statement against the build's JVM and toolchains, never against
the image you deploy, so a wrong statement goes unnoticed.
Bytecode reachability uses its table of the JDK's own methods only when the stated JDK is the release
that table describes, so on any other release, or none, more methods count as possible entry points.
The scan does the same for the whole build when a module's Maven or Gradle toolchain selects a JDK
other than the stated one, or when the graph cannot say which JDK a module uses: an Android project,
or a graph file written before toolchains were recorded.

## Compiling the first-party classes

The Java and Kotlin lanes search the build's compiled classes. When the checkout holds none for a module,
or a class is older than its source, a scan with `-build-graph auto` runs the project's own compile
before the analysis: `mvn -B compile` (with the stated `-P` profiles and properties) for Maven, or
`gradle classes` for Gradle, with the repository's `mvnw` or `gradlew` when it has one. Tests are not run.
A job that builds before the scan, so `target/` or `build/` is present and current, is not rebuilt.

Each build tool's run is bounded at 10 minutes. The scan logs the command it ran, or why it could not, to
stderr. When the output still does not cover the sources, the affected Java results are undetermined with
the reason `first_party_bytecode_absent`, and its path names the command to run and the end of the tool's
error. The affected Kotlin results carry `tool_failure:no_build_output`; the command and the cause are in
the stderr log only. A scan with `-build-graph off`, or one
that reads a graph file, does not run the build tool: run that command in a step before the scan.

## Resolving the JVM build graph

`resolve-graph` runs your repository's own Maven or Gradle and writes the resolved dependency graph as
`assay.buildgraph/v2` JSON, with the sha256 of each build file in the repository the tool read (POMs, Gradle scripts, properties,
version catalogs and lockfiles):

```sh
ferralon-assay resolve-graph -dir . -out "$RUNNER_TEMP/graph"
```

| Flag | Meaning |
|---|---|
| `-dir` | Repository root (default `.`). |
| `-out` | Output directory for `buildgraph.json` and its sidecars (required). It must be empty and outside the repository; the command rejects any other path, so a previous run's files are never read as this one's. |
| `-tool` | `auto` (default), `maven` or `gradle`. |
| `-profiles` | Comma-separated Maven profiles to activate. |
| `-java-version` | The JDK the job states, which the program runs on; a build tool on a different major version fails. |

A resolution that fails prints a typed cause, exits non-zero and writes no graph. By default
(`-build-graph auto`) a Java or Kotlin scan runs this resolution itself. A scan reads a graph resolved
ahead of it with `-build-graph <out>/buildgraph.json`, and accepts it only when the scan states the same JDK
and profiles (`-subject-java-version`, `-subject-maven-profiles`). This command runs your build's scripts and plugins, and the build tool fetches from
the repositories your build configures; see [threat-model.md](threat-model.md).

## State and run modes

`baseline` works on its own. `pr-inherit` and `cve-watch` build on a prior baseline, which lives in a
StateStore.

### The StateStore

State is a single commit on an orphan git ref, `refs/assay/state` by default: the last `Report`, the
resolved SBOM, the advisory cursor, and an OpenVEX log. It is not on any branch. Every write is a
fast-forward-only compare-and-swap — a writer whose view of the ref went stale re-reads, merges its
change onto the winner's state, and retries — so concurrent runs don't clobber each other.

| Store | CLI flags | Action inputs |
|---|---|---|
| GitHub Refs API | `-repo owner/repo`, `-token` (default `$GITHUB_TOKEN`), `-api-url` for GitHub Enterprise | `state-repo`, `state-token` |
| Local git ref | `-git-dir <path>` (a repo or bare repo) | — |

Give one of `-repo` and `-git-dir`, never both. `pr-inherit`, `cve-watch` and the `state` views
require one; `baseline` runs without (see below). `-ref` (the `state-ref` input) picks a
different ref, which is how you keep separate state for separate environments in one repository.
Writing through the Refs API needs `contents: write`.

### `baseline`

A full scan of every advisory in the work set: every advisory in the declared policy
(`advisory-corpus-policy`) whose affected package is one of the repository's own dependencies, plus
any house canaries the run opted in. A run given no work-set input (no corpus policy, no OSV
widening, no house canary for the language) fails; a run whose policy holds nothing for the
repository publishes a findings-free Report that says nothing matched. With a store selected, the result is persisted so later
runs can read it. With **no** store selected, `baseline` uses a throwaway store in a temporary
directory: the scan runs and the output directory is written, but nothing persists. That is the
zero-config path the README Quickstart uses.

### `pr-inherit`

Resolves the SBOM of the checked-out PR head and diffs it against the stored baseline. If the
dependency set and the JS launch surface (`sbom.js_launch_digest`: the package.json values,
launch files and interpreter-line files the JS lane infers entry points from) are unchanged, it
inherits the baseline's findings without re-scanning. Otherwise it re-analyzes only the affected
advisories, plus every npm row when the launch surface changed, and merges them over the inherited
findings. Either way it
publishes the PR's Report without storing it: the baseline stays the default branch's, so later PRs
inherit from it and `cve-watch` diffs against it, and a read-only token is enough — including a
fork's. With no baseline in the selected store it stops with:

```text
no baseline in state at the selected StateStore — run `ferralon-assay baseline` against the default branch first
```

### `cve-watch`

Queries OSV.dev for advisories now affecting the stored SBOM and compares them with the stored cursor:

- **Heartbeat** — nothing new. Only the cursor is written, and nothing is republished.
- **Re-analysis** — new advisories affect the SBOM. The scan re-analyzes them and publishes a Report
  the way any run does.

It needs a prior baseline, and stops with the same message as `pr-inherit` without one.

A scheduled workflow for it:

```yaml
name: Ferralon Assay CVE watch

on:
  schedule:
    - cron: "17 7 * * *"   # daily, off the top of the hour
  workflow_dispatch:

permissions:
  contents: read

jobs:
  cve-watch:
    runs-on: ubuntu-latest
    permissions:
      # The cursor bump (and a re-analysis) writes the state ref.
      contents: write
      # The pinned-Issue dashboard, updated on a re-analysis.
      issues: write
      # The SARIF upload below.
      security-events: write
    steps:
      # A re-analysis scans the checked-out tree.
      - uses: actions/checkout@v4

      - name: Run the Ferralon Assay
        id: assay
        # Use the same ref as your main workflow (see the README Quickstart).
        uses: ferralon-ai/ferralon-assay@v0.6
        with:
          mode: cve-watch
          state-repo: ${{ github.repository }}

      # A heartbeat publishes nothing, so there is only a SARIF file to upload after a re-analysis.
      - name: Upload the SARIF to code scanning
        if: hashFiles('ferralon-assay-out/report.sarif.json') != ''
        uses: github/codeql-action/upload-sarif@v3
        continue-on-error: true
        with:
          sarif_file: ${{ steps.assay.outputs.sarif-file }}
          category: ferralon-assay
```

A scheduled run has no pull request, so the PR comment never fires here.

### Looking at stored state

Two read-only CLI views; neither writes to the ref. Both take the store flags above.

```sh
# Render the stored report.html and open it in your browser.
./ferralon-assay state show -repo owner/repo
# Print the file:// path instead of opening a browser; -out picks the directory.
./ferralon-assay state show -repo owner/repo -no-open

# Write report.json, report.html, report.sarif.json and openvex.json into a ZIP
# (default: ferralon-assay-state.zip).
./ferralon-assay state export -repo owner/repo -out state-snapshot.zip
```

## Publish surfaces and permissions

Inside GitHub Actions, a run picks its surfaces from the environment and the token it was given. You
don't configure anything beyond the job's `permissions:` block and the surface toggles.

| Surface | Toggle | Needs | Default | Fires on |
|---|---|---|---|---|
| Output directory (`report.json` and projections) | — | nothing | always | every run, in or out of Actions |
| Job summary + `::warning::` annotations on reachable candidates | — | nothing | always | every Actions run, forked PRs included |
| SARIF file for code scanning | `code-scanning` | a write-capable token | on | push and PR runs |
| Sticky PR comment, updated in place | `pr-comment` | `pull-requests: write` | on | `pull_request` / `pull_request_target` runs only |
| Pinned dashboard Issue, one issue rewritten each run | `issue` | `issues: write` | on | non-PR runs on the default branch, scheduled runs included |

The Action writes `report.sarif.json`; getting it into code scanning is a separate
`github/codeql-action/upload-sarif` step, as in the README Quickstart. That step needs
`security-events: write`.

### When a surface can't be written

The PR comment and the dashboard Issue are best-effort. If GitHub won't take one of those writes —
Issues are disabled on the repository, the job's token lacks the scope, or GitHub has a bad moment —
the run logs a `::warning::` and adds a "Surfaces not updated" note under the scan headline in the
job summary, naming the surface, the HTTP status when GitHub answered and, for a refusal, the input
that turns it off. The job still passes or fails on the scan alone. A failure to write the output directory, the job summary,
or the SARIF or Pages files still fails the run: those are writes on the runner itself, not GitHub's
call.

### Forked pull requests

On a pull request from a fork, GitHub hands the workflow a read-only token. The scan detects this by
reading the event payload and comparing the head repository with the base repository. When they
differ, every write surface skips itself — cleanly, without failing the job — and the output directory
and job summary still land.

A toggle can only turn a surface off. It cannot turn one on where the token can't write: each surface
fires only when its toggle is on **and** the run is write-capable. Keep that in mind for state too:
a run that writes state (`baseline` with `state-repo` set, or `cve-watch`) needs a token that can
write, which a fork's token cannot. `pr-inherit` never stores its Report, so it runs the same on a fork.
