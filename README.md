# Ferralon Assay

Ferralon Assay is a CI vulnerability scanner that answers one question per advisory: **is the
vulnerable code actually reachable in this build?** Given a CVE/GHSA/OSV identifier and a codebase,
it resolves dependency versions, maps the advisory to vulnerable symbols, builds a call graph, and
computes reachability from framework entry points to those symbols. A CVE sitting in a function
nothing calls reports as not-reachable, instead of landing on your desk as a finding to triage away.

It runs entirely in your own runner and never runs a model. For a Java or Kotlin repository, the
project's own Maven or Gradle resolves the dependency graph, which executes its build scripts and plugins;
no project code runs beyond what that build tool executes during resolution. The rest of the scan reads
the repository without running it.

Point it at a **Go, Java, Kotlin, JavaScript, Python or .NET** repository and every one gets a full scan
and a `Report`. Go's analysis runs deepest — dependency-level reachability into the code an advisory
names — and the [language capability matrix](docs/capabilities/README.md) shows at a glance how far the
analysis reaches in each.

## Quickstart — GitHub Action

Drop this at `.github/workflows/ferralon-assay.yml`. It is a complete workflow, not a fragment:

```yaml
name: Ferralon Assay

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  assay:
    runs-on: ubuntu-latest
    permissions:
      # actions/checkout, and the scan reads the checked-out tree.
      contents: read
      # The pinned-Issue dashboard surface (the `issue` input, on by default).
      issues: write
      # The sticky PR-comment surface (the `pr-comment` input, on by default).
      pull-requests: write
      # The SARIF upload step below (the `code-scanning` input, on by default).
      security-events: write
    steps:
      - uses: actions/checkout@v4
        with:
          # Keep the job token out of the checkout's git config, where the scanned
          # build's own scripts could read it. See Network egress below.
          persist-credentials: false

      - name: Run the Ferralon Assay
        id: assay
        uses: ferralon-ai/ferralon-assay@v0.7
        with:
          mode: baseline
          target: .
          # The scanner carries no advisories of its own: the corpus supplies them,
          # and a scan with none fails. Left on its default ref (main) on purpose —
          # new advisories land there continuously, so pinning this ref would freeze
          # your vulnerability intel. The policy chooses which of its advisories the
          # scan evaluates; the release that carries it is signed by this identity.
          advisory-corpus-repo: ferralon-ai/vulnerability-corpus
          advisory-corpus-policy: full
          corpus-signer-identity: ferralon-intel-publisher@ferralon.iam.gserviceaccount.com
          corpus-signer-issuer: https://accounts.google.com
          # The job summary, PR comment and Issue name the artifact the next step
          # uploads, with the `gh run download` command that fetches it. Drop this
          # line and that step together, and they link the run alone.
          report-artifact: ferralon-assay-report

      # The Action writes the report files and uploads nothing itself; this step keeps
      # them on the run, under the name `report-artifact` gives above.
      - name: Upload the report
        if: ${{ !cancelled() && steps.assay.outputs.out-dir != '' }}
        uses: actions/upload-artifact@v4
        with:
          name: ferralon-assay-report
          path: |
            ${{ steps.assay.outputs.out-dir }}/report.json
            ${{ steps.assay.outputs.out-dir }}/report.sarif.json
            ${{ steps.assay.outputs.out-dir }}/openvex.json
          if-no-files-found: warn

      # The Action materializes report.sarif.json; the upload to code scanning is this
      # step, so drop it and the `code-scanning` surface produces a file and nothing else.
      - name: Upload the SARIF to code scanning
        uses: github/codeql-action/upload-sarif@v3
        continue-on-error: true
        with:
          sarif_file: ${{ steps.assay.outputs.sarif-file }}
          category: ferralon-assay
```

Each write scope buys exactly one result surface, and each surface is an input you can turn
off — set `issue`, `pr-comment` or `code-scanning` to `"false"` and drop the matching scope. The
PR comment and the Issue are best-effort: if GitHub refuses one (say, Issues are disabled on the
repository), the job summary says so and the job still passes or fails on the scan.
Two more scopes are conditional on inputs this Quickstart does not set: `state-repo`/`state-ref`
(persisting the baseline through the GitHub Refs API) needs `contents: write`, and
`link-to-console: true` needs `id-token: write` for the run push. On a pull request from a fork
GitHub issues a read-only token whatever you declare, and every write surface skips itself; the
job summary still lands.

An advisory against your repository's own Go module is placed by the module's release tags. The
`actions/checkout` default fetches one commit and no tags, so on that checkout such a row stays
*Exposure assessment incomplete* (`undetermined`, reason `own_release_version_unknown`). Set
`fetch-depth: 0` and `fetch-tags: true` on the checkout step to resolve it; the
[operator guide](docs/operator-guide.md#undetermined-reasons) says how the tags are read.

A JavaScript scan reads its dependencies' code by default: it fetches each package the lockfile
pins and reads it only once it matches the lockfile's integrity hash. The Action keeps those
packages in a cache keyed on your lockfiles, so an unchanged lock fetches them again only where it
must: on a private or internal repository it caches every package; on a public repository it
never caches a package from a registry your `.npmrc` holds an auth entry for, and fetches those on
every run. `persist-dependency-cache` overrides this (`always`, `never`). Set `dependency-code: off`
to skip the fetch, or `offline` to read only a cache already on the runner.
If a registry serves some packages and fails others, the scan reads what it fetched and withholds
each package it could not. If a registry serves none (an unreachable registry, a missing token, a
timeout), the scan reports what it would with `off` and the Report says why, under
`dependency_code` and a `tool_failure:dependency_code_unavailable` note. A registry that refuses
the token the scan sent fails the run: the token is expired or wrong, or a curation proxy is
blocking a package. On `cve-watch`, a registry that has served the repository and now serves
nothing, or answers with a transient error, holds the advisory cursor, and the run fails once that
has lasted 3 runs and 24 hours. A `cve-watch` run that read less dependency code than the
lockfile pins does not keep a `disqualified` or `not_exploitable` verdict it reached on an advisory
affecting a package it could not fetch, or one it cannot tie to the packages it fetched: the advisory
shows as *Exposure assessment incomplete* (`undetermined`, reason `dependency_not_fetched`), and the
next `cve-watch` run assesses it again, even when OSV reports nothing new. So does an advisory that
run left `undetermined`, as a `not_exploitable` verdict on a package it did fetch is left
`undetermined` while any package went unread. While a registry still serves nothing, the next run
counts toward the 3-run limit too. A
run with `dependency-code: off` stops the reassessment: its verdicts are the ones a scan without
dependency code reaches. The job summary names the registry
and the fix when a token is missing or refused, or the cursor is held or stalled; the Report and
the pull-request comment never name a registry host. Before a pull-request job exports a registry
token, read [Network egress](#network-egress): the scanned branch's `.npmrc` decides which host
receives it, and what the cache exposes.

**`@v0.7` floats** to the newest 0.7.x release, and no binary is ever committed into your
repository. Every release tag's `action.yml` names, in its `scanner-version` default, the exact
`vX.Y.Z` scanner it was cut with, so `@v0.7` fetches the scanner of the patch it currently points at.
Run from a branch ref such as `main`, the Action instead defaults `scanner-version` to the `vX.Y`
minor alias that branch's `action.yml` names. A full tag (`@v0.7.0`) or a commit SHA freezes the Action source and, through it, that
scanner release. To freeze the exact bytes as well, set
**`scanner-sha256`** yourself — each release publishes the value as a `.sha256` asset — and the run
verifies the fetched tarball against your pin, failing loudly on any mismatch. It is off by default and
entirely your call: a checksum *we* pinned against *our own* release asset would only verify our bytes
against our own claim about them, so we leave that control in your hands rather than imply it adds trust.

### Self-cleanup / console-link disclosure

The pinned scanner release also carries an opt-in link to the Ferralon console, controlled by a
single Action input, **`link-to-console`, default `"false"`**
([action.yml](action.yml)). On the default, the scan runs fully standalone and never contacts
Ferralon.

| | |
|---|---|
| **What turns it on** | Setting `link-to-console: true` in the workflow. It is the *only* switch — no other input or default enables any part of this. |
| **What it does when on** | After each run, the scan beacons your results to the ingest endpoint baked into the pinned scanner release (no Ferralon hostname appears in your workflow file). When the run analyzed the repository's canonical ref (the `analyze.ref` set in `.github/ferralon.yml`, else the default branch), it also pushes a `tegron.report.v3` verdict layer to a run-snapshot endpoint, under the workflow's own GitHub Actions OIDC token (`id-token: write`, audience `ferralon-ingest`); that push is fail-open — a rejected or unreachable endpoint only warns, it never fails the job. PR runs and runs of any other ref stay stateless and never file a run; a repository with no `analyze.ref` pushes on exactly the default-branch runs, as before. If a cryptographically-signed HTTP-410 install-revoke (the backing Ferralon App was uninstalled) is confirmed on two consecutive runs, the scan removes its own footprint: it deletes the workflow file (direct push, or a removal PR if it cannot push), and deletes the default state ref `refs/assay/state` — never a custom `state-ref` you configured. If git or API writes are refused, it degrades to disabling itself and opening a one-step manual Issue instead. The removal fires only on a signature that verifies against the revoke key baked into the release and is bound to *this* repository, never on a transient outage. The check is in this repository's source ([`internal/selfcleanup`](internal/selfcleanup/revoke.go)): an Ed25519 signature over the organization, repository, nonce and issue time, verified against the trusted key and its key id, then matched against the repository the run posted for. The public key, its key id and the endpoints are not in the source: the release build bakes them into the binary. |
| **What data leaves** | Your scan results (the `Report`) and, for a run of the canonical ref, the run-snapshot verdict layer — sent to the ingest/run-snapshot endpoints baked into the pinned release. Your code and credentials never leave the runner regardless of this switch. |
| **How to keep it permanently off** | Leave `link-to-console` unset, or delete the line entirely. Deleting it disables the link outright; it never silently re-enables. |

This is a factual account of what the switch does today, not a design decision — see
[docs/threat-model.md](docs/threat-model.md) for the wider network-egress picture.

## Quickstart — command line

Requires Go (see `go.mod` for the minimum version):

```sh
go build -o ferralon-assay ./cmd/ferralon-assay
go install ./cmd/assay-plugin-go
./ferralon-assay baseline -target /path/to/repo -out ./scan-out \
  -advisory-corpus /path/to/full.jsonl.gz -advisory-corpus-policy full
```

This scans every advisory the corpus policy holds for the target's dependencies and writes `report.json`
plus its projections — `report.html`, `report.sarif.json` (SARIF 2.1.0), and `openvex.json`
(OpenVEX) — into `-out`.

A language analyzer is a separate subprocess binary spoken to over a small stdin/stdout JSON
protocol; the scanner never links analysis libraries such as `golang.org/x/tools` into its own
binary. The CLI resolves the analyzer for the detected language on `PATH` under the name
`assay-plugin-<lang>`, or takes an explicit path from the run mode's `-plugin-go`-style flag,
so the quickstart installs it with `go install` (keep `go env GOBIN`, or `$(go env GOPATH)/bin` when
that is unset, on `PATH`). The other analyzers install the same way from
`./cmd/assay-plugin-<lang>` for `java`, `kotlin`, `js`, `python` and `dotnet`; install one
and point the scan at an advisory corpus. The scanner carries no advisories of its own, so a run
given no input that chooses advisories halts with an error naming the inputs that do —
`-advisory-corpus` with `-advisory-corpus-policy`, or `-osv-work-set` — rather than publish a
findings-free `Report`. A run given one of them whose corpus holds nothing for the target's
dependencies publishes its `Report` and says so. See [Advisory corpus](#advisory-corpus).

Run `./ferralon-assay baseline -h` for the full flag list, including `-advisory-corpus` to scan
against a filesystem corpus, and `-subject-java-version` /
`-subject-maven-profiles` to state the JVM and Maven profile selection your build uses (env
`ASSAY_SUBJECT_JAVA_VERSION`, `ASSAY_SUBJECT_MAVEN_PROFILES`). `-subject-go-version` (env
`ASSAY_SUBJECT_GO_VERSION`, Action input `subject-go-version`) states the target's exact Go
toolchain; without it the scan reads the
target's `go.mod`, and takes a release CI observed only when `ASSAY_TRUST_OBSERVED_GO=true`
([operator guide](docs/operator-guide.md)).

`./ferralon-assay resolve-graph -dir /path/to/repo -out "$RUNNER_TEMP/graph"` runs the repository's own Maven or
Gradle and writes its resolved dependency graph as `assay.buildgraph/v2` JSON (`buildgraph.json`) into
`-out`, which must be an empty directory outside the repository; the command rejects any other path.
It takes `-tool auto|maven|gradle`, `-profiles` and `-java-version`. The build
tool fetches from the repositories your build configures. See the
[operator guide](docs/operator-guide.md#resolving-the-jvm-build-graph).

## Scanning another branch — `.github/ferralon.yml`

By default the scan analyzes the tree that is checked out: in the Action, the ref
`actions/checkout` put in the workspace. A repository whose source is not on that ref (for example
a default branch that holds only docs) can commit an optional config file to its **default branch**:

```yaml
# .github/ferralon.yml
version: 1
analyze:
  ref: baseline   # a branch, tag or commit SHA
```

The file is read from the checked-out tree, relative to `target`. When `analyze.ref` is set, the
scan fetches that ref from the `origin` remote, checks it out into a separate temporary worktree,
and analyzes that tree; your checked-out workspace is not modified. The report's
`subject.revision` and `subject.resolved_commit` then name the ref you configured and the commit
that was actually analyzed, not the `revision`/`commit` labels of the ref CI checked out. The same
applies to every run mode that scans a local target, including `pr-inherit`.

With no file, or no `analyze.ref`, nothing changes. The file is treated as untrusted data: a
malformed file, an unsupported `version`, or a ref that is not a plain branch/tag/SHA name fails the
run instead of being skipped, and a ref that cannot be fetched fails naming the ref. Keys this
scanner does not know produce a warning and are ignored, so newer settings do not break older
scanners. The fetch uses the credentials `actions/checkout` left in the repository's git config;
it contacts only your repository's own remote. On a private repository that means checking out
with the default `persist-credentials: true` rather than the Quickstart's `false`, which leaves the
job token readable to the scanned build (see [Network egress](#network-egress)).

## What it reports

The output is a neutral scan `Report`: one finding per advisory, each backed by the evidence the
pipeline actually collected — a resolved dependency version, candidate reachability paths, or a
documented disqualification.

Each finding carries one of five verdicts. The job summary, PR comment and HTML report show it as a
plain-words label; the JSON, SARIF and exit codes keep the raw name.

| Label shown | Raw verdict |
|---|---|
| Call path found | `reachable_candidate` |
| Exposure ruled out for this scan scope | `not_exploitable` |
| Outside the affected range | `disqualified` |
| Exposure assessment incomplete | `undetermined` |
| Malicious package present | `malicious_package_present` |

[docs/language-support.md](docs/language-support.md#verdicts) says what each verdict means.

A finding the pipeline could not soundly resolve is reported as exactly that. Assay **fails open**:
it never narrates an absence of evidence as "not affected." That distinction is the whole point of
the report — an unresolved advisory and a disqualified one are different claims, and conflating them
is how a scanner quietly loses your trust.

See [docs/sample-report.md](docs/sample-report.md) for an illustrative, shape-only excerpt of the
`Report` JSON — no golden fixture ships in this repository yet, so the excerpt is hand-written from
the `report` package's Go types rather than a captured scan. The
[operator guide](docs/operator-guide.md#reading-the-report) explains the evidence next to each
verdict — reachability grade, entry point and call path, EPSS/KEV context — and how findings are
ordered.

### Expected scan duration

No published benchmark exists yet, so this section names what dominates the cost rather than a
number. What drives most of it on a default `baseline` or `pr-inherit` run depends on the
language: for Go, resolving the subject module graph against `proxy.golang.org` and the Go
analyzer's uncached fetch of the `vuln.go.dev` vulnerability database on every run; for Java and
Kotlin, the repository's own Maven or Gradle resolving the dependency graph; for JavaScript,
fetching each lock-pinned dependency tarball the cache does not already hold (see
[Network egress](#network-egress) and [docs/threat-model.md](docs/threat-model.md)). Each scales
with the size of the target's module graph and dependency set, so timing varies by repository
rather than being fixed by the tool.

### Limiting scan time

Set `scan-timeout` (for example `30m`; on the command line, the `-scan-timeout` flag or the
`ASSAY_SCAN_TIMEOUT` environment variable) to bound a scan. The limit counts from the start of the
scan. Analysis stops early enough to publish the report, and every advisory the scan did not reach is
reported as not assessed, never as safe; the report headline says the scan was cut short. Set it
below the job's `timeout-minutes`, leaving room for the steps that run before the scan, including the
Action's own setup, so the scan ends itself first. The Action defaults `scan-timeout` to `15m`; `0` sets no limit, on the command line too, which has no limit unless
one is set. Either way, a job timeout or cancellation still stops analysis and gives the scan a few seconds to publish what it assessed. The Action's
`scan-truncated` output is `true` when either happened.

One advisory's analysis may also run for at most `advisory-timeout` (the `-advisory-timeout` flag or
`ASSAY_ADVISORY_TIMEOUT`), a third of `scan-timeout` unless set (`5m` at the `15m` default; no limit
when the scan has none), so one slow advisory cannot spend the whole scan. An advisory that runs past
it is stopped and reported as *Exposure assessment incomplete* (`undetermined`, reason
`advisory_time_limit`) with the limit named, never as safe;
the scan goes on to the next advisory, and a later `cve-watch` run assesses it again under the same
limit. The next baseline assesses it after the rest of its band, and `pr-inherit` and `cve-watch`
retry it after every other advisory they assess. `0` sets no per-advisory limit. The limit bounds
the analysis stages of each package instance an advisory is assessed on: the matching stages every
advisory runs first are not under it, and each sibling major-version instance is assessed under a
limit of its own. In a Go build, the analysis every Go advisory reads first (the govulncheck run, the
reconciled call graph and the symbol index) is prepared once for the scanned build, under
`scan-timeout`, alongside the advisories; while it runs, time an advisory spends waiting on another
process's compute of a shared analysis result is not counted against its limit. Shared work it does not prepare (the call graphs and left-out engine
an advisory's own findings call for, another build directory, a sibling instance, or a preparation
that was skipped or failed) is done under the limit of the advisory that needs it.

## Advisory corpus

Advisories load from an external advisory corpus, and **a run must consume one** — point the
Action's `advisory-corpus-repo` at the public [`ferralon-ai/vulnerability-corpus`](https://github.com/ferralon-ai/vulnerability-corpus),
which the Action fetches unauthenticated at run time, or hand an already-checked-out corpus directory
to `advisory-corpus`. Advisory sourcing does not vary by language; a corpus supplies whatever
advisories it carries for whichever languages it covers, and the `Report` records the corpus's own
`corpus_digest` so a run's advisory state is independently identifiable. The scanner carries no
advisories of its own: with neither input set there is nothing to assess, and the run fails with an
error naming these inputs.

Let the corpus track its default `main` (`advisory-corpus-ref` defaults to `main`). New advisories land
in it continuously, so pinning the corpus ref would freeze your vulnerability intel and miss everything
published after the pin — you want the latest intel on every run. Reproducibility of *which* advisories
a given run saw comes from the `corpus_digest` the `Report` records, not from pinning the input. (How
you pin the Action itself is a separate, supply-chain question — see the Quickstart.)

The published policy manifests also carry a `provenance` block, and when the corpus the scan reads
has one, the `Report` records it alongside the digest as `corpus_manifest`: the `policy_id` and
`policy_query` that selected the records, the `source_corpus_digest` and `selection_index_digest`
they were selected from, and the `generator` and `generated_at` of the manifest itself. It is
recorded as the corpus wrote it, for audit, and has no effect on any verdict. A bundle file carries
no manifest, so a scan that reads a bundle records its digest without this block.

To scan against one corpus policy rather than the whole corpus, set `advisory-corpus-policy` (for
example `published-7d` or `full`). The policy then defines what the scan evaluates, not only which
advisory facts are available: the work set is every advisory in the policy
whose affected package is one of your repository's own dependencies — matched by package identity
(the Go module path, or the Go standard library for a toolchain advisory; otherwise the ecosystem
coordinate) — and each advisory's affected version range is then checked during the scan. Choosing
the work set this way reads only the corpus and your manifests; it makes no OSV.dev query. An
advisory in the policy that names no affected package cannot be matched against your dependencies,
so it is not assessed. That is a limit of the corpus data rather than of your scan, so the `Report`
discloses it in the analysis-limits footer, with how many there were and the first twelve ids,
without qualifying the headline. Without
a policy, the corpus supplies facts only and does not change what the scan evaluates. For a policy
the corpus release publishes a bundle for, the Action downloads that single `<policy>.jsonl.gz` from
the `corpus-*` release named by `advisory-corpus-ref` (the default `main` resolves to the most recent
release) instead of git-fetching the record tree, and verifies it before the scan. First it checks
the release's signature: `bundles.json` is verified with cosign against `bundles.json.sigstore.json`
for the exact signer you name in `corpus-signer-identity` and `corpus-signer-issuer`, which this route
requires and which have no default; Assay does not choose whose signature you trust, so take the values
from the corpus's own consumer documentation. Then the bundle's sha256 is checked against that
`bundles.json`, and its member set against the policy manifest at the release's git tag. A missing
signer input, a missing or failing signature, or any mismatch fails the run; there is no unverified
mode. The `Report` records the verified signer as `corpus_signer` (`identity`, `issuer`), and has no
`corpus_signer` when no signature was verified. The EPSS/KEV signals findings are ranked with come
from the same verified release: after the signature check the Action downloads the release's
`signals.json.gz`, checks its sha256 against the `signals` object in that `bundles.json`, and passes
it to the scanner as `-advisory-signals`. This holds whenever a release is read, including for a policy
with no bundle. A release that cannot supply verified signals fails the run: a `bundles.json` older
than `bundle_version` 1.1.0 (which predates the signals asset), a missing `signals` object or asset,
or a sha256 mismatch. Verified is not fresh: the check proves the file is the one the signed
release names, not that its values are recent, so a stale signals file still loads, with a warning
in the scan log. Passing the signals needs a scanner release carrying the `-advisory-signals` flag;
one that lacks it fails the scan with "flag provided but not defined", so raise `scanner-version`
if you see that. On the git route, with `advisory-corpus-repo` and no `advisory-corpus-policy`, no
signals are fetched, so findings carry no EPSS/KEV priority; to get priority, set
`advisory-corpus-policy` (the release route). A corpus directory handed to `advisory-corpus` is
ranked with its own root `signals.json`, when it has one
([operator guide](docs/operator-guide.md#epss-and-kev)). What stays trusted rather than verified is
the Sigstore trust root and the identity you supply. A policy with no bundle, or a ref that names no
release, is read through the git fetch, which is not signature-checked. On the CLI,
`-advisory-corpus` takes either a corpus directory or a bundle file; for a bundle the `Report`'s
corpus digest is the sha256 of the `.gz`, the value `bundles.json` publishes for it.

The CLI reads the corpus from `-advisory-corpus` or, when the flag is absent, the
`ASSAY_ADVISORY_CORPUS_DIR` environment variable (the name says directory; it accepts a bundle file
too). `-advisory-corpus-policy` or `ASSAY_ADVISORY_CORPUS_POLICY` declares the policy the corpus was
selected by; the flag wins over the variable. Only a declared policy makes the corpus define the work
set, and the `Report` records it as `corpus_policy`; without one, `-osv-work-set` chooses the work set
from OSV.dev and admits only the advisories the corpus holds facts for. To make a missing corpus a
failure rather than a scan without it, pass `-require-advisory-corpus` or set
`ASSAY_ADVISORY_CORPUS_REQUIRED` to `true`; the flag wins over the variable. The Action sets that
declaration for you whenever `advisory-corpus-repo` or `advisory-corpus` is set.

## Scope

Assay is a source-available reachability engine, published under the Business Source License 1.1
(see [License](#license)): it resolves dependency versions, maps advisories onto vulnerable symbols,
builds a call graph, and computes reachability, then reports what it found.
What each of the six languages resolves is laid out in the
[language capability matrix](docs/capabilities/README.md).

It stops at reachability: it never runs the program it scans (a Java or Kotlin scan runs only the
project's own Maven or Gradle, to resolve the dependency graph), it has no exploit synthesis or live
confirmation step, and it neither generates nor validates patches. It produces the evidence those
steps build on.

A scan will never emit a findings-free `Report` from a work set that resolved to nothing: that halts
the run instead — see `scanWorkSet` in [`cmd/ferralon-assay/run.go`](cmd/ferralon-assay/run.go). A
report with nothing in it is indistinguishable from an assessment that found nothing wrong, and we
will not ship you the second one when we performed the first.

The `verdict` package is published on purpose. It carries the complete vocabulary a finding can be
expressed in — `PoE`, `Direction`, `Strength`, the evidence flags, and the `Validate` rules that
decide when a claim may be called proven. It is deliberately wider than what this module produces:
defining the whole grammar up front keeps a verdict's shape stable as the analysis behind it deepens,
instead of renegotiating the contract every time a new stage lands. Several terms are declared here
and reserved for implementation.

## When should I use this?

**Fit:** CI reachability triage — resolving whether a CVE's vulnerable code is actually callable in
your build, not just present in your dependency tree. Go gets the deepest analysis, dependency-level
reachability into the code an advisory names. Java and Kotlin reach into dependency JARs, .NET into
restored NuGet assemblies, JavaScript into lock-pinned dependency code it reads and verifies, and
Python traces first-party calls to the dependency boundary; all of them resolve dependency versions
and disqualify advisories your pinned version is provably outside. The
[language capability matrix](docs/capabilities/README.md) has the per-language specifics.

**Non-fit:** Assay is not a patcher — it does not generate or apply a fix. It does not run the
program it scans or synthesize an exploit; a *Call path found* (`reachable_candidate`) verdict is a
candidate, never a proof of exploitability. It is pre-1.0 — see
[API stability](#api-stability) before depending on it as a Go library.

## Run modes

Three run modes, all built on the same S1–S6 pipeline:

- **`baseline`** — a full scan of every advisory against the target. The entry point above.
- **`pr-inherit`** — diffs a PR head's resolved dependency set (SBOM) against a stored baseline. If
  nothing relevant changed it inherits the baseline's findings instead of re-scanning; otherwise it
  re-scans only the affected advisories. It publishes the PR's Report without storing it, so the baseline stays the default branch's.
- **`cve-watch`** — a scheduled check against OSV.dev for advisories newly affecting the stored SBOM.

`pr-inherit` and `cve-watch` read persisted state from a prior `baseline` run. State is stored as a
`Report` object at a git ref (`refs/assay/state` by default) — either a local git or bare repository
(`-git-dir`), or a remote GitHub repository over the Refs API (`-repo owner/repo`, with a token).
`./ferralon-assay state show` and `./ferralon-assay state export` are read-only operator views over
that stored state.

Run inside GitHub Actions, the CLI also publishes to the standard GitHub surfaces it has permission
for: a job summary (always), and — with a write token — SARIF code scanning, a sticky PR comment, and,
on default-branch runs only, a pinned dashboard Issue.

The [operator guide](docs/operator-guide.md#state-and-run-modes) covers the StateStore, each run
mode's behavior, a scheduled `cve-watch` workflow, and which surface fires under which permissions.

## Network egress

**Your code never leaves the runner, and a registry credential leaves it only for a host the
scanned branch's own configuration names: the npm registry its `.npmrc` binds a token to, or, for
a Java or Kotlin scan, the repositories its Maven or Gradle build configures.** No run mode is offline: a default
`baseline` or `pr-inherit` run resolves the subject's module graph against `proxy.golang.org`, verifies
the modules it downloads against the checksum database at `sum.golang.org`, and
fetches the Go vulnerability database from `vuln.go.dev` uncached on every run (the same fetches
`go build` and `govulncheck` perform) — the module proxy and `vuln.go.dev` are also the scan's main cost drivers, see
[Expected scan duration](#expected-scan-duration). `cve-watch`, and opt-in work-set widening, add
`api.osv.dev`. The Action downloads the scanner release from `github.com`. A run with
`advisory-corpus-repo` set clones the corpus repository from `github.com`. With
`advisory-corpus-policy` set and the ref naming a corpus release, a bundle replaces the clone: the
run downloads the release's assets from `github.com` (served from
`release-assets.githubusercontent.com`) and the policy manifest from `raw.githubusercontent.com`,
downloads cosign from the `sigstore/cosign` GitHub release, and needs the Sigstore TUF CDN,
`tuf-repo-cdn.sigstore.dev`, to verify the corpus signature. None of the corpus requests presents a
token or carries anything about your code. A Java or Kotlin scan runs the repository's own Maven or
Gradle with the job's environment minus the GitHub and Actions tokens
(`GITHUB_TOKEN`, `GH_TOKEN` and the `ACTIONS_*` runtime, OIDC and cache variables) and the runner's
step files (`GITHUB_ENV`, `GITHUB_PATH`, `GITHUB_OUTPUT`, `GITHUB_STATE`, `GITHUB_STEP_SUMMARY`), and
the build tool contacts whatever repositories the build configures. That keeps the job's tokens out
of the build's environment, not out of its reach: by default `actions/checkout` persists the job
token in the checkout's git config, where the build's own scripts can read it. Check out with
`persist-credentials: false`, as the Quickstart does, to remove it. A JS scan also fetches each lock-pinned package tarball by name and version from the
configured registry, unless it runs with `-dependency-code=off` or `offline` (the repository's
`.npmrc`, `NPM_CONFIG_USERCONFIG`, `NPM_CONFIG_REGISTRY`). An `.npmrc` `${VAR}` reference reads
only `NODE_AUTH_TOKEN`, `NPM_TOKEN` or a variable named with `-dependency-npmrc-env`, and a token
is presented only to the host it is bound to. Fetch is the default, and the scanned branch's
`.npmrc` chooses that host, exactly as with `npm ci`: a branch that rewrites its `.npmrc` sends any
of those tokens the job exports to the host it names. A Java or Kotlin scan runs the repository's
own Maven or Gradle (`-build-graph auto`, the default), which fetches from the repositories the
build configures with the job's credentials, as `mvn` or `gradle` would; a branch that rewrites
those repositories sends those credentials to the host it names. To keep tokens out of a scan, set
`dependency-code: off`, or don't export `NODE_AUTH_TOKEN`/`NPM_TOKEN` on pull-request jobs. On a
private or internal repository the Action saves the fetched tarballs, private packages included, to
the GitHub Actions cache, where any workflow run allowed to restore it can read them. On a public
repository, where pull-request workflows from forks can restore default-branch caches, a tarball
from a registry the `.npmrc` holds an auth entry for is never written to the cached directory;
`persist-dependency-cache: always` caches it anyway and exposes it to them. What any of this carries is dependency metadata — module paths,
versions, package coordinates — never source, never analysis results. The full picture, including where the
`link-to-console` self-cleanup surface fits in, is in [docs/threat-model.md](docs/threat-model.md).

## Automatic upgrades

Nothing in this repository opens pull requests against yours, and no automation here rewrites the
`uses: ferralon-ai/ferralon-assay@…` ref on your workflow line. That ref is yours to move — or to let
float. Open [`action.yml`](action.yml): the composite action's steps fetch the
scanner (verifying its checksum only if you pinned one), fetch the advisory corpus, restore the
dependency code cache (on a private repository, by default), and run the scan.
None of them write to a workflow file or open anything against your repository.

Whether you pin the ref or track a moving one, the scanner is fetched from the release named by
`scanner-version` and nothing is committed to your repository. If you want byte-exact integrity on top
of the version tag, set `scanner-sha256` (see [Quickstart — GitHub Action](#quickstart--github-action)):
the run then verifies the fetched tarball against your pin before anything unpacks, and fails loudly on
any mismatch. It is opt-in and off by default, and it needs an exact `vX.Y.Z` `scanner-version`: a
checksum paired with a `vX.Y` alias fails the run.

## Using Assay as a Go library

```sh
go get github.com/ferralon-ai/ferralon-assay
```

The module is split into public packages and `internal/` ones. Everything under `internal/` is
implementation detail with no compatibility promise; the packages below are the importable surface.

| Package | What it is |
|---|---|
| `trigger` | The three run-mode entry points (`RunBaseline`, `RunPRInherit`, `RunCVEWatch`) — the top-level API the CLI itself calls. |
| `pipeline` | The S1–S6 Assess stages and the `Stage` / `AdvisorySource` extension seams. |
| `plugin` | The `LanguagePlugin` contract every language analyzer implements, plus the subprocess client and wire protocol. |
| `assessment` | The neutral request/record types for one scan pass: what codebase, at what revision, against which advisory. |
| `verdict` | The Proof of Exploitability vocabulary (direction, strength, evidence). |
| `report` | The neutral scan `Report` — the tool's output contract. |
| `projection` | Pure projectors from a verdict or report to SARIF, OpenVEX, and SSVC. |
| `artifact` | The content-addressed store the pipeline writes its intermediate evidence into. |
| `checkout` | The codebase-acquisition seam (`Checkout`) and its git implementation. |
| `statestore` | The persisted-state seam (`StateStore`) and its git-ref implementations. |
| `resultsink` | The publish seam (`ResultSink`) and the GitHub adapters under `resultsink/github`. |
| `corpus` | Checked-in golden regression fixtures and their loader. Importable only so another module's tests can reach them, with no API-stability promise. |
| `vulnclass` | Maps an advisory's CWE to a closed vulnerability-class enum. |
| `hostmatch` | A standalone host-allowlist matcher used by the checkout credential seam. |
| `telemetry` | OpenTelemetry wiring for the pipeline's spans and metrics. |
| `buildgraph` | The `assay.buildgraph/v2` resolved JVM dependency graph schema, and `Resolve`, which runs Maven or Gradle to produce it (what `resolve-graph` calls). |
| `capability` | The per-language capability manifest: what a language's analyzer declares it supports. |
| `artifactcache` | The content-addressed, read-through view of dependency artifact bytes, keyed by PURL and integrity digest; the acquirer is `artifactcache/acquire`. |
| `plugin/symboltest` | The symbol-profile golden-equality harness for language-lane conformance tests. A test helper with no API-stability promise. |

## Extending Assay

Four interfaces are the intended extension points. Each is a place where the pipeline delegates a
decision it does not want to own itself, and each can be implemented from outside the module.
`go doc` has the signatures; what follows is what they are for.

### `plugin.LanguagePlugin` — evidence for one language

`LanguagePlugin` ([`plugin/plugin.go`](plugin/plugin.go)) is the contract every language analyzer
implements: index symbols, map an advisory's vulnerable symbols onto this codebase, read declared
dependency versions, build a call graph, find framework entry points, derive reachability. Implement
it to teach Assay a language, or to swap a better analyzer in for one it already handles.

Two rules bind an implementation. It returns **evidence, never verdicts** — the pipeline decides what
the evidence means, and an operation that returns a judgement has taken a decision that is not its
own. And **partiality is declared, not hidden**: an operation that cannot fully resolve its answer
says so on the result, because a confident-looking incomplete answer is the failure mode the whole
design exists to prevent. `ResolveDependencyVersions` is the sharp case — an unresolvable version
comes back `Resolved=false` so the disqualification predicate fails open, since "unknown" must never
be read as "not affected".

**A plugin for an unlisted language is constructed and then never called.** Language detection is a
closed set: [`checkout.DetectLanguage`](checkout/language.go) can only return `go`, `java`, `kotlin`,
`js`, `python`, `dotnet`, `cfamily`, or unknown. `NewMultiPlugin` routes each operation by that
detected tag ([`plugin/multiplugin.go`](plugin/multiplugin.go)), and the `codebase_inventory` stage gates its
manifest and version reads on `Language()` matching it, so a plugin registered as, say, `ruby` is
never selected — it produces no error, and the run reports partiality with reason
`no_language_plugin` rather than telling you your plugin was ignored. Adding a language means
extending the detector too.

### `pipeline.Stage` — one step of the Assess pipeline

`Stage` is three methods: a stable `Name()` used as the artifact's `ProducedBy`, the `Status()` the
stage advances the assessment to, and `Run`, which reads and writes through an `artifact.Store`.
`AssessStages()` composes the built-in S1–S6 sequence.

Stages pass their work through the artifact store rather than through each other: a stage reads its
predecessors' artifacts and writes its own, so a new one slots into the sequence without any other
stage referring to it. Implement `Stage` to add an analysis step, or to record evidence the built-in
stages do not collect.

### `pipeline.AdvisorySource` — where advisory facts come from

`AdvisorySource` ([`pipeline/advisory_source.go`](pipeline/advisory_source.go)) is a single
`Lookup(vulnID) (AdvisoryFacts, bool)`, and it is the only route S1 reads advisories through.
Implement it to feed Assay a private advisory set, an internal mirror, or an enrichment layer over
a corpus. `NewChainSource` composes several — it tries each in order and returns the first
whole fact any of them resolves, never merging across sources; `NewArtifactSource` reads a
digest-pinned directory of facts.

The contract is unusually strict about failure, and the strictness is the point: **every** failure
mode — unknown id, unreadable artifact, failed shape validation, digest mismatch — collapses to the
same `(zero, false)`. A source never returns partial or laundered facts, because a half-populated
advisory would silently weaken a verdict downstream while looking exactly like a complete one.

### `resultsink.ResultSink` — publishing the result

`ResultSink` is one method, `Publish(ctx, Result) error`. It is where a completed scan reaches a CI
surface; the GitHub adapters under `resultsink/github` are the built-in implementations. Implement it
to publish somewhere else — a different forge, a chat channel, an internal dashboard.

An implementation must be safe to call exactly once per run and should be idempotent under retry. An
error means the surface could not be written; a sink that deliberately discards results returns nil.

### A runnable example

`RunBaseline` assesses a set of advisories and persists the resulting `Report` to a `StateStore`.
`statestore.MemStore` is an in-memory implementation of that interface, so an example — or your own
tests — can exercise the full path with no git repository, no refs, and no filesystem. This is the
compiled `Example` in [`trigger/example_test.go`](trigger/example_test.go):

```go
func Example_runBaseline() {
	store := statestore.NewMemStore()

	rep, err := trigger.RunBaseline(context.Background(), store, trigger.BaselineRequest{
		Subject:    trigger.Subject{Repo: "example.com/app", Revision: "main", ResolvedCommit: "abc123"},
		Codebase:   assessment.CodebaseRef{Repo: "example.com/app", Revision: "main"},
		Advisories: []assessment.VulnRef{{ID: "GO-2021-0113", Source: "osv"}},
	})
	if err != nil {
		panic(err)
	}
	for _, f := range rep.Advisories {
		fmt.Printf("%s: %s\n", f.Advisory.ID, f.Verdict)
	}

	state, err := store.Read(context.Background())
	if err != nil {
		panic(err)
	}
	fmt.Printf("stored %d advisories for %s\n", len(state.Report.Advisories), state.Report.Subject.Repo)
	// Output:
	// GO-2021-0113: reachable_candidate
	// stored 1 advisories for example.com/app
}
```

With no `AssessOptions`, the stages run their hermetic stub path — no checkout, no analyzer
subprocess. Pass `pipeline.WithPlugin` and `pipeline.WithCheckout` to run against a real codebase.

## API stability

This module is pre-1.0 and the public API may change. Two specific things are worth knowing before
you import it:

- **Third-party types on the public surface.** An exported signature carrying a `golang.org/x/tools`
  or `golang.org/x/vuln` type would pin every consumer to our version of it. The public surface is
  audited for this, and there are no exceptions.
- **Exported process-wide mutable state.** A few exported variables and setters
  (`pipeline.SetDefaultAdvisorySource`, `trigger.AnalyzerVersion`, and the
  marker/title variables in `resultsink/github`) are writable at runtime and are not `-race`-safe.
  Their contract is set-before-spawn.

[`docs/api-stability.md`](docs/api-stability.md) has the audit, the method that produced it, and the
full list.

## Contributing and support

- [CONTRIBUTING.md](.github/CONTRIBUTING.md) — how to propose a change, and the project's scope
  boundaries.
- [SUPPORT.md](.github/SUPPORT.md) — where to ask a question, and what response time to expect.
- [SECURITY.md](.github/SECURITY.md) — how to report a vulnerability in Assay itself.
- [docs/releases/README.md](docs/releases/README.md) — how a release is cut: push a `vX.Y.Z`
  tag and the workflow builds and publishes it, minting the BUSL Change Date onto a release-only
  leaf rather than a branch. Releases are never published from a local checkout.
- [docs/glossary.md](docs/glossary.md) — the terms, labels and identifiers used in this repository, each cited to its source.

If you installed through the Ferralon console, its upgrade pull requests come from the Ferralon Team
bot; you can reply on any of them with questions.

## License

Business Source License 1.1. See [LICENSE](LICENSE).

You can run Assay in production solely to analyze, test and patch software that you or your
organization develop, or operate for your organization's own use. That includes commercial software and software you develop for a
client, and its output is yours to use however you like. The license doesn't cover offering
analysis, testing, or patching of software as a product or service, or building Assay into a product
or service you provide to others. For those, write to operators@ferralon.com.
