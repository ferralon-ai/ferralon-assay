# Sample report

**Illustrative, shape only.** No golden `report.json` fixture ships in this repository yet — the
excerpt below is hand-written from the `report` package's Go types
([`report/report.go`](../report/report.go)), to show the shape of the `Report` schema
(`tegron.report.v3`), not a real scan's output. Field names, nesting, and the five permitted
verdict values (`disqualified`, `not_exploitable`, `reachable_candidate`, `undetermined`,
`malicious_package_present`) are taken directly from the types; the identifiers, paths, and scores
inside are invented for illustration and correspond to no real advisory or codebase.

**Labels in the readable report.** The job summary, PR comment and HTML report show each verdict
as a plain-words label; the JSON below keeps the raw names. The mapping:

| Raw verdict | Label shown |
|---|---|
| `reachable_candidate` | Call path found |
| `not_exploitable` | Exposure ruled out for this scan scope |
| `disqualified` | Outside the affected range |
| `undetermined` | Exposure assessment incomplete |
| `malicious_package_present` | Malicious package present |

```json
{
  "schema_version": "tegron.report.v3",
  "subject": {
    "repo": "github.com/example/widget",
    "revision": "main",
    "resolved_commit": "a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3"
  },
  "sbom": {
    "packages": [
      {
        "ecosystem": "Go",
        "name": "golang.org/x/example",
        "version": "v0.3.7",
        "purl": "pkg:golang/golang.org/x/example@v0.3.7"
      }
    ]
  },
  "advisories": [
    {
      "advisory": {
        "id": "GO-2021-0113",
        "source": "osv",
        "aliases": ["CVE-2021-00000"]
      },
      "package": {
        "ecosystem": "Go",
        "name": "golang.org/x/example",
        "version": "v0.3.7"
      },
      "verdict": "reachable_candidate",
      "evidence": {
        "reachable_path": "net/http.HandlerFunc -> x/example.VulnFunc",
        "reachability_grade": "attacker_tainted",
        "entry_point": {
          "symbol": "main.handleRequest",
          "kind": "http_route",
          "attacker_controllable": true
        },
        "call_path": [
          { "symbol": "main.handleRequest", "file": "main.go", "line": 42 },
          { "symbol": "x/example.VulnFunc", "file": "vendor/x/example/vuln.go", "line": 17 }
        ]
      },
      "priority": {
        "epss_score": 0.12,
        "epss_percentile": 0.61,
        "epss_as_of": "2026-07-31",
        "kev_catalog_version": "2026.07.30",
        "kev_date_released": "2026-07-30T18:00:00.000Z"
      }
    },
    {
      "advisory": { "id": "GO-2022-0322", "source": "osv" },
      "package": {
        "ecosystem": "Go",
        "name": "golang.org/x/example",
        "version": "v0.3.7"
      },
      "verdict": "disqualified",
      "evidence": {
        "basis": "version_not_in_affected_range",
        "detail": "resolved v0.3.7 is below the first affected version v0.4.0"
      }
    }
  ],
  "partiality": [],
  "provenance": {
    "commit_sha": "a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3",
    "analyzer_version": "v0.5.0",
    "advisory_cursor": "2026-08-01",
    "timestamp": "2026-08-01T00:00:00Z",
    "intel": {
      "work_set_source": "policy",
      "work_set_size": 2,
      "fact_source": "corpus",
      "signals_digest": "sha256:5d1e…"
    }
  },
  "subject_toolchain": { "version": "go1.22.4", "bound": "exact", "source": "ci_observed" },
  "mode": {
    "strictness": "practical",
    "source": "default"
  },
  "run_assumptions": {
    "entrypoints": [
      {
        "lane": "go",
        "stance": "application",
        "source": "mains",
        "roots": [
          { "kind": "main", "count": 1, "first": ["github.com/example/widget/cmd/widget"] }
        ]
      }
    ],
    "build": {
      "resolved_commit": "a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3",
      "go_main_module": "github.com/example/widget",
      "toolchain": { "version": "go1.22.4", "bound": "exact", "source": "ci_observed" }
    },
    "skipped_targets": [
      { "kind": "module", "path": "tools/gen", "reason": "unsupported_phase1:nested_module" }
    ]
  }
}
```

A real report also serializes `undetermined_reason` on any finding with verdict `undetermined`
([the reasons](operator-guide.md#undetermined-reasons)), `withheld_by` on a finding a limit of the
analysis withheld, and a non-empty `partiality` array whenever
some part of the codebase could not be resolved — see [Scope](../README.md#scope) for when that
happens. See [`report/report.go`](../report/report.go) for the authoritative field-by-field
documentation.

## Mode and run assumptions

Every report carries `mode`, the strictness the run adjudicated under and which statement decided
it:

```json
{ "strictness": "strict", "source": "ferralon.yml" }
```

`strictness` is `practical` or `strict`. `source` is `input` (the `strictness` Action input, the
`-strictness` flag or `ASSAY_STRICTNESS`), `ferralon.yml` (the `strictness` key of
`.github/ferralon.yml`) or `default` (nothing stated, so practical). A report written before the
field existed has no `mode` and reads as practical. The job summary, PR comment, pinned issue and
CLI summary each print the mode and its source. See
[Strictness](operator-guide.md#strictness).

`run_assumptions` collects what the run took as given about the build, read from fields the report
already holds. It adds no fact of its own.

| Field | Carries | Source in the report |
|---|---|---|
| `entrypoints[]` | Per entry-point lane, its `stance`: `application` (the lane read the build as an application and took its mains), `declared` (the entry points rest on the caller's declaration) or `library`; its `source` (`auto`, `mains` or `declared`); and the entry points it analysed as `roots`, per kind a total `count` and the first five. The full sets are in `entrypoints`. | `entrypoints[].source`, `entrypoints[].effective` |
| `build.resolved_commit` | The commit the scan built. | `subject.resolved_commit` |
| `build.go_main_module`, `build.go_workspace_modules` | The Go main module and the go.work modules the build list was resolved for. | `sbom.go_main_module`, `sbom.go_workspace_modules` |
| `build.toolchain` | The Go toolchain the run analysed the subject under: `version`, `bound` (`exact`, `minimum` or `none`) and the `source` that decided it (`subject_declared`, `ci_observed`, `build_resolved`, `toolchain_directive`, `go_directive` or `unresolved`). A practical-mode run that took the go.mod toolchain line as its floor adds `assumption` and the `strict_version` it falls back to. A run with no Go assessment states none. | `subject_toolchain` |
| `build.build_graph_source` | Where a Java or Kotlin scan's dependency graph came from. | `build_graph.source` |
| `build.dependency_code_source` | Where a JavaScript scan's dependency code came from. | `dependency_code.source` |
| `skipped_targets[]` | What the scan left out: a `module` the Go nested-module limit skipped (its `path`), or a `lane` no analyzer was installed for (its `detail` names the language). Each carries its `reason`. | `partiality` notes with reason `unsupported_phase1:nested_module` or `no_language_plugin` |

`subject_toolchain` is kept across a carry-forward: a run that assesses nothing on the Go lane keeps
the stored report's value, and a run that does records what it established, including `unresolved`.
Only Go has a run-level toolchain fact; the JDK and the Node, Python and .NET runtimes are not in the
report, so they are not stated.

## Optional fields not shown above

These fields appear only when the scan has something to say:

| Field | Where | Carries |
|---|---|---|
| `root` | package | `true` for the scanned project's own package, when an advisory targets it. |
| `replace` | package | The module path a Go `replace` directive substitutes for the package. |
| `go_build_list`, `go_main_module`, `go_workspace_modules` | `sbom` | The resolver output a Go SBOM was taken from, the module it was resolved for, and the go.work's other modules when it was resolved under one. |
| `js_launch_digest` | `sbom` | A sha256 over the launch surface the JS lane infers entry points from in the scanned tree: first-party package.json values other than names, prose and dependency lists, launch files (container, CI, process-manager, shell and env files) and interpreter-line files. Omitted when the tree has neither a first-party package.json nor a JS lockfile. A PR whose digest differs from its baseline's re-assesses every npm row instead of inheriting it. |
| `advisory_bounds` | finding `evidence` | The affected ranges an advisory records, on an `advisory_range_absent` finding only. |
| `package`, `path` | `partiality` note | The package and location inside it that a limit is bounded to. |
| `priority` | finding | EPSS/KEV context, only when the run was given a signals file that has a stamped value for the advisory. Each value carries its own date: `epss_as_of` for the EPSS fields, `kev_catalog_version` and `kev_date_released` for the KEV ones. `epss_score` is present exactly when `epss_as_of` is, a score of 0 included, and `epss_percentile` whenever the signals file sourced one, a percentile of 0 included. `kev_listed` appears only when `true`; a KEV stamp without it, as above, means "not in that catalog". |
| `signals_digest` | `provenance.intel` | The `signals_digest` of the signals file the findings were ranked with. |
| `timings` | `provenance` | Where the run spent its time: `wall_seconds` end to end, and under `stages` each pipeline stage's `runs` and total `seconds` across all advisories, plus `work_set`, which is not a pipeline stage but the once-per-pass work-set phase. Informational only; nothing reads it for a verdict. |

Partiality reasons a scan can carry include `work_set_dependency_unresolved` and the JavaScript
`relationship_unexpressed:uninspectable_package` and `relationship_unexpressed:computed_require`;
[`plugin/plugin.go`](../plugin/plugin.go) holds the full vocabulary.
