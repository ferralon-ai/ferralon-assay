## Ferralon Assay

**Coverage: partial — the scan did not complete.** Advisories it did not finish are shown as exposure assessment incomplete, never as clear. Fix the scan and run it again.

**Repository:** `github.com/example/widget`  
**Commit:** `abc123`  
**Run:** [owner/repo #4242](https://github.com/owner/repo/actions/runs/4242)  
**Report artifact:** `custom-report` (`report.json`, `report.sarif.json`, `openvex.json`)  

**1 call path(s) found** — review below. (1 exposure ruled out for this scan scope, 1 outside the affected range, 1 exposure assessment incomplete.) This run is not a complete assessment of the codebase.

| Result | Count | Next action |
|---|---:|---|
| Call path found (`reachable_candidate`) | 1 | Review the evidence, and the fix PR when available. |
| Exposure ruled out for this scan scope (`not_exploitable`) | 1 | Defer, with the reason given. Recheck when relevant code, dependencies or configuration change. |
| Outside the affected range (`disqualified`) | 1 | Close this advisory for this component version. |
| Exposure assessment incomplete (`undetermined`) | 1 | Route by cause: repair a failed scan, provide missing build context, or keep for review. |

**Exposure assessment incomplete, by cause**

| Cause | Advisories | Next action | Reason codes |
|---|---:|---|---|
| Scan didn't complete | 1 | Fix the scan (a tool failed, ran out of time or could not read dependencies), then run it again. | `scan_cut_short` ×1 |

### Call path found

These advisories have a call path to the vulnerable code. A call path is **not** a proof of exploitability: proving it requires observing the path execute, which this scan does not do.

| Advisory | Package | Call path |
|---|---|---|
| `CVE-2024-3772` | `pydantic@2.0.0` | views.import_task → pydantic.EmailStr |

<details>
<summary>Exposure ruled out for this scan scope (not_exploitable): 1</summary>

| Advisory | Package | Ground |
|---|---|---|
| `CVE-2024-0002` | `requests@2.31.0` | No path found from the entry points searched. `no path from any entry point reaches requests.adapters.send in requests@2.31.0` |

</details>

<details>
<summary>Outside the affected range (disqualified): 1</summary>

| Advisory | Package | Evidence |
|---|---|---|
| `CVE-2024-0003` | `urllib3@2.2.1` | Installed `2.2.1` is outside the affected range. |

</details>

<details>
<summary>Exposure assessment incomplete (undetermined): 1</summary>

| Advisory | Package | Cause |
|---|---|---|
| `CVE-2024-0004` | `django@4.2.0` | Scan didn't complete (`scan_cut_short`) |

</details>

<details>
<summary>For agents</summary>

- `gh run download 4242 -R owner/repo -n custom-report` — any token that can read the repository; in Actions, `GITHUB_TOKEN` with `actions: read`.
- `report.json` holds every finding, with its verdict and grounds; start there. `report.sarif.json` is the same findings for code scanning.
- `openvex.json` holds one OpenVEX statement per advisory and product.

</details>

