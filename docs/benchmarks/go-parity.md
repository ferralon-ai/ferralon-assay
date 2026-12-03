# Go parity benchmark: Assay vs govulncheck

This benchmark compares Assay's Go verdicts with govulncheck's on four open-source repositories. It asks one question. Of the advisories govulncheck marks `not_affected`, how many does Assay clear, and why does Assay leave each of the others uncleared? It also checks that Assay never clears an advisory that govulncheck finds reachable at the symbol level.

Everything below is pinned, and the run reproduces from the commands given. This is the table and row ledger for ferralon-ai/tracker#858.

## Pins

| Item | Pin |
|---|---|
| Assay | ferralon-assay `e918bfab910e409fb0dd1a42d083a5f41a00f14e` |
| govulncheck | `golang.org/x/vuln/cmd/govulncheck@v1.10.0` |
| govulncheck database | a snapshot of `https://vuln.go.dev/vulndb.zip`, sha256 `a71565a40a0bd2bf5b1b46bcc333df3c4645ea7543c559d87350889c35702674`. Its `index/db.json` `modified` is `2026-11-24T15:56:00Z`. It is read with `-db file://`. |
| Advisory corpus | `ferralon-ai/vulnerability-corpus@corpus-82421d783b11`, policy `full`. The bundle `full.jsonl.gz` has 169100 advisories, sha256 `1def2cd93f0c8ec52a5ac5e274aeec9be34d9d4cc651ac044626f62e0fd97485`. |
| Build target | linux/amd64, `./...` from the repository root, cgo on, `GOTOOLCHAIN=local` |
| Assay limits | defaults: 15m scan time limit (`SCAN_TIMEOUT=15m`) and the default per-advisory cap |
| Runner | a local linux/amd64 VM with 8 CPUs and 12 GiB of memory, `GOMAXPROCS=4` |

| Repository | Commit | Declared toolchain (used by both tools) |
|---|---|---|
| alist-org/alist | `92e745360766cce32564f94a468cb576f577d27e` | go1.25.0 |
| kubeedge/kubeedge | `b1a36daf173725f36c2d93faa47f24118d759c21` | go1.25.14 |
| netbirdio/netbird | `23e7b75b493d79c33bff4d53c750a5aed5e520e6` | go1.26.10 |
| casdoor/casdoor | `66b51eef9422bdd8f2f215f37ea29858548fb918` | go1.26.10 |

## Commands

The runner image installs the C headers that netbird (wails/v3) and alist (cgofuse) need, the cohort's three toolchains, and govulncheck. All its inputs are pinned: the base image by digest, apt by snapshot, and the Go archives by sha256.

```dockerfile
FROM golang:1.26.10-trixie@sha256:fd9a91f0ece5664556f4851d06dce5e5b505a71166dffd385a03ba9d200b6983

ARG DEBIAN_SNAPSHOT=20261202T000000Z
RUN rm -f /etc/apt/sources.list.d/debian.sources \
 && printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s trixie main\ndeb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s trixie-updates main\ndeb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/%s trixie-security main\n' \
      "$DEBIAN_SNAPSHOT" "$DEBIAN_SNAPSHOT" "$DEBIAN_SNAPSHOT" > /etc/apt/sources.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      pkg-config jq libglib2.0-dev libgtk-4-dev libwebkitgtk-6.0-dev libsoup-3.0-dev libfuse-dev \
 && rm -rf /var/lib/apt/lists/*

# Declared toolchains besides the base's go1.26.10 (casdoor, netbird): kubeedge go1.25.14, alist go1.25.0.
RUN set -eu; for v in 'go1.25.14 a21ae5633a269bcd7e90cf767e48225633795e99d831742cbf3397064fee7712' \
                      'go1.25.0 2852af0cb20a13139b3448992e69b868e50ed0f8a1e5940ee1de9e19a123b613'; do \
      set -- $v; curl -fsSLo /tmp/$1.tgz https://go.dev/dl/$1.linux-amd64.tar.gz; \
      echo "$2  /tmp/$1.tgz" | sha256sum -c -; \
      mkdir -p /usr/local/$1; tar -C /usr/local/$1 --strip-components=1 -xzf /tmp/$1.tgz; rm /tmp/$1.tgz; \
    done; ln -s /usr/local/go /usr/local/go1.26.10

ENV GOTOOLCHAIN=local
RUN GOBIN=/usr/local/bin CGO_ENABLED=0 go install golang.org/x/vuln/cmd/govulncheck@v1.10.0 \
 && govulncheck -version | head -5 \
 && for g in go1.25.0 go1.25.14 go1.26.10; do /usr/local/$g/bin/go version; done \
 && pkg-config --exists glib-2.0 gtk4 webkitgtk-6.0 libsoup-3.0 fuse && test -f /usr/include/fuse.h && echo cgo-deps-ok
```

Build Assay at the pinned commit the same way the floor run builds it, then fetch and verify the corpus. The commands run from the Assay checkout, with `$BIN` as the output directory:

```sh
ld="-s -w -X github.com/ferralon-ai/ferralon-assay/internal/brand.Version=main-e918bfab910e"
export GOFLAGS=-buildvcs=false GOTOOLCHAIN=local PATH=/usr/local/go1.26.10/bin:$PATH
CGO_ENABLED=0 go build -trimpath -ldflags "$ld" -o $BIN/ferralon-assay ./cmd/ferralon-assay
for lang in go python js java dotnet kotlin; do
  CGO_ENABLED=0 go build -trimpath -ldflags "$ld" -o $BIN/assay-plugin-$lang ./cmd/assay-plugin-$lang
done
DEST=$COSIGN bash scripts/install-cosign.sh
PATH=$COSIGN:$PATH DEST=$FETCH CORPUS_REPO=ferralon-ai/vulnerability-corpus CORPUS_REF=corpus-82421d783b11 \
  CORPUS_POLICY=full CORPUS_SIGNER_IDENTITY=ferralon-intel-publisher@ferralon.iam.gserviceaccount.com \
  CORPUS_SIGNER_ISSUER=https://accounts.google.com GITHUB_OUTPUT=$FETCH/out bash scripts/fetch-corpus-bundle.sh
mkdir -p $BIN/corpus && mv $FETCH/full.jsonl.gz $FETCH/signals.json.gz $BIN/corpus/
```

These binaries were built in the image above, so the sha256 values reproduce only from that build:

| Binary | sha256 |
|---|---|
| ferralon-assay | `7c6677c67e83a9088c7ce7745f3f9aef2842aa3248baea9b2f3d5cc063ebf849` |
| assay-plugin-go | `2c5704d81bfb12afc2db5026f6119178fd4c4112f83b53f707a0c7c9e2195057` |

For each repository, check out the pinned commit, put its declared toolchain first on `PATH`, and run both tools:

```sh
export GOTOOLCHAIN=local PATH=/usr/local/<toolchain>/bin:$BIN:$PATH
(cd $REPO && go mod download)
BIN_DIR=$BIN TARGET_DIR=$REPO OUT_DIR=$OUT/assay POLICY=full SUBJECT_REPO=<owner/repo> REVISION= \
  MEASURE_PEAK=true SCAN_TIMEOUT=15m \
  CORPUS_SIGNER_IDENTITY=ferralon-intel-publisher@ferralon.iam.gserviceaccount.com \
  CORPUS_SIGNER_ISSUER=https://accounts.google.com bash floor/scan.sh
cd $REPO
govulncheck -db file://$DB -format openvex ./... > $OUT/govulncheck.openvex
govulncheck -db file://$DB -format json    ./... > $OUT/govulncheck.json
```

**Scoring.**
- The denominator is every OpenVEX statement govulncheck marks `not_affected`, for each module it names.
- Each statement is matched to Assay's report row for the same advisory, by ID or alias, and the same module. A row the scan never reached carries no module, so it matches by ID alone.
- At this commit a row the scan never reached also carries no aliases, only the ID Assay selected, which is often the GHSA record rather than the GO one govulncheck names. For those rows the aliases are read from the same pinned advisory corpus the scan used. Without that, 14 cut-short rows would show as missing from Assay's report.
- A statement counts as cleared when Assay's verdict is `not_exploitable` or `disqualified`.
- The safety check uses govulncheck's JSON output. Any advisory and module pair with a finding whose first trace frame names a function counts as symbol-reachable, and Assay must clear none of those pairs.

## Results

| Repository | Assay rows | Assay verdicts (reachable / not exploitable / out of range / undetermined) | Cut short by the scan limit | govulncheck symbol-reachable advisories | govulncheck `not_affected` | Cleared by Assay | Peak RSS (GiB) |
|---|---|---|---|---|---|---|---|
| alist | 430 | 32 / 8 / 238 / 152 | 129 | 92 | 59 | 6 | 9.3 |
| kubeedge | 541 | 0 / 10 / 299 / 232 | 210 | 57 | 47 | 3 | 10.3 |
| netbird | 450 | 0 / 32 / 331 / 87 | 84 | 24 | 16 | 1 | 9.6 |
| casdoor | 435 | 0 / 30 / 322 / 83 | 83 | 18 | 4 | 0 | 10.8 |
| **Total** | | | | | **126** | **10 (7.9%)** | |

- Assay cleared 10 of govulncheck's 126 `not_affected` rows.
- Of the other 116 rows:
  - 106 were never assessed because the scan reached its 15m limit;
  - 10 carry a named reason.
- **Safety held.** Assay cleared no advisory that govulncheck reaches at the symbol level. Both tools exited 0 on every repository.

**Casdoor does not count as a measurement.** Before its advisory phase, its run-cache warm was killed when the runner VM ran out of memory. The VM's kernel log shows `Out of memory: Killed process … (assay-plugin-go)`. That is a limit of the 12 GiB runner, not a verdict on Assay. All 4 of casdoor's `not_affected` rows were cut short by the scan limit. Without casdoor, Assay cleared 10 of 122.

**The 15m scan limit is now the binding constraint on Go parity.** All four scans reached it. At the default limit, 106 of the 126 `not_affected` rows are never assessed, so Assay has nothing to clear them with. Each of those rows names the limit as its reason (`scan_cut_short`).

## Row ledger

Every row govulncheck marks `not_affected`, with Assay's verdict and, where it did not clear the row, the reason it gives. The reasons are:
- `scan_cut_short`: the scan reached its time limit before assessing this advisory.
- `advisory_time_limit`: the analysis of this one advisory ran past its per-advisory cap.
- `go_toolchain_not_scanned`: the analysis did not run under the repository's declared Go toolchain, so no verdict was given.
- `analysis_did_not_run`: the steps that would locate this advisory's code did not run.
- `vulnerable_symbol_absent`: this is the basis for a clear.

| repo | advisory | module@version | govulncheck justification | Assay verdict | Assay reason | outcome |
|---|---|---|---|---|---|---|
| alist | GO-2025-4233 | github.com/quic-go/quic-go@v0.55.0 | vulnerable_code_not_present | not_exploitable | vulnerable_symbol_absent | cleared |
| alist | GO-2026-5006 | golang.org/x/crypto@v0.46.0 | vulnerable_code_not_present | not_exploitable | vulnerable_symbol_absent | cleared |
| alist | GO-2026-5021 | golang.org/x/crypto@v0.46.0 | vulnerable_code_not_present | not_exploitable | vulnerable_symbol_absent | cleared |
| alist | GO-2026-5466 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | not_exploitable | vulnerable_symbol_absent | cleared |
| alist | GO-2026-5596 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | not_exploitable | vulnerable_symbol_absent | cleared |
| alist | GO-2026-6462 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | not_exploitable | vulnerable_symbol_absent | cleared |
| alist | GO-2024-2631 | gopkg.in/square/go-jose.v2@v2.6.0 | vulnerable_code_not_in_execute_path | undetermined | analysis_did_not_run | not cleared: named reason |
| alist | GO-2025-4006 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | go_toolchain_not_scanned | not cleared: named reason |
| alist | GO-2026-4342 | stdlib@v1.25.0 | vulnerable_code_not_present | undetermined | go_toolchain_not_scanned | not cleared: named reason |
| alist | GO-2026-4977 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | go_toolchain_not_scanned | not cleared: named reason |
| alist | GO-2026-4981 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | go_toolchain_not_scanned | not cleared: named reason |
| alist | GO-2026-4986 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | go_toolchain_not_scanned | not cleared: named reason |
| alist | GO-2026-5841 | github.com/klauspost/compress@v1.17.11 | vulnerable_code_not_in_execute_path | undetermined | analysis_did_not_run | not cleared: named reason |
| alist | GO-2026-6443 | google.golang.org/grpc@v1.79.3 | vulnerable_code_not_in_execute_path | undetermined | analysis_did_not_run | not cleared: named reason |
| alist | GO-2022-0470 | github.com/blevesearch/bleve/v2@v2.4.2 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2022-0635 | github.com/aws/aws-sdk-go@v1.55.5 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2022-0646 | github.com/aws/aws-sdk-go@v1.55.5 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2025-3955 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2025-4020 | github.com/nwaples/rardecode/v2@v2.0.0-beta.4.0.20241112120701-034e449c6e78 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-4602 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-4864 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-4950 | github.com/valyala/fasthttp@v1.37.1-0.20220607072126-8a320890c08d | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-4962 | golang.org/x/image@v0.19.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-4970 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5005 | golang.org/x/crypto@v0.46.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5015 | golang.org/x/crypto@v0.46.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5016 | golang.org/x/crypto@v0.46.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5024 | golang.org/x/sys@v0.39.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5033 | golang.org/x/crypto@v0.46.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5038 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5676 | github.com/quic-go/quic-go@v0.55.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5775 | github.com/go-chi/chi/v5@v5.0.12 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5777 | github.com/go-chi/chi/v5@v5.0.12 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5932 | golang.org/x/crypto@v0.46.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5942 | golang.org/x/net@v0.48.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6181 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6182 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6183 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6184 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6185 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6186 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6187 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6188 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6189 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6190 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6191 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6195 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6196 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6197 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6199 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6441 | google.golang.org/grpc@v1.79.3 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6457 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6458 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6459 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6461 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6463 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6604 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6866 | golang.org/x/net@v0.48.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6911 | github.com/mark3labs/mcp-go@v0.48.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2024-3005 | github.com/docker/docker@v26.1.4+incompatible | vulnerable_code_not_present | not_exploitable | vulnerable_symbol_absent | cleared |
| kubeedge | GO-2026-4887 | github.com/docker/docker@v26.1.4+incompatible | vulnerable_code_not_present | not_exploitable | vulnerable_symbol_absent | cleared |
| kubeedge | GO-2026-5021 | golang.org/x/crypto@v0.36.0 | vulnerable_code_not_present | not_exploitable | vulnerable_symbol_absent | cleared |
| kubeedge | GO-2022-0619 | github.com/emicklei/go-restful/v3@v3.7.5-0.20220308211933-7c971ca4d0fd | vulnerable_code_not_in_execute_path | undetermined | advisory_time_limit | not cleared: named reason |
| kubeedge | GO-2024-2631 | gopkg.in/square/go-jose.v2@v2.6.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2025-3488 | golang.org/x/oauth2@v0.23.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2025-3802 | helm.sh/helm/v3@v3.17.4 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2025-4096 | github.com/opencontainers/runc@v1.2.1 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2025-4097 | github.com/opencontainers/runc@v1.2.1 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2025-4116 | golang.org/x/crypto@v0.36.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2025-4134 | golang.org/x/crypto@v0.36.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2025-4135 | golang.org/x/crypto@v0.36.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-4440 | golang.org/x/net@v0.37.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-4441 | golang.org/x/net@v0.37.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-4610 | github.com/docker/cli@v25.0.1+incompatible | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-4883 | github.com/docker/docker@v26.1.4+incompatible | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-4942 | github.com/distribution/distribution/v3@v3.0.0-20221208165359-362910506bc2 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5005 | golang.org/x/crypto@v0.36.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5006 | golang.org/x/crypto@v0.36.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5014 | golang.org/x/crypto@v0.36.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5015 | golang.org/x/crypto@v0.36.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5016 | golang.org/x/crypto@v0.36.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5024 | golang.org/x/sys@v0.31.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5025 | golang.org/x/net@v0.37.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5027 | golang.org/x/net@v0.37.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5028 | golang.org/x/net@v0.37.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5029 | golang.org/x/net@v0.37.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5030 | golang.org/x/net@v0.37.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5033 | golang.org/x/crypto@v0.36.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5435 | helm.sh/helm/v3@v3.17.4 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5617 | github.com/docker/docker@v26.1.4+incompatible | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5668 | github.com/docker/docker@v26.1.4+incompatible | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5746 | github.com/docker/docker@v26.1.4+incompatible | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5841 | github.com/klauspost/compress@v1.16.7 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5879 | oras.land/oras-go/v2@v2.5.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5880 | oras.land/oras-go/v2@v2.5.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5882 | oras.land/oras-go/v2@v2.5.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-5942 | golang.org/x/net@v0.37.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-6094 | github.com/google/cel-go@v0.22.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-6107 | go.etcd.io/etcd/client/pkg/v3@v3.5.16 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-6303 | golang.org/x/crypto@v0.36.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-6441 | google.golang.org/grpc@v1.67.1 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-6604 | stdlib@v1.25.14 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-6629 | golang.org/x/text@v0.23.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-6778 | github.com/docker/distribution@v2.8.3+incompatible | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-6860 | golang.org/x/net@v0.37.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2026-6866 | golang.org/x/net@v0.37.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| netbird | GO-2026-4887 | github.com/docker/docker@v28.0.1+incompatible | vulnerable_code_not_present | not_exploitable | vulnerable_symbol_absent | cleared |
| netbird | GO-2024-2631 | gopkg.in/square/go-jose.v2@v2.6.0 | vulnerable_code_not_in_execute_path | undetermined | advisory_time_limit | not cleared: named reason |
| netbird | GO-2026-4883 | github.com/docker/docker@v28.0.1+incompatible | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| netbird | GO-2026-5158 | go.opentelemetry.io/otel@v1.43.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| netbird | GO-2026-5543 | github.com/Azure/go-ntlmssp@v0.1.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| netbird | GO-2026-5617 | github.com/docker/docker@v28.0.1+incompatible | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| netbird | GO-2026-5668 | github.com/docker/docker@v28.0.1+incompatible | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| netbird | GO-2026-5746 | github.com/docker/docker@v28.0.1+incompatible | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| netbird | GO-2026-5932 | golang.org/x/crypto@v0.55.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| netbird | GO-2026-6179 | golang.org/x/mod@v0.39.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| netbird | GO-2026-6180 | golang.org/x/mod@v0.39.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| netbird | GO-2026-6441 | google.golang.org/grpc@v1.80.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| netbird | GO-2026-6686 | github.com/moby/sys/user@v0.3.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| netbird | GO-2026-6860 | golang.org/x/net@v0.58.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| netbird | GO-2026-6866 | golang.org/x/net@v0.58.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| netbird | GO-2026-6975 | go.opentelemetry.io/otel@v1.43.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| casdoor | GO-2022-0635 | github.com/aws/aws-sdk-go@v1.45.5 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| casdoor | GO-2022-0646 | github.com/aws/aws-sdk-go@v1.45.5 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| casdoor | GO-2024-2631 | gopkg.in/square/go-jose.v2@v2.6.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| casdoor | GO-2026-5932 | golang.org/x/crypto@v0.58.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
