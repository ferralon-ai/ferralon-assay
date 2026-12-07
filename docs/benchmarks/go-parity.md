# Go parity benchmark: Assay vs govulncheck

This benchmark compares Assay's Go verdicts with govulncheck's on four open-source repositories. It asks one question. Of the advisories govulncheck marks `not_affected`, how many does Assay clear, and why does Assay leave each of the others uncleared? Its scoring also checks that Assay never clears an advisory that govulncheck finds reachable at the symbol level. In the run below, Assay assessed none of those advisories, so that check is not exercised (see Results).

Every input below is pinned, but one of them is not published: the govulncheck database snapshot. The run's raw reports are not published either. Rerunning these commands reproduces the method, not these numbers. Against the current database, the `not_affected` denominators and the symbol-reachable sets will differ. Which advisories Assay reaches before its scan time limit also depends on how fast the runner is, so the cleared and cut-short counts vary between runs and between runners.

## Pins

| Item | Pin |
|---|---|
| Assay | ferralon-assay `fb239aa27be1092cb919afcaf8754ba8665eb6fa` |
| govulncheck | `golang.org/x/vuln/cmd/govulncheck@v1.10.0` |
| govulncheck database | a snapshot of `https://vuln.go.dev/vulndb.zip`, sha256 `a71565a40a0bd2bf5b1b46bcc333df3c4645ea7543c559d87350889c35702674`. Its `index/db.json` `modified` is `2026-11-24T15:56:00Z`. That URL serves the current database, so a later download will not match this hash, and the snapshot itself is not published. The snapshot is unzipped into a directory and read with `-db file://`. |
| Advisory corpus | `ferralon-ai/vulnerability-corpus@corpus-82421d783b11`, policy `full`. The bundle `full.jsonl.gz` has 169100 advisories, sha256 `1def2cd93f0c8ec52a5ac5e274aeec9be34d9d4cc651ac044626f62e0fd97485`. |
| Build target | linux/amd64, `./...` from the repository root, cgo on, `GOTOOLCHAIN=local` |
| Assay limits | defaults: a 15m scan time limit (`SCAN_TIMEOUT=15m`), of which 90s is held back for publishing the report, leaving 13m30s for analysis. The per-advisory cap is a third of the scan limit, 5m. |
| Runner | an aarch64 Linux VM (Colima, `vz`) on Apple silicon, with 8 CPUs and 12 GiB of memory. The linux/amd64 image runs under Rosetta translation. `GOMAXPROCS` is unset, so Go uses all 8 CPUs. |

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

Build the image and unpack the database snapshot on the host. Then start a container with the Assay checkout at the pinned commit mounted read-only. Every remaining command runs inside that container.

```sh
docker build --platform linux/amd64 -t go-parity .        # the Dockerfile above
echo "a71565a40a0bd2bf5b1b46bcc333df3c4645ea7543c559d87350889c35702674  vulndb.zip" | sha256sum -c -
mkdir db && unzip -q vulndb.zip -d db
docker run --rm -it --platform linux/amd64 \
  -v "$PWD/ferralon-assay:/src:ro" -v "$PWD/db:/db:ro" -v "$PWD/out:/out" -v go-parity-work:/work \
  go-parity bash
```

Inside the container:

```sh
BIN=/work/bin DB=/db COSIGN=/work/cosign FETCH=/work/corpus-fetch
mkdir -p $BIN $COSIGN $FETCH
```

Build Assay and fetch and verify the corpus. The build runs from the Assay checkout. The corpus fetch runs from `/work`, because it runs git in its working directory:

```sh
cd /src
ld="-s -w -X github.com/ferralon-ai/ferralon-assay/internal/brand.Version=main-fb239aa27be1"
export GOFLAGS=-buildvcs=false GOTOOLCHAIN=local PATH=/usr/local/go1.26.10/bin:$PATH
CGO_ENABLED=0 go build -trimpath -ldflags "$ld" -o $BIN/ferralon-assay ./cmd/ferralon-assay
for lang in go python js java dotnet kotlin; do
  CGO_ENABLED=0 go build -trimpath -ldflags "$ld" -o $BIN/assay-plugin-$lang ./cmd/assay-plugin-$lang
done
cd /work
DEST=$COSIGN bash /src/scripts/install-cosign.sh
PATH=$COSIGN:$PATH DEST=$FETCH CORPUS_REPO=ferralon-ai/vulnerability-corpus CORPUS_REF=corpus-82421d783b11 \
  CORPUS_POLICY=full CORPUS_SIGNER_IDENTITY=ferralon-intel-publisher@ferralon.iam.gserviceaccount.com \
  CORPUS_SIGNER_ISSUER=https://accounts.google.com GITHUB_OUTPUT=$FETCH/out bash /src/scripts/fetch-corpus-bundle.sh
mkdir -p $BIN/corpus && mv $FETCH/full.jsonl.gz $FETCH/signals.json.gz $BIN/corpus/
```

These binaries were built in the image above, so the sha256 values reproduce only from that build:

| Binary | sha256 |
|---|---|
| ferralon-assay | `57f1ec946b11418cdb3972b78157dad16d9bc794e3388862981b8149883ef72b` |
| assay-plugin-go | `144f4fa2ebf00adeff034bb1dd4f9ce0014ae89f4e2d61cec8767568356ebcee` |

Run both tools on each repository, one after another. For each one, set `NAME`, `OWNER_REPO`, `COMMIT` and `TOOLCHAIN` from the repository table:

```sh
REPO=/work/repos/$NAME OUT=/out/$NAME
git clone -q --filter=blob:none https://github.com/$OWNER_REPO.git $REPO
git -C $REPO checkout -q --detach $COMMIT
unset GOFLAGS
export GOTOOLCHAIN=local PATH=/usr/local/$TOOLCHAIN/bin:$BIN:$PATH
(cd $REPO && go mod download)
BIN_DIR=$BIN TARGET_DIR=$REPO OUT_DIR=$OUT/assay POLICY=full SUBJECT_REPO=$OWNER_REPO REVISION= \
  MEASURE_PEAK=true SCAN_TIMEOUT=15m \
  CORPUS_SIGNER_IDENTITY=ferralon-intel-publisher@ferralon.iam.gserviceaccount.com \
  CORPUS_SIGNER_ISSUER=https://accounts.google.com bash /src/floor/scan.sh
cd $REPO
govulncheck -db file://$DB -format openvex ./... > $OUT/govulncheck.openvex
govulncheck -db file://$DB -format json    ./... > $OUT/govulncheck.json
```

**Scoring.**
- The denominator is every OpenVEX statement govulncheck marks `not_affected`, for each module it names.
- Each statement is matched to Assay's report row for the same advisory, by the row's ID or one of its aliases, and the same module. A row Assay did not assess (cut short by the scan limit, or stopped at the per-advisory cap) carries no module, so it matches by ID or alias alone.
- A statement counts as cleared when Assay's verdict is `not_exploitable` or `disqualified`.
- The safety check uses govulncheck's JSON output. Any advisory and module pair with a finding whose first trace frame names a function counts as symbol-reachable, and Assay must clear none of those pairs.

## Results

| Repository | Assay rows | Assay verdicts (`reachable_candidate` / `not_exploitable` / `disqualified` / `undetermined`) | Cut short by the scan limit | govulncheck symbol-reachable pairs | govulncheck `not_affected` | Cleared by Assay | Peak RSS (GiB) |
|---|---|---|---|---|---|---|---|
| alist | 430 | 0 / 5 / 238 / 187 | 185 | 99 | 59 | 3 | 9.1 |
| kubeedge | 541 | 0 / 10 / 299 / 232 | 219 | 65 | 47 | 3 | 9.7 |
| netbird | 450 | 0 / 32 / 331 / 87 | 84 | 25 | 16 | 1 | 9.9 |
| **Total** | | | | **189** | **122** | **7 (5.7%)** | |
| casdoor (not counted) | 435 | 0 / 0 / 0 / 435 | 435 | not measured | 4 | 0 | 8.2 |

- Assay cleared 7 of govulncheck's 122 `not_affected` rows.
- Of the other 115 rows:
  - 114 were never assessed because the scan reached its time limit;
  - 1 carries a named reason: netbird's GO-2024-2631 hit the per-advisory cap.
- This run does not exercise the safety check. Assay assessed none of the 189 advisory and module pairs govulncheck finds symbol-reachable: 187 were cut short by the scan limit, and 2 (on alist) hit the per-advisory cap. Assay cleared none of them, but it never reached them either. The same reason explains the zero `reachable_candidate` column.
- Both tools exited 0 on all three repositories.

**Where the scan time went.** The 15m scan limit is the binding constraint in this run. All four scans reached it, which leaves 13m30s for analysis after the publishing reserve. Most advisories are quick, but on each counted repository two or three ran for minutes. The scan stopped before it reached the rest. Assay's own timing lines show:

| Repository | Run-cache warm | Advisories assessed | p50 | p95 | Slowest advisories |
|---|---|---|---|---|---|
| alist | 1m53s | 245 | 34ms | 1.09s | CVE-2026-111497 5m20s, CVE-2026-41176 5m01s, CVE-2023-44487 2m01s |
| kubeedge | 3m05s | 322 | 294ms | 1.58s | CVE-2023-44487 3m45s, GHSA-pmqp-h87c-mr78 3m05s |
| netbird | 3m07s | 366 | 193ms | 1.08s | GHSA-c5q2-7r4c-mv6g 5m01s, CVE-2023-44487 4m27s, CVE-2026-34040 3m37s |

The run-cache warm overlaps the advisory passes, so these times do not add up to the window. An advisory's time can exceed the 5m cap because the cap does not count time spent, during the warm, waiting on a shared run-cache entry another process is computing.

Three of those advisories hit the 5m per-advisory cap: alist's CVE-2026-111497 and CVE-2026-41176, and netbird's GHSA-c5q2-7r4c-mv6g (GO-2024-2631 above). These times were measured under Rosetta translation, and the host's swap was 40.4 of 42 GiB in use when the run started. A faster runner is likely to reach more advisories before the limit, though an advisory that runs to the cap costs 5m on any runner. This run measures only the default limit, and it says nothing about how many rows a longer limit would clear.

**Casdoor does not count as a measurement.** govulncheck's JSON run on casdoor was killed when the runner VM ran out of memory. The VM's kernel log shows `Out of memory: Killed process … (govulncheck)`. Without that output there is no symbol-reachable set to check Assay's clears against. Assay's scan failed in a different way. It exited 0, but it reached the time limit during disqualification discovery, before it assessed any advisory, so all 435 rows are cut short. Its log shows the reachability subprocess for CVE-2023-44487 killed during that phase. The kernel log records no out-of-memory kill for it; the only one is govulncheck's.

## Row ledger

Every row govulncheck marks `not_affected`, with Assay's verdict and, where it did not clear the row, the reason it gives. The reasons are:
- `scan_cut_short`: the scan reached its time limit before assessing this advisory.
- `advisory_time_limit`: the analysis of this one advisory ran past its per-advisory cap.
- `vulnerable_symbol_absent`: this is the basis for a clear.

Casdoor's rows are listed for completeness and are not counted.

| repo | advisory | module@version | govulncheck justification | Assay verdict | Assay reason | outcome |
|---|---|---|---|---|---|---|
| alist | GO-2026-5021 | golang.org/x/crypto@v0.46.0 | vulnerable_code_not_present | not_exploitable | vulnerable_symbol_absent | cleared |
| alist | GO-2026-5466 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | not_exploitable | vulnerable_symbol_absent | cleared |
| alist | GO-2026-5596 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | not_exploitable | vulnerable_symbol_absent | cleared |
| alist | GO-2022-0470 | github.com/blevesearch/bleve/v2@v2.4.2 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2022-0635 | github.com/aws/aws-sdk-go@v1.55.5 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2022-0646 | github.com/aws/aws-sdk-go@v1.55.5 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2024-2631 | gopkg.in/square/go-jose.v2@v2.6.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2025-3955 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2025-4006 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2025-4020 | github.com/nwaples/rardecode/v2@v2.0.0-beta.4.0.20241112120701-034e449c6e78 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2025-4233 | github.com/quic-go/quic-go@v0.55.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-4342 | stdlib@v1.25.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-4602 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-4864 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-4950 | github.com/valyala/fasthttp@v1.37.1-0.20220607072126-8a320890c08d | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-4962 | golang.org/x/image@v0.19.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-4970 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-4977 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-4981 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-4986 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5005 | golang.org/x/crypto@v0.46.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5006 | golang.org/x/crypto@v0.46.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5015 | golang.org/x/crypto@v0.46.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5016 | golang.org/x/crypto@v0.46.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5024 | golang.org/x/sys@v0.39.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5033 | golang.org/x/crypto@v0.46.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5038 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5676 | github.com/quic-go/quic-go@v0.55.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5775 | github.com/go-chi/chi/v5@v5.0.12 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5777 | github.com/go-chi/chi/v5@v5.0.12 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-5841 | github.com/klauspost/compress@v1.17.11 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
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
| alist | GO-2026-6443 | google.golang.org/grpc@v1.79.3 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6457 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6458 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6459 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6461 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6462 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6463 | github.com/rclone/rclone@v1.67.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6604 | stdlib@v1.25.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6866 | golang.org/x/net@v0.48.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
| alist | GO-2026-6911 | github.com/mark3labs/mcp-go@v0.48.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not cleared: scan cut short |
| kubeedge | GO-2024-3005 | github.com/docker/docker@v26.1.4+incompatible | vulnerable_code_not_present | not_exploitable | vulnerable_symbol_absent | cleared |
| kubeedge | GO-2026-4887 | github.com/docker/docker@v26.1.4+incompatible | vulnerable_code_not_present | not_exploitable | vulnerable_symbol_absent | cleared |
| kubeedge | GO-2026-5021 | golang.org/x/crypto@v0.36.0 | vulnerable_code_not_present | not_exploitable | vulnerable_symbol_absent | cleared |
| kubeedge | GO-2022-0619 | github.com/emicklei/go-restful/v3@v3.7.5-0.20220308211933-7c971ca4d0fd | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not cleared: scan cut short |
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
| casdoor | GO-2022-0635 | github.com/aws/aws-sdk-go@v1.45.5 | vulnerable_code_not_present | undetermined | scan_cut_short | not counted |
| casdoor | GO-2022-0646 | github.com/aws/aws-sdk-go@v1.45.5 | vulnerable_code_not_present | undetermined | scan_cut_short | not counted |
| casdoor | GO-2024-2631 | gopkg.in/square/go-jose.v2@v2.6.0 | vulnerable_code_not_in_execute_path | undetermined | scan_cut_short | not counted |
| casdoor | GO-2026-5932 | golang.org/x/crypto@v0.58.0 | vulnerable_code_not_present | undetermined | scan_cut_short | not counted |
