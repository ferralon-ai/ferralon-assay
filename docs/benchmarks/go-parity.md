# Go parity benchmark: Assay vs govulncheck

This benchmark compares Assay's Go verdicts with govulncheck's on four open-source repositories. It asks one question. Of the advisories govulncheck marks `not_affected`, how many does Assay clear, and why does Assay leave each of the others uncleared? Its scoring also checks that Assay never clears an advisory that govulncheck finds reachable at the symbol level.

The two tools do not report the same set of advisories, so this is not a one-to-one comparison. govulncheck states a verdict only for advisories whose affected range covers the module version in the build. Assay reports every advisory in its corpus that names a module in the build, and records why each one does or does not apply. The last section counts the rows only Assay reports.

Every input below is pinned, but two are not published: the govulncheck database snapshot, and the run's raw reports. Rerunning these commands reproduces the method. Against a later database, the `not_affected` denominators and the symbol-reachable sets will differ.

## Pins

| Item | Pin |
|---|---|
| Assay | ferralon-assay `dd267ca612a4e740b628db94b264c91067563a30` |
| govulncheck | `golang.org/x/vuln/cmd/govulncheck@v1.10.0` |
| govulncheck database | a snapshot of `https://vuln.go.dev/vulndb.zip`, sha256 `2852263518bdd713669e9933f20b63e6574d361ef7849c77df4038d806bdbe80`. Its `index/db.json` `modified` is `2026-12-04T21:12:45Z`. That URL serves the current database, so a later download will not match this hash, and the snapshot itself is not published. The snapshot is unzipped into a directory and read with `-db file://`. |
| Assay's Go reachability | Assay's Go lane runs `golang.org/x/vuln` v1.9.0 as a library, as recorded in the `assay-plugin-go` build info. The run did not set `ASSAY_GO_VULN_DB`, so that library read its default database, `https://vuln.go.dev`, at scan time. That database is not pinned. |
| Advisory corpus | `ferralon-ai/vulnerability-corpus@corpus-82421d783b11`, policy `full`. The bundle `full.jsonl.gz` has 169100 advisories, sha256 `1def2cd93f0c8ec52a5ac5e274aeec9be34d9d4cc651ac044626f62e0fd97485`. |
| Build target | linux/amd64, `./...` from the repository root, cgo on, `GOTOOLCHAIN=local` |
| Assay limits | `SCAN_TIMEOUT=24h`, so no scan reached a time limit. No report row is cut short. |
| Runner | x86_64 Linux (Intel i7-10870H, 16 CPUs, 62 GiB of memory), Docker 29.1.3. The linux/amd64 image runs natively. |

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
echo "2852263518bdd713669e9933f20b63e6574d361ef7849c77df4038d806bdbe80  vulndb.zip" | sha256sum -c -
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
ld="-s -w -X github.com/ferralon-ai/ferralon-assay/internal/brand.Version=main-dd267ca612a4"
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
| ferralon-assay | `08d1930899edd9fa6c4943d134c0340718c9c7b074772bb525814cfa993790ac` |
| assay-plugin-go | `fbe4849d5cdccd77f5fabe177ec1b9356a35712af8f480838acd97ffde42dc44` |

Run both tools on each repository, one after another. For each one, set `NAME`, `OWNER_REPO`, `COMMIT` and `TOOLCHAIN` from the repository table:

```sh
REPO=/work/repos/$NAME OUT=/out/$NAME
git clone -q --filter=blob:none https://github.com/$OWNER_REPO.git $REPO
git -C $REPO checkout -q --detach $COMMIT
unset GOFLAGS
export GOTOOLCHAIN=local PATH=/usr/local/$TOOLCHAIN/bin:$BIN:$PATH
(cd $REPO && go mod download)
BIN_DIR=$BIN TARGET_DIR=$REPO OUT_DIR=$OUT/assay POLICY=full SUBJECT_REPO=$OWNER_REPO REVISION= \
  MEASURE_PEAK=true SCAN_TIMEOUT=24h \
  CORPUS_SIGNER_IDENTITY=ferralon-intel-publisher@ferralon.iam.gserviceaccount.com \
  CORPUS_SIGNER_ISSUER=https://accounts.google.com bash /src/floor/scan.sh
cd $REPO
govulncheck -db file://$DB -format openvex ./... > $OUT/govulncheck.openvex
govulncheck -db file://$DB -format json    ./... > $OUT/govulncheck.json
```

**Scoring.**
- The denominator is every OpenVEX statement govulncheck marks `not_affected`, for each module it names.
- Each statement is matched to Assay's report row for the same advisory, by the row's ID or one of its aliases, and the same module. A row that names no module (the standard library) matches by ID or alias alone.
- A statement with no Assay row for that advisory and module is not assessed, and is left out of the share.
- A statement counts as cleared when Assay's verdict is `not_exploitable` or `disqualified`.
- The safety check uses govulncheck's JSON output. Any advisory and module pair with a finding whose first trace frame names a function counts as symbol-reachable, and Assay must clear none of those pairs, whether matched by module or by ID alone.

## Results

Both tools exited 0 on all four repositories. Assay took 4 to 11 minutes per repository on this runner; govulncheck took 18 to 39 seconds.

| Repository | Assay rows | Assay verdicts (`reachable_candidate` / `not_exploitable` / `disqualified` / `undetermined`) | govulncheck symbol-reachable pairs | govulncheck `not_affected` | Assessed by Assay | Cleared by Assay | Share cleared |
|---|---|---|---|---|---|---|---|
| alist | 430 | 92 / 40 / 238 / 60 | 99 | 59 | 58 | 38 | 65.5% |
| kubeedge | 543 | 57 / 29 / 299 / 158 | 65 | 47 | 45 | 22 | 48.9% |
| netbird | 453 | 22 / 38 / 331 / 62 | 25 | 16 | 15 | 7 | 46.7% |
| casdoor | 435 | 18 / 33 / 322 / 62 | 20 | 4 | 3 | 3 | 100% |
| **Total** | **1861** | | **209** | **126** | **121** | **70** | **57.9%** |

- Assay cleared 70 of the 121 `not_affected` rows it assessed. Every clear is `not_exploitable` on the basis `vulnerable_symbol_absent`: the package that holds the vulnerable symbol is not imported by the build.
- All 70 clears are rows govulncheck justifies as `vulnerable_code_not_present`, 70 of the 77 such rows. Assay cleared none of the 44 assessed rows govulncheck justifies as `vulnerable_code_not_in_execute_path`. The next section gives the reason for each.
- Five statements have no Assay row for that module, and are not assessed. GO-2024-2631 names `gopkg.in/square/go-jose.v2` in all four repositories, and the corpus maps that advisory only to the go-jose v3 and v4 modules. On kubeedge, GO-2026-6778 names `github.com/docker/distribution`, and Assay's row names `github.com/distribution/distribution/v3`.

**Safety check: zero.** Assay cleared none of the 209 advisory and module pairs govulncheck finds symbol-reachable.
- 187 are `reachable_candidate` in Assay on the same module.
- 20 are `reachable_candidate` on a different module of the same advisory. For example, standard-library HTTP/2 advisories that Assay reports on `golang.org/x/net`.
- 2, both on netbird, are `undetermined` with the reason `receiver_behind_unset_field` (GO-2026-6963, GO-2026-6238).

## Why Assay leaves rows uncleared

Assay cleared or explained every assessed row. Each of the 51 uncleared rows is `undetermined` with a named reason:

| Reason | alist | kubeedge | netbird | casdoor | Total |
|---|---|---|---|---|---|
| `analysis_did_not_run` | 8 | 21 | 6 | 0 | 35 |
| `go_toolchain_not_scanned` | 11 | 1 | 0 | 0 | 12 |
| `vulnerable_symbol_unresolved` | 1 | 1 | 2 | 0 | 4 |

Of the 44 `vulnerable_code_not_in_execute_path` rows, 33 are `analysis_did_not_run` and 11 are `go_toolchain_not_scanned`.

The same reasons account for Assay's `undetermined` verdicts across all its rows, not only the ones govulncheck marks `not_affected`. Across the four reports there are 342:

| Reason | alist | kubeedge | netbird | casdoor | Total |
|---|---|---|---|---|---|
| `go_toolchain_not_scanned` | 37 | 52 | 31 | 31 | 151 |
| `analysis_did_not_run` | 20 | 51 | 18 | 0 | 89 |
| `package_version_unresolved` | 0 | 53 | 9 | 0 | 62 |
| `own_release_version_unknown` | 0 | 1 | 0 | 17 | 18 |
| `advisory_unknown_to_analyzer` | 2 | 0 | 0 | 13 | 15 |
| `vulnerable_symbol_unresolved` | 1 | 1 | 2 | 1 | 5 |
| `receiver_behind_unset_field` | 0 | 0 | 2 | 0 | 2 |

**`go_toolchain_not_scanned`.** The advisory is on the standard library, and Assay knows the subject's toolchain only as the minimum go.mod declares. It does not run standard-library reachability against a minimum. `floor/scan.sh` does not pass `-subject-go-version`, which supplies the exact release the build uses.

**`analysis_did_not_run`.** A limit Assay recorded for the whole program blocks a refutation that rests on "the vulnerable symbol is not reached".
- cgo, on alist (`mattn/go-sqlite3`, `cgofuse`), netbird (`mattn/go-sqlite3`, the wails/v3 webview, `client/ui`) and kubeedge (`mattn/go-sqlite3`). Assay does not read C code, so it cannot rule out a call from that code back into Go. The limit names the modules that code can reach, and blocks refutations on those modules only. A refutation that rests on "the package is not imported" is not blocked.
  - govulncheck does not read C code either. Its call graph starts from `main` and the `init` functions of a main package, and from the exported functions of the other packages it was asked to scan ([`internal/vulncheck/entries.go`](https://go.googlesource.com/vuln/+/refs/tags/v1.10.0/internal/vulncheck/entries.go) in v1.10.0). A function in a dependency that C calls through `//export` is not a starting point, so code reached only from C is outside the graph. Where that code is the only route to a vulnerable symbol, govulncheck reports `vulnerable_code_not_in_execute_path`; Assay records the limit and leaves the row `undetermined`.
- `plugin_load`, on all 51 of kubeedge's rows. The program reaches `plugin.Open` in kustomize's plugin loader (`vendor/sigs.k8s.io/kustomize/api/internal/plugins/loader/load_go_plugin.go`). A loaded plugin can call code the build never compiled, so this limit applies to every advisory. 31 of these rows also carry the cgo limit.
- One netbird row, on `gopkg.in/yaml.v3`, is blocked by a nested module (`client/internal/metrics/infra/ingest`) that Assay's Go lane does not load.

**`package_version_unresolved`.** Assay cannot place the module version against the advisory's range.
- kubeedge replaces 53 `k8s.io` modules with `github.com/kubeedge/kubernetes`, a fork with its own versions.
- netbird replaces `github.com/cloudflare/circl` with `codeberg.org/cunicu/circl` (4 rows). Five more rows are advisories on netbird itself whose records carry no affected version range.

**`own_release_version_unknown`.** The advisory is on the scanned project itself, and the checked-out commit carries no release tag, so Assay cannot tell whether the release is affected.

**`advisory_unknown_to_analyzer`.** Assay's embedded govulncheck library emitted no finding for the advisory, so Assay has no symbol-level evidence either way.

**`vulnerable_symbol_unresolved`.** The advisory names vulnerable symbols, and Assay did not locate and search every one of them in the affected package.

**`receiver_behind_unset_field`.** Every path Assay found reaches the vulnerable code through an interface call into a type the build creates only behind a `bool` struct field that no code in the build sets. The path stays as evidence. Assay does not treat the branch as dead, because code outside the build can set the field.

## Rows only Assay reports

Most of Assay's rows match no govulncheck statement for the same advisory and module:

| Assay verdict on rows govulncheck does not report | alist | kubeedge | netbird | casdoor | Total |
|---|---|---|---|---|---|
| `disqualified`, version outside the affected range | 238 | 299 | 331 | 322 | 1190 |
| `not_exploitable`, version outside the affected range for the declared toolchain or newer | 2 | 7 | 31 | 30 | 70 |
| `undetermined` | 40 | 135 | 52 | 62 | 289 |
| `reachable_candidate` | 0 | 0 | 1 | 1 | 2 |

- 36 of the 1190 disqualified rows are advisories absent from the govulncheck database snapshot (alist 3, kubeedge 16, netbird 9, casdoor 8).
- The two `reachable_candidate` rows are GO-2026-6974, which Assay attributes to `go.opentelemetry.io/otel/sdk` and govulncheck to `go.opentelemetry.io/otel/trace`.
- Of Assay's 189 `reachable_candidate` rows, 18 trace attacker-controlled input from a named entry point: alist 8 and kubeedge 1 from HTTP routes, netbird 8 from gRPC handlers, and casdoor 1. The rest show a call path only.
