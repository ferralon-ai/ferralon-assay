package main

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// versionsLock installs express, cookie at two versions and a scoped package, so the coordinates
// hold a single-version name, a multi-version name, a scoped name and a name the build does not
// hold.
const versionsLock = `{"name":"app","lockfileVersion":3,"packages":{
  "": {"name":"app","version":"1.0.0","dependencies":{"express":"^4.18.0"}},
  "node_modules/express": {"version":"4.18.2"},
  "node_modules/@acme/widget": {"version":"2.0.0"},
  "node_modules/cookie": {"version":"0.7.1"},
  "node_modules/express/node_modules/cookie": {"version":"0.5.0"}}}`

// versionsTrees is the builds the version ops are asked about over the wire: complete, with an
// unparseable lock beside the root's, with an install surface strict withholds on, and lockless.
func versionsTrees() map[string]map[string]string {
	complete := func(extra map[string]string) map[string]string {
		out := map[string]string{"package.json": `{"name":"app","version":"1.0.0","dependencies":{"express":"^4.18.0"}}`, "package-lock.json": versionsLock}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	return map[string]map[string]string{
		"complete":         complete(nil),
		"unparseable lock": complete(map[string]string{"legacy/package.json": `{"name":"legacy"}`, "legacy/yarn.lock": "\x00\x01 not a yarn lockfile {{{\n"}),
		"install surface":  complete(map[string]string{"Dockerfile": "FROM node:20\nWORKDIR /app\nCOPY . /app\nRUN npm install\n"}),
		"no lock":          {"package.json": `{"name":"app","version":"1.0.0","dependencies":{"express":"^4.18.0"}}`},
	}
}

// versionsCoordinates is the coordinates the version ops are asked about: found, multi-version,
// PURL-shaped, not found, and spellings a per-name request may use that normalize to another, a
// percent-encoded scope and a different case, with a coordinate repeated.
var versionsCoordinates = []string{"express", "cookie", "pkg:npm/express@4.18.2", "missing", "%40acme%2Fwidget", "EXPRESS", "express"}

// versionRequests is every version request asked of dir: each coordinate alone and all of them in a
// batch, strict and not.
func versionRequests(dir string) []plugin.Request {
	var out []plugin.Request
	for _, strict := range []bool{false, true} {
		for _, c := range versionsCoordinates {
			out = append(out, plugin.Request{Op: plugin.OpResolveVersions, ResolveVersions: &plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: c, Strict: strict}})
		}
		out = append(out, plugin.Request{Op: plugin.OpResolveVersionsBatch, ResolveVersionsBatch: &plugin.ResolveVersionsBatchRequest{BuildDir: dir, Coordinates: versionsCoordinates, Strict: strict}})
	}
	return out
}

// versionEntries is the version reads' entries in dir, each by name with its file.
func versionEntries(t *testing.T, dir string) map[string]os.FileInfo {
	t.Helper()
	out := map[string]os.FileInfo{}
	for n, fi := range runCacheEntries(t, dir) {
		if strings.HasPrefix(n, "versions-") {
			out[n] = fi
		}
	}
	return out
}

// TestVersionsRunCacheOverTheWire pins, over the protocol the host speaks and with the run cache
// reaching the analyzer the way the host passes it, that once the warm or a first op has stored a
// build's version read, every version op answers as it does from a cold cache and finds that entry:
// none is replaced and none is added, whatever the coordinate and strict.
func TestVersionsRunCacheOverTheWire(t *testing.T) {
	for name, files := range versionsTrees() {
		dir := writeTree(t, files)
		reqs := versionRequests(dir)
		for _, fill := range []struct {
			name string
			req  plugin.Request
		}{
			{"warm", plugin.Request{Op: plugin.OpWarmRunCache, WarmRunCache: &plugin.WarmRunCacheRequest{BuildDir: dir}}},
			{"first op", plugin.Request{Op: plugin.OpResolveVersions, ResolveVersions: &plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: "left-pad"}}},
		} {
			t.Run(name+", "+fill.name, func(t *testing.T) {
				var cold []plugin.Response
				for _, req := range reqs {
					t.Setenv(envRunCacheDir, t.TempDir())
					cold = append(cold, roundTrip(t, req))
				}

				cache := t.TempDir()
				t.Setenv(envRunCacheDir, cache)
				roundTrip(t, fill.req)
				filled := versionEntries(t, cache)
				if len(filled) != 1 {
					t.Fatalf("the %s stored version reads %v, want one", fill.name, filled)
				}
				for i, req := range reqs {
					if got := roundTrip(t, req); !reflect.DeepEqual(got, cold[i]) {
						t.Errorf("%s %+v from the filled cache:\n%+v\nwant, as from a cold cache,\n%+v", req.Op, req, got, cold[i])
					}
				}
				for n, fi := range versionEntries(t, cache) {
					was, ok := filled[n]
					switch {
					case !ok:
						t.Errorf("a version op stored %s after the %s", n, fill.name)
					case !os.SameFile(was, fi):
						t.Errorf("a version op replaced the %s's %s", fill.name, n)
					}
				}
			})
		}
	}
}

// wirePlugin answers the version ops by running each request through the binary's run(), counting
// the per-name requests that reach it.
type wirePlugin struct {
	plugin.StubPlugin
	t       *testing.T
	mu      sync.Mutex
	perName int
}

func (p *wirePlugin) ResolveDependencyVersions(_ context.Context, req plugin.ResolveVersionsRequest) (plugin.DependencyVersionResult, error) {
	p.mu.Lock()
	p.perName++
	p.mu.Unlock()
	return *roundTrip(p.t, plugin.Request{Op: plugin.OpResolveVersions, ResolveVersions: &req}).VersionResult, nil
}

func (p *wirePlugin) ResolveDependencyVersionsBatch(_ context.Context, req plugin.ResolveVersionsBatchRequest) (plugin.ResolveVersionsBatchResult, error) {
	return *roundTrip(p.t, plugin.Request{Op: plugin.OpResolveVersionsBatch, ResolveVersionsBatch: &req}).VersionBatch, nil
}

// TestMemoSeedFromWireBatch pins the host memo's seed against the analyzer itself: after a batch,
// every coordinate's per-name request, in whatever spelling the batch was asked, finds the entry the
// batch seeded, so it never reaches the analyzer, and that entry DeepEquals the analyzer's own
// per-name answer.
func TestMemoSeedFromWireBatch(t *testing.T) {
	t.Setenv(envRunCacheDir, "")
	for name, files := range versionsTrees() {
		dir := writeTree(t, files)
		for _, strict := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, strict %v", name, strict), func(t *testing.T) {
				analyzer := &wirePlugin{t: t}
				memo := plugin.Memoize(analyzer)
				if _, err := memo.(plugin.VersionsBatcher).ResolveDependencyVersionsBatch(context.Background(),
					plugin.ResolveVersionsBatchRequest{BuildDir: dir, Coordinates: versionsCoordinates, Strict: strict}); err != nil {
					t.Fatal(err)
				}
				for _, c := range versionsCoordinates {
					req := plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: c, Strict: strict}
					before := analyzer.perName
					got, err := memo.ResolveDependencyVersions(context.Background(), req)
					if err != nil {
						t.Fatal(err)
					}
					if n := analyzer.perName - before; n != 0 {
						t.Errorf("the per-name request for %q reached the analyzer %d times after the batch, want 0", c, n)
					}
					want, err := analyzer.ResolveDependencyVersions(context.Background(), req)
					if err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(got, want) {
						t.Errorf("seeded %q:\n%+v\nwant the analyzer's per-name answer\n%+v", c, got, want)
					}
				}
			})
		}
	}
}
