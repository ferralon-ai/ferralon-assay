package jsanalysis

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// batchLock installs express once, cookie at two versions, a scoped package and a legacy
// upper-case name, so a batch over it holds a single-version name, a multi-version name, a scoped
// name and a name whose lockfile spelling differs from its normalized one.
const batchLock = `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "app", "version": "1.0.0", "dependencies": { "express": "^4.18.0" } },
    "node_modules/express": { "version": "4.18.2" },
    "node_modules/cookie": { "version": "0.7.1" },
    "node_modules/express/node_modules/cookie": { "version": "0.5.0" },
    "node_modules/@acme/widget": { "version": "2.0.0" },
    "node_modules/JSONStream": { "version": "1.3.5" },
    "node_modules/left-pad": { "version": "1.3.0" },
    "node_modules/left-pad/node_modules/left-pad": { "version": "1.3.0" }
  }
}`

// batchPackageJSON declares what batchLock records for the root project, so the lock covers the tree.
const batchPackageJSON = `{"name":"app","version":"1.0.0","dependencies":{"express":"^4.18.0"}}`

// batchWorkspaceLock records the root and a tools workspace.
const batchWorkspaceLock = `{"name":"app","lockfileVersion":3,"packages":{
  "": {"name":"app","dependencies":{"express":"^4.18.0"}},
  "tools": {"name":"tool","dependencies":{"express":"^4.18.0"}},
  "node_modules/express": {"version":"4.18.2"},
  "node_modules/tool": {"resolved":"tools","link":true}}}`

// batchCoordinates covers found, differently-cased, multi-version, same-version-twice, scoped
// (plain, differently cased, percent-encoded and PURL-shaped), an upper-case lockfile name
// requested in both cases, a project's own name, not found and empty coordinates.
var batchCoordinates = []string{
	"express", "EXPRESS", "cookie", "left-pad", "@acme/widget", "@ACME/Widget", "%40acme%2Fwidget",
	"pkg:npm/%40acme/widget@2.0.0", "JSONStream", "jsonstream", "app", "tool", "missing", "",
}

// The batch answers every coordinate with the result the per-coordinate op gives, over trees that
// read cleanly and trees that do not, and the answer still holds after the wire. A divergence is a
// coordinate whose work-set decision, or whose memoized per-name answer, would change.
func TestResolveDependencyVersionsBatchMatchesPerCoordinate(t *testing.T) {
	const whole = "FROM node:20\nWORKDIR /app\nCOPY . /app\nRUN npm install\n"
	lock := map[string]string{"package.json": batchPackageJSON, "package-lock.json": batchLock}
	with := func(extra map[string]string) map[string]string {
		files := map[string]string{}
		for k, v := range lock {
			files[k] = v
		}
		for k, v := range extra {
			files[k] = v
		}
		return files
	}
	tests := []struct {
		name   string
		files  map[string]string
		strict bool
	}{
		{"lockfile with single, multi-version, scoped and upper-case coordinates", with(nil), false},
		{"unparseable lockfile beside a readable one", with(map[string]string{"sub/package-lock.json": "{not json"}), false},
		{"installed copy of a coordinate the lock holds", with(map[string]string{"node_modules/express/package.json": `{"name":"express","version":"4.19.0"}`}), false},
		{"installed copy of a coordinate the lock lacks", with(map[string]string{"node_modules/missing/package.json": `{"name":"missing","version":"1.0.0"}`}), false},
		{"installed upper-case copy", with(map[string]string{"node_modules/JSONStream/package.json": `{"name":"JSONStream","version":"1.3.4"}`}), false},
		{"yarn cache archive that could hold a coordinate", with(map[string]string{".yarn/cache/missing-npm-1.0.0-abc123.zip": "PK"}), false},
		{"nested workspace the lock records", map[string]string{"package.json": `{"name":"app","dependencies":{"express":"^4.18.0"}}`, "package-lock.json": batchWorkspaceLock, "tools/package.json": `{"name":"tool","dependencies":{"express":"^4.18.0"}}`}, false},
		{"nested project the lock does not record", with(map[string]string{"tools/package.json": `{"name":"tool","dependencies":{"express":"^4.18.0"}}`}), false},
		{"no lockfile seeds the declared dependencies", map[string]string{"package.json": `{"name":"app","dependencies":{"express":"^4.18.0","@acme/widget":"^2.0.0"}}`}, false},
		{"install under an assumption, not strict", with(map[string]string{"Dockerfile": whole}), false},
		{"install under an assumption, strict withholds", with(map[string]string{"Dockerfile": whole}), true},
	}
	var exhaustive, complete bool
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			dir := writeLockTree(t, tt.files)
			batch, err := ResolveDependencyVersionsBatch(ctx, plugin.ResolveVersionsBatchRequest{BuildDir: dir, Coordinates: batchCoordinates, Strict: tt.strict})
			if err != nil {
				t.Fatalf("ResolveDependencyVersionsBatch: %v", err)
			}
			wire := roundTrip(t, batch)
			for _, c := range batchCoordinates {
				want, err := ResolveDependencyVersions(ctx, plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: c, Strict: tt.strict})
				if err != nil {
					t.Fatalf("ResolveDependencyVersions(%q): %v", c, err)
				}
				exhaustive = exhaustive || want.Exhaustive
				complete = complete || want.MatchesComplete
				got, ok := batch.Result(c)
				if !ok {
					t.Fatalf("coordinate %q has no entry in the batch", c)
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("coordinate %q: rebuilt = %+v, per-coordinate = %+v", c, got, want)
				}
				gotWire, _ := wire.Result(c)
				if !reflect.DeepEqual(gotWire, roundTrip(t, want)) {
					t.Errorf("coordinate %q over the wire: rebuilt = %+v, per-coordinate = %+v", c, gotWire, roundTrip(t, want))
				}
			}
		})
	}
	if !exhaustive || !complete {
		t.Errorf("no fixture sets Exhaustive (%v) and MatchesComplete (%v): the comparison cannot see them", exhaustive, complete)
	}
}

// roundTrip is v as the host decodes it from the plugin's JSON.
func roundTrip[T any](t *testing.T, v T) T {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// A coordinate installed at two versions is UNRESOLVED in the batch, and one installed twice at the
// same version is resolved: dropping the multi-version rule from the batch path fails here.
func TestResolveDependencyVersionsBatchMultiVersion(t *testing.T) {
	dir := writeLockTree(t, map[string]string{"package-lock.json": batchLock})
	got, err := ResolveDependencyVersionsBatch(context.Background(), plugin.ResolveVersionsBatchRequest{BuildDir: dir, Coordinates: []string{"cookie", "left-pad", "missing"}})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		coordinate string
		want       plugin.DependencyVersionMatch
	}{
		{"cookie", plugin.DependencyVersionMatch{Found: true, Match: plugin.ResolvedDependency{Coordinate: "cookie", Source: "npm"}}},
		{"left-pad", plugin.DependencyVersionMatch{Found: true, Match: plugin.ResolvedDependency{Coordinate: "left-pad", Version: "1.3.0", Resolved: true, Source: "npm"}}},
		{"missing", plugin.DependencyVersionMatch{}},
	}
	for _, tt := range tests {
		m := got.Matches[tt.coordinate]
		if m.Found != tt.want.Found || m.Match.Resolved != tt.want.Match.Resolved || m.Match.Version != tt.want.Match.Version {
			t.Errorf("%s: got %+v, want found=%v resolved=%v version=%q", tt.coordinate, m, tt.want.Found, tt.want.Match.Resolved, tt.want.Match.Version)
		}
	}
}

// A build dir that cannot be read is an error of the whole batch, as it is for each coordinate.
func TestResolveDependencyVersionsBatchUnreadableBuildDir(t *testing.T) {
	gone := filepath.Join(t.TempDir(), "gone")
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{"missing": gone, "not a directory": file} {
		t.Run(name, func(t *testing.T) {
			if _, err := ResolveDependencyVersionsBatch(context.Background(), plugin.ResolveVersionsBatchRequest{BuildDir: dir, Coordinates: []string{"express"}}); err == nil {
				t.Fatal("batch over an unreadable build dir returned no error")
			}
			if _, err := ResolveDependencyVersions(context.Background(), plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: "express"}); err == nil {
				t.Fatal("per-coordinate op over an unreadable build dir returned no error")
			}
		})
	}
}
