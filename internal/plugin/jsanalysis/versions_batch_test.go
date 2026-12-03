package jsanalysis

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// batchLock installs express once, cookie at two versions, and a scoped package, so a batch over
// it holds a single-version name, a multi-version name and a scoped name.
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

// batchCoordinates covers found, multi-version, same-version-twice, scoped, differently-cased, an
// upper-case lockfile name requested in both cases, percent-encoded scoped, PURL-shaped, not found
// and empty coordinates.
var batchCoordinates = []string{
	"express", "EXPRESS", "cookie", "left-pad", "@acme/widget", "@ACME/Widget", "%40acme%2Fwidget",
	"pkg:npm/%40acme/widget@2.0.0", "JSONStream", "jsonstream", "missing", "",
}

// The batch answers, for every coordinate, the Found and Match the per-coordinate op gives, over
// trees that read cleanly and trees that do not. A divergence is a coordinate whose work-set
// decision would change.
func TestResolveDependencyVersionsBatchMatchesPerCoordinate(t *testing.T) {
	const whole = "FROM node:20\nWORKDIR /app\nCOPY . /app\nRUN npm install\n"
	tests := []struct {
		name   string
		files  map[string]string
		strict bool
	}{
		{"lockfile with single, multi-version and scoped coordinates", map[string]string{"package-lock.json": batchLock}, false},
		{"unparseable lockfile beside a readable one", map[string]string{"package-lock.json": batchLock, "sub/package-lock.json": "{not json"}, false},
		{"installed copy of a coordinate the lock holds", map[string]string{"package-lock.json": batchLock, "node_modules/express/package.json": `{"name":"express","version":"4.19.0"}`}, false},
		{"installed copy of a coordinate the lock lacks", map[string]string{"package-lock.json": batchLock, "node_modules/missing/package.json": `{"name":"missing","version":"1.0.0"}`}, false},
		{"no lockfile seeds the declared dependencies", map[string]string{"package.json": `{"name":"app","dependencies":{"express":"^4.18.0","@acme/widget":"^2.0.0"}}`}, false},
		{"install under an assumption, not strict", map[string]string{"package-lock.json": batchLock, "Dockerfile": whole}, false},
		{"install under an assumption, strict", map[string]string{"package-lock.json": batchLock, "Dockerfile": whole}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := writeLockTree(t, tt.files)
			got, err := ResolveDependencyVersionsBatch(context.Background(), plugin.ResolveVersionsBatchRequest{BuildDir: dir, Coordinates: batchCoordinates, Strict: tt.strict})
			if err != nil {
				t.Fatalf("ResolveDependencyVersionsBatch: %v", err)
			}
			if len(got.Matches) != len(batchCoordinates) {
				t.Errorf("batch holds %d entries, want one per requested coordinate (%d)", len(got.Matches), len(batchCoordinates))
			}
			for _, c := range batchCoordinates {
				one, err := ResolveDependencyVersions(context.Background(), plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: c, Strict: tt.strict})
				if err != nil {
					t.Fatalf("ResolveDependencyVersions(%q): %v", c, err)
				}
				want := plugin.DependencyVersionMatch{Found: one.Found, Match: one.Match}
				if !reflect.DeepEqual(got.Matches[c], want) {
					t.Errorf("coordinate %q: batch = %+v, per-coordinate = %+v", c, got.Matches[c], want)
				}
			}
		})
	}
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
