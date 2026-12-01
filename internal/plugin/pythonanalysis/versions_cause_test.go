package pythonanalysis

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/internal/plugin/scriptsurface"
	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// TestResolveVersions_SurfaceCause: a run-wide tool_failure the version step reports for an install
// surface carries a Cause naming the surfaces, in paths and fixed text alone. The first case is
// bikeanjo@a7c42a5's shape: a Makefile runs bower from a variable.
func TestResolveVersions_SurfaceCause(t *testing.T) {
	manyMakefiles := map[string]string{"requirements.txt": "flask==2.0.0\n"}
	for i := range 7 {
		manyMakefiles[fmt.Sprintf("m%d/Makefile", i)] = "BOWER=./node_modules/bower/bin/bower\ndeps:\n\t${BOWER} install\n"
	}
	for _, tc := range []struct {
		name    string
		files   map[string]string
		coord   string // default flask
		strict  bool
		reasons []string
		cause   string
	}{
		{
			name:    "bower from a make variable",
			files:   map[string]string{"requirements.txt": "flask==2.0.0\n", "Makefile": "BOWER=./node_modules/bower/bin/bower\ndeps:\n\t${BOWER} install\n"},
			reasons: []string{plugin.PartialReasonToolFailure},
			cause:   "install commands at Makefile may install a package no manifest read here names",
		},
		{
			name:    "an unread lock",
			files:   map[string]string{"requirements.txt": "flask==2.0.0\n", "chart/Chart.lock": "dependencies: []\n"},
			reasons: []string{plugin.PartialReasonToolFailure},
			cause:   "chart/Chart.lock was not read in full",
		},
		{
			name:    "more surfaces than the cap",
			files:   manyMakefiles,
			reasons: []string{plugin.PartialReasonToolFailure},
			cause:   "install commands at m0/Makefile, m1/Makefile, m2/Makefile, m3/Makefile, m4/Makefile and 2 more may install a package no manifest read here names",
		},
		{
			name:    "a mypy config that installs stubs",
			files:   map[string]string{"requirements.txt": "flask==2.0.0\n", "ci/mypy.ini": "[mypy]\ninstall_types = True\n", "install.sh": "mypy --config-file ci/mypy.ini .\n"},
			reasons: []string{plugin.PartialReasonToolFailure},
			cause:   "install commands at ci/mypy.ini may install a package no manifest read here names",
		},
		{
			name:    "mypy --install-types in a script",
			files:   map[string]string{"requirements.txt": "flask==2.0.0\n", "install.sh": "mypy --install-types --non-interactive .\n"},
			reasons: []string{plugin.PartialReasonToolFailure},
			cause:   "install commands at install.sh may install a package no manifest read here names",
		},
		{
			name:    "a tool install before the pins",
			files:   map[string]string{"requirements.txt": "flask>=2\n", "install.sh": "pip install black && pip install -r requirements.txt\n"},
			reasons: []string{plugin.PartialReasonToolFailure},
			cause:   "install commands at install.sh may install a version of flask no manifest read here pins",
		},
		{
			name:    "a seeded distribution",
			files:   map[string]string{"requirements.txt": "flask==2.0.0\n"},
			coord:   "pip",
			reasons: []string{plugin.PartialReasonToolFailure},
			cause:   "the interpreter, or a venv the build creates, seeds pip at a version no manifest read here records",
		},
		{
			name:    "a tool install after the pins",
			files:   map[string]string{"requirements.txt": "flask==2.0.0\n", "install.sh": "pip install -r requirements.txt\npip install black\n"},
			reasons: []string{plugin.PartialReasonToolFailure},
			cause:   "install commands at install.sh may install a package no manifest read here names",
		},
		{
			name:    "a uv config the build names",
			files:   map[string]string{"pyproject.toml": exPyproject, "uv.lock": exUVLock, "install.sh": "# settings in uv.toml\nuv sync --frozen\n"},
			reasons: []string{plugin.PartialReasonToolFailure},
			cause:   "an install command in the build may install a package no manifest read here names",
		},
		{
			name:    "strict over an inactive install",
			files:   map[string]string{"pyproject.toml": exPyproject, "uv.lock": exUVLock, "myDockerfile": "FROM python:3.12\nWORKDIR /app\nCOPY . .\nRUN uv sync --frozen && pip install PyJWT==1.0.0\n"},
			strict:  true,
			reasons: []string{plugin.PartialReasonToolFailure},
			cause:   "strict mode withholds an answer that assumes the install commands at myDockerfile are not active",
		},
		{
			name:    "no manifest",
			files:   map[string]string{"Makefile": "BOWER=./node_modules/bower/bin/bower\ndeps:\n\t${BOWER} install\n"},
			reasons: []string{plugin.PartialReasonNoManifest},
		},
		{
			name:  "complete",
			files: map[string]string{"requirements.txt": "flask==2.0.0\n"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeTree(t, tc.files)
			coord := tc.coord
			if coord == "" {
				coord = "flask"
			}
			res, err := ResolveDependencyVersions(context.Background(), plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: coord, Strict: tc.strict})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(res.Partiality.Reasons, tc.reasons) {
				t.Fatalf("reasons = %v, want %v", res.Partiality.Reasons, tc.reasons)
			}
			if res.Partiality.Cause != tc.cause {
				t.Fatalf("cause = %q\nwant    %q", res.Partiality.Cause, tc.cause)
			}
		})
	}
}

// TestResolveVersions_SurfaceCauseCached: a run-cached second pass names the surfaces the first
// pass's walk withheld on, though the tree no longer holds them.
func TestResolveVersions_SurfaceCauseCached(t *testing.T) {
	for _, tc := range []struct {
		name, surface, body, reqs, want string
	}{
		{"withheld on", "Makefile", "BOWER=./node_modules/bower/bin/bower\ndeps:\n\t${BOWER} install\n", "flask==2.0.0\n",
			"install commands at Makefile may install a package no manifest read here names"},
		{"tool install", "install.sh", "pip install black && pip install -r requirements.txt\n", "flask>=2\n",
			"install commands at install.sh may install a version of flask no manifest read here pins"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{"requirements.txt": tc.reqs, tc.surface: tc.body})
			ctx := cachedCtx(t)
			req := plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: "flask"}
			first, err := ResolveDependencyVersions(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(dir, tc.surface)); err != nil {
				t.Fatal(err)
			}
			second, err := ResolveDependencyVersions(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			if first.Partiality.Cause != tc.want || second.Partiality.Cause != tc.want {
				t.Fatalf("causes = %q, %q; want %q for both", first.Partiality.Cause, second.Partiality.Cause, tc.want)
			}
		})
	}
}

func TestSurfaceCause(t *testing.T) {
	six := []string{"a", "b", "c", "d", "e", "f"}
	for _, tc := range []struct {
		name               string
		unread, withheldOn []string
		withheld           bool
		want               string
	}{
		{"nothing", nil, nil, false, ""},
		{"withheld on nothing named", nil, nil, true, "an install command in the build may install a package no manifest read here names"},
		{"withheld on one", nil, []string{"Makefile"}, true, "install commands at Makefile may install a package no manifest read here names"},
		{"one unread", []string{"x.lock"}, nil, false, "x.lock was not read in full"},
		{"two unread", []string{"x.lock", "y.lock"}, nil, false, "x.lock, y.lock were not read in full"},
		{"both", []string{"x.lock"}, []string{"Makefile"}, true, "install commands at Makefile may install a package no manifest read here names; x.lock was not read in full"},
		{"capped", six, nil, false, "a, b, c, d, e and 1 more were not read in full"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := surfaceCause(tc.unread, tc.withheldOn, tc.withheld); got != tc.want {
				t.Fatalf("surfaceCause = %q, want %q", got, tc.want)
			}
		})
	}
	if got, want := strictCause([]scriptsurface.Site{{Path: "Dockerfile", Line: 3}, {Path: "Dockerfile", Line: 9}, {Path: "ci.sh"}}), "strict mode withholds an answer that assumes the install commands at Dockerfile, ci.sh are not active"; got != want {
		t.Fatalf("strictCause = %q, want %q", got, want)
	}
	if got := strictCause(nil); got != "" {
		t.Fatalf("strictCause(nil) = %q, want empty", got)
	}
}
