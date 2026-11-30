package jsanalysis

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// TestResolveVersions_SurfaceCause: a tool_failure an install surface causes names, relative to
// the build root, the surfaces the script-install rule withheld on and those left unread, in
// paths and fixed text only. A result no install surface withholds carries no cause.
func TestResolveVersions_SurfaceCause(t *testing.T) {
	const (
		lock = `{"name":"app","lockfileVersion":3,"packages":{` +
			`"":{"name":"app","version":"1.0.0","dependencies":{"express":"4.19.2"}},` +
			`"node_modules/express":{"version":"4.19.2"}}}`
		pkg = `{"name":"app","version":"1.0.0","dependencies":{"express":"4.19.2"}}`
		// www is the shape of airflow/www: a frontend under a Python tree with its own manifest,
		// yarn lock and package scripts.
		wwwPkg   = `{"name":"www","version":"1.0.0","dependencies":{"express":"^4.18.0"},"scripts":{"build":"webpack","%s":"%s"}}`
		wwwLock  = "# yarn lockfile v1\n\n\nexpress@^4.18.0:\n  version \"4.18.2\"\n"
		withheld = " may install a package no lockfile read here names"
	)
	npm := func(extra map[string]string) map[string]string {
		files := map[string]string{"package.json": pkg, "package-lock.json": lock}
		for k, v := range extra {
			files[k] = v
		}
		return files
	}
	many := npm(nil)
	for i := range 7 {
		many[fmt.Sprintf("ci/step%d.sh", i)] = "yarn add left-pad\n"
	}
	tests := []struct {
		name   string
		files  map[string]string
		root   string
		strict bool
		want   string
	}{
		{name: "complete", files: npm(nil), want: ""},
		// No lock: the result is no_manifest, which the unread surface does not explain.
		{name: "no lock", files: map[string]string{"package.json": pkg, "svc/bun.lock": `{"lockfileVersion": 1}`}, want: ""},
		{
			name:  "airflow/www shape: a package script withholds",
			files: map[string]string{"setup.py": "from setuptools import setup\nsetup()\n", "airflow/www/package.json": fmt.Sprintf(wwwPkg, "format", "yarn add prettier"), "airflow/www/yarn.lock": wwwLock},
			want:  "install commands at airflow/www/package.json" + withheld,
		},
		{
			name:  "airflow/www shape: built from its own directory",
			files: map[string]string{"airflow/www/package.json": fmt.Sprintf(wwwPkg, "format", "yarn add prettier"), "airflow/www/yarn.lock": wwwLock},
			root:  "airflow/www",
			want:  "install commands at package.json" + withheld,
		},
		{
			name:  "two surfaces and an unread lock",
			files: npm(map[string]string{"install.sh": "npm install left-pad\n", "docker/Dockerfile": "FROM node:20\nRUN yarn add left-pad\n", "build/package-lock.json": lock}),
			want:  "install commands at docker/Dockerfile, install.sh" + withheld + "; build/package-lock.json was not read in full",
		},
		{
			name:  "unread surfaces only",
			files: npm(map[string]string{"svc/bun.lock": `{"lockfileVersion": 1}`, "vendor/x/package-lock.json": lock}),
			want:  "svc/bun.lock, vendor/x/package-lock.json were not read in full",
		},
		{
			name:  "more surfaces than a cause lists",
			files: many,
			want:  "install commands at ci/step0.sh, ci/step1.sh, ci/step2.sh, ci/step3.sh, ci/step4.sh and 2 more" + withheld,
		},
		{
			name:   "strict: an install taken to honour the lock",
			files:  npm(map[string]string{"Dockerfile": "FROM node:20\nWORKDIR /app\nCOPY . /app\nRUN npm install\n"}),
			strict: true,
			want:   "strict mode withholds an answer that assumes what an install command installs",
		},
		{
			name:   "strict: an install taken to be inactive",
			files:  npm(map[string]string{"scripts/setup.js": "const { execSync } = require('child_process')\nexecSync('npm install express@4.19.2', { stdio: 'inherit' })\n"}),
			strict: true,
			want:   "strict mode withholds an answer that assumes the install commands at scripts/setup.js are not active",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeLockTree(t, tc.files)
			if tc.root != "" {
				dir += "/" + tc.root
			}
			res, err := ResolveDependencyVersions(context.Background(), plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: "express", Strict: tc.strict})
			if err != nil {
				t.Fatal(err)
			}
			if res.Partiality.Cause != tc.want {
				t.Errorf("cause = %q, want %q", res.Partiality.Cause, tc.want)
			}
			if tc.want != "" && !slices.Contains(res.Partiality.Reasons, plugin.PartialReasonToolFailure) {
				t.Errorf("reasons = %v, want tool_failure", res.Partiality.Reasons)
			}
		})
	}
}

// TestResolveVersions_SurfaceCauseCached: the cause survives the run cache a scan always sets, on
// the walk that fills it and on the one that reads it back. The surface is removed between the
// passes, so only a read of the cached entry still names it.
func TestResolveVersions_SurfaceCauseCached(t *testing.T) {
	const want = "install commands at install.sh may install a package no lockfile read here names"
	dir := writeLockTree(t, map[string]string{
		"package.json":      `{"name":"app","version":"1.0.0","dependencies":{"express":"4.19.2"}}`,
		"package-lock.json": `{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0","dependencies":{"express":"4.19.2"}},"node_modules/express":{"version":"4.19.2"}}}`,
		"install.sh":        "npm install left-pad\n",
	})
	ctx := WithRunCacheDir(context.Background(), t.TempDir())
	for pass := range 2 {
		res, err := ResolveDependencyVersions(ctx, plugin.ResolveVersionsRequest{BuildDir: dir, Coordinate: "express"})
		if err != nil {
			t.Fatal(err)
		}
		if res.Partiality.Cause != want {
			t.Errorf("pass %d: cause = %q, want %q", pass, res.Partiality.Cause, want)
		}
		if err := os.Remove(filepath.Join(dir, "install.sh")); err != nil && pass == 0 {
			t.Fatal(err)
		}
	}
}

// TestSurfaceCause covers the cause's text for each combination the walk can report, including a
// withhold on the build's commands as a whole, which names no surface.
func TestSurfaceCause(t *testing.T) {
	for _, tc := range []struct {
		unread, on []string
		withheld   bool
		want       string
	}{
		{want: ""},
		{withheld: true, want: "an install command in the build may install a package no lockfile read here names"},
		{on: []string{"a.sh"}, withheld: true, want: "install commands at a.sh may install a package no lockfile read here names"},
		{unread: []string{"x.lock"}, want: "x.lock was not read in full"},
		{unread: []string{"x.lock", "y.lock"}, withheld: true, want: "an install command in the build may install a package no lockfile read here names; x.lock, y.lock were not read in full"},
	} {
		if got := surfaceCause(tc.unread, tc.on, tc.withheld); got != tc.want {
			t.Errorf("surfaceCause(%v, %v, %v) = %q, want %q", tc.unread, tc.on, tc.withheld, got, tc.want)
		}
	}
}
