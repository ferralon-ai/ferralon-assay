//go:build live

// This file is OPT-IN: it is excluded from the default `go test ./...` run by the `live`
// build tag. It builds the real cmd/assay-plugin-python binary and drives it through the Python
// client, as the host does.

package plugin

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestLivePython_WarmRunCacheKeyParity pins, through the Python client and the real plugin binary,
// that every advisory op after a warm finds the warm's build-keyed entries: none is added and none
// replaced, whatever the advisory's request fields hold. The run cache travels to each subprocess
// on its environment, so a per-call difference there would show as a new entry.
func TestLivePython_WarmRunCacheKeyParity(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "assay-plugin-python")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/ferralon-ai/ferralon-assay/cmd/assay-plugin-python").CombinedOutput(); err != nil {
		t.Fatalf("go build assay-plugin-python: %v\n%s", err, out)
	}
	build := t.TempDir()
	for rel, content := range map[string]string{
		"app.py":           "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/x')\ndef handle():\n    return sink(1)\n\ndef sink(v):\n    return v\n",
		"myapp/use.py":     "import jwt\n\ndef issue(c):\n    return jwt.encode(c)\n",
		"requirements.txt": "pyjwt==2.0.0\nflask>=2.0\n",
	} {
		p := filepath.Join(build, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cache := t.TempDir()
	p, err := NewPythonPlugin(WithPythonBinaryPath(bin), WithPythonRunCacheDir(cache))
	if err != nil {
		t.Fatal(err)
	}
	entries := func() map[string]os.FileInfo {
		des, err := os.ReadDir(cache)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]os.FileInfo{}
		for _, de := range des {
			n := de.Name()
			if i := strings.LastIndex(n, "-"); i >= 0 && slices.Contains([]string{"callgraph", "index", "ingress"}, n[:i]) {
				fi, err := os.Stat(filepath.Join(cache, n))
				if err != nil {
					t.Fatal(err)
				}
				out[n] = fi
			}
		}
		return out
	}

	ctx := context.Background()
	res, supported, err := WarmRunCache(ctx, p, WarmRunCacheRequest{BuildDir: build})
	if err != nil || !supported || len(res.Steps) != 3 {
		t.Fatalf("warm = %+v, supported %v, err %v", res, supported, err)
	}
	warmed := entries()
	if len(warmed) != 3 {
		t.Fatalf("the warm stored %v, want a callgraph, index and ingress entry", warmed)
	}

	for _, vuln := range []string{"PYSEC-2099-1", "PYSEC-2099-2"} {
		if _, err := p.ResolveDependencySymbols(ctx, ResolveSymbolsRequest{BuildDir: build, PURL: "pkg:pypi/pyjwt", AdvisorySymbols: []string{"jwt.encode"}, VulnID: vuln, Package: "pyjwt", DependencyCache: "/deps/" + vuln}); err != nil {
			t.Fatal(err)
		}
		if _, err := p.IndexSymbols(ctx, IndexSymbolsRequest{BuildDir: build}); err != nil {
			t.Fatal(err)
		}
		if _, err := p.FindIngresses(ctx, FindIngressesRequest{BuildDir: build}); err != nil {
			t.Fatal(err)
		}
		if _, err := p.CallGraph(ctx, CallGraphRequest{BuildDir: build, Strict: vuln == "PYSEC-2099-2"}); err != nil {
			t.Fatal(err)
		}
		if _, err := p.Reachability(ctx, ReachabilityRequest{BuildDir: build, VulnID: vuln, Symbols: []string{"x"}, Strict: vuln == "PYSEC-2099-2"}); err != nil {
			t.Fatal(err)
		}
	}
	for n, fi := range entries() {
		was, ok := warmed[n]
		switch {
		case !ok:
			t.Errorf("an advisory op stored %s after the warm", n)
		case !os.SameFile(was, fi):
			t.Errorf("an advisory op replaced the warm's %s", n)
		}
	}
}
