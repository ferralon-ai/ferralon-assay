package goanalysis

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa/ssautil"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// deadBase is a build whose program hands a dependency's server a config, and the server calls
// vulnmod.Bad only on a branch on Config.Single: the shape of netbird and go-rosenpass's
// ListenSinglePort (ferralon-ai/tracker#892).
var deadBase = map[string]string{
	"go.mod": "module example.com/m\n\ngo 1.22\n\nrequire (\n\texample.com/vulnmod v0.0.0\n\texample.com/srv v0.0.0\n)\n\n" +
		"replace (\n\texample.com/vulnmod => ./_vulnmod\n\texample.com/srv => ./_srv\n)\n",
	"_vulnmod/go.mod":     "module example.com/vulnmod\n\ngo 1.22\n",
	"_vulnmod/vulnmod.go": "package vulnmod\n\nfunc Safe() {}\n\nfunc Bad() {}\n",
	"_srv/go.mod":         "module example.com/srv\n\ngo 1.22\n\nrequire example.com/vulnmod v0.0.0\n",
	"_srv/srv.go": "package srv\n\nimport \"example.com/vulnmod\"\n\ntype Config struct {\n\tPort   int\n\tSingle bool\n}\n\n" +
		"func Run(cfg Config) {\n\tif cfg.Single {\n\t\tvulnmod.Bad()\n\t}\n\tvulnmod.Safe()\n}\n\n" +
		"func RunPtr(cfg *Config) {\n\tif !cfg.Single {\n\t\treturn\n\t}\n\tvulnmod.Bad()\n}\n\n" +
		"func RunEq(cfg Config) {\n\tif cfg.Single == true {\n\t\tgo func() { vulnmod.Bad() }()\n\t}\n}\n\n" +
		"func RunPort(cfg Config) {\n\tif cfg.Port > 0 {\n\t\tvulnmod.Bad()\n\t}\n}\n",
}

// deadMain is a main package importing srv, with extra imports, and body as the rest of the file.
func deadMain(imports, body string) string {
	return "package main\n\nimport (\n" + imports + "\n\t\"example.com/srv\"\n)\n\n" + body
}

// TestProgramReachOf_DeadFields: a branch on a bool field nothing in the build sets runs only the
// way false goes, so what it guards is not reached; any way the build may set the field keeps it.
func TestProgramReachOf_DeadFields(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		main    string
		dead    bool // srv.Config.Single is a dead field a live function branches on
		reached bool // vulnmod.Bad is in the bound
	}{
		{"the field is never set", deadMain("", "func main() { srv.Run(srv.Config{Port: 1}) }\n"), true, false},
		{"through a pointer, negated", deadMain("", "func main() { srv.RunPtr(&srv.Config{}) }\n"), true, false},
		{"compared with true, guarding a goroutine's function literal", deadMain("", "func main() { srv.RunEq(srv.Config{}) }\n"), true, false},
		{"a branch on another field", deadMain("", "func main() { srv.RunPort(srv.Config{}) }\n"), false, true},
		{"stored false", deadMain("", "func main() {\n\tvar c srv.Config\n\tc.Single = false\n\tsrv.Run(c)\n}\n"), true, false},
		{"set in a composite literal", deadMain("", "func main() { srv.Run(srv.Config{Single: true}) }\n"), false, true},
		{"set by an assignment", deadMain("\t\"os\"\n", "func main() {\n\tvar c srv.Config\n\tc.Single = len(os.Args) > 1\n\tsrv.Run(c)\n}\n"), false, true},
		{"set only in code no program runs", deadMain("", "func unused() srv.Config { return srv.Config{Single: true} }\n\nfunc main() { srv.Run(srv.Config{}) }\n"), false, true},
		{"set on a copy of the value passed", deadMain("", "func main() {\n\ta := srv.Config{Single: true}\n\tb := a\n\tsrv.Run(b)\n}\n"), false, true},
		{"its address handed on", deadMain("\t\"flag\"\n", "func main() {\n\tvar c srv.Config\n\tflag.BoolVar(&c.Single, \"single\", false, \"\")\n\tflag.Parse()\n\tsrv.Run(c)\n}\n"), false, true},
		{"converted from a struct whose field is set", deadMain("", "type mine struct {\n\tPort   int\n\tSingle bool\n}\n\nfunc main() { srv.Run(srv.Config(mine{Single: true})) }\n"), false, true},
		{"decoded by encoding/json", deadMain("\t\"encoding/json\"\n", "func main() {\n\tvar c srv.Config\n\t_ = json.Unmarshal([]byte(`{\"Single\":true}`), &c)\n\tsrv.Run(c)\n}\n"), false, true},
		{"written through unsafe.Pointer", deadMain("\t\"unsafe\"\n", "func main() {\n\tvar c srv.Config\n\t*(*bool)(unsafe.Add(unsafe.Pointer(&c), unsafe.Offsetof(c.Single))) = true\n\tsrv.Run(c)\n}\n"), false, true},
		{"returned by a function with no Go body", deadMain("\t_ \"unsafe\"\n", "//go:linkname ext example.com/ext.cfg\nfunc ext() srv.Config\n\nfunc main() { srv.Run(ext()) }\n"), false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			files := merge(deadBase, map[string]string{"main.go": tc.main})
			if strings.Contains(tc.main, "go:linkname") {
				files["ext.s"] = ""
			}
			dir := writeTree(t, files)
			load, err := LoadProgram(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			sp, err := buildSSAWith(load, ssautil.AllPackages)
			if err != nil {
				t.Fatal(err)
			}
			_, _, handed := sp.reflectReach()
			pr := sp.programReachOf(handed)
			dead := pr != nil && slices.ContainsFunc(pr.Dead, func(d deadBranch) bool { return d.Field == "example.com/srv.Config.Single" })
			if dead != tc.dead {
				t.Errorf("Config.Single dead = %v, want %v (%+v)", dead, tc.dead, pr)
			}
			if pr == nil {
				if !tc.reached {
					t.Error("no bound, want one without vulnmod.Bad")
				}
				return
			}
			if reached := slices.Contains(pr.Symbols["example.com/vulnmod"], "Bad"); reached != tc.reached {
				t.Errorf("vulnmod.Bad reached = %v, want %v (dead %+v)", reached, tc.reached, pr.Dead)
			}
			if !slices.Contains(pr.Symbols["example.com/vulnmod"], "Safe") && strings.Contains(tc.main, "srv.Run(") {
				t.Errorf("vulnmod.Safe not in the bound %v", pr.Symbols)
			}
		})
	}
}

// TestProgramView_DeadFieldBranch: a program run whose every path runs through a branch on a dead
// field gives a binaries-scoped refutation naming the field; a path through no such branch, a field
// the build sets, or another code path to the vulnerable function gives no view.
func TestProgramView_DeadFieldBranch(t *testing.T) {
	const viaRun = `{"finding":{"osv":"GO-1","trace":[{"module":"example.com/vulnmod","version":"v0.0.0","package":"example.com/vulnmod","function":"Bad"},{"module":"example.com/srv","version":"v0.0.0","package":"example.com/srv","function":"Run"},{"module":"example.com/m","package":"example.com/m/cmd/tool","function":"main"}]}}`
	const viaPort = `{"finding":{"osv":"GO-1","trace":[{"module":"example.com/vulnmod","version":"v0.0.0","package":"example.com/vulnmod","function":"Bad"},{"module":"example.com/srv","version":"v0.0.0","package":"example.com/srv","function":"RunPort"},{"module":"example.com/m","package":"example.com/m/cmd/tool","function":"main"}]}}`
	tool := func(body string) map[string]string {
		return map[string]string{"cmd/tool/main.go": deadMain("", body)}
	}
	defer func(prev func(context.Context, string, []string, []string) ([]byte, error)) { programStream = prev }(programStream)
	for _, tc := range []struct {
		name  string
		files map[string]string
		out   string
		want  bool
	}{
		{"every path through a dead branch", tool("func main() { srv.Run(srv.Config{Port: 1}) }\n"), viaRun, true},
		{"the field set", tool("func main() { srv.Run(srv.Config{Single: true}) }\n"), viaRun, false},
		{"a path through no dead branch", tool("func main() {\n\tsrv.Run(srv.Config{})\n\tsrv.RunPort(srv.Config{})\n}\n"), viaRun + "\n" + viaPort, false},
		{"another path govulncheck did not report", tool("func main() {\n\tsrv.Run(srv.Config{})\n\tsrv.RunPort(srv.Config{Port: 1})\n}\n"), viaRun, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeTree(t, merge(deadBase, tc.files))
			ctx := context.Background()
			load, err := LoadProgram(ctx, dir)
			if err != nil {
				t.Fatal(err)
			}
			loaded := func() (*LoadResult, error) { return load, nil }
			env := append(os.Environ(), "GOWORK=off")
			g, err := reconcileCallGraph(ctx, dir, nil, loaded)
			if err != nil {
				t.Fatal(err)
			}
			programStream = func(context.Context, string, []string, []string) ([]byte, error) { return []byte(tc.out), nil }
			prog, err := parseFindings([]byte(tc.out), "GO-1")
			if err != nil {
				t.Fatal(err)
			}
			scanned := vulnScan{findings: prog.findings, vulnID: "GO-1", symbols: map[string][]string{"example.com/vulnmod": {"Bad"}}}
			evidence := evidenceResult(scanned.findings, g.CallGraph, env)
			v := programView(ctx, plugin.ReachabilityResult{}, evidence, scanned, g, dir, env, loaded)
			if (v != nil) != tc.want {
				t.Fatalf("program view = %+v, want present %v", v, tc.want)
			}
			if v == nil {
				return
			}
			if v.Refutation.Basis != plugin.RefutationAnalyzerSymbolNotReached || v.Refutation.Package != "pkg:golang/example.com/vulnmod" {
				t.Errorf("refutation = %+v", v.Refutation)
			}
			if !strings.Contains(v.Refutation.Detail, "a branch on example.com/srv.Config.Single, which no code in the build sets") {
				t.Errorf("detail %q does not name the dead field", v.Refutation.Detail)
			}
			if !slices.Equal(v.Binaries, []string{"cmd/tool"}) {
				t.Errorf("binaries = %v", v.Binaries)
			}
		})
	}
}
