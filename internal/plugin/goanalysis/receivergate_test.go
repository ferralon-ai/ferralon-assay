package goanalysis

import (
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// gateDep is a dependency shaped like the one the rule exists for: NewServer makes a connection
// that reads through Raw only when Config.SinglePort is set, and receive's closure reads from
// whichever connection it was handed through the PacketConn interface.
const gateDep = `package rp

type PacketConn interface{ ReadFrom(b []byte) (int, error) }

type Conn interface{ Open() []func() }

type Config struct {
	SinglePort bool
	Port       int
	Conn       Conn
}

type plainConn struct{}

func (*plainConn) Open() []func() { return []func(){receive(&udp{})} }

type singleConn struct{}

func (*singleConn) Open() []func() { return []func(){receive(listenRaw())} }

var _ Conn = (*singleConn)(nil)

type udp struct{}

func (*udp) ReadFrom(b []byte) (int, error) { return 0, nil }

type Raw struct{ n int }

func listenRaw() *Raw { return &Raw{} }

func (c *Raw) ReadFrom(b []byte) (int, error) { Decode(b); return c.n, nil }

func Decode(b []byte) {}

func receive(c PacketConn) func() { return func() { c.ReadFrom(nil) } }

func NewServer(cfg Config) Conn {
	%s
	for _, recv := range cfg.Conn.Open() {
		recv()
	}
	return cfg.Conn
}

// Direct reads through Raw with no branch in the way.
func Direct() { receive(listenRaw())() }

func Set(p *bool) { *p = true }
`

const (
	gateBranchPlain   = "if cfg.SinglePort {\n\t\tcfg.Conn = &singleConn{}\n\t} else {\n\t\tcfg.Conn = &plainConn{}\n\t}"
	gateBranchNegated = "if !cfg.SinglePort {\n\t\tcfg.Conn = &plainConn{}\n\t} else {\n\t\tcfg.Conn = &singleConn{}\n\t}"
	gateBranchPort    = "if cfg.Port != 0 {\n\t\tcfg.Conn = &singleConn{}\n\t} else {\n\t\tcfg.Conn = &plainConn{}\n\t}"
)

// buildGateProgram type-checks and builds srcs, each a package path and its one file, in order;
// a package may import only those before it. It returns the program and its last package.
func buildGateProgram(t *testing.T, srcs [][2]string) (*ssa.Program, *ssa.Package) {
	t.Helper()
	fset := token.NewFileSet()
	prog := ssa.NewProgram(fset, ssa.InstantiateGenerics)
	typed := map[string]*types.Package{}
	std := importer.Default()
	imp := importerFunc(func(path string) (*types.Package, error) {
		if p, ok := typed[path]; ok {
			return p, nil
		}
		return std.Import(path)
	})
	var last *ssa.Package
	for _, src := range srcs {
		file := src[0][strings.LastIndex(src[0], "/")+1:] + ".go"
		f, err := parser.ParseFile(fset, file, src[1], 0)
		if err != nil {
			t.Fatalf("%s: %v", src[0], err)
		}
		info := &types.Info{
			Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{},
			Implicits: map[ast.Node]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}, Scopes: map[ast.Node]*types.Scope{},
			Instances: map[*ast.Ident]types.Instance{}, FileVersions: map[*ast.File]string{},
		}
		pkg, err := (&types.Config{Importer: imp}).Check(src[0], fset, []*ast.File{f}, info)
		if err != nil {
			t.Fatalf("%s: %v", src[0], err)
		}
		typed[src[0]] = pkg
		for _, dep := range pkg.Imports() {
			if prog.Package(dep) == nil {
				prog.CreatePackage(dep, nil, nil, true)
			}
		}
		last = prog.CreatePackage(pkg, []*ast.File{f}, info, true)
	}
	prog.Build()
	return prog, last
}

// TestReceiverGates: an interface call into Raw.ReadFrom is gated exactly when every interface value
// of Raw is made behind a branch on a bool field nothing in the build writes, and a path through it
// is marked with that field; a write of the field anywhere, or an ungated way to Raw, leaves the path
// a plain one.
func TestReceiverGates(t *testing.T) {
	t.Parallel()
	const mainOf = "package main\n\nimport \"example.com/rp\"\n\nfunc main() {\n\t%s\n}\n"
	cases := []struct {
		name   string
		branch string
		main   string
		gated  bool
	}{
		{"the field is never written", gateBranchPlain, "rp.NewServer(rp.Config{Port: 1})", true},
		{"a negated test of the field", gateBranchNegated, "rp.NewServer(rp.Config{Port: 1})", true},
		{"false is the only value written", gateBranchPlain, "cfg := rp.Config{}\n\tcfg.SinglePort = false\n\trp.NewServer(cfg)", true},
		{"reachable code writes the field", gateBranchPlain, "rp.NewServer(rp.Config{SinglePort: true})", false},
		{"the field's address escapes", gateBranchPlain, "cfg := rp.Config{}\n\trp.Set(&cfg.SinglePort)\n\trp.NewServer(cfg)", false},
		{"reflection may write the field", gateBranchPlain, "cfg := rp.Config{}\n\tvar v any = &cfg\n\t_ = v\n\trp.NewServer(cfg)", false},
		{"the branch is not on a bool field", gateBranchPort, "rp.NewServer(rp.Config{})", false},
		{"Raw is also reached with no branch", gateBranchPlain, "rp.NewServer(rp.Config{})\n\trp.Direct()", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			prog, root := buildGateProgram(t, [][2]string{
				{"example.com/rp", fmt.Sprintf(gateDep, tc.branch)},
				{"example.com/app", fmt.Sprintf(mainOf, tc.main)},
			})
			sp := &ssaProgram{prog: prog, pkgs: []*ssa.Package{root}}
			gates := receiverGates(prog, sp.govulncheckEntries())

			// The path govulncheck reports: main → NewServer → receive$1 → (*Raw).ReadFrom → Decode,
			// sink first as it emits it. Its one interface call is receive$1's.
			fr := func(fn, recv string) vulnFrame {
				return vulnFrame{Module: "example.com/rp", Version: "v1.0.0", Package: "example.com/rp", Function: fn, Receiver: recv}
			}
			findings := []vulnFinding{{OSV: "GO-1", Trace: []vulnFrame{
				fr("Decode", ""), fr("ReadFrom", "*Raw"), fr("receive$1", ""), fr("NewServer", ""),
				{Module: "example.com/app", Package: "example.com/app", Function: "main"},
			}}}
			res := withReceiverGates(plugin.ReachabilityResult{Paths: stacksToReachPaths(findingsToStacks(findings))}, findings, gates)
			if len(res.Paths) != 1 {
				t.Fatalf("paths = %d, want 1", len(res.Paths))
			}
			g := res.Paths[0].Gate
			if (g != nil) != tc.gated {
				t.Fatalf("path gated = %v, want %v (gates %+v)", g != nil, tc.gated, gates)
			}
			if !tc.gated {
				return
			}
			want := plugin.PathGate{
				Caller:   "example.com/rp.receive$1",
				Callee:   "(*example.com/rp.Raw).ReadFrom",
				Receiver: "example.com/rp.Raw",
				Fields:   []string{"example.com/rp.Config.SinglePort"},
			}
			if g.Caller != want.Caller || g.Callee != want.Callee || g.Receiver != want.Receiver || !slices.Equal(g.Fields, want.Fields) {
				t.Errorf("gate = %+v, want %+v", *g, want)
			}
			if len(g.Branches) != 1 || !strings.HasPrefix(g.Branches[0], "example.com/rp rp.go:") {
				t.Errorf("branches = %q, want the branch in rp.go", g.Branches)
			}
			// The plain connection's receiver is made with no branch in the way, so an interface call
			// into it is never gated.
			for _, rg := range gates {
				if rg.Receiver == "example.com/rp.udp" {
					t.Errorf("udp is gated: %+v", rg)
				}
			}
		})
	}
}

// TestWithReceiverGates_StaticCallIsNotGated: a path whose step into the gated method is a call the
// caller makes on the method itself, not through an interface, is left unmarked.
func TestWithReceiverGates_StaticCallIsNotGated(t *testing.T) {
	gates := []receiverGate{{
		Callee:   frameID{Package: "example.com/rp", Receiver: "*Raw", Function: "ReadFrom"},
		Callers:  []frameID{{Package: "example.com/rp", Function: "receive$1"}},
		Receiver: "example.com/rp.Raw",
		Fields:   []string{"example.com/rp.Config.SinglePort"},
	}}
	findings := []vulnFinding{{OSV: "GO-1", Trace: []vulnFrame{
		{Package: "example.com/rp", Function: "ReadFrom", Receiver: "*Raw"},
		{Package: "example.com/rp", Function: "Direct"},
		{Package: "example.com/app", Function: "main"},
	}}}
	res := withReceiverGates(plugin.ReachabilityResult{Paths: stacksToReachPaths(findingsToStacks(findings))}, findings, gates)
	if len(res.Paths) != 1 || res.Paths[0].Gate != nil {
		t.Fatalf("paths = %+v, want one unmarked path", res.Paths)
	}
}
