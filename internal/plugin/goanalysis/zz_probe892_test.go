package goanalysis

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// Probe for #892, not committed: from the mains' main/init only, does the reflection method or call
// gate open, who opens it, and is gopacket's DecodeFunc.Decode live?
func TestProbe892(t *testing.T) {
	dir := os.Getenv("PROBE892_DIR")
	if dir == "" {
		t.Skip()
	}
	res, err := LoadProgram(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("incompleteLoad=%v", incompleteLoad(res.Packages, nil))
	sp, err := buildSSAWith(res, ssautil.AllPackages)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	_, _, handed := sp.reflectReach()
	t1 := time.Now()
	pr := sp.programReachOf(handed)
	t.Logf("PRUNED unpruned=%s pruned=%s nil=%v", t1.Sub(t0), time.Since(t1), pr == nil)
	if pr != nil {
		t.Logf("PRUNED dead=%d", len(pr.Dead))
		for _, d := range pr.Dead {
			if strings.Contains(d.Field, "rosenpass") || strings.Contains(d.Field, "ListenSinglePort") {
				t.Logf("PRUNED DEAD %s funcs=%v", d.Field, d.Funcs)
			}
		}
		for _, q := range [][2]string{{"github.com/gopacket/gopacket/layers", "EthernetType.Decode"}, {"github.com/gopacket/gopacket", "DecodeFunc.Decode"}, {"cunicu.li/go-rosenpass", "Server.receiveLoop"}, {"cunicu.li/go-rosenpass", "NewUDPServer"}, {"github.com/netbirdio/netbird/util", "ReadJsonWithEnvSub"}} {
			t.Logf("PRUNED HAS %s %s = %v", q[0], q[1], slices.Contains(pr.Symbols[q[0]], q[1]))
		}
		for pkg, syms := range pr.Symbols {
			if strings.Contains(pkg, "gopacket") || strings.Contains(pkg, "rosenpass") {
				t.Logf("PRUNED LIVE %s (%d): %v", pkg, len(syms), syms[:min(len(syms), 40)])
			}
		}
	}
	f := &reflectFixpoint{s: sp, live: map[*ssa.Function]bool{}, roots: map[*ssa.Function]bool{}, reasons: map[string]bool{}}
	parent := map[*ssa.Function]*ssa.Function{}
	var mains []string
	for _, p := range sp.pkgs {
		if p == nil || p.Pkg.Name() != "main" {
			continue
		}
		mains = append(mains, p.Pkg.Path())
		for name, m := range p.Members {
			if name == "main" || name == "init" || strings.HasPrefix(name, "init#") {
				for _, fn := range sp.memberFuncs(m) {
					f.visit(fn)
				}
			}
		}
	}
	t.Logf("mains=%v", mains)
	for len(f.queue) > 0 {
		fn := f.queue[0]
		f.queue = f.queue[1:]
		f.scan(fn)
		for _, c := range staticCallees(fn) {
			if !f.live[c] {
				parent[c] = fn
			}
			f.visit(c)
		}
	}
	t.Logf("methodGate=%v callGate=%v live=%d roots=%d", f.methodGate, f.callGate, len(f.live), len(f.roots))
	chain := func(fn *ssa.Function) string {
		var s []string
		for i := 0; fn != nil && i < 40; i++ {
			s = append(s, fn.String())
			fn = parent[fn]
		}
		return strings.Join(s, "\n    <- ")
	}
	n := 0
	for fn := range f.live {
		name := fn.String()
		if reflectMethodCallees[strings.TrimPrefix(name, "")] || strings.Contains(name, "template.Template).Execute") || strings.HasSuffix(name, "reflect.Value).Method") || strings.HasSuffix(name, "reflect.Value).MethodByName") || strings.HasSuffix(name, "reflect.Value).Call") {
			if n < 8 {
				t.Logf("gate fn %s\n    <- %s", name, chain(parent[fn]))
			}
			n++
		}
		if strings.Contains(name, "gopacket/gopacket") && strings.Contains(name, "DecodeFunc).Decode") {
			t.Logf("DECODE LIVE %s root=%v\n    <- %s", name, f.roots[fn], chain(parent[fn]))
		}
		if strings.Contains(name, "gopacket/gopacket/layers.decodeSCTP") || strings.Contains(name, "EthernetType).Decode") {
			t.Logf("LAYERS LIVE %s root=%v", name, f.roots[fn])
		}
		if strings.Contains(name, "go-rosenpass") && strings.Contains(name, "receiveLoop") {
			t.Logf("ROSENPASS receiveLoop LIVE %s", name)
		}
	}
	t.Logf("gate fns=%d", n)
	gp := map[string]int{}
	for fn := range f.live {
		if pkg, name := dbSymbol(fn); strings.HasPrefix(pkg, "github.com/gopacket/gopacket") {
			gp[pkg]++
			if gp[pkg] <= 3 || strings.Contains(name, "init") {
				t.Logf("GP %s %s synth=%q root=%v\n    <- %s", pkg, name, fn.Synthetic, f.roots[fn], chain(parent[fn]))
			}
		}
		if fn.Pkg != nil && strings.HasPrefix(fn.Pkg.Pkg.Path(), "github.com/gopacket/gopacket") && fn.Name() == "init" {
			t.Logf("GP-INIT %s", fn.String())
		}
	}
	t.Logf("gopacket live by pkg: %v", gp)
}
