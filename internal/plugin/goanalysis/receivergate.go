package goanalysis

import (
	"bytes"
	"cmp"
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
	"golang.org/x/tools/go/types/typeutil"

	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// frameID names a function as a govulncheck frame does: its package path, its receiver type with
// that package's path removed (a pointer kept), and its SSA name ("F", "M", "F$1").
type frameID struct {
	Package  string `json:"package"`
	Receiver string `json:"receiver,omitempty"`
	Function string `json:"function"`
}

// frameIDOf is the frameID govulncheck (v1.9.0, internal/vulncheck createNode) gives fn.
func frameIDOf(fn *ssa.Function) (frameID, bool) {
	g := fn
	if fn.Origin() != nil {
		g = fn.Origin()
	}
	if g.Package() == nil || g.Package().Pkg == nil {
		return frameID{}, false
	}
	id := frameID{Package: g.Package().Pkg.Path(), Function: fn.Name()}
	if v := fn.Signature.Recv(); v != nil {
		var buf bytes.Buffer
		types.WriteType(&buf, v.Type(), nil)
		id.Receiver = strings.Replace(buf.String(), id.Package+".", "", 1)
	}
	return id, true
}

// frameIDOfVuln is the frameID of a govulncheck frame.
func frameIDOfVuln(fr vulnFrame) frameID {
	return frameID{Package: fr.Package, Receiver: fr.Receiver, Function: fr.Function}
}

// receiverGate is an interface call edge into a method whose receiver type the build makes into an
// interface value only behind a branch on a bool struct field that no code in the build writes. The
// field is false wherever it is read, so as far as the build's own code goes the edge cannot run;
// the lane reports a path through it as undetermined rather than as a reachable candidate, and it
// never treats the branch as dead.
type receiverGate struct {
	// Callee is a declared method of Receiver.
	Callee frameID `json:"callee"`
	// Callers are the functions that can call Callee only through an interface: each makes an
	// interface call Callee can answer and refers to Callee nowhere else.
	Callers []frameID `json:"callers"`
	// Receiver is the method's receiver type, package-qualified and without a pointer.
	Receiver string `json:"receiver"`
	// Fields are the fields the branches holding back Receiver's interface values test, as
	// "pkg.Struct.Field"; Branches are where those branches read them ("pkg file.go:41").
	Fields   []string `json:"fields"`
	Branches []string `json:"branches"`
}

// receiverGatesOf returns the build's receiver gates, or none when the load cannot vouch that the
// build's code was all seen: a package that did not load or type-check (a package in known
// included), files cgo dropped, a cgo setting that could not be read, or Go plugins loaded at run
// time. Code the analysis did not see may write the field or make the interface value.
func receiverGatesOf(sp *ssaProgram, res *LoadResult, known []string) []receiverGate {
	if res.cgoUnresolved || incompleteLoad(res.Packages, nil) || len(known) > 0 || unseenCode(res.Partiality) {
		return nil
	}
	entries := sp.govulncheckEntries()
	for _, p := range sp.pkgs {
		if p == nil {
			continue
		}
		for _, m := range p.Members {
			if t, ok := m.(*ssa.Type); ok {
				entries = append(entries, sp.memberFuncs(t)...)
			}
		}
	}
	for _, m := range unsearchedMethods(slices.Collect(maps.Values(sp.typePkg))) {
		entries = append(entries, sp.prog.FuncValue(m))
	}
	return receiverGates(sp.prog, entries)
}

// unseenCode reports whether the load declares code it did not read into the build.
func unseenCode(p plugin.Partiality) bool {
	unseen := func(r string) bool {
		return r == plugin.PartialReasonCgoFilesDropped || r == plugin.PartialReasonCgoUnresolved ||
			r == plugin.PartialReasonPluginLoad || strings.HasPrefix(r, plugin.PartialReasonPluginLoad+":")
	}
	if slices.ContainsFunc(p.Reasons, unseen) {
		return true
	}
	return slices.ContainsFunc(p.Scoped, func(s plugin.ScopedReason) bool { return unseen(s.Reason) })
}

// receiverGates finds the receiver gates of prog, whose every function body is built, run from
// entries (the functions a caller of the build can start in).
//
// A field counts as written when any function in the program, run or not, stores a value other than
// false into it, takes its address for anything but a load, converts a value holding its struct to
// an interface (reflection may set it then), converts that struct to or from another type, or passes
// it to a function with no Go body. A branch on a bool field no code writes is a gate: the blocks
// its true arm alone enters (the false arm, for a negated test) are held back.
//
// The interface values the build can make without passing a gate are those of the types the
// conversions in the blocks it reaches from entries make, closed over the types reflection can reach
// from them; every method of those types counts as reached. A receiver is gated when its type, or a
// pointer to it, is converted to an interface only in blocks a gate holds back, directly or through
// functions only such blocks refer to.
func receiverGates(prog *ssa.Program, entries []*ssa.Function) []receiverGate {
	fns := ssautil.AllFunctions(prog)
	written := writtenFields(fns)
	a := &gateAnalysis{
		prog:   prog,
		gates:  map[*ssa.Function][]*gateBranch{},
		u:      map[*ssa.Function]bool{},
		labels: map[*ssa.Function]map[*gateBranch]bool{},
	}
	for fn := range fns {
		a.findGates(fn, written)
	}
	if len(a.gates) == 0 {
		return nil
	}
	a.reachUngated(entries)
	a.reachGated()
	return a.receivers(fns)
}

// gateBranch is one gate: the branch's taken arm, which must have the branch as its only
// predecessor, the field it tests, and where it reads the field.
type gateBranch struct {
	arm   *ssa.BasicBlock
	field *types.Var
	pos   token.Pos
}

type gateAnalysis struct {
	prog  *ssa.Program
	gates map[*ssa.Function][]*gateBranch

	// u holds the functions reached without passing a gate, d the types whose interface values
	// that code can make.
	u map[*ssa.Function]bool
	d typeutil.Map // types.Type → true

	// labels holds, for each function reached only through gates, the gates that hold it back;
	// typeLabels the same for types.
	labels     map[*ssa.Function]map[*gateBranch]bool
	typeLabels typeutil.Map // types.Type → map[*gateBranch]bool
}

// findGates records fn's gates: each branch on a bool field nothing writes.
func (a *gateAnalysis) findGates(fn *ssa.Function, written map[*types.Var]bool) {
	for _, b := range fn.Blocks {
		br, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		field, at, taken := gateField(br.Cond)
		if field == nil || written[field] || !isBool(field.Type()) {
			continue
		}
		arm := b.Succs[taken]
		if len(arm.Preds) != 1 {
			continue
		}
		a.gates[fn] = append(a.gates[fn], &gateBranch{arm: arm, field: field, pos: at})
	}
}

// blockGates returns the gates that hold b back.
func (a *gateAnalysis) blockGates(b *ssa.BasicBlock) []*gateBranch {
	var out []*gateBranch
	for _, g := range a.gates[b.Parent()] {
		if g.arm.Dominates(b) {
			out = append(out, g)
		}
	}
	return out
}

// events calls fn for every function instr refers to and every type it converts to an interface.
func events(instr ssa.Instruction, fn func(*ssa.Function), typ func(types.Type)) {
	for _, op := range instr.Operands(nil) {
		if f, ok := (*op).(*ssa.Function); ok {
			fn(f)
		}
	}
	if mi, ok := instr.(*ssa.MakeInterface); ok {
		typ(mi.X.Type())
	}
}

// reachUngated computes u and d from entries.
func (a *gateAnalysis) reachUngated(entries []*ssa.Function) {
	var queue []*ssa.Function
	visit := func(fn *ssa.Function) {
		if fn != nil && !a.u[fn] {
			a.u[fn] = true
			queue = append(queue, fn)
		}
	}
	for _, fn := range entries {
		visit(fn)
	}
	for len(queue) > 0 {
		fn := queue[0]
		queue = queue[1:]
		for _, b := range fn.Blocks {
			if len(a.blockGates(b)) > 0 {
				continue
			}
			for _, instr := range b.Instrs {
				events(instr, visit, func(t types.Type) {
					closeTypes(a.prog, t, func(t types.Type) bool {
						if a.d.At(t) != nil {
							return false
						}
						a.d.Set(t, true)
						return true
					}, visit)
				})
			}
		}
	}
}

// reachGated labels what the gated blocks of reached code reach, and nothing reaches otherwise,
// with the gates that hold it back.
func (a *gateAnalysis) reachGated() {
	var queue []*ssa.Function
	visit := func(fn *ssa.Function, ls map[*gateBranch]bool) {
		if fn == nil || a.u[fn] || len(ls) == 0 {
			return
		}
		have := a.labels[fn]
		if have == nil {
			have = map[*gateBranch]bool{}
			a.labels[fn] = have
		}
		grew := false
		for l := range ls {
			if !have[l] {
				have[l] = true
				grew = true
			}
		}
		if grew {
			queue = append(queue, fn)
		}
	}
	addType := func(t types.Type, ls map[*gateBranch]bool) {
		closeTypes(a.prog, t, func(t types.Type) bool {
			if a.d.At(t) != nil {
				return false
			}
			have, _ := a.typeLabels.At(t).(map[*gateBranch]bool)
			if have == nil {
				have = map[*gateBranch]bool{}
				a.typeLabels.Set(t, have)
			}
			grew := false
			for l := range ls {
				if !have[l] {
					have[l] = true
					grew = true
				}
			}
			return grew
		}, func(fn *ssa.Function) { visit(fn, ls) })
	}
	scan := func(fn *ssa.Function, carried map[*gateBranch]bool, ungated bool) {
		for _, b := range fn.Blocks {
			gs := a.blockGates(b)
			if ungated && len(gs) == 0 {
				continue
			}
			ls := maps.Clone(carried)
			if ls == nil {
				ls = map[*gateBranch]bool{}
			}
			for _, g := range gs {
				ls[g] = true
			}
			for _, instr := range b.Instrs {
				events(instr, func(f *ssa.Function) { visit(f, ls) }, func(t types.Type) { addType(t, ls) })
			}
		}
	}
	for fn := range a.u {
		scan(fn, nil, true)
	}
	for len(queue) > 0 {
		fn := queue[0]
		queue = queue[1:]
		scan(fn, a.labels[fn], false)
	}
}

// receivers returns the gates of the named types whose interface values only gated code makes, one
// per declared method some function calls only through an interface.
func (a *gateAnalysis) receivers(fns map[*ssa.Function]bool) []receiverGate {
	type gated struct {
		named  *types.Named
		labels map[*gateBranch]bool
	}
	byNamed := map[*types.TypeName]*gated{}
	a.typeLabels.Iterate(func(t types.Type, v any) {
		base := t
		if p, ok := t.(*types.Pointer); ok {
			base = p.Elem()
		}
		named, ok := types.Unalias(base).(*types.Named)
		if !ok || types.IsInterface(named) || named.NumMethods() == 0 {
			return
		}
		if a.d.At(named) != nil || a.d.At(types.NewPointer(named)) != nil {
			return
		}
		g := byNamed[named.Obj()]
		if g == nil {
			g = &gated{named: named, labels: map[*gateBranch]bool{}}
			byNamed[named.Obj()] = g
		}
		maps.Copy(g.labels, v.(map[*gateBranch]bool))
	})
	if len(byNamed) == 0 {
		return nil
	}

	// The declared methods of the gated types, and what refers to each.
	type method struct {
		fn      *ssa.Function
		recv    *gated
		ptr     bool
		static  map[*ssa.Function]bool
		escapes bool
	}
	methods := map[*ssa.Function]*method{}
	byObj := map[*types.Func]*method{}
	byName := map[string][]*method{}
	for _, g := range byNamed {
		for i := range g.named.NumMethods() {
			m := g.named.Method(i)
			fn := a.prog.FuncValue(m)
			if fn == nil {
				continue
			}
			_, ptr := m.Signature().Recv().Type().(*types.Pointer)
			md := &method{fn: fn, recv: g, ptr: ptr, static: map[*ssa.Function]bool{}}
			methods[fn] = md
			byObj[m] = md
			byName[m.Name()] = append(byName[m.Name()], md)
		}
	}
	invokers := map[*method]map[*ssa.Function]bool{}
	for fn := range fns {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, isCall := instr.(ssa.CallInstruction)
				for i, op := range instr.Operands(nil) {
					f, ok := (*op).(*ssa.Function)
					if !ok {
						continue
					}
					if md := methods[f]; md != nil {
						if isCall && i == 0 && !call.Common().IsInvoke() && call.Common().Value == f {
							md.static[fn] = true
						} else {
							md.escapes = true
						}
					} else if f.Synthetic != "" {
						// A bound method or thunk calls the method on whatever value it was made from.
						if obj, ok := f.Object().(*types.Func); ok && byObj[obj] != nil {
							byObj[obj].escapes = true
						}
					}
				}
				if !isCall || !call.Common().IsInvoke() {
					continue
				}
				iface := call.Common().Value.Type()
				for _, md := range byName[call.Common().Method.Name()] {
					if implementsVia(md.recv.named, md.ptr, iface) {
						if invokers[md] == nil {
							invokers[md] = map[*ssa.Function]bool{}
						}
						invokers[md][fn] = true
					}
				}
			}
		}
	}

	names := map[*types.Var]string{}
	var out []receiverGate
	for md, callers := range invokers {
		if md.escapes {
			continue
		}
		callee, ok := frameIDOf(md.fn)
		if !ok {
			continue
		}
		rg := receiverGate{Callee: callee, Receiver: typeName(md.recv.named)}
		for fn := range callers {
			if md.static[fn] {
				continue
			}
			if id, ok := frameIDOf(fn); ok {
				rg.Callers = append(rg.Callers, id)
			}
		}
		if len(rg.Callers) == 0 {
			continue
		}
		slices.SortFunc(rg.Callers, compareFrameIDs)
		rg.Callers = slices.Compact(rg.Callers)
		for l := range md.recv.labels {
			if names[l.field] == "" {
				names[l.field] = fieldName(l.field)
			}
			rg.Fields = append(rg.Fields, names[l.field])
			rg.Branches = append(rg.Branches, position(a.prog.Fset, l.pos, l.arm.Parent()))
		}
		slices.Sort(rg.Fields)
		rg.Fields = slices.Compact(rg.Fields)
		slices.Sort(rg.Branches)
		rg.Branches = slices.Compact(rg.Branches)
		out = append(out, rg)
	}
	slices.SortFunc(out, func(x, y receiverGate) int { return compareFrameIDs(x.Callee, y.Callee) })
	return out
}

func compareFrameIDs(x, y frameID) int {
	return cmp.Or(cmp.Compare(x.Package, y.Package), cmp.Compare(x.Receiver, y.Receiver), cmp.Compare(x.Function, y.Function))
}

// implementsVia reports whether an interface value of type iface can hold named (or a pointer to it)
// and dispatch to its method: a pointer-receiver method only through *named.
func implementsVia(named *types.Named, ptr bool, iface types.Type) bool {
	it, ok := iface.Underlying().(*types.Interface)
	if !ok {
		return false
	}
	if types.Implements(types.NewPointer(named), it) {
		return true
	}
	return !ptr && types.Implements(named, it)
}

// closeTypes walks t and the types reflection can reach from a value of it: its pointer, the
// underlying type and exported methods' signatures of a named type, a pointer's element, struct
// fields, the elements of arrays, slices, maps and channels, and the parameters and results of
// signatures and interface methods. add records a type and reports whether it is new; method is
// called with every method of a new type, for both the type and a pointer to it.
func closeTypes(prog *ssa.Program, t types.Type, add func(types.Type) bool, method func(*ssa.Function)) {
	var walk func(t types.Type)
	walk = func(t types.Type) {
		t = types.Unalias(t)
		if !add(t) {
			return
		}
		if !types.IsInterface(t) {
			mset := prog.MethodSets.MethodSet(t)
			for i := range mset.Len() {
				method(prog.MethodValue(mset.At(i)))
			}
		}
		switch t := t.(type) {
		case *types.Named:
			walk(types.NewPointer(t))
			walk(t.Underlying())
			for i := range t.NumMethods() {
				if m := t.Method(i); m.Exported() {
					walk(m.Signature())
				}
			}
		case *types.Pointer:
			walk(t.Elem())
		case *types.Struct:
			for i := range t.NumFields() {
				walk(t.Field(i).Type())
			}
		case *types.Array:
			walk(t.Elem())
		case *types.Slice:
			walk(t.Elem())
		case *types.Map:
			walk(t.Key())
			walk(t.Elem())
		case *types.Chan:
			walk(t.Elem())
		case *types.Signature:
			for v := range t.Params().Variables() {
				walk(v.Type())
			}
			for v := range t.Results().Variables() {
				walk(v.Type())
			}
		case *types.Interface:
			for i := range t.NumMethods() {
				walk(t.Method(i).Signature())
			}
		}
	}
	walk(t)
}

// writtenFields returns every struct field (its origin) that some function in fns may write a value
// other than false into, by the rules receiverGates states.
func writtenFields(fns map[*ssa.Function]bool) map[*types.Var]bool {
	written := map[*types.Var]bool{}
	var seen typeutil.Map
	markAll := func(t types.Type) {
		var walk func(t types.Type)
		walk = func(t types.Type) {
			t = types.Unalias(t)
			if seen.At(t) != nil {
				return
			}
			seen.Set(t, true)
			switch t := t.(type) {
			case *types.Named:
				walk(t.Underlying())
			case *types.Pointer:
				walk(t.Elem())
			case *types.Struct:
				for i := range t.NumFields() {
					written[t.Field(i).Origin()] = true
					walk(t.Field(i).Type())
				}
			case *types.Array:
				walk(t.Elem())
			case *types.Slice:
				walk(t.Elem())
			case *types.Map:
				walk(t.Key())
				walk(t.Elem())
			case *types.Chan:
				walk(t.Elem())
			}
		}
		walk(t)
	}
	for fn := range fns {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch in := instr.(type) {
				case *ssa.FieldAddr:
					if f := fieldOf(in.X.Type(), in.Field); f != nil && !onlyRead(in) {
						written[f] = true
					}
				case *ssa.MakeInterface:
					markAll(in.X.Type())
				case *ssa.ChangeType:
					markAll(in.X.Type())
					markAll(in.Type())
				case *ssa.Convert:
					if isUnsafePointer(in.X.Type()) || isUnsafePointer(in.Type()) {
						markAll(in.X.Type())
						markAll(in.Type())
					}
				}
				if call, ok := instr.(ssa.CallInstruction); ok {
					if callee := call.Common().StaticCallee(); callee != nil && callee.Blocks == nil {
						for _, arg := range call.Common().Args {
							markAll(arg.Type())
						}
					}
				}
			}
		}
	}
	return written
}

// onlyRead reports whether the field address fa is only loaded from, or only has false stored
// into it.
func onlyRead(fa *ssa.FieldAddr) bool {
	for _, r := range *fa.Referrers() {
		switch r := r.(type) {
		case *ssa.UnOp:
			if r.Op != token.MUL {
				return false
			}
		case *ssa.DebugRef:
		case *ssa.Store:
			if r.Addr != fa || !isFalse(r.Val) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func isFalse(v ssa.Value) bool {
	c, ok := v.(*ssa.Const)
	return ok && c.Value != nil && c.Value.Kind() == constant.Bool && !constant.BoolVal(c.Value)
}

// gateField returns the field a branch condition reads, where it reads it, and the successor the
// field being true sends control to: cond is the field's value, or its negation.
func gateField(cond ssa.Value) (*types.Var, token.Pos, int) {
	taken := 0
	if u, ok := cond.(*ssa.UnOp); ok && u.Op == token.NOT {
		cond, taken = u.X, 1
	}
	switch c := cond.(type) {
	case *ssa.UnOp:
		if fa, ok := c.X.(*ssa.FieldAddr); ok && c.Op == token.MUL {
			return fieldOf(fa.X.Type(), fa.Field), fa.Pos(), taken
		}
	case *ssa.Field:
		return fieldOf(c.X.Type(), c.Field), c.Pos(), taken
	}
	return nil, token.NoPos, 0
}

// fieldOf returns the origin of field i of the struct t is, or points to.
func fieldOf(t types.Type, i int) *types.Var {
	if p, ok := t.Underlying().(*types.Pointer); ok {
		t = p.Elem()
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok || i >= st.NumFields() {
		return nil
	}
	return st.Field(i).Origin()
}

func isBool(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == types.Bool
}

func isUnsafePointer(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == types.UnsafePointer
}

// fieldName names a field "pkg.Struct.Field" by the struct type that declares it, or "pkg.Field"
// for a field of a struct with no name.
func fieldName(f *types.Var) string {
	pkg := ""
	if f.Pkg() != nil {
		pkg = f.Pkg().Path() + "."
	}
	if owner := fieldOwner(f); owner != "" {
		return pkg + owner + "." + f.Name()
	}
	return pkg + f.Name()
}

// fieldOwner finds the package-level named struct type that declares f.
func fieldOwner(f *types.Var) string {
	if f.Pkg() == nil {
		return ""
	}
	scope := f.Pkg().Scope()
	for _, name := range scope.Names() {
		tn, ok := scope.Lookup(name).(*types.TypeName)
		if !ok {
			continue
		}
		if st, ok := tn.Type().Underlying().(*types.Struct); ok {
			for i := range st.NumFields() {
				if st.Field(i) == f {
					return name
				}
			}
		}
	}
	return ""
}

func typeName(n *types.Named) string {
	if n.Obj().Pkg() == nil {
		return n.Obj().Name()
	}
	return n.Obj().Pkg().Path() + "." + n.Obj().Name()
}

// position renders pos as "pkg file.go:line".
func position(fset *token.FileSet, pos token.Pos, fn *ssa.Function) string {
	pkg := ""
	if id, ok := frameIDOf(fn); ok {
		pkg = id.Package + " "
	}
	if !pos.IsValid() {
		return strings.TrimSpace(pkg)
	}
	p := fset.Position(pos)
	return fmt.Sprintf("%s%s:%d", pkg, filepath.Base(p.Filename), p.Line)
}

// withReceiverGates marks each path of res whose govulncheck trace crosses a receiver gate, from
// the trace's frames: a path whose every edge is a plain call is left as it is.
func withReceiverGates(res plugin.ReachabilityResult, findings []vulnFinding, gates []receiverGate) plugin.ReachabilityResult {
	if len(gates) == 0 || len(res.Paths) == 0 {
		return res
	}
	byCallee := map[frameID]*receiverGate{}
	for i := range gates {
		byCallee[gates[i].Callee] = &gates[i]
	}
	marked := map[string]*plugin.PathGate{}
	for _, f := range findings {
		var frames []vulnFrame
		for i := len(f.Trace) - 1; i >= 0; i-- {
			if f.Trace[i].Function != "" {
				frames = append(frames, f.Trace[i])
			}
		}
		for i := 0; i+1 < len(frames); i++ {
			g := byCallee[frameIDOfVuln(frames[i+1])]
			if g == nil || !slices.Contains(g.Callers, frameIDOfVuln(frames[i])) {
				continue
			}
			key := traceKey(frames)
			if marked[key] == nil {
				marked[key] = &plugin.PathGate{
					Caller:   goName(frames[i]),
					Callee:   goName(frames[i+1]),
					Receiver: g.Receiver,
					Fields:   slices.Clone(g.Fields),
					Branches: slices.Clone(g.Branches),
				}
			}
			break
		}
	}
	if len(marked) == 0 {
		return res
	}
	paths := slices.Clone(res.Paths)
	for i, p := range paths {
		ids := make([]string, len(p.Trace))
		for j, s := range p.Trace {
			ids[j] = s.SCIP
		}
		if g := marked[strings.Join(ids, "\n")]; g != nil {
			paths[i].Gate = g
		}
	}
	res.Paths = paths
	return res
}

// goName names a frame's function as Go does: "pkg.F", "(*pkg.T).M", "pkg.T.M".
func goName(fr vulnFrame) string {
	switch {
	case fr.Receiver == "":
		return fr.Package + "." + fr.Function
	case strings.HasPrefix(fr.Receiver, "*"):
		return "(*" + fr.Package + "." + fr.Receiver[1:] + ")." + fr.Function
	}
	return fr.Package + "." + fr.Receiver + "." + fr.Function
}

// traceKey keys a trace, ordered ingress to sink, by its frames' SCIP ids as the path's Trace holds
// them.
func traceKey(frames []vulnFrame) string {
	ids := make([]string, len(frames))
	for i, fr := range frames {
		ids[i] = frameSCIP(fr)
	}
	return strings.Join(ids, "\n")
}
