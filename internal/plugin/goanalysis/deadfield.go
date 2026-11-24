package goanalysis

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
	"golang.org/x/tools/go/types/typeutil"
)

// programReach is what the build's programs can run, started from the main and init of every main
// package, with each branch on a dead field (deadFields) taken only the way its zero value goes. It
// is the program view's bound when every path govulncheck found runs through such a branch.
type programReach struct {
	// Symbols holds every function the programs can run, by package path and vulnerability-database
	// symbol name, as reflectReach states its reach.
	Symbols map[string][]string `json:"symbols"`
	// Dead names each dead field a live function branches on, and those functions.
	Dead []deadBranch `json:"dead,omitempty"`
}

// deadBranch is a dead field ("pkg.Type.Field", by package path) and the live functions, as
// vulnerability-database symbols ("pkg/path F" or "pkg/path T.M"), that branch on it.
type deadBranch struct {
	Field string   `json:"field"`
	Funcs []string `json:"funcs"`
}

// programReachOf runs the reflection fixpoint again from the mains alone, pruned by the dead fields
// handed leaves: handed is the types the unpruned fixpoint found reflection can hand out, whose fields
// reflection may set. It is nil when no field is dead, since the bound would then be the unpruned one.
func (s *ssaProgram) programReachOf(handed *typeutil.Map) *programReach {
	dead := s.deadFields(handed)
	if len(dead) == 0 {
		return nil
	}
	f := &reflectFixpoint{
		s:       s,
		live:    map[*ssa.Function]bool{},
		roots:   map[*ssa.Function]bool{},
		reasons: map[string]bool{},
		dead:    dead,
		blocks:  map[*ssa.Function][]*ssa.BasicBlock{},
		sites:   map[*types.Var]map[string]bool{},
	}
	for _, fn := range s.mainEntries() {
		f.visit(fn)
	}
	f.drain()

	sets := map[string]map[string]bool{}
	for fn := range f.live {
		if pkg, name := dbSymbol(fn); pkg != "" {
			if sets[pkg] == nil {
				sets[pkg] = map[string]bool{}
			}
			sets[pkg][name] = true
		}
	}
	pr := &programReach{Symbols: make(map[string][]string, len(sets))}
	for pkg, names := range sets {
		pr.Symbols[pkg] = sortedKeys(names)
	}
	for v, funcs := range f.sites {
		pr.Dead = append(pr.Dead, deadBranch{Field: fieldName(v), Funcs: sortedKeys(funcs)})
	}
	slices.SortFunc(pr.Dead, func(a, b deadBranch) int { return strings.Compare(a.Field, b.Field) })
	return pr
}

// mainEntries returns main and init of every main package loaded: where a program starts.
func (s *ssaProgram) mainEntries() []*ssa.Function {
	var entries []*ssa.Function
	for _, p := range s.pkgs {
		if p == nil || p.Pkg.Name() != "main" {
			continue
		}
		for name, m := range p.Members {
			if name == "main" || name == "init" || strings.HasPrefix(name, "init#") {
				entries = append(entries, s.memberFuncs(m)...)
			}
		}
	}
	return entries
}

// deadFields returns the bool struct fields some branch in the program decides on and no code in the
// program can set to true, so every value of them is false. A field stays live when any of these may
// write it, closed over the types a struct is built from (pointers, fields, elements):
//
//   - an address of it used for anything but a load, or a store of anything but the constant false
//     (a composite literal or assignment setting it, &x.F handed on);
//   - reflection: its struct is among the types reflection can hand out (handed), which
//     encoding/json, a template or reflect.Value.Set can write through;
//   - a conversion between distinct types, which carries a value across to fields the program never
//     names, or one to or from unsafe.Pointer;
//   - a function with no Go body (assembly, or a linkname into code the build does not hold) whose
//     signature holds the struct.
//
// It returns nil when an access to a field cannot be attributed to its struct.
func (s *ssaProgram) deadFields(handed *typeutil.Map) map[*types.Var]bool {
	fns := ssautil.AllFunctions(s.prog)
	cand := map[*types.Var]bool{}
	for fn := range fns {
		for _, b := range fn.Blocks {
			if i, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If); ok {
				for _, v := range condFields(i.Cond) {
					cand[v] = true
				}
			}
		}
	}
	if len(cand) == 0 {
		return nil
	}

	w := &fieldWrites{cand: cand, seen: typeutil.Map{}}
	handed.Iterate(func(t types.Type, _ any) {
		if st, ok := t.(*types.Struct); ok {
			w.writeStruct(st)
		}
	})
	for fn := range fns {
		if len(fn.Blocks) == 0 && fn.Synthetic == "" {
			w.writeType(fn.Signature)
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch instr := instr.(type) {
				case *ssa.FieldAddr:
					v, ok := addrField(instr)
					if !ok {
						return nil
					}
					if cand[v] && !onlyReadOrZeroed(instr) {
						delete(cand, v)
					}
				case *ssa.Field:
					if _, ok := valueField(instr); !ok {
						return nil
					}
				case *ssa.ChangeType:
					w.conversion(instr.X.Type(), instr.Type())
				case *ssa.Convert:
					w.conversion(instr.X.Type(), instr.Type())
				case *ssa.MultiConvert:
					w.conversion(instr.X.Type(), instr.Type())
				}
			}
		}
	}
	return cand
}

// onlyReadOrZeroed reports whether every use of a field's address loads it, or stores false into it.
func onlyReadOrZeroed(fa *ssa.FieldAddr) bool {
	for _, r := range *fa.Referrers() {
		switch r := r.(type) {
		case *ssa.UnOp:
			if r.Op == token.MUL {
				continue
			}
		case *ssa.Store:
			if r.Addr == ssa.Value(fa) && isConstFalse(r.Val) {
				continue
			}
		case *ssa.DebugRef:
			continue
		}
		return false
	}
	return true
}

func isConstFalse(v ssa.Value) bool {
	c, ok := v.(*ssa.Const)
	return ok && (c.Value == nil || c.Value.Kind() == constant.Bool && !constant.BoolVal(c.Value))
}

// fieldWrites removes from cand the fields of every struct a write channel other than a field's own
// address reaches.
type fieldWrites struct {
	cand  map[*types.Var]bool
	seen  typeutil.Map
	pairs map[[2]types.Type]bool
}

// conversion records a conversion from one type to another. Where the two are built from structs
// that differ, a value crosses from one's fields into the other's, so both may be written; a field
// of the same struct on both sides keeps its value. Through unsafe.Pointer, anything the other side
// is built from may be.
func (w *fieldWrites) conversion(from, to types.Type) {
	a, b := types.Unalias(from), types.Unalias(to)
	if a == b {
		return
	}
	if w.pairs == nil {
		w.pairs = map[[2]types.Type]bool{}
	}
	if w.pairs[[2]types.Type{a, b}] {
		return
	}
	w.pairs[[2]types.Type{a, b}] = true
	if isUnsafePointer(a) || isUnsafePointer(b) {
		w.writeType(a)
		w.writeType(b)
		return
	}
	ua, ub := a.Underlying(), b.Underlying()
	switch x := ua.(type) {
	case *types.Struct:
		y, ok := ub.(*types.Struct)
		if !ok || x == y {
			return
		}
		for i := range min(x.NumFields(), y.NumFields()) {
			if fx, fy := x.Field(i).Origin(), y.Field(i).Origin(); fx != fy {
				delete(w.cand, fx)
				delete(w.cand, fy)
			}
			w.conversion(x.Field(i).Type(), y.Field(i).Type())
		}
	case *types.Pointer:
		if y, ok := ub.(*types.Pointer); ok {
			w.conversion(x.Elem(), y.Elem())
		}
	case *types.Slice:
		switch y := ub.(type) {
		case *types.Slice:
			w.conversion(x.Elem(), y.Elem())
		case *types.Array:
			w.conversion(x.Elem(), y.Elem())
		case *types.Pointer:
			if arr, ok := y.Elem().Underlying().(*types.Array); ok {
				w.conversion(x.Elem(), arr.Elem())
			}
		}
	case *types.Array:
		if y, ok := ub.(*types.Array); ok {
			w.conversion(x.Elem(), y.Elem())
		}
	case *types.Chan:
		if y, ok := ub.(*types.Chan); ok {
			w.conversion(x.Elem(), y.Elem())
		}
	case *types.Map:
		if y, ok := ub.(*types.Map); ok {
			w.conversion(x.Key(), y.Key())
			w.conversion(x.Elem(), y.Elem())
		}
	case *types.Signature:
		if y, ok := ub.(*types.Signature); ok {
			w.conversion(x.Params(), y.Params())
			w.conversion(x.Results(), y.Results())
		}
	case *types.Tuple:
		if y, ok := ub.(*types.Tuple); ok {
			for i := range min(x.Len(), y.Len()) {
				w.conversion(x.At(i).Type(), y.At(i).Type())
			}
		}
	}
}

func isUnsafePointer(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == types.UnsafePointer
}

// writeType removes the fields of every struct t is built from.
func (w *fieldWrites) writeType(t types.Type) {
	t = types.Unalias(t)
	if w.seen.At(t) != nil {
		return
	}
	w.seen.Set(t, true)
	switch t := t.(type) {
	case *types.Named:
		w.writeType(t.Underlying())
	case *types.Pointer:
		w.writeType(t.Elem())
	case *types.Struct:
		w.writeStruct(t)
	case *types.Slice:
		w.writeType(t.Elem())
	case *types.Array:
		w.writeType(t.Elem())
	case *types.Chan:
		w.writeType(t.Elem())
	case *types.Map:
		w.writeType(t.Key())
		w.writeType(t.Elem())
	case *types.Signature:
		if r := t.Recv(); r != nil {
			w.writeType(r.Type())
		}
		for _, tuple := range []*types.Tuple{t.Params(), t.Results()} {
			for i := range tuple.Len() {
				w.writeType(tuple.At(i).Type())
			}
		}
	case *types.Tuple:
		for i := range t.Len() {
			w.writeType(t.At(i).Type())
		}
	}
}

func (w *fieldWrites) writeStruct(st *types.Struct) {
	for i := range st.NumFields() {
		v := st.Field(i)
		delete(w.cand, v.Origin())
		w.writeType(v.Type())
	}
}

// addrField returns the field a FieldAddr takes the address of, by its generic origin.
func addrField(fa *ssa.FieldAddr) (*types.Var, bool) {
	p, ok := fa.X.Type().Underlying().(*types.Pointer)
	if !ok {
		return nil, false
	}
	st, ok := p.Elem().Underlying().(*types.Struct)
	if !ok || fa.Field >= st.NumFields() {
		return nil, false
	}
	return st.Field(fa.Field).Origin(), true
}

// valueField returns the field a Field reads, by its generic origin.
func valueField(f *ssa.Field) (*types.Var, bool) {
	st, ok := f.X.Type().Underlying().(*types.Struct)
	if !ok || f.Field >= st.NumFields() {
		return nil, false
	}
	return st.Field(f.Field).Origin(), true
}

// condFields returns the bool fields a branch condition's value comes from, by the shapes
// decideBranch reads.
func condFields(v ssa.Value) []*types.Var {
	switch v := v.(type) {
	case *ssa.UnOp:
		switch v.Op {
		case token.MUL:
			if fa, ok := v.X.(*ssa.FieldAddr); ok && isBool(v.Type()) {
				if f, ok := addrField(fa); ok {
					return []*types.Var{f}
				}
			}
		case token.NOT:
			return condFields(v.X)
		}
	case *ssa.Field:
		if isBool(v.Type()) {
			if f, ok := valueField(v); ok {
				return []*types.Var{f}
			}
		}
	case *ssa.BinOp:
		if v.Op == token.EQL || v.Op == token.NEQ {
			return append(condFields(v.X), condFields(v.Y)...)
		}
	}
	return nil
}

func isBool(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == types.Bool
}

// decideBranch returns the value a condition always has when a dead field decides it, and that field:
// a load or read of the field (false), its negation, or its comparison with a constant bool.
func decideBranch(v ssa.Value, dead map[*types.Var]bool) (val bool, field *types.Var, ok bool) {
	switch v := v.(type) {
	case *ssa.UnOp:
		switch v.Op {
		case token.MUL:
			if fa, isFA := v.X.(*ssa.FieldAddr); isFA && isBool(v.Type()) {
				if f, attributed := addrField(fa); attributed && dead[f] {
					return false, f, true
				}
			}
		case token.NOT:
			if val, f, ok := decideBranch(v.X, dead); ok {
				return !val, f, true
			}
		}
	case *ssa.Field:
		if isBool(v.Type()) {
			if f, attributed := valueField(v); attributed && dead[f] {
				return false, f, true
			}
		}
	case *ssa.BinOp:
		if v.Op != token.EQL && v.Op != token.NEQ {
			break
		}
		for _, side := range [][2]ssa.Value{{v.X, v.Y}, {v.Y, v.X}} {
			c, isConst := side[1].(*ssa.Const)
			if !isConst || c.Value == nil || c.Value.Kind() != constant.Bool {
				continue
			}
			if val, f, ok := decideBranch(side[0], dead); ok {
				eq := val == constant.BoolVal(c.Value)
				return eq == (v.Op == token.EQL), f, true
			}
		}
	}
	return false, nil, false
}

// liveBlocks returns the blocks of fn the program can run: all of them unless the fixpoint is pruned,
// and otherwise those reached from the entry block taking each branch a dead field decides only the
// way that field's zero value goes. The recover block runs on a panic from anywhere, so it stays.
func (f *reflectFixpoint) liveBlocks(fn *ssa.Function) []*ssa.BasicBlock {
	if f.dead == nil || len(fn.Blocks) == 0 {
		return fn.Blocks
	}
	if bs, ok := f.blocks[fn]; ok {
		return bs
	}
	seen := map[*ssa.BasicBlock]bool{}
	var out []*ssa.BasicBlock
	queue := []*ssa.BasicBlock{fn.Blocks[0]}
	if fn.Recover != nil {
		queue = append(queue, fn.Recover)
	}
	for len(queue) > 0 {
		b := queue[0]
		queue = queue[1:]
		if seen[b] {
			continue
		}
		seen[b] = true
		out = append(out, b)
		succs := b.Succs
		if i, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If); ok {
			if val, field, decided := decideBranch(i.Cond, f.dead); decided {
				f.site(field, fn)
				if val {
					succs = b.Succs[:1]
				} else {
					succs = b.Succs[1:2]
				}
			}
		}
		queue = append(queue, succs...)
	}
	f.blocks[fn] = out
	return out
}

// site records that fn branches on the dead field.
func (f *reflectFixpoint) site(field *types.Var, fn *ssa.Function) {
	pkg, name := dbSymbol(fn)
	if pkg == "" {
		return
	}
	if f.sites[field] == nil {
		f.sites[field] = map[string]bool{}
	}
	f.sites[field][pkg+" "+name] = true
}

// callees returns what fn calls directly and the function literals it uses, in its live blocks.
func (f *reflectFixpoint) callees(fn *ssa.Function) []*ssa.Function {
	if f.dead == nil {
		return staticCallees(fn)
	}
	var out []*ssa.Function
	var ops []*ssa.Value
	for _, b := range f.liveBlocks(fn) {
		for _, instr := range b.Instrs {
			if call, ok := instr.(ssa.CallInstruction); ok {
				if c := call.Common().StaticCallee(); c != nil {
					out = append(out, c)
				}
			}
			for _, op := range instr.Operands(ops[:0]) {
				if v, ok := (*op).(*ssa.Function); ok && v.Parent() == fn {
					out = append(out, v)
				}
			}
		}
	}
	return out
}

// fieldName names a field as its struct's declaring package path, type name, and field name, or the
// package path and field name for a field of an unnamed struct.
func fieldName(v *types.Var) string {
	pkg := ""
	if v.Pkg() != nil {
		pkg = v.Pkg().Path()
	}
	if owner := fieldOwner(v); owner != "" {
		return pkg + "." + owner + "." + v.Name()
	}
	return pkg + "." + v.Name()
}

// fieldOwner returns the name of the package-level type whose struct declares v, or "".
func fieldOwner(v *types.Var) string {
	if v.Pkg() == nil {
		return ""
	}
	scope := v.Pkg().Scope()
	for _, n := range scope.Names() {
		tn, ok := scope.Lookup(n).(*types.TypeName)
		if !ok {
			continue
		}
		if st, ok := tn.Type().Underlying().(*types.Struct); ok {
			for i := range st.NumFields() {
				if st.Field(i) == v {
					return n
				}
			}
		}
	}
	return ""
}
