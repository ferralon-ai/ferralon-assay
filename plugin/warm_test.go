package plugin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

// slowPlugin holds every CallGraph and FindIngresses call until release is closed or the call's own
// context ends, and records each call's context.
type slowPlugin struct {
	StubPlugin
	release chan struct{}
	mu      sync.Mutex
	calls   int
	ctxs    []context.Context
}

func (p *slowPlugin) wait(ctx context.Context) error {
	p.mu.Lock()
	p.calls++
	p.ctxs = append(p.ctxs, ctx)
	p.mu.Unlock()
	select {
	case <-p.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *slowPlugin) CallGraph(ctx context.Context, req CallGraphRequest) (CallGraphResult, error) {
	if err := p.wait(ctx); err != nil {
		return CallGraphResult{}, err
	}
	return p.StubPlugin.CallGraph(ctx, req)
}

func (p *slowPlugin) FindIngresses(ctx context.Context, req FindIngressesRequest) (IngressResult, error) {
	if err := p.wait(ctx); err != nil {
		return IngressResult{}, err
	}
	return p.StubPlugin.FindIngresses(ctx, req)
}

func (p *slowPlugin) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func (p *slowPlugin) firstCtx() context.Context {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ctxs[0]
}

// memoizedOps is each memoized operation an advisory reads, called through lp.
var memoizedOps = []struct {
	name string
	call func(ctx context.Context, lp LanguagePlugin) error
}{
	{"CallGraph", func(ctx context.Context, lp LanguagePlugin) error {
		_, err := lp.CallGraph(ctx, CallGraphRequest{BuildDir: "/src"})
		return err
	}},
	{"SharedCallGraph", func(ctx context.Context, lp LanguagePlugin) error {
		v, err := SharedCallGraph(ctx, lp, CallGraphRequest{BuildDir: "/src"})
		if err == nil {
			for range v.Edges() {
				return nil
			}
			err = errors.New("empty view")
		}
		return err
	}},
	{"FindIngresses", func(ctx context.Context, lp LanguagePlugin) error {
		res, err := lp.FindIngresses(ctx, FindIngressesRequest{BuildDir: "/src"})
		if err == nil && len(res.Ingresses) == 0 {
			err = errors.New("no ingresses")
		}
		return err
	}},
}

// TestMemoizeOutlastsAdvisoryLimit pins that, under a scan's context, a memoized operation that
// outlasts the advisory limit of the caller that started it still completes, and every later caller
// gets its answer without running it again.
func TestMemoizeOutlastsAdvisoryLimit(t *testing.T) {
	for _, op := range memoizedOps {
		t.Run(op.name, func(t *testing.T) {
			inner := &slowPlugin{release: make(chan struct{})}
			lp := Memoize(inner)
			scan, cancelScan := context.WithCancel(context.Background())
			defer cancelScan()
			scan = WithScanContext(scan)

			capped, cancel := context.WithTimeout(scan, 20*time.Millisecond)
			defer cancel()
			if err := op.call(capped, lp); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("first caller: err = %v, want its own deadline", err)
			}
			if err := inner.firstCtx().Err(); err != nil {
				t.Fatalf("the plugin call ended with the first caller's limit: %v", err)
			}

			close(inner.release)
			later, cancel := context.WithTimeout(scan, 5*time.Second)
			defer cancel()
			if err := op.call(later, lp); err != nil {
				t.Fatalf("later caller: %v", err)
			}
			if n := inner.count(); n != 1 {
				t.Errorf("plugin ran %d times, want 1", n)
			}
		})
	}
}

// TestMemoizeScanCancelStoresNothing pins that the scan ending stops the detached run, which stores
// nothing, so a later caller runs the operation again.
func TestMemoizeScanCancelStoresNothing(t *testing.T) {
	inner := &slowPlugin{release: make(chan struct{})}
	lp := Memoize(inner)
	scan, cancelScan := context.WithCancel(context.Background())
	scan = WithScanContext(scan)

	capped, cancel := context.WithTimeout(scan, 20*time.Millisecond)
	defer cancel()
	if err := memoizedOps[0].call(capped, lp); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("first caller: err = %v", err)
	}
	cancelScan()
	select {
	case <-inner.firstCtx().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the scan ended and the detached run did not")
	}

	close(inner.release)
	if err := memoizedOps[0].call(WithScanContext(context.Background()), lp); err != nil {
		t.Fatal(err)
	}
	if n := inner.count(); n != 2 {
		t.Errorf("plugin ran %d times, want the cancelled run retried", n)
	}
}

// TestMemoizeWithoutScanContext pins that without a scan context the operation runs under its
// caller's context, as before.
func TestMemoizeWithoutScanContext(t *testing.T) {
	inner := &slowPlugin{release: make(chan struct{})}
	defer close(inner.release)
	lp := Memoize(inner)
	capped, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := memoizedOps[0].call(capped, lp); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if inner.firstCtx().Err() == nil {
		t.Error("the plugin call outlived its caller without a scan context")
	}
}

// TestMemoizeScanContextPanic pins that a panicking detached run still reaches the caller that waits
// on it, and leaves no entry behind.
func TestMemoizeScanContextPanic(t *testing.T) {
	ctx := WithScanContext(context.Background())
	lp := Memoize(&panickingPlugin{})
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("want the inner panic")
			}
		}()
		_, _ = lp.CallGraph(ctx, CallGraphRequest{BuildDir: "/src"})
	}()
	if _, err := lp.CallGraph(ctx, CallGraphRequest{BuildDir: "/src"}); err != nil {
		t.Fatalf("retry after a panic: %v", err)
	}
}

// TestScanScoped pins the context ScanScoped hands shared work: no deadline of its caller's, the
// caller's values, and the scan's end.
func TestScanScoped(t *testing.T) {
	type key struct{}
	scan, cancelScan := context.WithCancelCause(context.Background())
	scanCtx := WithScanContext(scan)
	capped, cancel := context.WithTimeout(context.WithValue(scanCtx, key{}, "v"), time.Nanosecond)
	defer cancel()
	<-capped.Done()

	scoped, done := ScanScoped(capped)
	defer done()
	if err := scoped.Err(); err != nil {
		t.Fatalf("scoped context ended with its caller's limit: %v", err)
	}
	if _, ok := scoped.Deadline(); ok {
		t.Error("scoped context kept a deadline")
	}
	if scoped.Value(key{}) != "v" {
		t.Error("scoped context lost its caller's values")
	}
	cause := errors.New("scan cut short")
	cancelScan(cause)
	select {
	case <-scoped.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("scoped context outlived the scan")
	}
	if got := context.Cause(scoped); !errors.Is(got, cause) {
		t.Errorf("cause = %v, want the scan's", got)
	}

	ended, endedDone := ScanScoped(capped)
	defer endedDone()
	if ended.Err() == nil {
		t.Error("a context scoped to an ended scan is live")
	}
	if c, _ := ScanScoped(context.Background()); c != context.Background() {
		t.Error("without a scan context ScanScoped must return its argument")
	}
}

// warmingPlugin answers the warm operation with res and err.
type warmingPlugin struct {
	StubPlugin
	res   WarmRunCacheResult
	err   error
	calls int
}

func (p *warmingPlugin) warmRunCache(context.Context, WarmRunCacheRequest) (WarmRunCacheResult, error) {
	p.calls++
	return p.res, p.err
}

// fakePluginBinary writes a stand-in for cmd/assay-plugin-<lang> that answers any request with
// response on stdout, stderr on stderr and exit status exit, and returns its path.
func fakePluginBinary(t *testing.T, lang, response, stderr string, exit int) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell script as the stand-in plugin binary")
	}
	bin := filepath.Join(t.TempDir(), "assay-plugin-"+lang)
	script := fmt.Sprintf("#!/bin/sh\ncat >/dev/null\nprintf '%%s\\n' '%s'\nprintf '%%s\\n' '%s' >&2\nexit %d\n", response, stderr, exit)
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

// fakePythonPlugin is a Python client whose binary answers as fakePluginBinary's.
func fakePythonPlugin(t *testing.T, response, stderr string, exit int) LanguagePlugin {
	t.Helper()
	p, err := NewPythonPlugin(WithPythonBinaryPath(fakePluginBinary(t, "python", response, stderr, exit)), WithPythonRunCacheDir(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeJSPlugin is a JS client whose binary answers as fakePluginBinary's.
func fakeJSPlugin(t *testing.T, response, stderr string, exit int) LanguagePlugin {
	t.Helper()
	p, err := NewJSPlugin(WithJSBinaryPath(fakePluginBinary(t, "js", response, stderr, exit)), WithJSRunCacheDir(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestWarmRunCache pins when the warm is supported: only a plugin that has the operation, reached
// through the wrappers, and whose binary knows it.
func TestWarmRunCache(t *testing.T) {
	goDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(goDir, "go.mod"), []byte("module m\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stored := WarmRunCacheResult{Steps: []WarmStep{{Kind: "govulncheck", Outcome: WarmStored}}}
	olderBinary := fmt.Errorf("plugin: %s failed: unknown op %q", OpWarmRunCache, OpWarmRunCache)
	pyDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(pyDir, "app.py"), []byte("def main():\n    pass\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pyWarmed := fakePythonPlugin(t, `{"protocol":"`+ProtocolVersion+`","warm_run_cache":{"steps":[{"kind":"callgraph","outcome":"stored"},{"kind":"index","outcome":"stored"},{"kind":"ingress","outcome":"stored"}]}}`, "", 0)
	pyOlder := fakePythonPlugin(t, `{"protocol":"`+ProtocolVersion+`","error":"unknown op \"warm_run_cache\""}`, `unknown op "warm_run_cache"`, 1)
	pyFailed := fakePythonPlugin(t, "", "killed", 1)
	jsDir := t.TempDir()
	for name, content := range map[string]string{"package.json": `{"name":"app","version":"1.0.0"}`, "index.js": "module.exports = 1;\n"} {
		if err := os.WriteFile(filepath.Join(jsDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	jsWarmed := fakeJSPlugin(t, `{"protocol":"`+ProtocolVersion+`","warm_run_cache":{"steps":[{"kind":"callgraph","outcome":"stored"},{"kind":"callgraph","outcome":"stored"}]}}`, "", 0)
	jsOlder := fakeJSPlugin(t, `{"protocol":"`+ProtocolVersion+`","error":"unknown op \"warm_run_cache\""}`, `unknown op "warm_run_cache"`, 1)
	jsFailed := fakeJSPlugin(t, "", "killed", 1)
	tests := []struct {
		name          string
		p             LanguagePlugin
		dir           string
		wantSupported bool
		wantErr       bool
		wantSteps     int
	}{
		{name: "no warm operation", p: StubPlugin{}},
		{name: "memoized, no warm operation", p: Memoize(StubPlugin{})},
		{name: "older plugin binary", p: Memoize(&warmingPlugin{err: olderBinary})},
		{name: "warmed", p: Memoize(&warmingPlugin{res: stored}), wantSupported: true, wantSteps: 1},
		{name: "warm failed", p: Memoize(&warmingPlugin{err: errors.New("plugin: warm_run_cache failed: killed")}), wantSupported: true, wantErr: true},
		{name: "multi, routed to the warmer", p: NewMultiPlugin(&warmingPlugin{res: stored}), dir: goDir, wantSupported: true, wantSteps: 1},
		{name: "multi, no plugin for the tree", p: NewMultiPlugin(&warmingPlugin{res: stored}), dir: t.TempDir()},
		{name: "python", p: pyWarmed, dir: pyDir, wantSupported: true, wantSteps: 3},
		{name: "python, memoized", p: Memoize(pyWarmed), dir: pyDir, wantSupported: true, wantSteps: 3},
		{name: "python, older plugin binary", p: Memoize(pyOlder), dir: pyDir},
		{name: "python, warm failed", p: Memoize(pyFailed), dir: pyDir, wantSupported: true, wantErr: true},
		{name: "multi, routed to python", p: NewMultiPlugin(&warmingPlugin{res: stored}, pyWarmed), dir: pyDir, wantSupported: true, wantSteps: 3},
		{name: "multi, routed to go", p: NewMultiPlugin(&warmingPlugin{res: stored}, pyWarmed), dir: goDir, wantSupported: true, wantSteps: 1},
		{name: "js", p: jsWarmed, dir: jsDir, wantSupported: true, wantSteps: 2},
		{name: "js, memoized", p: Memoize(jsWarmed), dir: jsDir, wantSupported: true, wantSteps: 2},
		{name: "js, older plugin binary", p: Memoize(jsOlder), dir: jsDir},
		{name: "js, warm failed", p: Memoize(jsFailed), dir: jsDir, wantSupported: true, wantErr: true},
		{name: "multi, routed to js", p: NewMultiPlugin(&warmingPlugin{res: stored}, pyWarmed, jsWarmed), dir: jsDir, wantSupported: true, wantSteps: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, supported, err := WarmRunCache(context.Background(), tt.p, WarmRunCacheRequest{BuildDir: tt.dir})
			if supported != tt.wantSupported || (err != nil) != tt.wantErr || len(res.Steps) != tt.wantSteps {
				t.Errorf("WarmRunCache = %+v, supported %v, err %v; want supported %v, err %v, %d steps",
					res, supported, err, tt.wantSupported, tt.wantErr, tt.wantSteps)
			}
		})
	}
}
