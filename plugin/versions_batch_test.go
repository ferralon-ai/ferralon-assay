package plugin

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

// batchingPlugin is a plugin with a batch op that records each request.
type batchingPlugin struct {
	StubPlugin
	mu    sync.Mutex
	asked []ResolveVersionsBatchRequest
	err   error
}

func (p *batchingPlugin) ResolveDependencyVersionsBatch(_ context.Context, req ResolveVersionsBatchRequest) (ResolveVersionsBatchResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, req)
	if p.err != nil {
		return ResolveVersionsBatchResult{}, p.err
	}
	out := make(map[string]DependencyVersionMatch, len(req.Coordinates))
	for _, c := range req.Coordinates {
		out[c] = DependencyVersionMatch{Found: true, Match: ResolvedDependency{Coordinate: c, Version: "1.0.0", Resolved: true}}
	}
	return ResolveVersionsBatchResult{Matches: out}, nil
}

func (p *batchingPlugin) calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.asked)
}

func jsTreeDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range map[string]string{"package.json": `{"name":"app","version":"1.0.0"}`, "index.js": "module.exports = 1;\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// The JS client sends the batch op with every coordinate and decodes the per-coordinate map.
func TestJSPluginResolveVersionsBatch(t *testing.T) {
	const response = `{"protocol":"` + ProtocolVersion + `","version_batch":{"matches":{` +
		`"express":{"found":true,"match":{"coordinate":"express","version":"4.18.2","resolved":true}},` +
		`"missing":{"found":false,"match":{"coordinate":"","resolved":false}}}}}`
	p := fakeJSPlugin(t, response, "", 0)
	b, ok := p.(VersionsBatcher)
	if !ok {
		t.Fatal("the JS client does not implement VersionsBatcher")
	}
	got, err := b.ResolveDependencyVersionsBatch(context.Background(), ResolveVersionsBatchRequest{BuildDir: "/x", Coordinates: []string{"express", "missing"}})
	if err != nil {
		t.Fatalf("ResolveDependencyVersionsBatch: %v", err)
	}
	want := ResolveVersionsBatchResult{Matches: map[string]DependencyVersionMatch{
		"express": {Found: true, Match: ResolvedDependency{Coordinate: "express", Version: "4.18.2", Resolved: true}},
		"missing": {},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("decoded %+v, want %+v", got, want)
	}
}

// A binary that predates the op fails the call, which a caller answers by asking per coordinate.
func TestJSPluginResolveVersionsBatchOlderBinary(t *testing.T) {
	p := fakeJSPlugin(t, `{"protocol":"`+ProtocolVersion+`","error":"unknown op \"resolve_versions_batch\""}`, `unknown op "resolve_versions_batch"`, 1)
	if _, err := p.(VersionsBatcher).ResolveDependencyVersionsBatch(context.Background(), ResolveVersionsBatchRequest{BuildDir: "/x", Coordinates: []string{"express"}}); err == nil {
		t.Fatal("a binary without the batch op answered it")
	}
}

func TestJSPluginResolveVersionsBatchMissingPayload(t *testing.T) {
	p := fakeJSPlugin(t, `{"protocol":"`+ProtocolVersion+`"}`, "", 0)
	if _, err := p.(VersionsBatcher).ResolveDependencyVersionsBatch(context.Background(), ResolveVersionsBatchRequest{BuildDir: "/x", Coordinates: []string{"express"}}); err == nil {
		t.Fatal("a response with no version_batch payload was accepted")
	}
}

// The memo runs the batch once per distinct request, keyed on every field.
func TestMemoizeResolveVersionsBatch(t *testing.T) {
	ctx := context.Background()
	inner := &batchingPlugin{}
	b := Memoize(inner).(VersionsBatcher)
	reqs := []ResolveVersionsBatchRequest{
		{BuildDir: "/src", Coordinates: []string{"a", "b"}},
		{BuildDir: "/src", Coordinates: []string{"a", "c"}},
		{BuildDir: "/src", Coordinates: []string{"a", "b"}, Strict: true},
	}
	for range 2 {
		for _, req := range reqs {
			if _, err := b.ResolveDependencyVersionsBatch(ctx, req); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := inner.calls(); got != len(reqs) {
		t.Errorf("inner ran %d times for %d distinct requests", got, len(reqs))
	}
}

func TestMemoizeResolveVersionsBatchUnsupportedInner(t *testing.T) {
	b := Memoize(StubPlugin{}).(VersionsBatcher)
	if _, err := b.ResolveDependencyVersionsBatch(context.Background(), ResolveVersionsBatchRequest{BuildDir: "/src", Coordinates: []string{"a"}}); !errors.Is(err, ErrBatchUnsupported) {
		t.Errorf("err = %v, want ErrBatchUnsupported", err)
	}
}

// The multiplexer sends the batch to the lane that serves the tree, and says unsupported where
// that lane has no batch op or no lane serves the tree.
func TestMultiPluginResolveVersionsBatch(t *testing.T) {
	jsDir := jsTreeDir(t)
	tests := []struct {
		name    string
		p       LanguagePlugin
		dir     string
		wantErr error
	}{
		{"lane with the op", NewMultiPlugin(&jsBatching{}), jsDir, nil},
		{"lane without the op", NewMultiPlugin(jsStub{}), jsDir, ErrBatchUnsupported},
		{"no lane for the tree", NewMultiPlugin(&jsBatching{}), t.TempDir(), ErrBatchUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.p.(VersionsBatcher).ResolveDependencyVersionsBatch(context.Background(), ResolveVersionsBatchRequest{BuildDir: tt.dir, Coordinates: []string{"a"}})
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("err = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

type jsStub struct{ StubPlugin }

func (jsStub) Language() string { return "js" }

type jsBatching struct{ batchingPlugin }

func (*jsBatching) Language() string { return "js" }
