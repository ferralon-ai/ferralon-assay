package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

// roundTrip is v as the memo decodes it from its JSON encoding.
func roundTrip[T any](t *testing.T, v T) T {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// batchingPlugin is a plugin with a batch op that records each request.
type batchingPlugin struct {
	StubPlugin
	mu    sync.Mutex
	asked []ResolveVersionsBatchRequest
	named []ResolveVersionsRequest
	err   error
	omit  string // a coordinate the batch answer leaves out
}

// ResolveDependencyVersions answers per name with a result no batch entry equals.
func (p *batchingPlugin) ResolveDependencyVersions(_ context.Context, req ResolveVersionsRequest) (DependencyVersionResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.named = append(p.named, req)
	return DependencyVersionResult{Match: ResolvedDependency{Coordinate: "per-name:" + req.Coordinate}}, nil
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
		if c == p.omit {
			continue
		}
		out[c] = DependencyVersionMatch{
			Found:           true,
			Match:           ResolvedDependency{Coordinate: c, Version: "1.0.0", Resolved: true},
			Matches:         []ResolvedDependency{{Coordinate: c, Version: "1.0.0", Resolved: true}},
			MatchesComplete: c == "b",
			Exhaustive:      c == "a",
		}
	}
	return ResolveVersionsBatchResult{
		Partiality:  Partial(PartialReasonNoManifest),
		All:         []ResolvedDependency{{Coordinate: "a", Version: "1.0.0", Resolved: true}},
		Annotations: []Annotation{{Reason: "assumed", Detail: "d"}},
		Matches:     out,
	}, nil
}

func (p *batchingPlugin) perName() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.named)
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

// A batch seeds the per-name memo: each coordinate's per-name call afterwards runs nothing and
// returns the result rebuilt from the batch, under the key the per-name request makes. An error, an
// answer that leaves a coordinate out, or an entry already there seeds nothing new.
func TestMemoizeResolveVersionsBatchSeedsPerName(t *testing.T) {
	ctx := context.Background()
	coords := []string{"a", "b", "c"}
	// spellings normalize to one another, and a coordinate repeats: each is its own per-name request.
	spellings := []string{"%40acme%2Fwidget", "@acme/widget", "EXPRESS", "express", "express"}
	tests := []struct {
		name       string
		batch      ResolveVersionsBatchRequest
		inner      *batchingPlugin
		before     string // a coordinate asked per name before the batch
		wantHit    []string
		wantMissed []string // coordinates whose per-name call runs the inner plugin
	}{
		{name: "every coordinate", batch: ResolveVersionsBatchRequest{BuildDir: "/src", Coordinates: coords}, wantHit: coords},
		{name: "strict", batch: ResolveVersionsBatchRequest{BuildDir: "/src", Coordinates: coords, Strict: true}, wantHit: coords},
		{name: "coordinate spellings", batch: ResolveVersionsBatchRequest{BuildDir: "/src", Coordinates: spellings}, wantHit: spellings},
		{name: "partial answer", batch: ResolveVersionsBatchRequest{BuildDir: "/src", Coordinates: coords}, inner: &batchingPlugin{omit: "b"}, wantMissed: coords},
		{name: "batch error", batch: ResolveVersionsBatchRequest{BuildDir: "/src", Coordinates: coords}, inner: &batchingPlugin{err: errors.New("boom")}, wantMissed: coords},
		{name: "existing entry stays", batch: ResolveVersionsBatchRequest{BuildDir: "/src", Coordinates: coords}, before: "b", wantHit: []string{"a", "c"}, wantMissed: []string{"b"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inner := tt.inner
			if inner == nil {
				inner = &batchingPlugin{}
			}
			p := Memoize(inner)
			if tt.before != "" {
				if _, err := p.ResolveDependencyVersions(ctx, ResolveVersionsRequest{BuildDir: "/src", Coordinate: tt.before, Strict: tt.batch.Strict}); err != nil {
					t.Fatal(err)
				}
			}
			res, err := p.(VersionsBatcher).ResolveDependencyVersionsBatch(ctx, tt.batch)
			if (err != nil) != (inner.err != nil) {
				t.Fatalf("batch err = %v", err)
			}
			base := inner.perName()
			for _, c := range tt.wantHit {
				got, err := p.ResolveDependencyVersions(ctx, ResolveVersionsRequest{BuildDir: tt.batch.BuildDir, Coordinate: c, Strict: tt.batch.Strict})
				if err != nil {
					t.Fatal(err)
				}
				want, _ := res.Result(c)
				if !reflect.DeepEqual(got, roundTrip(t, want)) {
					t.Errorf("per-name %q = %+v, want the batch's %+v", c, got, want)
				}
			}
			if got := inner.perName(); got != base {
				t.Errorf("per-name calls ran the inner plugin %d times after a batch, want 0", got-base)
			}
			for _, c := range tt.wantMissed {
				before := inner.perName()
				if _, err := p.ResolveDependencyVersions(ctx, ResolveVersionsRequest{BuildDir: tt.batch.BuildDir, Coordinate: c, Strict: tt.batch.Strict}); err != nil {
					t.Fatal(err)
				}
				if tt.before == c && inner.perName() != before {
					t.Errorf("the coordinate asked before the batch ran the inner plugin again")
				}
				if tt.before != c && inner.perName() != before+1 {
					t.Errorf("per-name %q did not reach the inner plugin", c)
				}
			}
		})
	}
}

// A batch for one Strict setting does not answer the other's per-name calls.
func TestMemoizeResolveVersionsBatchSeedKeysOnStrict(t *testing.T) {
	ctx := context.Background()
	inner := &batchingPlugin{}
	p := Memoize(inner)
	if _, err := p.(VersionsBatcher).ResolveDependencyVersionsBatch(ctx, ResolveVersionsBatchRequest{BuildDir: "/src", Coordinates: []string{"a"}, Strict: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ResolveDependencyVersions(ctx, ResolveVersionsRequest{BuildDir: "/src", Coordinate: "a"}); err != nil {
		t.Fatal(err)
	}
	if inner.perName() != 1 {
		t.Errorf("a non-strict per-name call after a strict batch ran the inner plugin %d times, want 1", inner.perName())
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
