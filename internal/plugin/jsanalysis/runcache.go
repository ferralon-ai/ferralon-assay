package jsanalysis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
)

type runCacheDirKey struct{}

// WithRunCacheDir returns ctx carrying the run cache: a directory the host creates for one scan and
// removes after it (see plugin.WithJSRunCacheDir). Each op runs in its own process, so without it
// every advisory rereads and relinks the build's dependency code. Without it, or with an empty dir,
// nothing is cached.
func WithRunCacheDir(ctx context.Context, dir string) context.Context {
	return context.WithValue(ctx, runCacheDirKey{}, dir)
}

func runCacheDir(ctx context.Context) string {
	dir, _ := ctx.Value(runCacheDirKey{}).(string)
	return dir
}

// onRunCacheCompute, when set, is called each time runCached computes instead of replaying an
// entry. Tests count through it.
var onRunCacheCompute func(kind string)

// runCached returns the bytes compute produces for key, reusing an earlier result from the run
// cache when one exists. A failed compute is never stored, and a cache that cannot be read or
// written degrades to computing. Writes go through a rename so a concurrent reader sees either
// nothing or a whole entry.
func runCached(ctx context.Context, kind string, key []string, compute func() ([]byte, error)) ([]byte, error) {
	dir := runCacheDir(ctx)
	if dir == "" {
		return compute()
	}
	h := sha256.New()
	for _, k := range key {
		h.Write([]byte(k))
		h.Write([]byte{0})
	}
	path := filepath.Join(dir, kind+"-"+hex.EncodeToString(h.Sum(nil)))
	if b, err := os.ReadFile(path); err == nil {
		return b, nil
	}
	if onRunCacheCompute != nil {
		onRunCacheCompute(kind)
	}
	b, err := compute()
	if err != nil {
		return nil, err
	}
	if tmp, err := os.CreateTemp(dir, kind+"-*.tmp"); err == nil {
		_, wErr := tmp.Write(b)
		cErr := tmp.Close()
		if wErr != nil || cErr != nil || os.Rename(tmp.Name(), path) != nil {
			_ = os.Remove(tmp.Name())
		}
	}
	return b, nil
}

// errLossyEncoding stops runCached storing a value its JSON encoding does not reproduce.
var errLossyEncoding = errors.New("jsanalysis: run-cache encoding does not round-trip")

// runCachedJSON is runCached for a value stored as its JSON encoding. A computed value is returned as
// computed, never through its encoding, so an encoding that drops a field shows as a replay that
// differs from a compute. A value whose encoding does not decode back to it (encoding/json turns
// invalid UTF-8 into U+FFFD) is returned uncached, so a replay never differs from the compute. An
// entry that does not decode is recomputed and not stored.
func runCachedJSON[T any](ctx context.Context, kind string, key []string, compute func() (T, error)) (T, error) {
	var fresh T
	computed := false
	b, err := runCached(ctx, kind, key, func() ([]byte, error) {
		v, err := compute()
		if err != nil {
			return nil, err
		}
		fresh, computed = v, true
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		var back T
		if json.Unmarshal(b, &back) != nil || !reflect.DeepEqual(back, v) {
			return nil, errLossyEncoding
		}
		return b, nil
	})
	if computed {
		return fresh, nil
	}
	if err != nil {
		var zero T
		return zero, err
	}
	var v T
	if json.Unmarshal(b, &v) != nil {
		return compute()
	}
	return v, nil
}
