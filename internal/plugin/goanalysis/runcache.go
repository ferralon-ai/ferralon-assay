package goanalysis

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ferralon-ai/ferralon-assay/internal/brand"
)

type runCacheDirKey struct{}

// WithRunCacheDir returns ctx carrying the run cache: a directory the host creates for one scan and
// removes after it (see plugin.WithRunCacheDir). Each analyzer op runs in its own process, so without
// it every advisory re-executes govulncheck over the whole tree, rebuilds the reconciliation call
// graph, re-indexes the program's symbols and re-searches its ingresses, getting the same answer
// each time. With it, those per-tree results are computed once per scan and kept there. Without it, or with an empty dir, nothing is cached and
// every run computes its own.
func WithRunCacheDir(ctx context.Context, dir string) context.Context {
	return context.WithValue(ctx, runCacheDirKey{}, dir)
}

// RunCacheDir returns the run cache directory ctx carries, or "" when it carries none.
func RunCacheDir(ctx context.Context) string {
	dir, _ := ctx.Value(runCacheDirKey{}).(string)
	return dir
}

type lockWaitMarkerKey struct{}

// LockWaitMarkerEnv is the environment variable the host hands each plugin call its lock-wait
// marker in (plugin.WithLockWaitMarker).
const LockWaitMarkerEnv = brand.EnvPrefix + "_GO_LOCK_WAIT_MARKER"

// withoutLockWaitMarker returns env less any LockWaitMarkerEnv entry. The marker differs per
// advisory, so an environment that carried it into a run cache key would give every advisory its
// own keys and share nothing.
func withoutLockWaitMarker(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		return strings.HasPrefix(kv, LockWaitMarkerEnv+"=")
	})
}

// WithLockWaitMarker returns ctx carrying path, the file a wait on another process's compute of a
// run cache entry creates when it starts and removes when it ends (see plugin.WithLockWaitMarker).
// The host reads it to tell the time an advisory spent waiting on that compute from its own.
func WithLockWaitMarker(ctx context.Context, path string) context.Context {
	return context.WithValue(ctx, lockWaitMarkerKey{}, path)
}

// LockWaitMarker returns the lock-wait marker ctx carries, or "" when it carries none.
func LockWaitMarker(ctx context.Context) string {
	path, _ := ctx.Value(lockWaitMarkerKey{}).(string)
	return path
}

// runCached returns the bytes compute produces for the given key, reusing an earlier result from the
// run cache when one exists. A failed compute is never stored. A cache that cannot be read or written
// degrades to computing, never to an error. Writes go through a rename so a concurrent reader sees
// either nothing or a whole entry.
//
// One process at a time computes a key: the scan's warm and its two advisory passes run plugin
// processes side by side, and two cold computes of a whole-tree result (a govulncheck run, a symbol
// index) hold twice the memory to produce one entry. The reconcile call graph, written outside
// runCached, takes the same lock (reconcileCallGraph). A process that finds the key being computed waits for it and reads the entry; when the computing
// process fails or dies, the waiter computes it itself.
func runCached(ctx context.Context, kind string, key []string, compute func() ([]byte, error)) ([]byte, error) {
	dir := RunCacheDir(ctx)
	if dir == "" {
		return compute()
	}
	path := runCachePath(dir, kind, key)
	if b, err := os.ReadFile(path); err == nil {
		return b, nil
	}
	if unlock := lockRunCacheEntry(ctx, path); unlock != nil {
		defer unlock()
		if b, err := os.ReadFile(path); err == nil {
			return b, nil
		}
	} else if err := ctx.Err(); err != nil {
		return nil, err
	}
	b, err := compute()
	if err != nil {
		return nil, err
	}
	writeRunCacheEntry(dir, kind, path, b)
	return b, nil
}

// runCacheLockPoll is how often a process waiting on another's compute of a run cache entry retries
// the lock.
const runCacheLockPoll = 50 * time.Millisecond

// runCachePath is where the run cache in dir keeps the entry of kind for key.
func runCachePath(dir, kind string, key []string) string {
	h := sha256.New()
	for _, k := range key {
		h.Write([]byte(k))
		h.Write([]byte{0})
	}
	return filepath.Join(dir, kind+"-"+hex.EncodeToString(h.Sum(nil)))
}

// writeRunCacheEntry stores b at path through a rename, so a concurrent reader sees either nothing or
// the whole entry, and reports whether it was stored.
func writeRunCacheEntry(dir, kind, path string, b []byte) bool {
	tmp, err := os.CreateTemp(dir, kind+"-*.tmp")
	if err != nil {
		return false
	}
	_, wErr := tmp.Write(b)
	cErr := tmp.Close()
	if wErr != nil || cErr != nil || os.Rename(tmp.Name(), path) != nil {
		_ = os.Remove(tmp.Name())
		return false
	}
	return true
}

// loadCacheKey is the run cache key for a result derived from loading the program at buildDir. The
// load runs the go command under this process's environment, which also names the go command's
// environment file (GOENV), and that file can set GOFLAGS, build tags included, without any
// variable in the environment changing. The analyzer binary decides what is computed from the load,
// and the build's GOWORK which workspace it loads. The key carries all five.
func loadCacheKey(ctx context.Context, buildDir string) []string {
	return append([]string{buildDir, analyzerIdentity(), goEnvFileIdentity()}, analyzerEnv(ctx)...)
}

// analyzerIdentity names the running analyzer binary by the digest of its executable, read once per
// process. A binary that cannot be read gets a value unique to this process, so its entries are
// never shared with another binary's.
var analyzerIdentity = sync.OnceValue(func() string {
	if d, err := executableDigest(); err == nil {
		return "analyzer:" + d
	}
	return "analyzer-unidentified:" + uniqueToken()
})

func executableDigest() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	f, err := os.Open(exe)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// goEnvFileIdentity names the contents of the go command's environment file as the go command
// resolves it: GOENV when set ("off" reads none), else go/env under the user config directory. A
// missing file reads as empty, as it does to the go command. A file that cannot be read gets a
// value unique to this call, so nothing is shared under it.
func goEnvFileIdentity() string {
	path := os.Getenv("GOENV")
	if path == "off" {
		return "goenv:off"
	}
	if path == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return "goenv-none:" + err.Error()
		}
		path = filepath.Join(dir, "go", "env")
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "goenv:absent"
	}
	if err != nil {
		return "goenv-unreadable:" + uniqueToken()
	}
	sum := sha256.Sum256(b)
	return "goenv:" + hex.EncodeToString(sum[:])
}

func uniqueToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
