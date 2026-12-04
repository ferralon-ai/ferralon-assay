//go:build linux || darwin

package goanalysis

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestRunCachedComputesOnceAcrossCallers pins that callers asking for one key while it is being
// computed wait for that compute instead of starting their own, and that a waiter computes it
// itself when the compute fails or the waiter's ctx ends. The lock is a flock on its own open file,
// which conflicts within one process as it does across the plugin processes a scan runs.
func TestRunCachedComputesOnceAcrossCallers(t *testing.T) {
	tests := []struct {
		name       string
		holderErr  error
		cancelWait bool
		wantRuns   int32
		wantErr    error
	}{
		{name: "waiter reads the holder's entry", wantRuns: 1},
		{name: "waiter computes after the holder fails", holderErr: errors.New("killed"), wantRuns: 2},
		{name: "waiter stops when its ctx ends", cancelWait: true, wantRuns: 1, wantErr: context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := WithRunCacheDir(context.Background(), t.TempDir())
			key := []string{"/src"}
			var runs atomic.Int32
			started, release := make(chan struct{}), make(chan struct{})
			var wg sync.WaitGroup
			var holderErr error
			wg.Go(func() {
				_, holderErr = runCached(ctx, "test", key, func() ([]byte, error) {
					runs.Add(1)
					close(started)
					<-release
					return []byte("entry"), tt.holderErr
				})
			})
			<-started
			waitCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			var got []byte
			var err error
			waited := make(chan struct{})
			go func() {
				defer close(waited)
				got, err = runCached(waitCtx, "test", key, func() ([]byte, error) {
					runs.Add(1)
					return []byte("entry"), nil
				})
			}()
			time.Sleep(4 * runCacheLockPoll)
			select {
			case <-waited:
				t.Fatal("waiter returned while the holder was computing")
			default:
			}
			if n := runs.Load(); n != 1 {
				t.Fatalf("computes while the holder runs = %d, want 1", n)
			}
			if tt.cancelWait {
				cancel()
				<-waited
			}
			close(release)
			wg.Wait()
			<-waited
			if !errors.Is(holderErr, tt.holderErr) {
				t.Fatalf("holder err = %v, want %v", holderErr, tt.holderErr)
			}
			if n := runs.Load(); n != tt.wantRuns {
				t.Errorf("computes = %d, want %d", n, tt.wantRuns)
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("waiter err = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr == nil && string(got) != "entry" {
				t.Errorf("waiter got %q, want the entry", got)
			}
		})
	}
}

// TestReconcileCallGraphComputesOnceAcrossCallers pins that reconcileCallGraph, written outside
// runCached, takes its lock too: a caller asking for a graph another is building waits for that build
// and reads its entry, rather than loading the program a second time.
func TestReconcileCallGraphComputesOnceAcrossCallers(t *testing.T) {
	dir, fixture := summaryFixture(t)
	ctx := WithRunCacheDir(context.Background(), t.TempDir())
	var loads atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	var held reconcileGraph
	var heldErr error
	wg.Go(func() {
		held, heldErr = reconcileCallGraph(ctx, dir, nil, func() (*LoadResult, error) {
			loads.Add(1)
			close(started)
			<-release
			return fixture()
		})
	})
	<-started
	var got reconcileGraph
	var err error
	waited := make(chan struct{})
	go func() {
		defer close(waited)
		got, err = reconcileCallGraph(ctx, dir, nil, func() (*LoadResult, error) {
			loads.Add(1)
			return fixture()
		})
	}()
	time.Sleep(4 * runCacheLockPoll)
	select {
	case <-waited:
		t.Fatal("waiter returned while the holder was building")
	default:
	}
	close(release)
	wg.Wait()
	<-waited
	if heldErr != nil || err != nil {
		t.Fatalf("holder err = %v, waiter err = %v", heldErr, err)
	}
	if n := loads.Load(); n != 1 {
		t.Errorf("program loads = %d, want 1", n)
	}
	if !reflect.DeepEqual(got, held) {
		t.Errorf("waiter graph = %+v, want the holder's %+v", got, held)
	}
}

// TestLockRunCacheEntryMarksItsWait pins the lock-wait marker the host reads to exempt an
// advisory's wait on another process's compute from its time limit: a lock taken at once never
// creates it, a wait creates it and removes it however the wait ends, and when two waits share it
// the first to end removes it while the other still waits, so the error falls on counting that wait
// as the advisory's own time.
func TestLockRunCacheEntryMarksItsWait(t *testing.T) {
	exists := func(path string) bool {
		_, err := os.Stat(path)
		return err == nil
	}
	// awaitMarker reports whether path exists within 2s.
	awaitMarker := func(path string) bool {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if exists(path) {
				return true
			}
			time.Sleep(runCacheLockPoll / 5)
		}
		return false
	}
	// wait takes the lock at path under ctx on a goroutine and returns a channel that yields its
	// release once it has it, or nil once ctx ended.
	wait := func(ctx context.Context, path string) <-chan func() {
		got := make(chan func(), 1)
		go func() { got <- lockRunCacheEntry(ctx, path) }()
		return got
	}

	t.Run("a free lock never marks", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "marker")
		unlock := lockRunCacheEntry(WithLockWaitMarker(context.Background(), marker), filepath.Join(dir, "entry"))
		if unlock == nil {
			t.Fatal("no lock")
		}
		unlock()
		if exists(marker) {
			t.Error("the marker exists after a lock taken at once")
		}
	})

	t.Run("a wait marks until it takes the lock", func(t *testing.T) {
		dir := t.TempDir()
		marker, entry := filepath.Join(dir, "marker"), filepath.Join(dir, "entry")
		holder := lockRunCacheEntry(context.Background(), entry)
		got := wait(WithLockWaitMarker(context.Background(), marker), entry)
		if !awaitMarker(marker) {
			t.Fatal("no marker while waiting")
		}
		holder()
		unlock := <-got
		if unlock == nil {
			t.Fatal("the waiter got no lock")
		}
		defer unlock()
		if exists(marker) {
			t.Error("the marker outlived the wait")
		}
	})

	t.Run("a wait whose ctx ends removes its mark", func(t *testing.T) {
		dir := t.TempDir()
		marker, entry := filepath.Join(dir, "marker"), filepath.Join(dir, "entry")
		holder := lockRunCacheEntry(context.Background(), entry)
		defer holder()
		ctx, cancel := context.WithCancel(WithLockWaitMarker(context.Background(), marker))
		got := wait(ctx, entry)
		if !awaitMarker(marker) {
			t.Fatal("no marker while waiting")
		}
		cancel()
		if unlock := <-got; unlock != nil {
			unlock()
			t.Fatal("the waiter took the lock after its ctx ended")
		}
		if exists(marker) {
			t.Error("the marker outlived the wait")
		}
	})

	t.Run("two waits sharing a marker err toward counting", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "marker")
		entryA, entryB := filepath.Join(dir, "a"), filepath.Join(dir, "b")
		holdA, holdB := lockRunCacheEntry(context.Background(), entryA), lockRunCacheEntry(context.Background(), entryB)
		defer holdB()
		ctx := WithLockWaitMarker(context.Background(), marker)
		gotA := wait(ctx, entryA)
		gotB := wait(ctx, entryB)
		if !awaitMarker(marker) {
			t.Fatal("no marker while both wait")
		}
		// Let both waits start before either ends.
		time.Sleep(4 * runCacheLockPoll)
		holdA()
		unlockA := <-gotA
		if unlockA == nil {
			t.Fatal("the first waiter got no lock")
		}
		defer unlockA()
		time.Sleep(4 * runCacheLockPoll)
		select {
		case unlock := <-gotB:
			if unlock != nil {
				unlock()
			}
			t.Fatal("the second waiter returned while its lock was held")
		default:
		}
		if exists(marker) {
			t.Error("the marker came back while the second wait goes on: its wait would be exempted after the first wait ended")
		}
	})
}
