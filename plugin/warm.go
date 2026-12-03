package plugin

import (
	"context"
	"fmt"
	"strings"
)

// WarmRunCache asks p to fill the run-cache entries the advisories of one scan share for
// req.BuildDir. supported is false when p has no such operation, including a plugin binary that
// predates it; nothing is warmed then, and each advisory computes what it needs as it always has.
func WarmRunCache(ctx context.Context, p LanguagePlugin, req WarmRunCacheRequest) (res WarmRunCacheResult, supported bool, err error) {
	w, ok := p.(runCacheWarmer)
	if !ok {
		return WarmRunCacheResult{}, false, nil
	}
	res, err = w.warmRunCache(ctx, req)
	if err != nil && strings.Contains(err.Error(), fmt.Sprintf("unknown op %q", OpWarmRunCache)) {
		return WarmRunCacheResult{}, false, nil
	}
	return res, true, err
}

// runCacheWarmer is implemented only by the plugins that have a warm operation and the wrappers
// that pass it through.
type runCacheWarmer interface {
	warmRunCache(ctx context.Context, req WarmRunCacheRequest) (WarmRunCacheResult, error)
}

func (p *goPlugin) warmRunCache(ctx context.Context, req WarmRunCacheRequest) (WarmRunCacheResult, error) {
	resp, err := p.run(ctx, Request{Op: OpWarmRunCache, WarmRunCache: &req})
	if err != nil {
		return WarmRunCacheResult{}, err
	}
	if resp.WarmRunCache == nil {
		return WarmRunCacheResult{}, fmt.Errorf("plugin: %s response missing warm_run_cache payload", OpWarmRunCache)
	}
	return *resp.WarmRunCache, nil
}

func (p *pythonPlugin) warmRunCache(ctx context.Context, req WarmRunCacheRequest) (WarmRunCacheResult, error) {
	resp, err := p.run(ctx, Request{Op: OpWarmRunCache, WarmRunCache: &req})
	if err != nil {
		return WarmRunCacheResult{}, err
	}
	if resp.WarmRunCache == nil {
		return WarmRunCacheResult{}, fmt.Errorf("plugin: %s response missing warm_run_cache payload", OpWarmRunCache)
	}
	return *resp.WarmRunCache, nil
}

func (p *jsPlugin) warmRunCache(ctx context.Context, req WarmRunCacheRequest) (WarmRunCacheResult, error) {
	resp, err := p.run(ctx, Request{Op: OpWarmRunCache, WarmRunCache: &req})
	if err != nil {
		return WarmRunCacheResult{}, err
	}
	if resp.WarmRunCache == nil {
		return WarmRunCacheResult{}, fmt.Errorf("plugin: %s response missing warm_run_cache payload", OpWarmRunCache)
	}
	return *resp.WarmRunCache, nil
}

func (m *memoPlugin) warmRunCache(ctx context.Context, req WarmRunCacheRequest) (WarmRunCacheResult, error) {
	w, ok := m.inner.(runCacheWarmer)
	if !ok {
		return WarmRunCacheResult{}, fmt.Errorf("unknown op %q", OpWarmRunCache)
	}
	return w.warmRunCache(ctx, req)
}

func (m *multiPlugin) warmRunCache(ctx context.Context, req WarmRunCacheRequest) (WarmRunCacheResult, error) {
	if p, ok := m.forDir(req.BuildDir); ok {
		if w, ok := p.(runCacheWarmer); ok {
			return w.warmRunCache(ctx, req)
		}
	}
	return WarmRunCacheResult{}, fmt.Errorf("unknown op %q", OpWarmRunCache)
}

type scanCtxKey struct{}

// WithScanContext marks ctx as the scan's own context, which ScanScoped hands work that every
// advisory of the scan shares.
func WithScanContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, scanCtxKey{}, ctx)
}

// ScanScoped returns a context for work whose result every advisory of the scan shares, so one
// advisory's time limit must not cut it short: it carries ctx's values, ends when the scan's context
// ends, and has no deadline of its own. Without a scan context in ctx, it returns ctx. Call cancel
// once the work is done.
func ScanScoped(ctx context.Context) (scoped context.Context, cancel context.CancelFunc) {
	scan, ok := ctx.Value(scanCtxKey{}).(context.Context)
	if !ok {
		return ctx, func() {}
	}
	d, cancelCause := context.WithCancelCause(context.WithoutCancel(ctx))
	if scan.Err() != nil {
		cancelCause(context.Cause(scan))
	}
	stop := context.AfterFunc(scan, func() { cancelCause(context.Cause(scan)) })
	return d, func() {
		stop()
		cancelCause(context.Canceled)
	}
}

// HasScanContext reports whether ctx carries a scan context.
func HasScanContext(ctx context.Context) bool {
	_, ok := ctx.Value(scanCtxKey{}).(context.Context)
	return ok
}
