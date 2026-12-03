// Command assay-plugin-go is the out-of-process Go language analysis subprocess
// (inv.8). It reads exactly one newline-delimited JSON plugin.Request from stdin,
// dispatches on Op to the in-process goanalysis functions (the 9 live ops: index_symbols,
// resolve_symbols, call_graph, find_ingresses, reachability, compute_taint, generate_harness,
// build_manifest, resolve_inventory). resolve_versions returns a declared-Unsupported partiality
// and capability_manifest returns Supported:false. It writes exactly one
// newline-delimited JSON plugin.Response to stdout. The analysis libraries (go/packages,
// x/tools, x/vuln) link ONLY into this binary — never into the host binary.
//
// The client (internal/plugin.goPlugin) owns the timeout via exec.CommandContext; this
// process runs to completion on a single request. A hard failure sets Response.Error and
// exits non-zero; declared partiality is a success payload, not an error.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/ferralon-ai/ferralon-assay/capability"
	"github.com/ferralon-ai/ferralon-assay/internal/brand"
	"github.com/ferralon-ai/ferralon-assay/internal/plugin/goanalysis"
	"github.com/ferralon-ai/ferralon-assay/plugin"
)

// envRunCacheDir carries the per-scan run cache directory the host sets for this subprocess (see
// plugin.WithRunCacheDir); empty or unset, nothing is cached.
const envRunCacheDir = brand.EnvPrefix + "_GO_RUN_CACHE_DIR"

// envLockWaitMarker carries the lock-wait marker the host sets for this subprocess's call (see
// plugin.WithLockWaitMarker); empty or unset, none is kept.
const envLockWaitMarker = goanalysis.LockWaitMarkerEnv

func main() {
	// This process analyzes one module under the workspace the host resolved for its build and
	// names on each request — it must NEVER consult an ambient Go workspace, e.g. the go.work of an
	// enclosing repository when the plugin runs during development or from the live corpus suite
	// (whose repro modules live UNDER the ferralon-assay module tree and are not go.work members).
	// Every go command the analyzer runs sets GOWORK from the request; neutralize the ambient value
	// once at entry as well, so anything in-process that reads the environment directly is
	// workspace-blind rather than bound to whatever go.work encloses the plugin. The environment as
	// it was still carries the build's toolchain settings, under which the manifest resolves it.
	ctx := analyzerContext(context.Background())
	ctx = goanalysis.WithBuildEnviron(ctx, os.Environ())
	_ = os.Setenv("GOWORK", "off")
	applyMemoryLimit()
	if err := run(ctx, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// analyzerContext hands the analyzer the run cache directory and lock-wait marker the host set for
// this subprocess, and takes the marker out of the environment. The marker differs per advisory,
// and the analyzer keys its run cache entries on its environment, so left in it would give every
// advisory its own keys and share nothing. It must run before the environment is read for anything
// else.
func analyzerContext(ctx context.Context) context.Context {
	ctx = goanalysis.WithLockWaitMarker(ctx, os.Getenv(envLockWaitMarker))
	_ = os.Unsetenv(envLockWaitMarker)
	return goanalysis.WithRunCacheDir(ctx, os.Getenv(envRunCacheDir))
}

// run reads one Request, dispatches, and writes one Response. It returns a non-nil error
// only for a hard failure (the caller exits non-zero); in that case it still writes a
// Response with Error set so the client can decode a structured failure.
func run(ctx context.Context, stdin *os.File, stdout *os.File) error {
	line, err := bufio.NewReader(stdin).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return writeError(stdout, fmt.Sprintf("read request: %v", err))
	}

	var req plugin.Request
	if err := json.Unmarshal(line, &req); err != nil {
		return writeError(stdout, fmt.Sprintf("unmarshal request: %v", err))
	}
	if req.Protocol != plugin.ProtocolVersion {
		return writeError(stdout, fmt.Sprintf("protocol mismatch: got %q, want %q", req.Protocol, plugin.ProtocolVersion))
	}

	resp, opErr := dispatch(ctx, req)
	if opErr != nil {
		return writeError(stdout, goanalysis.FailureText(opErr))
	}
	resp.Protocol = plugin.ProtocolVersion
	return writeResponse(stdout, resp)
}

// dispatch runs the requested operation. The 5 live ops call goanalysis and set the
// matching payload; the 3 stub ops return their result type with Unsupported partiality.
// A returned error is a hard failure (inv.4) — no retry, surfaced to the client.
func dispatch(ctx context.Context, req plugin.Request) (plugin.Response, error) {
	switch req.Op {
	case plugin.OpIndexSymbols:
		if req.IndexSymbols == nil {
			return plugin.Response{}, fmt.Errorf("%s: missing index_symbols request", req.Op)
		}
		res, err := goanalysis.IndexSymbols(ctx, *req.IndexSymbols)
		if err != nil {
			return plugin.Response{}, err
		}
		return plugin.Response{SymbolIndex: &res}, nil

	case plugin.OpResolveSymbols:
		if req.ResolveSymbols == nil {
			return plugin.Response{}, fmt.Errorf("%s: missing resolve_symbols request", req.Op)
		}
		res, err := goanalysis.ResolveDependencySymbols(ctx, *req.ResolveSymbols)
		if err != nil {
			return plugin.Response{}, err
		}
		return plugin.Response{SymbolResolution: &res}, nil

	case plugin.OpResolveVersions:
		if req.ResolveVersions == nil {
			return plugin.Response{}, fmt.Errorf("%s: missing resolve_versions request", req.Op)
		}
		// Go dependency versions come from go.mod, resolved in-pipeline (not via this op);
		// the Go plugin declares the pom/gradle version op Unsupported.
		return plugin.Response{VersionResult: &plugin.DependencyVersionResult{Partiality: plugin.Unsupported()}}, nil

	case plugin.OpCallGraph:
		if req.CallGraph == nil {
			return plugin.Response{}, fmt.Errorf("%s: missing call_graph request", req.Op)
		}
		res, err := goanalysis.CallGraph(ctx, *req.CallGraph)
		if err != nil {
			return plugin.Response{}, err
		}
		return plugin.Response{CallGraph: &res}, nil

	case plugin.OpFindIngresses:
		if req.FindIngresses == nil {
			return plugin.Response{}, fmt.Errorf("%s: missing find_ingresses request", req.Op)
		}
		res, err := goanalysis.FindIngresses(ctx, *req.FindIngresses)
		if err != nil {
			return plugin.Response{}, err
		}
		return plugin.Response{Ingress: &res}, nil

	case plugin.OpReachability:
		if req.Reachability == nil {
			return plugin.Response{}, fmt.Errorf("%s: missing reachability request", req.Op)
		}
		res, err := goanalysis.Reachability(ctx, *req.Reachability)
		if err != nil {
			return plugin.Response{}, err
		}
		return plugin.Response{Reachability: &res}, nil

	case plugin.OpComputeTaint:
		if req.ComputeTaint == nil {
			return plugin.Response{}, fmt.Errorf("%s: missing compute_taint request", req.Op)
		}
		res, err := goanalysis.ComputeTaint(ctx, *req.ComputeTaint)
		if err != nil {
			return plugin.Response{}, err
		}
		return plugin.Response{Taint: &res}, nil

	case plugin.OpWarmRunCache:
		if req.WarmRunCache == nil {
			return plugin.Response{}, fmt.Errorf("%s: missing warm_run_cache request", req.Op)
		}
		res, err := goanalysis.WarmRunCache(ctx, *req.WarmRunCache)
		if err != nil {
			return plugin.Response{}, err
		}
		return plugin.Response{WarmRunCache: &res}, nil

	case plugin.OpGenerateHarness:
		if req.GenerateHarness == nil {
			return plugin.Response{}, fmt.Errorf("%s: missing generate_harness request", req.Op)
		}
		res, err := goanalysis.GenerateHarness(ctx, *req.GenerateHarness)
		if err != nil {
			return plugin.Response{}, err
		}
		return plugin.Response{Harness: &res}, nil

	case plugin.OpBuildManifest:
		if req.BuildManifest == nil {
			return plugin.Response{}, fmt.Errorf("%s: missing build_manifest request", req.Op)
		}
		res, err := goanalysis.BuildManifest(ctx, *req.BuildManifest)
		if err != nil {
			return plugin.Response{}, err
		}
		return plugin.Response{BuildManifest: &res}, nil

	case plugin.OpResolveInventory:
		if req.ResolveInventory == nil {
			return plugin.Response{}, fmt.Errorf("%s: missing resolve_inventory request", req.Op)
		}
		// Go resolves the SELECTED dependency graph (go mod graph + go.mod),
		// not go.mod's require list. A declared-partial result (e.g. no manifest) is a
		// success payload; only a hard resolution failure is an error (inv.4).
		res, err := goanalysis.ResolveInventory(ctx, *req.ResolveInventory)
		if err != nil {
			return plugin.Response{}, err
		}
		return plugin.Response{Inventory: &res}, nil

	case plugin.OpCapabilityManifest:
		// Honest absence (Supported:false), never a Supported:true manifest with
		// empty axes.
		return plugin.Response{Manifest: &capability.Manifest{Supported: false, Language: "go"}}, nil

	default:
		return plugin.Response{}, fmt.Errorf("unknown op %q", req.Op)
	}
}

func writeResponse(stdout *os.File, resp plugin.Response) error {
	out, err := json.Marshal(resp)
	if err != nil {
		return writeError(stdout, fmt.Sprintf("marshal response: %v", err))
	}
	out = append(out, '\n')
	_, err = stdout.Write(out)
	return err
}

// writeError writes a structured error Response (so the client decodes a clean failure)
// and returns a non-nil error so main exits non-zero (inv.4).
func writeError(stdout *os.File, msg string) error {
	out, _ := json.Marshal(plugin.Response{Protocol: plugin.ProtocolVersion, Error: msg})
	out = append(out, '\n')
	_, _ = stdout.Write(out)
	return fmt.Errorf("%s", msg)
}
