package plugin

import (
	"context"
	"errors"
)

// ResolveVersionsBatchRequest asks for the Match of every coordinate in Coordinates from one read
// of the build files: the answer ResolveVersionsRequest gives for each, without a plugin process
// and a parse per coordinate. Strict means what it does on ResolveVersionsRequest and applies to
// every coordinate.
type ResolveVersionsBatchRequest struct {
	BuildDir    string   `json:"build_dir"`
	Coordinates []string `json:"coordinates"`
	Strict      bool     `json:"strict,omitempty"`
}

// DependencyVersionMatch is the part of a DependencyVersionResult that decides a coordinate's
// version: Found and Match, as the single-coordinate op reports them.
type DependencyVersionMatch struct {
	Found bool               `json:"found"`
	Match ResolvedDependency `json:"match"`
}

// ResolveVersionsBatchResult holds one entry per requested coordinate, keyed by the coordinate as
// requested.
type ResolveVersionsBatchResult struct {
	Matches map[string]DependencyVersionMatch `json:"matches"`
}

// VersionsBatcher is implemented by a plugin that answers ResolveDependencyVersions for many
// coordinates in one call. It is optional: a caller that finds the plugin lacks it, or gets any
// error from it, asks per coordinate with ResolveDependencyVersions, which every lane implements.
type VersionsBatcher interface {
	ResolveDependencyVersionsBatch(ctx context.Context, req ResolveVersionsBatchRequest) (ResolveVersionsBatchResult, error)
}

// ErrBatchUnsupported is a VersionsBatcher's answer when the plugin behind it has no batch op.
var ErrBatchUnsupported = errors.New("plugin: batch version resolution unsupported")
