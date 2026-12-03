package plugin

import (
	"context"
	"errors"
)

// ResolveVersionsBatchRequest asks for the answer to ResolveVersionsRequest for every coordinate in
// Coordinates from one read of the build files, without a plugin process and a parse per
// coordinate. Strict means what it does on ResolveVersionsRequest and applies to every coordinate.
type ResolveVersionsBatchRequest struct {
	BuildDir    string   `json:"build_dir"`
	Coordinates []string `json:"coordinates"`
	Strict      bool     `json:"strict,omitempty"`
}

// DependencyVersionMatch is the part of a DependencyVersionResult that depends on the coordinate:
// every field but Partiality, All and Annotations, which describe the build and come once on
// ResolveVersionsBatchResult.
type DependencyVersionMatch struct {
	Found           bool                 `json:"found"`
	Match           ResolvedDependency   `json:"match"`
	Presence        *ResolvedDependency  `json:"presence,omitempty"`
	Matches         []ResolvedDependency `json:"matches,omitempty"`
	MatchesComplete bool                 `json:"matches_complete,omitempty"`
	Exhaustive      bool                 `json:"exhaustive,omitempty"`
}

// ResolveVersionsBatchResult holds the build-wide part of the answer once and one
// DependencyVersionMatch per requested coordinate, keyed by the coordinate as requested.
type ResolveVersionsBatchResult struct {
	Partiality  Partiality                        `json:"partiality"`
	All         []ResolvedDependency              `json:"all,omitempty"`
	Annotations []Annotation                      `json:"annotations,omitempty"`
	Matches     map[string]DependencyVersionMatch `json:"matches"`
}

// Result rebuilds the DependencyVersionResult ResolveDependencyVersions answers for coordinate, or
// reports false when the batch holds no entry for it.
func (r ResolveVersionsBatchResult) Result(coordinate string) (DependencyVersionResult, bool) {
	m, ok := r.Matches[coordinate]
	if !ok {
		return DependencyVersionResult{}, false
	}
	return DependencyVersionResult{
		Partiality:      r.Partiality,
		Found:           m.Found,
		Match:           m.Match,
		Presence:        m.Presence,
		All:             r.All,
		Matches:         m.Matches,
		MatchesComplete: m.MatchesComplete,
		Exhaustive:      m.Exhaustive,
		Annotations:     r.Annotations,
	}, true
}

// VersionsBatcher is implemented by a plugin that answers ResolveDependencyVersions for many
// coordinates in one call. It is optional: a caller that finds the plugin lacks it, or gets any
// error from it, asks per coordinate with ResolveDependencyVersions, which every lane implements.
type VersionsBatcher interface {
	ResolveDependencyVersionsBatch(ctx context.Context, req ResolveVersionsBatchRequest) (ResolveVersionsBatchResult, error)
}

// ErrBatchUnsupported is a VersionsBatcher's answer when the plugin behind it has no batch op.
var ErrBatchUnsupported = errors.New("plugin: batch version resolution unsupported")
