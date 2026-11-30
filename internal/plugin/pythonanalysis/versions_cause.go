package pythonanalysis

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/ferralon-ai/ferralon-assay/internal/plugin/scriptsurface"
)

const surfaceListMax = 5

// surfaceTraceCached is the surfaces behind the walk's withhold under root (surfaceTrace),
// through the run cache versionSurfacesCached shares.
func surfaceTraceCached(ctx context.Context, root string) (withheldOn, unread []string) {
	snap, _ := cachedResult(ctx, "versurf", []string{root}, func() (surfacesSnapshot, error) {
		return surfacesSnapshotOf(root), nil
	})
	return snap.WithheldOn, snap.UnreadPaths
}

// surfaceCause names, for the tool_failure an install surface causes, the surfaces the
// script-install rule withheld on and those left unread. It carries paths and fixed text only, no
// words of the files'. withheld without a named surface is a withhold on the build's commands as a
// whole (a pip configuration the build names, a tool whose install order holds no pin).
func surfaceCause(unread, withheldOn []string, withheld bool) string {
	var cause string
	switch {
	case len(withheldOn) > 0:
		cause = "install commands at " + surfaceList(withheldOn) + " may install a package no manifest read here names"
	case withheld:
		cause = "an install command in the build may install a package no manifest read here names"
	}
	switch len(unread) {
	case 0:
	case 1:
		cause = joinCause(cause, unread[0]+" was not read in full")
	default:
		cause = joinCause(cause, surfaceList(unread)+" were not read in full")
	}
	return cause
}

// strictCause is the cause strict mode adds when it withholds an answer that would assume the
// install commands at inactive are not active.
func strictCause(inactive []scriptsurface.Site) string {
	var at []string
	for _, s := range inactive {
		if !slices.Contains(at, s.Path) {
			at = append(at, s.Path)
		}
	}
	if len(at) == 0 {
		return ""
	}
	return "strict mode withholds an answer that assumes the install commands at " + surfaceList(at) + " are not active"
}

// surfaceList renders paths for a cause, naming at most surfaceListMax.
func surfaceList(paths []string) string {
	if len(paths) <= surfaceListMax {
		return strings.Join(paths, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(paths[:surfaceListMax], ", "), len(paths)-surfaceListMax)
}

// joinCause joins two parts of a cause, either of which may be empty.
func joinCause(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "; " + b
}
