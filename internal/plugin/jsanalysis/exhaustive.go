package jsanalysis

// Exhaustiveness of the advisory-path dependency set (plugin.DependencyVersionResult.Exhaustive).
//
// Exhaustive claims that an npm package absent from All is provably not installed by this
// build, which lets the pipeline's intake guard disqualify an advisory for a package the
// codebase does not have. package-lock.json / npm-shrinkwrap.json, yarn.lock and pnpm-lock.yaml
// each record the full resolved tree, so the claim is made against them, and only when:
//
//   - at least one lockfile exists, every lockfile parsed, and every entry in each names the
//     package it installs (an alias resolves to its target; a git, tarball or path entry the lock
//     records only under its declared key does not, and neither does a pnpm entry listing
//     bundledDependencies, which pnpm gives no entry of their own);
//   - every install surface the classifier finds under the build dir (ManifestCandidates: the
//     whole tree but node_modules and site-packages, by name or by content) is fully read, so a
//     bun.lock, deno.lock, deno.json, a lockfile outside the directories lockFiles walks, a
//     templated or symlinked package.json, a symlink leaving the build dir, a symlinked
//     directory whose target the walk does not itself read (one into node_modules included),
//     or an unreadable one withholds. So does every install rewrite, since each can add a
//     package the lock does not show: a package.json with overrides, resolutions, pnpm.overrides
//     or pnpm.packageExtensions, any pnpmfile, and a pnpm-workspace.yaml, .yarnrc* or .npmrc
//     that mentions one;
//   - every package.json that declares a dependency is a project its governing lockfiles (those
//     in the nearest directory at or above it holding any) record: the lock's own root, or a
//     workspace the lock (or, for classic yarn, the root package.json's "workspaces") names;
//   - each governing lockfile, on its own, keys every name the package.json declares in
//     dependencies, devDependencies, optionalDependencies or peerDependencies, and recorded the
//     same spec for each non-peer one (npm v2/v3 project entries, yarn header descriptors, pnpm
//     importer specifiers), so a non-frozen install would not re-resolve it. A v1 package-lock
//     records no specs, so it covers only its own root project, and only when the version it
//     installed for each non-peer name satisfies the declared range (rangeSatisfied), npm's own
//     test for keeping a locked version; a range form rangeSatisfied does not model does not
//     cover. Peers are checked by
//     name: a peer the lock does not install is still expected present at runtime (the host
//     provides it), so its absence here proves nothing. npm v2/v3 also records each project's own
//     peer specs and installs those peers, replacing a copy outside the range, so there a peer
//     covers only when its recorded spec matches and the copy it resolves to in the lock (the
//     nearest <dir>/node_modules/<name> from the project up) satisfies it (rangeSatisfied): a
//     --legacy-peer-deps lock records a peer range it never installed a copy inside. A peer
//     alone never makes a project recorded;
//   - the coordinate is not the name of any package.json under the build dir: a lockfile does
//     not list the project (or a workspace package) as its own dependency, so its absence from
//     the lock proves nothing about a first-party advisory;
//   - no node_modules tree holds an installed copy of the coordinate, none links to a package
//     outside the build dir, and no yarn cache archive could be the coordinate's.
//
// The lockfile "dev"/"optional" flags are never consulted: every locked package counts as
// present whatever its flags say.
//
// The per-name cross-check also bounds the lexical yarn/pnpm readers: a dialect they misread
// drops declared names or specs and so fails open. Anything else fails open.

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/ferralon-ai/ferralon-assay/internal/plugin/buildtree"
)

var lockedDependencyFields = []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}

// rangedDependencyFields are the fields a lockfile installs from and records the spec of.
var rangedDependencyFields = []string{"dependencies", "devDependencies", "optionalDependencies"}

// exhaustiveLockSet reports whether the parsed lockfiles (path → what parseLockfile read)
// enumerate every installable package for every package.json under root.
func exhaustiveLockSet(root, coordinate string, locks map[string]lockInfo, parseFailed bool) bool {
	return lockSetCovers(root, coordinate, locks, parseFailed) &&
		!installedCopyPresent(root, normalizeNPMCoordinate(coordinate), true)
}

// lockSetCovers is exhaustiveLockSet without the installed-copy condition: every lockfile and
// install surface is read in full and governs every package.json under root, so the lockfiles
// enumerate every copy an install creates. A caller that enumerates the installed copies itself
// pairs it with installedCopyPresent(root, coord, false).
func lockSetCovers(root, coordinate string, locks map[string]lockInfo, parseFailed bool) bool {
	if parseFailed {
		return false
	}
	coord := normalizeNPMCoordinate(coordinate)
	return readLockCoverage(root, locks, func(name string) bool { return name == coord }).covers(coordinate, false)
}

// lockCoverage is what lockSetCovers learns from the build tree before it looks at a coordinate, so
// a batch asks it once for every coordinate.
type lockCoverage struct {
	// ok: every lockfile names what it installs, every install surface is fully read, and every
	// package.json is a project its governing lockfiles record.
	ok bool
	// names holds the normalized name of every readable package.json under the build dir.
	names map[string]bool
}

func newLockCoverage(root string, locks map[string]lockInfo) lockCoverage {
	return readLockCoverage(root, locks, nil)
}

// readLockCoverage is newLockCoverage that gives up, as not covering, at the first package.json
// whose normalized name stop reports: covers is false for that name whatever the rest holds.
func readLockCoverage(root string, locks map[string]lockInfo, stop func(name string) bool) lockCoverage {
	if len(locks) == 0 {
		return lockCoverage{}
	}
	byDir := map[string][]lockInfo{}
	for path, l := range locks {
		if l.opaque {
			return lockCoverage{}
		}
		byDir[filepath.Dir(path)] = append(byDir[filepath.Dir(path)], l)
	}
	candidates := manifestCandidates(root, locks)
	if !buildtree.AllFullyRead(candidates) {
		return lockCoverage{}
	}
	names := map[string]bool{}
	for _, c := range candidates {
		if filepath.Base(c.Path) != "package.json" {
			continue
		}
		manifest, ok := readPackageJSON(c.Path)
		if !ok || !projectRecorded(manifest, c.Path, byDir) {
			return lockCoverage{}
		}
		if manifest.hasName {
			name := normalizeNPMCoordinate(manifest.name)
			if stop != nil && stop(name) {
				return lockCoverage{}
			}
			names[name] = true
		}
	}
	return lockCoverage{ok: true, names: names}
}

// covers reports whether the lockfiles cover the build for coordinate: coverage holds and no
// package.json names the coordinate.
func (c lockCoverage) covers(coordinate string, parseFailed bool) bool {
	return !parseFailed && c.ok && !c.names[normalizeNPMCoordinate(coordinate)]
}

// installedCopyPresent reports whether a yarn cache under root, or with nodeModules a node_modules
// tree, could hold the coordinate. Anything it cannot read counts as holding it. It stops at the
// first copy that could, and without nodeModules reads no node_modules tree.
func installedCopyPresent(root, coord string, nodeModules bool) bool {
	checked := 0
	s := walkInstalledCopies(root, nodeModules, func(s installedCopyScan) bool {
		held := s.presentFrom(checked, coord, nodeModules)
		checked = len(s.archives)
		return held
	})
	return s.present(coord, nodeModules)
}

// installedCopyScan is what installedCopyPresent learns from the build tree before it looks at a
// coordinate, so a batch walks the tree once for every coordinate.
type installedCopyScan struct {
	unreadable  bool            // the walk or the root could not be read: any coordinate may be held
	nmUnread    bool            // a node_modules tree could not be read in full
	nmInstalled map[string]bool // every package installed in a node_modules tree
	archives    []string        // every yarn cache archive the walk reached
}

func scanInstalledCopies(root string) installedCopyScan {
	return walkInstalledCopies(root, true, nil)
}

// walkInstalledCopies scans root, reading node_modules trees only with nodeModules. After each
// unreadable entry, node_modules tree or yarn cache archive it asks stop, when set, about the scan
// so far, and ends the walk once stop reports true.
func walkInstalledCopies(root string, nodeModules bool, stop func(installedCopyScan) bool) installedCopyScan {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return installedCopyScan{unreadable: true}
	}
	s := installedCopyScan{nmInstalled: map[string]bool{}}
	visited := map[string]bool{}
	_ = buildtree.Walk(root, func(e buildtree.Entry, err error) error {
		switch {
		case err != nil:
			s.unreadable = true
			return filepath.SkipAll
		case e.Skipped:
			if !nodeModules || filepath.Base(e.Path) != "node_modules" {
				return nil
			}
			if !installedPackages(e.Path, realRoot, s.nmInstalled, visited) {
				s.nmUnread = true
			}
		case !e.Symlink && !e.D.IsDir() && yarnCacheArchive(e.Path):
			s.archives = append(s.archives, e.Path)
		default:
			return nil
		}
		if stop != nil && stop(s) {
			return filepath.SkipAll
		}
		return nil
	})
	return s
}

func (s installedCopyScan) present(coord string, nodeModules bool) bool {
	return s.presentFrom(0, coord, nodeModules)
}

// presentFrom is present for a caller that already knows no archive before archives[from] could
// hold the coordinate.
func (s installedCopyScan) presentFrom(from int, coord string, nodeModules bool) bool {
	if s.unreadable || nodeModules && (s.nmUnread || s.nmInstalled[coord]) {
		return true
	}
	for _, a := range s.archives[from:] {
		if yarnCacheHolds(a, coord) {
			return true
		}
	}
	return false
}

// projectRecorded reports whether the readable package.json at path is covered by its governing
// lockfiles and, for one that declares no dependency, installs nothing and is.
func projectRecorded(manifest depManifest, path string, byDir map[string][]lockInfo) bool {
	declared := manifest.declared
	declares := false
	for _, deps := range declared {
		declares = declares || len(deps) > 0
	}
	if !declares {
		return true
	}
	dir := filepath.Dir(path)
	lockDir, governing := governingLocks(dir, byDir)
	if len(governing) == 0 {
		return false
	}
	rel, err := filepath.Rel(lockDir, dir)
	if err != nil {
		return false
	}
	rel = filepath.ToSlash(rel)
	for _, l := range governing {
		if !lockCovers(l, lockDir, rel, declared) {
			return false
		}
	}
	return true
}

// governingLocks returns the nearest directory at or above dir that holds a lockfile, and its
// lockfiles.
func governingLocks(dir string, byDir map[string][]lockInfo) (string, []lockInfo) {
	for {
		if l, ok := byDir[dir]; ok {
			return dir, l
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", nil
		}
		dir = parent
	}
}

// lockCovers reports whether one lockfile records the project at rel (relative to the lock's
// directory) with every declared name, and the same spec for each name it installs from, an
// npm v2/v3 lock's recorded peers included, each with a locked copy satisfying it (for a v1
// package-lock, a version at the root satisfying it, for every declared field peers included).
func lockCovers(l lockInfo, lockDir, rel string, declared map[string]map[string]string) bool {
	for _, deps := range declared {
		for n := range deps {
			if !l.names[normalizeNPMCoordinate(n)] {
				return false
			}
		}
	}
	switch l.kind {
	case lockNPM, lockPnpm:
		recorded, ok := l.importers[rel]
		if !ok {
			return false
		}
		fields := declared
		if l.kind == lockPnpm {
			// pnpm installs a name from one field only, so it records it there alone.
			fields = pnpmInstallFields(declared["optionalDependencies"], declared["dependencies"], declared["devDependencies"])
		}
		for _, f := range rangedDependencyFields {
			for n, spec := range fields[f] {
				if !specRecorded(recorded, f, n, spec) {
					return false
				}
			}
		}
		if l.kind == lockNPM {
			for n, spec := range declared["peerDependencies"] {
				if got, ok := l.peers[rel][n]; !ok || got != spec || !peerSatisfied(l, rel, n, spec) {
					return false
				}
			}
		}
		return true
	case lockYarn:
		if rel != "." && l.importers[rel] == nil && !yarnWorkspace(lockDir, rel) {
			return false
		}
		for _, f := range rangedDependencyFields {
			for n, spec := range declared[f] {
				if !l.descriptors[n+"@"+spec] && !l.descriptors[n+"@npm:"+spec] {
					return false
				}
			}
		}
		return true
	default: // lockNPMv1 records no specs, only the version installed for each root dependency
		// A root peer is held to its range too: npm 7+ installs the root's own peers and
		// replaces a locked copy outside the range.
		for _, f := range lockedDependencyFields {
			for n, spec := range declared[f] {
				if rel != "." || !rangeSatisfied(l.rootVersions[n], spec) {
					return false
				}
			}
		}
		return true
	}
}

// peerSatisfied reports whether the copy an npm v2/v3 project at rel resolves peer name to (the
// nearest <dir>/node_modules/<name> the lock installs, from rel up to the lock's root) satisfies
// spec. npm installs the project's own peers and replaces a copy outside the range, and a
// --legacy-peer-deps lock records the range without installing a copy inside it. No copy, or a
// version or range rangeSatisfied does not model, is not satisfied.
func peerSatisfied(l lockInfo, rel, name, spec string) bool {
	for dir := rel; ; dir = path.Dir(dir) {
		at := "node_modules/" + name
		if dir != "." {
			at = dir + "/" + at
		}
		if version, ok := l.installed[at]; ok {
			return rangeSatisfied(version, spec)
		}
		if dir == "." {
			return false
		}
	}
}

func specRecorded(recorded map[string]map[string]string, field, name, spec string) bool {
	for _, f := range []string{field, ""} {
		if got, ok := recorded[f][name]; ok && got == spec {
			return true
		}
	}
	return false
}

// yarnWorkspace reports whether the package.json in lockDir names rel as a workspace (classic
// yarn.lock does not record workspaces itself). A pattern filepath.Match cannot evaluate ("**")
// matches nothing.
func yarnWorkspace(lockDir, rel string) bool {
	data, err := readRegular(filepath.Join(lockDir, "package.json"))
	if err != nil {
		return false
	}
	var root struct {
		Workspaces json.RawMessage `json:"workspaces"`
	}
	if json.Unmarshal(data, &root) != nil || len(root.Workspaces) == 0 {
		return false
	}
	var patterns []string
	if json.Unmarshal(root.Workspaces, &patterns) != nil {
		var obj struct {
			Packages []string `json:"packages"`
		}
		if json.Unmarshal(root.Workspaces, &obj) != nil {
			return false
		}
		patterns = obj.Packages
	}
	for _, p := range patterns {
		p = strings.TrimSuffix(strings.TrimPrefix(filepath.ToSlash(p), "./"), "/")
		if ok, err := filepath.Match(p, rel); err == nil && ok {
			return true
		}
	}
	return false
}

// installedPackages adds to into every package installed in the node_modules tree nm, by its
// install name and its package.json name, descending into nested node_modules and pnpm's .pnpm
// store. It reports false when a directory in the tree cannot be read or resolves outside
// realRoot (an npm link, a global store): what it installs is not part of the build dir.
func installedPackages(nm, realRoot string, into, visited map[string]bool) bool {
	real, err := filepath.EvalSymlinks(nm)
	if err != nil || !buildtree.Inside(realRoot, nm) {
		return false
	}
	if visited[real] {
		return true
	}
	visited[real] = true
	entries, err := os.ReadDir(nm)
	if err != nil {
		return false
	}
	for _, e := range entries {
		n := e.Name()
		dir := filepath.Join(nm, n)
		switch {
		case n == ".pnpm":
			store, err := os.ReadDir(dir)
			if err != nil {
				return false
			}
			for _, s := range store {
				inner := filepath.Join(dir, s.Name())
				if s.Name() != "node_modules" {
					inner = filepath.Join(inner, "node_modules")
				}
				dir, ok := isDir(inner)
				if !ok || dir && !installedPackages(inner, realRoot, into, visited) {
					return false
				}
			}
		case strings.HasPrefix(n, "."):
			// .bin, .cache, .package-lock.json, .modules.yaml: not packages.
		case strings.HasPrefix(n, "@"):
			scope, err := os.ReadDir(dir)
			if err != nil {
				return false
			}
			for _, s := range scope {
				if !installedPackage(filepath.Join(dir, s.Name()), n+"/"+s.Name(), realRoot, into, visited) {
					return false
				}
			}
		default:
			if !installedPackage(dir, n, realRoot, into, visited) {
				return false
			}
		}
	}
	return true
}

func installedPackage(dir, installName, realRoot string, into, visited map[string]bool) bool {
	if d, ok := isDir(dir); !ok {
		return false
	} else if !d {
		return true
	}
	if !buildtree.Inside(realRoot, dir) {
		return false
	}
	into[normalizeNPMCoordinate(installName)] = true
	// An unread package.json may name the copy as any package, so the tree is not fully read.
	if data, err := readRegular(filepath.Join(dir, "package.json")); err == nil {
		var m struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(data, &m) == nil && m.Name != "" {
			into[normalizeNPMCoordinate(m.Name)] = true
		}
	} else if !absent(err) {
		return false
	}
	nested := filepath.Join(dir, "node_modules")
	if d, ok := isDir(nested); !ok {
		return false
	} else if d {
		return installedPackages(nested, realRoot, into, visited)
	}
	return true
}

// yarnCacheHolds reports whether path is a yarn berry cache archive (.yarn/cache/<name>-<...>.zip,
// a scope's '/' flattened to '-') whose name could be the coordinate's.
func yarnCacheHolds(path, coord string) bool {
	return yarnCacheArchive(path) && strings.HasPrefix(strings.ToLower(filepath.Base(path)), strings.ReplaceAll(coord, "/", "-")+"-")
}

func yarnCacheArchive(path string) bool {
	dir := filepath.Dir(path)
	return filepath.Ext(path) == ".zip" && filepath.Base(dir) == "cache" && filepath.Base(filepath.Dir(dir)) == ".yarn"
}

// isDir reports whether path, followed through symlinks, is a directory. ok is false when it
// cannot tell: the path is there but could not be read.
func isDir(path string) (dir, ok bool) {
	info, err := os.Stat(path)
	if err != nil {
		return false, absent(err)
	}
	return info.IsDir(), true
}
