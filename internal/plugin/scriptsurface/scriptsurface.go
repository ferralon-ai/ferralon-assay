// Package scriptsurface finds the commands a build runs from its script surfaces, and withholds
// a lane's resolved versions when one of them could install a version no file the lane reads
// records.
//
// A script surface is a file whose lines a build runs as commands, recognised by name or by a
// shell shebang (surfaceOf). Each logical line, backslash continuations joined, is unwrapped by
// the surface's kind (a Dockerfile instruction, a Makefile recipe prefix, a YAML, TOML or
// Procfile key) and split into simple commands on unquoted &&, ||, ;, | and &. A package.json
// is read as JSON and every value under "scripts" is a command, whatever its key, so lifecycle
// scripts npm runs without being asked (preinstall, install, postinstall, prepare, prepublish,
// and pre<name> and post<name> of any script) pass the same gate as the rest; other decodable
// JSON surfaces gate every string value outside dataKeys.
//
// A data surface's runner runs only the values under its command keys (commandKeys): a
// workflow step's run:, a GitLab script:, a compose command:. Any other value, such as an
// action input under with:, is a parameter, which an action or tool may still pass to a shell,
// so it passes every gate a command does but one: a parameter whose whole value is . or
// source alone, a path or a mode, sources nothing. A surface with no command keys listed runs every value.
//
// The package decides no installer itself. A lane passes a Spec: the words that name its
// installers, the variables they read, and the few command forms it allows, each binding the
// manifest and lock it installs. A command that names a token anywhere in its words withholds
// unless it carries no $ or backtick and no redirect and the lane's Allowed accepts it; a run
// wrapper the lane does not name, a surface that sets one of the lane's variables, and a line
// that names a token and does not tokenise withhold too. A variable the lane's EnvKeeps names
// installs nothing outside a lock read here, so setting it does not. A Spec
// missing any required decision withholds on every surface it recognises.
//
// Binding follows the directory a command runs in. On the host it starts at the surface's
// directory (shell scripts, Makefiles, Procfiles, package.json, tox.ini, noxfile.py) or the
// build root (CI and platform files, plus every literal in-tree working-directory the file
// names); a compose file's commands run in a container and bind nowhere. cd and pushd to a
// literal in-tree directory move it, and any other cd, pushd or popd loses it. A command binds
// a manifest as npm, pip, uv, poetry, pdm and pipenv find it: the nearest at or above the
// directory, which must lie inside the build root and be read here, and a lock-bound install
// binds the nearest of its locks at or above that manifest the same way. In a Dockerfile the
// directory is the stage's literal WORKDIR, and a container path binds only to a file COPY'd
// into it from the build context (the Dockerfile's directory, or the build root) earlier in
// the stage, with nothing since that could have changed it: a COPY --from, ADD, heredoc or
// unresolvable COPY over it, or any RUN command that is not itself an allowed form. Two
// kinds of command change less: one that creates a virtual environment at one literal place
// (venvWrites) changes only what is under that place, and nvm use or nvm install (nvmOnly)
// changes nothing the stage holds.
//
// A file run with . or source runs its commands in place, so it withholds unless it is a
// literal in-tree script surface the walk checks on its own, or only sets PATH: a
// version-manager init script named exactly as pathOnlyScripts lists it, or a literal
// <dir>/bin/activate whose <dir> names the same one place as the virtual environment the
// command before it, directory changes aside, created. That command must be in the same
// cursor: the same shell text on the host, the same shell unit of a GitHub workflow (a step's
// run:) or GitLab pipeline (a job's before_script then script), the same line of any other
// host surface, the same RUN in a Dockerfile. A creation that may not run (after &&, ||, | or
// &, or inside an if, case or loop) creates nothing here, nor does one whose bin/activate is
// already a file the build holds.
//
// A sample hook git writes into a hooks directory (pre-commit.sample in .git/hooks, a nested
// repository's .git/hooks or a submodule's .git/modules/<name>/hooks) is git's template
// content, and git never runs a hook under that name, so it withholds nothing while nothing
// in the build may reach one. Any of these triggers makes every sample hook a surface again:
// a surface's text naming .sample, hooks, dotglob or a .git directory, a glob over
// dot-names, a directory change or prefix whose argument expands, the raw text of any other
// in-tree file naming .sample, dotglob or a .git directory, or a symlink into a .git
// directory. The gate reads three things: the script surfaces; symlink targets; and every
// other regular file except those no build runner executes (binary files; by exact name,
// docs, lockfiles and dot-named ignore files unless they start with "#!"; and inside .git
// everything but the active hooks). The build is trusted, so a form written to evade them
// is out of scope. A sample hook is not a script the walk reads, so sourcing one withholds.
//
// Across the whole build, a command that is not an installer and names a bound file's base
// name among its arguments (sed -i, curl -o, mv, a redirect) could rewrite that file before
// the install reads it, so it withholds too (Veto.Rebound).
package scriptsurface

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/ferralon-ai/ferralon-assay/internal/plugin/buildtree"
)

// Spec is what a lane decides. Every field but EnvKeeps, RunWrapper, RunBinds and Concurrent
// is required.
type Spec struct {
	// Token reports whether a word names one of the lane's installers or package runners.
	Token func(word string) bool
	// Env matches one of the lane's installer variables being set.
	Env *regexp.Regexp
	// EnvKeeps reports whether an installer variable Env matched, by its name, installs
	// nothing outside the lock read here: it only selects which of the packages that lock
	// records get installed, changes none of the packages, versions or environment an install
	// has, or does only what a flag the lane already allows does. nil means none does.
	EnvKeeps func(name string) bool
	// Allowed reports whether a command naming a token, already free of expansions and
	// redirects, is one of the lane's allowed forms and binds, through b, to the manifest and
	// lock it installs. Every other command naming a token withholds.
	Allowed func(words []string, b Binder) bool
	// RunWrapper returns the command a run wrapper runs (poetry run <argv>), and whether words
	// is one. nil means the lane has none.
	RunWrapper func(words []string) (argv []string, ok bool)
	// RunBinds reports whether a run wrapper's argv is the command it runs, not a name it looks
	// up somewhere this does not read. nil withholds every run wrapper.
	RunBinds func(words []string, b Binder) bool
	// Concurrent returns the commands a concurrent runner starts (concurrently "<cmd>" ...),
	// each shell text checked as sh -c would run it, and whether words is one. A runner with no
	// commands withholds, as does one this cannot read. nil means the lane has none.
	Concurrent func(words []string) (cmds []string, ok bool)
	// ScriptRun returns the shell text a command that runs a script with arguments runs (the
	// script's text with the arguments appended), as written in every manifest the command binds
	// to through b, each checked as sh -c would run it from where the command runs, and whether
	// words is one. One with no text withholds, as does one nested too deep. nil means the lane
	// has none.
	ScriptRun func(words []string, b Binder) (cmds []string, ok bool)
	// ReadOnly reports whether a command holding no token only reads the files its arguments
	// name, so naming a file an allowed command binds to does not rewrite it. It is asked only
	// about a command with no redirect and no command substitution. nil means no command is.
	ReadOnly func(words []string) bool
	// Inert reports whether a command holding no token, its redirects included, leaves every
	// file it names meaning what an allowed command read from it: a write of settings the lane
	// accepts. Such a command names no file. It is not asked about a command whose words lost
	// a double-quoted escape. nil means no command is.
	Inert func(words []string) bool
	// ReadRegular reads a whole regular file, and Absent reports whether a filesystem error
	// means a path is not there: the lane's own, so every file this reads is read the lane's way.
	ReadRegular func(path string) ([]byte, error)
	Absent      func(err error) bool
	// Text, when not nil, is given the whole text of every script surface and GitLab local
	// include this reads, before the rule applies to it.
	Text func(src string)
	// Library, when not nil, reports whether a word that . or source takes alone, literally and
	// with no slash, names a shell library the lane knows installs nothing. A word that may name
	// a file the build holds where the command runs is never one. nil means none is.
	Library func(word string) bool
	// Helper, when not nil, reports whether words, a . or source command in the file at path,
	// sources a helper a tool writes outside the repository and that installs nothing. at, when
	// not "", is the helper's path from where the command runs, and it is one only where the
	// build holds nothing there and nothing from the repository may have been put there. Every
	// literal element of its path is bound, and for a path from $(dirname …) the sourcing
	// file's directory too, so a command anywhere in the build naming one, as it would to write
	// the helper or its directory, withholds (Rebound). nil means none is.
	Helper func(path string, words []string) (at string, ok bool)
	// Code returns the words of a command holding no token, past its leading assignments and
	// launchers (sudo, env), that are code an interpreter runs
	// (the argument of node -e). Every file name written in one is named as an argument is, so
	// inline code that removes or rewrites a bound file withholds as a command naming the file
	// does. nil means the lane reads no inline code.
	Code func(words []string) []string
	// Program, when not nil, returns the installer a make variable's assigned value runs, and
	// whether it is one the lane names. A makefile recipe command whose first word references
	// a variable every assignment of which is one runs that installer (makePrograms), unless
	// a make run anywhere in the build may set the variable itself. nil resolves none.
	Program func(value string) (string, bool)
}

func (s Spec) complete() bool {
	return s.Token != nil && s.Env != nil && s.Allowed != nil && s.ReadRegular != nil && s.Absent != nil
}

// Surface kinds, by how a line is unwrapped before it is read as a command.
const (
	kindShell      = "shell"
	kindDockerfile = "dockerfile"
	kindEarthfile  = "earthfile" // read as a Dockerfile once earthfileAsDockerfile adapts it
	kindMakefile   = "makefile"
	kindData       = "data"   // YAML, TOML, INI, JSON and Procfile lines: "key: command"
	kindOpaque     = "opaque" // PowerShell and batch: not parsed, so a line naming a token withholds
)

// Where a host surface's commands start.
const (
	baseDir  = "dir"
	baseRoot = "root"
	baseNone = "none"
)

type surfaceType struct{ kind, base string }

// dataNames are the lowercased names of CI, platform and tool files that carry commands
// as values, and where those commands start.
var dataNames = map[string]string{
	".gitlab-ci.yml": baseRoot, ".gitlab-ci.yaml": baseRoot, "bitbucket-pipelines.yml": baseRoot, ".travis.yml": baseRoot,
	".drone.yml": baseRoot, "appveyor.yml": baseRoot, ".appveyor.yml": baseRoot,
	".woodpecker.yml": baseRoot, ".gitpod.yml": baseRoot, "render.yaml": baseRoot,
	"netlify.toml": baseRoot, "nixpacks.toml": baseRoot, "vercel.json": baseRoot,
	"app.json": baseRoot, "devcontainer.json": baseRoot, ".devcontainer.json": baseRoot,
	"package.json": baseDir, "tox.ini": baseDir, "noxfile.py": baseDir,
}

// dockerfileNamed reports whether a lowercased base name is "dockerfile" or "containerfile",
// either of them followed by ".", "-" or "_" and more, or either of them preceded by more
// and ".", "-" or "_" (Dockerfile.prod, Dockerfile-prod, Dockerfile_api, api.Dockerfile).
// surfaceOf checks it after every other case, so a name, extension, shebang or path that
// one of those claims is read as that kind.
func dockerfileNamed(lower string) bool {
	for _, n := range []string{"dockerfile", "containerfile"} {
		if lower == n {
			return true
		}
		for _, sep := range []string{".", "-", "_"} {
			if strings.HasPrefix(lower, n+sep) || strings.HasSuffix(lower, sep+n) {
				return true
			}
		}
	}
	return false
}

// surfaceOf reports whether the file at path, with its buildtree.Head, is one whose
// lines a build runs as commands.
func surfaceOf(path string, head []byte) (surfaceType, bool) {
	lower := strings.ToLower(filepath.Base(path))
	slash := "/" + strings.ToLower(filepath.ToSlash(path))
	ext := filepath.Ext(lower)
	yaml := ext == ".yml" || ext == ".yaml"
	switch {
	case lower == "earthfile":
		return surfaceType{kindEarthfile, baseNone}, true
	case lower == "makefile", lower == "gnumakefile", ext == ".mk", ext == ".mak", ext == ".make", lower == "justfile", lower == ".justfile":
		return surfaceType{kindMakefile, baseDir}, true
	case ext == ".ps1", ext == ".bat", ext == ".cmd":
		return surfaceType{kindOpaque, baseDir}, true
	case ext == ".sh", ext == ".bash", ext == ".zsh", ext == ".ksh", ext == ".ash", ext == ".dash", shellShebang(head):
		return surfaceType{kindShell, baseDir}, true
	case lower == "procfile", strings.HasPrefix(lower, "procfile."):
		return surfaceType{kindData, baseDir}, true
	case yaml && (strings.HasPrefix(lower, "docker-compose") || strings.HasPrefix(lower, "compose.")):
		return surfaceType{kindData, baseNone}, true
	case yaml && (actionsWorkflow(slash) || strings.Contains(slash, "/.circleci/") ||
		strings.Contains(slash, "/.buildkite/") || lower == "buildkite.yml" || lower == "buildkite.yaml" ||
		strings.Contains(slash, "/.woodpecker/") || strings.HasPrefix(lower, "azure-pipelines") ||
		strings.HasPrefix(lower, "buildspec") || strings.HasPrefix(lower, "cloudbuild.") ||
		strings.HasPrefix(lower, "taskfile.")),
		strings.Contains(slash, "/.github/actions/") && (lower == "action.yml" || lower == "action.yaml"),
		strings.HasPrefix(lower, "jenkinsfile"):
		return surfaceType{kindData, baseRoot}, true
	case dockerfileNamed(lower):
		return surfaceType{kindDockerfile, baseNone}, true
	}
	if base, ok := dataNames[lower]; ok {
		return surfaceType{kindData, base}, true
	}
	return surfaceType{}, false
}

// actionsWorkflow reports whether a file, by its lowercased slash path with a leading slash,
// is a workflow in the GitHub Actions format: GitHub's own, and Gitea's and Forgejo's, which
// run the same format.
func actionsWorkflow(slash string) bool {
	return strings.Contains(slash, "/.github/workflows/") || strings.Contains(slash, "/.gitea/workflows/") ||
		strings.Contains(slash, "/.forgejo/workflows/")
}

// commandKeys are, by data surface, the lowercased keys whose values its runner runs as
// commands. A value under one of them, nested at any depth, is a command; any other value is
// a parameter (segment.param). Every value of a data surface commandKeysOf finds no set for is
// a command: a Procfile, noxfile.py, Jenkinsfile, appveyor.yml, and JSON that does not decode.
var commandKeys = map[string]map[string]bool{
	"workflow":   keySet("run", "command", "entrypoint"),
	"action":     keySet("run", "entrypoint", "pre-entrypoint", "post-entrypoint", "args"),
	"circleci":   keySet("run", "command"),
	"drone":      keySet("commands", "command", "entrypoint"),
	"azure":      keySet("script", "bash", "pwsh", "powershell"),
	"buildspec":  keySet("commands", "finally"),
	"cloudbuild": keySet("args", "entrypoint", "script"),
	"taskfile":   keySet("cmds", "cmd", "sh", "status", "preconditions", "defer"),
	"compose":    keySet("command", "entrypoint", "test"),
	"gitlab":     keySet("script", "before_script", "after_script", "pre_get_sources_script", "command", "entrypoint", "run"),
	"bitbucket":  keySet("script", "after-script"),
	"travis": keySet("before_install", "install", "before_script", "script", "after_script", "after_success",
		"after_failure", "before_cache", "before_deploy", "after_deploy"),
	"gitpod":       keySet("before", "init", "command"),
	"render":       keySet("buildcommand", "startcommand", "predeploycommand", "dockercommand", "initialdeployhook"),
	"netlify":      keySet("command", "ignore"),
	"nixpacks":     keySet("cmds", "cmd"),
	"vercel":       keySet("buildcommand", "installcommand", "devcommand", "ignorecommand"),
	"app":          keySet("scripts"),
	"devcontainer": keySet("initializecommand", "oncreatecommand", "updatecontentcommand", "postcreatecommand", "poststartcommand", "postattachcommand"),
	"tox":          keySet("commands", "commands_pre", "commands_post", "install_command", "list_dependencies_command"),
}

func keySet(keys ...string) map[string]bool {
	m := make(map[string]bool, len(keys))
	for _, k := range keys {
		m[k] = true
	}
	return m
}

// commandKeysOf returns the command keys of the data surface at path, or nil when every value
// it holds is a command.
func commandKeysOf(path string) map[string]bool {
	lower := strings.ToLower(filepath.Base(path))
	slash := "/" + strings.ToLower(filepath.ToSlash(path))
	family := ""
	switch {
	case strings.HasPrefix(lower, "docker-compose"), strings.HasPrefix(lower, "compose."):
		family = "compose"
	case actionsWorkflow(slash):
		family = "workflow"
	case strings.Contains(slash, "/.github/actions/") && (lower == "action.yml" || lower == "action.yaml"):
		family = "action"
	case strings.Contains(slash, "/.circleci/"):
		family = "circleci"
	case strings.Contains(slash, "/.woodpecker/"), lower == ".woodpecker.yml", lower == ".drone.yml":
		family = "drone"
	case strings.HasPrefix(lower, "azure-pipelines"):
		family = "azure"
	case strings.HasPrefix(lower, "buildspec"):
		family = "buildspec"
	case strings.HasPrefix(lower, "cloudbuild."):
		family = "cloudbuild"
	case strings.HasPrefix(lower, "taskfile."):
		family = "taskfile"
	case gitlabCI[lower]:
		family = "gitlab"
	case lower == "bitbucket-pipelines.yml":
		family = "bitbucket"
	case lower == ".travis.yml":
		family = "travis"
	case lower == ".gitpod.yml":
		family = "gitpod"
	case lower == "render.yaml":
		family = "render"
	case lower == "netlify.toml":
		family = "netlify"
	case lower == "nixpacks.toml":
		family = "nixpacks"
	case lower == "vercel.json":
		family = "vercel"
	case lower == "app.json":
		family = "app"
	case lower == "devcontainer.json", lower == ".devcontainer.json":
		family = "devcontainer"
	case lower == "tox.ini":
		family = "tox"
	}
	return commandKeys[family]
}

// commandKey reports whether a value under key is a command, given a surface's command keys
// (nil: every value is).
func commandKey(keys map[string]bool, key string) bool {
	return keys == nil || keys[strings.ToLower(strings.Trim(key, `"'`))]
}

// shellShebang reports whether head starts with a #! line naming a POSIX-family shell.
func shellShebang(head []byte) bool {
	first, _, _ := strings.Cut(string(head), "\n")
	rest, ok := strings.CutPrefix(first, "#!")
	if !ok {
		return false
	}
	f := strings.Fields(rest)
	if len(f) > 0 && filepath.Base(f[0]) == "env" {
		f = f[1:]
		for len(f) > 0 && strings.HasPrefix(f[0], "-") {
			f = f[1:]
		}
	}
	if len(f) == 0 {
		return false
	}
	switch filepath.Base(f[0]) {
	case "sh", "bash", "zsh", "dash", "ksh", "ash", "mksh", "busybox":
		return true
	}
	return false
}

// Veto applies the rule to the script surfaces buildtree.Candidates visits.
type Veto struct {
	root      string
	read      func(path string) bool
	spec      Spec
	vetoed    map[string]bool
	bound     map[string]bool // lowercased base names of files allowed commands bind to
	mentioned map[string]bool // lowercased base names other commands take as arguments
	samples   []sampleRun     // the sample hooks surface passed over, each classified apart
	triggered bool            // a surface's text may reach a sample hook (trigger)
	// unrecognisedAt is where the backstop first withheld (Unrecognised).
	unrecognisedAt string
	// inactive are the backstop's hits in files nothing in the build invokes (Inactive).
	inactive []Site
	named    map[string]bool // whether a file names each backstop hit (namedIn), once known
	actions  *bool           // a workflow uses an action from the tree (localActions), once known
	build    *buildFiles     // the files the build reads (buildRead), once known
	// lists counts the && lists commands have started, last is the cursor the last command
	// outside any nested shell ran from, and at is where the command Allowed decides stands
	// (AndList). backstopping marks a walk of a file the backstop reads, not a surface.
	lists        int
	last         cursor
	at           andAt
	backstopping bool
	file         string // the file Classify is reading
	// scriptDirs are the directories a Python script's own pip install -r may run from while
	// the backstop reads that script (scriptCwds); nil otherwise.
	scriptDirs []string
	// makeVars are the installer programs the makefile being read assigns its variables
	// (makePrograms); makeResolved are the variables a command was resolved through, and
	// makeSet those a make run may set itself (noteMakeOverrides).
	makeVars     map[string]string
	makeResolved map[string]bool
	makeSet      map[string]bool
}

// andAt is the && list a command is part of, and whether the rule follows its order.
type andAt struct {
	list int
	ok   bool
}

// AndList reports, while Spec.Allowed decides a command, the && list the command is part of:
// two commands report the same list only when && alone joins them, and every command between
// them, in one line of one surface, so the shell runs each once the one before it has
// succeeded, and in that order. ok is false for a command the rule reaches through a nested
// shell, a run wrapper or a concurrent runner, or in a file the backstop reads, whose order it
// does not follow.
func (v *Veto) AndList() (list int, ok bool) { return v.at.list, v.at.ok }

// sampleRun is what the rule found in one sample hook, classified as any other surface but
// apart from the rest of the build: why it withholds, and what its commands bind and mention.
type sampleRun struct {
	why              string
	bound, mentioned map[string]bool
}

// New returns a Veto for the build rooted at root. read is the lane walk's own fullyRead:
// whether version resolution reads the file at a path. spec decides the lane's installers.
func New(root string, read func(string) bool, spec Spec) *Veto {
	return &Veto{root: filepath.Clean(root), read: read, spec: spec, vetoed: map[string]bool{},
		bound: map[string]bool{}, mentioned: map[string]bool{}, makeResolved: map[string]bool{}, makeSet: map[string]bool{}}
}

// Classify wraps a buildtree.Candidates classifier: a script surface the rule withholds on, or
// another file the backstop finds an installer in, is a candidate FullyRead reports unread, and
// every other file is classified by match.
func (v *Veto) Classify(match func(path string, head []byte) (string, bool)) func(string, []byte) (string, bool) {
	return func(path string, head []byte) (string, bool) {
		why, ok := "", false
		v.file = path
		v.noteMakeOverrides(string(head))
		if _, surface := surfaceOf(path, head); surface {
			why, ok = v.surface(path, head)
		} else {
			v.backstopping = true
			why, ok = v.backstop(path, head)
			v.backstopping = false
		}
		if ok {
			v.vetoed[path] = true
			return why, true
		}
		return match(path, head)
	}
}

// FullyRead is the walk's fullyRead with every withheld script surface unread.
func (v *Veto) FullyRead(path string) bool {
	return !v.vetoed[path] && v.read(path)
}

// Rebound reports whether a command anywhere in the build names, as an argument, a file an
// allowed command binds to, so may rewrite it first. Call it after the walk.
func (v *Veto) Rebound() bool {
	for name := range v.bound {
		if v.mentioned[name] {
			return true
		}
	}
	return false
}

// Withheld reports whether the rule withheld on any surface the walk classified, a command
// may rewrite a file an allowed command binds to, a sample hook is live, or a make run may set
// a variable a command was resolved through: the build may install a package no manifest or
// lock read here names. Call it after the walk.
func (v *Veto) Withheld() bool {
	return len(v.vetoed) > 0 || v.Rebound() || v.samplesLive() || v.makeOverridden()
}

// WithheldAt returns the first surface, in path order, the rule withheld on, or "" when Withheld
// holds for another of its reasons. Call it after the walk.
func (v *Veto) WithheldAt() string {
	if len(v.vetoed) == 0 {
		return ""
	}
	return slices.Sorted(maps.Keys(v.vetoed))[0]
}

// WithheldOn returns every surface the rule withheld on, as slash-separated paths relative to
// the build root, sorted. It is empty when Withheld holds only for another of its reasons. Call
// it after the walk.
func (v *Veto) WithheldOn() []string {
	out := make([]string, 0, len(v.vetoed))
	for p := range v.vetoed {
		out = append(out, v.relPath(p))
	}
	slices.Sort(out)
	return out
}

// samplesLive reports whether, once something in the build may reach a sample hook, the
// sample hooks read as surfaces withhold: one of them withholds on its own, or a command in
// one names a file a command anywhere binds to.
func (v *Veto) samplesLive() bool {
	if len(v.samples) == 0 || !v.triggered && !v.treeReaches() {
		return false
	}
	bound, mentioned := maps.Clone(v.bound), maps.Clone(v.mentioned)
	for _, s := range v.samples {
		if s.why != "" {
			return true
		}
		maps.Copy(bound, s.bound)
		maps.Copy(mentioned, s.mentioned)
	}
	for name := range bound {
		if mentioned[name] {
			return true
		}
	}
	return false
}

// The text triggers. Each is a natural way a command reaches a sample hook: naming one, its
// hooks directory or a .git directory; a glob over dot-names, which can match .git; or a
// directory change or prefix this cannot read, which can land in a hooks directory.
var (
	mentionRE = regexp.MustCompile(`\.sample|hooks|dotglob|\.git(?:$|[^A-Za-z0-9_])`)
	// sourceRE is the mention trigger for an in-tree file no surface parses. It leaves out
	// hooks, which every React tree's src/hooks would match, and needs .sample to end a
	// name, as a hook's does, so texture.sample( and ep.sample_params don't match.
	sourceRE  = regexp.MustCompile(`\.sample(?:$|[^A-Za-z0-9_(])|dotglob|\.git(?:$|[^A-Za-z0-9_])`)
	dotGlobRE = regexp.MustCompile(`(?:^|[\s/"'=;&|()<>` + "`" + `])\.[^\s/"'=;&|()<>` + "`" + `]*[*?\[{]`)
	dynDirRE  = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.-])(?:cd|pushd|-C|--prefix|--cwd)(?:\s+-{1,2}[A-Za-z]*)*(?:\s+|=)[^\s;&|)]*[$` + "`" + `]`)
)

// trigger notes whether a surface's raw text may reach a sample hook.
func (v *Veto) trigger(text string) {
	v.triggered = v.triggered || mentionRE.MatchString(text) || dotGlobRE.MatchString(text) || dynDirRE.MatchString(text)
}

// lockfiles are the package-manager lockfiles, which record resolved URLs and no commands.
var lockfiles = map[string]bool{"package-lock.json": true, "npm-shrinkwrap.json": true, "yarn.lock": true,
	"pnpm-lock.yaml": true, "bun.lock": true}

// docNames are the exact base names, compared case-insensitively, of docs that carry no
// extension. LICENSE-MIT and the like are not among them and are read.
var docNames = map[string]bool{"license": true, "licence": true, "copying": true, "changelog": true,
	"authors": true, "notice": true}

// inertName reports whether no build runner executes the file at path, judged by its exact
// name: docs (a .md, .markdown, .rst or .adoc extension, or a docNames base name), a lockfile,
// or an ignore file (a base name that starts with "." and ends in "ignore": .gitignore,
// .npmignore, .dockerignore). No prefix or suffix of a script's name exempts it, and a file
// whose head starts with "#!" is never inert, whatever its name. Plain text is read, since
// CMakeLists.txt is a build script.
func inertName(path string, head []byte) bool {
	if bytes.HasPrefix(head, []byte("#!")) {
		return false
	}
	lower := strings.ToLower(filepath.Base(path))
	switch filepath.Ext(lower) {
	case ".md", ".markdown", ".rst", ".adoc":
		return true
	}
	return docNames[lower] || lockfiles[lower] ||
		(strings.HasPrefix(lower, ".") && strings.HasSuffix(lower, "ignore"))
}

// binarySniff is how much of a file's start is searched for a NUL byte, which marks it binary.
const binarySniff = 8 << 10

// treeReaches reports whether the build outside the script surfaces may reach a sample hook:
// an in-tree regular file that is not a surface, not binary and not inertName (judged on its
// head, so a "#!" script is read whatever its name) whose text
// sourceRE matches, or a symlink pointing into a .git directory, so a path that names neither
// may reach a hooks directory. Inside a .git directory only active hooks are read. A file or
// link that cannot be read counts.
func (v *Veto) treeReaches() bool {
	found := false
	_ = buildtree.Walk(v.root, func(e buildtree.Entry, err error) error {
		if err != nil {
			return nil
		}
		// A .git file is a worktree's or submodule's gitdir pointer. Inside a .git directory
		// only the active hooks run, so only regular files in a git hooks directory that are
		// not sample hooks are read; the rest is git's metadata, which names .git in remote
		// URLs, logs and info/exclude. A symlink named .git is still checked as a link.
		if e.D.Name() == ".git" && !e.Symlink && !e.D.IsDir() {
			return nil
		}
		if v.inGitDir(e.Path) {
			if !e.D.Type().IsRegular() || !v.gitHooksFile(e.Path) || v.sampleHook(e.Path) {
				return nil
			}
		}
		if e.Escapes {
			found = true
			return filepath.SkipAll
		}
		if e.D.Type().IsRegular() {
			head, err := buildtree.Head(e.Path)
			if err != nil {
				found = true
				return filepath.SkipAll
			}
			if inertName(e.Path, head) {
				return nil
			}
			if _, ok := surfaceOf(e.Path, head); ok {
				return nil
			}
			data, err := v.spec.ReadRegular(e.Path)
			if err != nil {
				found = true
				return filepath.SkipAll
			}
			if bytes.IndexByte(data[:min(len(data), binarySniff)], 0) < 0 && sourceRE.Match(data) {
				found = true
				return filepath.SkipAll
			}
			return nil
		}
		if !e.Symlink {
			return nil
		}
		target, err := os.Readlink(e.Path)
		if err != nil {
			found = true
			return filepath.SkipAll
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(e.Path), target)
		}
		for _, seg := range strings.Split(filepath.Clean(target), string(filepath.Separator)) {
			if seg == ".git" {
				found = true
				return filepath.SkipAll
			}
		}
		return nil
	})
	return found
}

// sampleHook reports whether p is a sample hook: a name ending in .sample directly in a hooks
// directory that is a repository's .git/hooks (the build root's or a nested one's) or a
// submodule's .git/modules/<name>/hooks. Those are the only directories git itself fills
// with samples, and git runs a hook only under its exact name, so never one ending in
// .sample. Any other .sample file (.githooks/, tools/hooks/, a directory under hooks) stays a
// surface, as do an empty name and any other suffix.
func (v *Veto) sampleHook(p string) bool {
	stem, ok := strings.CutSuffix(filepath.Base(p), ".sample")
	return ok && stem != "" && v.gitHooksFile(p)
}

// gitHooksFile reports whether p sits directly in a .git/hooks directory (the build root's
// or a nested repository's) or a submodule's .git/modules/<name>/hooks.
func (v *Veto) gitHooksFile(p string) bool {
	rel, err := filepath.Rel(v.root, p)
	if err != nil {
		return false
	}
	parts := strings.Split(rel, string(filepath.Separator))
	n := len(parts)
	if n < 3 || parts[n-2] != "hooks" {
		return false
	}
	if parts[n-3] == ".git" {
		return true
	}
	for i := 0; i+1 < n-3; i++ {
		if parts[i] == ".git" && parts[i+1] == "modules" {
			return true
		}
	}
	return false
}

// setsEnv reports whether src sets an installer variable the lane's EnvKeeps does not keep,
// by assignment or by an assigning expansion. Env does not match inside ${…}, so the name each
// assigning expansion sets is checked as the assignment NAME=.
func (v *Veto) setsEnv(src string) bool {
	for _, m := range v.spec.Env.FindAllString(src, -1) {
		name := strings.TrimLeftFunc(m, func(r rune) bool { return r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) })
		if v.spec.EnvKeeps == nil || !v.spec.EnvKeeps(name) {
			return true
		}
	}
	for _, name := range assignedByExpansion(src) {
		if v.setsEnv(name + "=") {
			return true
		}
	}
	return false
}

// assignedByExpansion returns the name of each expansion in src that assigns its variable when
// unset or empty: ${NAME:=…}, ${NAME=…} and zsh's ${NAME::=…}. A subscripted ${NAME[…] counts
// when any ] later on its line is followed by one of those operators, so a subscript may hold
// any text (${NAME[a[1]]:=…}, ${NAME["k}"]:=…}). Each ${ is read on its own, so an expansion
// inside another one's subscript or operand is seen too. ${NAME}, ${NAME:-…} and ${NAME-…}
// only read it.
func assignedByExpansion(src string) []string {
	assigns := func(i int) bool {
		rest := strings.TrimPrefix(strings.TrimPrefix(src[i:], ":"), ":")
		return strings.HasPrefix(rest, "=")
	}
	// closes[i] reports whether a ] followed by an assigning operator lies at or after i on i's line.
	closes := make([]bool, len(src)+1)
	for i := len(src) - 1; i >= 0; i-- {
		switch {
		case src[i] == '\n':
		case src[i] == ']' && assigns(i+1):
			closes[i] = true
		default:
			closes[i] = closes[i+1]
		}
	}
	var names []string
	for i := strings.Index(src, "${"); i >= 0; {
		j := i + 2
		for j < len(src) && (src[j] == '_' || src[j] >= 'A' && src[j] <= 'Z' || src[j] >= 'a' && src[j] <= 'z' || j > i+2 && src[j] >= '0' && src[j] <= '9') {
			j++
		}
		if j > i+2 && (j < len(src) && src[j] == '[' && closes[j+1] || assigns(j)) {
			names = append(names, src[i+2:j])
		}
		k := strings.Index(src[i+2:], "${")
		if k < 0 {
			break
		}
		i += 2 + k
	}
	return names
}

// inGitDir reports whether p lies inside a directory named .git.
func (v *Veto) inGitDir(p string) bool {
	rel, err := filepath.Rel(v.root, p)
	if err != nil {
		return false
	}
	parts := strings.Split(rel, string(filepath.Separator))
	return slices.Contains(parts[:len(parts)-1], ".git")
}

func (v *Veto) bind(name string) { v.bound[strings.ToLower(filepath.Base(name))] = true }

// bindRoot binds the first element of a relative path past its leading .. parts, which any
// path a command names through it mentions.
func (v *Veto) bindRoot(p string) {
	for _, part := range strings.Split(filepath.ToSlash(p), "/") {
		if part != "" && part != "." && part != ".." {
			v.bind(part)
			return
		}
	}
}

// mention records every element of a command's arguments, a redirect's or an option's
// target included.
func (v *Veto) mention(args []string) {
	for _, w := range args {
		w = trimShell(w)
		if i := strings.LastIndexByte(w, '='); i >= 0 {
			w = trimShell(w[i+1:])
		}
		for _, a := range braces(filepath.ToSlash(w), 0) {
			for _, b := range strings.Split(strings.ToLower(a), "/") {
				if b != "" && b != "." {
					v.mentioned[b] = true
				}
			}
		}
	}
}

// mentionCode records every file name written in the inline code among a command's words.
func (v *Veto) mentionCode(words []string) {
	if v.spec.Code == nil {
		return
	}
	for _, code := range v.spec.Code(words[programAt(words):]) {
		for _, name := range strings.FieldsFunc(strings.ToLower(code), notFileNameRune) {
			v.mentioned[name] = true
		}
	}
}

// notFileNameRune reports whether r cannot be part of a file's base name as code writes one.
func notFileNameRune(r rune) bool {
	return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-')
}

// trimShell strips a leading redirect and shell punctuation from both ends of w: an opening
// or closing bracket only when w does not close or open it, or parentheses wrapping the word.
func trimShell(w string) string {
	for {
		t := strings.TrimLeft(w, "0123456789<>&")
		t = strings.Trim(t, ";&|`\"'")
		t = strings.TrimPrefix(t, "$(")
		for _, p := range []string{"()", "{}"} {
			o, c := p[:1], p[1:]
			if strings.HasPrefix(t, o) && strings.Count(t, o) > strings.Count(t, c) {
				t = t[1:]
			}
			if strings.HasSuffix(t, c) && strings.Count(t, c) > strings.Count(t, o) {
				t = t[:len(t)-1]
			}
			if o == "(" && len(t) >= 2 && strings.HasPrefix(t, o) && strings.HasSuffix(t, c) && !strings.ContainsAny(t[1:len(t)-1], p) {
				t = t[1 : len(t)-1]
			}
		}
		if t == w {
			return w
		}
		w = t
	}
}

// maxBraces bounds the words one brace expression expands to; past it the expression is a glob.
const maxBraces = 64

// braces returns the words w's brace lists expand to, outermost first; a brace range, or a
// list nested too deep or expanding past maxBraces, becomes *. Braces with no top-level comma stay as they are.
func braces(w string, depth int) []string {
	for i := 0; i < len(w); i++ {
		if w[i] != '{' || (i > 0 && w[i-1] == '$') {
			continue
		}
		level, commas, end := 0, []int{}, -1
		for j := i; j < len(w) && end < 0; j++ {
			switch w[j] {
			case '{':
				level++
			case '}':
				level--
				if level == 0 {
					end = j
				}
			case ',':
				if level == 1 {
					commas = append(commas, j)
				}
			}
		}
		if end < 0 {
			return []string{w}
		}
		if strings.Contains(w[i:end], "..") {
			return braces(w[:i]+"*"+w[end+1:], depth+1)
		}
		if len(commas) == 0 {
			continue
		}
		var out []string
		start := i + 1
		for _, c := range append(commas, end) {
			out = append(out, w[:i]+w[start:c]+w[end+1:])
			start = c + 1
		}
		if depth > 8 {
			return []string{w[:i] + "*" + w[end+1:]}
		}
		var all []string
		for _, o := range out {
			all = append(all, braces(o, depth+1)...)
			if len(all) > maxBraces {
				return []string{w[:i] + "*" + w[end+1:]}
			}
		}
		return all
	}
	return []string{w}
}

// walkedSurface reports whether p is an in-tree script surface outside every directory the
// walk skips, and not a sample hook.
func (v *Veto) walkedSurface(p string) bool {
	rel, err := filepath.Rel(v.root, p)
	if err != nil || !v.inRoot(p) || v.sampleHook(p) {
		return false
	}
	for _, part := range strings.Split(filepath.Dir(rel), string(filepath.Separator)) {
		if part != "." && buildtree.Skipped(part) {
			return false
		}
	}
	head, err := buildtree.Head(p)
	if err != nil {
		return false
	}
	_, ok := surfaceOf(p, head)
	return ok
}

func (v *Veto) inRoot(p string) bool {
	rel, err := filepath.Rel(v.root, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// surface reports whether the file at path is a script surface the rule withholds on, and why.
// A sample hook is classified apart and withholds nothing here (samplesLive).
func (v *Veto) surface(path string, head []byte) (string, bool) {
	s, ok := surfaceOf(path, head)
	if !ok || head == nil {
		return "", false
	}
	if !v.sampleHook(path) {
		return v.classify(s, path, head, true)
	}
	bound, mentioned := v.bound, v.mentioned
	v.bound, v.mentioned = map[string]bool{}, map[string]bool{}
	why, _ := v.classify(s, path, head, false)
	v.samples = append(v.samples, sampleRun{why: why, bound: v.bound, mentioned: v.mentioned})
	v.bound, v.mentioned = bound, mentioned
	return "", false
}

// classify applies the rule to a script surface of type s, and with scan notes whether its
// text may reach a sample hook.
func (v *Veto) classify(s surfaceType, path string, head []byte, scan bool) (string, bool) {
	if !v.spec.complete() {
		return "script surface under an incomplete lane spec", true
	}
	src := string(head)
	if len(head) == buildtree.HeadSize {
		data, err := v.spec.ReadRegular(path)
		if err != nil {
			return "script surface unreadable", true
		}
		src = string(data)
		v.noteMakeOverrides(src)
	}
	if s.kind == kindMakefile && v.spec.Program != nil {
		v.makeVars = makePrograms(src, v.spec.Program)
		defer func() { v.makeVars = nil }()
	}
	if v.spec.Text != nil {
		v.spec.Text(src)
	}
	if v.setsEnv(src) {
		return "script surface sets an installer variable", true
	}
	var why string
	units := []unit{{text: src}}
	switch {
	case s.kind == kindDockerfile:
		why, _ = v.dockerfileAt(path, src, false)
	case s.kind == kindEarthfile:
		why, _ = v.dockerfileAt(path, v.earthfileAsDockerfile(src), true)
	case s.kind == kindOpaque:
		why = v.opaque(src)
	case strings.EqualFold(filepath.Ext(path), ".json"):
		// A decodable JSON surface's text is its commands, so a dependency named like a
		// trigger (eslint-plugin-react-hooks) is not one.
		if u, ok := jsonUnits(path, src, commandKeysOf(path)); ok {
			units = u
			why = v.host(s, kindShell, path, units)
			break
		}
		why = v.host(s, kindData, path, units)
	case gitlabCI[strings.ToLower(filepath.Base(path))]:
		included, w := v.gitlabIncludes(path, src, map[string]bool{path: true}, 0)
		if w != "" {
			return w, true
		}
		units = append(units, included...)
		why = v.host(s, s.kind, path, units)
	default:
		why = v.host(s, s.kind, path, units)
	}
	for _, u := range units {
		if scan {
			v.trigger(u.text)
			v.trigger(strings.Join(u.exec, " "))
		}
	}
	return why, why != ""
}

// opaque applies the rule to a surface this does not parse: any line naming a token, or an
// install verb after an expansion, withholds.
func (v *Veto) opaque(src string) string {
	lines := strings.Split(src, "\n")
	for i, line := range lines {
		if v.hasToken(line) {
			return "install command in a surface this does not parse"
		}
		// Batch continues a line that ends in ^, and PowerShell one that ends in a backtick.
		if t := strings.TrimSuffix(line, "\r"); i+1 < len(lines) && (strings.HasSuffix(t, "^") || strings.HasSuffix(t, "`")) &&
			v.hasToken(boundaryWord(t[:len(t)-1], lines[i+1])) {
			return "install command across a line continuation"
		}
		if expandedInstallLine(line) {
			return "install verb after an expansion in a surface this does not parse"
		}
		v.mention(strings.Fields(line))
	}
	return ""
}

// unit is a run of shell text sharing a starting directory, or one exec-form command.
// bad marks a command value that is neither.
type unit struct {
	text  string
	exec  []string
	bad   bool
	param bool // a value under no command key (commandKeys)
}

// jsonUnits reads a decodable JSON surface's commands: a package.json's "scripts"
// values, or every string value of any other outside dataKeys, an array of strings
// being one exec-form command, and a param unless keys is nil or one of keys holds it.
func jsonUnits(path, src string, keys map[string]bool) ([]unit, bool) {
	var units []unit
	if strings.EqualFold(filepath.Base(path), "package.json") {
		var p struct {
			Scripts map[string]json.RawMessage `json:"scripts"`
		}
		if json.Unmarshal([]byte(src), &p) != nil {
			return nil, false
		}
		for _, k := range sortedKeys(p.Scripts) {
			var s string
			if json.Unmarshal(p.Scripts[k], &s) != nil {
				units = append(units, unit{text: string(p.Scripts[k]), bad: true})
				continue
			}
			units = append(units, unit{text: s})
		}
		return units, true
	}
	var doc any
	if json.Unmarshal([]byte(src), &doc) != nil {
		return nil, false
	}
	var walk func(x any, cmd bool)
	walk = func(x any, cmd bool) {
		switch t := x.(type) {
		case string:
			units = append(units, unit{text: t, param: !cmd})
		case []any:
			words := make([]string, 0, len(t))
			for _, e := range t {
				if s, ok := e.(string); ok {
					words = append(words, s)
				}
			}
			if len(words) == len(t) && len(t) > 0 {
				units = append(units, unit{exec: words, param: !cmd})
				return
			}
			for _, e := range t {
				walk(e, cmd)
			}
		case map[string]any:
			for _, k := range sortedKeys(t) {
				if !dataKeys[strings.ToLower(k)] {
					walk(t[k], cmd || commandKey(keys, k))
				}
			}
		}
	}
	walk(doc, keys == nil)
	return units, true
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// cdRE finds a directory change in a line that does not tokenise.
var cdRE = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.-])(?:cd|pushd|popd)(?:$|[^A-Za-z0-9_.-])`)

// host applies the rule to a host surface's units, each line split as kind.
func (v *Veto) host(s surfaceType, kind, path string, units []unit) string {
	ext := strings.ToLower(filepath.Ext(path))
	yaml := kind == kindData && (ext == ".yml" || ext == ".yaml")
	var keys map[string]bool
	if kind == kindData && ext != ".json" {
		keys = commandKeysOf(path)
	}
	var base []string
	unknown := s.base == baseNone
	switch s.base {
	case baseDir:
		base = []string{filepath.Dir(path)}
	case baseRoot:
		base = []string{v.root}
		dirs, ok := v.workingDirs(units)
		base, unknown = append(base, dirs...), !ok
	}
	included := yaml && gitlabIncluded(path, units)
	script := s.kind == kindShell && posixRun(path, units) && !shadowsData(units)
	for _, u := range units {
		carry := &hostCursor{v: v, dirs: append([]string(nil), base...), unknown: unknown}
		if u.bad {
			if v.hasToken(u.text) {
				return "install command that is not a string"
			}
			continue
		}
		if u.exec != nil {
			if why := v.command(segment{words: u.exec, expands: hasExpansion(u.exec), param: u.param}, carry, 0); why != "" {
				return why
			}
			continue
		}
		lines, starts, hidden, joined := logicalLinesAt(u.text, kind)
		if !joined && v.hasToken(lines[len(lines)-1]) {
			return "install command in an unjoined continuation"
		}
		for _, w := range hidden {
			if v.hasToken(w) {
				return "install command across a line continuation"
			}
		}
		// A line with no key of its own, such as a continuation, takes the mark of the last
		// line with one. A keyed line holds its key's whole value unless the next line is
		// indented under it, as an INI value's continuation is.
		read := make([]yamlLine, len(lines))
		cmd := true
		for i, l := range lines {
			m := keyRE.FindStringSubmatch(strings.TrimSpace(l))
			if m != nil {
				cmd = commandKey(keys, m[1])
			}
			read[i] = yamlLine{text: l, start: i, cmd: cmd, whole: m != nil && !indentContinued(lines, i)}
		}
		var shells map[int]shellUnit
		if yaml {
			read = foldYAML(lines, keys)
			shells = v.shellUnits(path, u.text, included)
		}
		inUnit := map[int]*hostCursor{}
		for _, rl := range read {
			line, lineKind := rl.text, kind
			if rl.shell {
				lineKind = kindShell
			}
			// Lookups run from every directory the lines so far may have left; only the venv
			// rule carries its mark and the unit's one directory from line to line.
			cur := &hostCursor{v: v, dirs: append([]string(nil), carry.dirs...), unknown: carry.unknown, mark: carry.mark, wd: carry.wd}
			su, inShell := shells[starts[rl.start]]
			if prev := inUnit[su.id]; inShell && prev != nil {
				cur.mark, cur.wd = prev.mark, prev.wd
			} else if inShell {
				cur.mark, cur.wd = venvMark{}, su.dir
			}
			if lineKind == kindMakefile && v.makeProgramAssignment(line) {
				continue
			}
			if lineKind == kindData && v.hasToken(valuedKey(line)) {
				return "install key: " + strings.TrimSpace(line)
			}
			segs, ok, dangles := commandSegments(lineKind, line)
			if cur.mark.dangle && len(segs) > 0 {
				segs[0].guarded = true
			}
			if len(segs) > 0 || !ok {
				// A blank or comment line leaves a trailing && or || waiting for its command.
				cur.mark.dangle = dangles
			}
			if !ok {
				// A line this cannot split may hold a subshell, group or function body: the venv
				// rule cannot say what ran, or where.
				cur.mark.made, cur.wd = "", ""
				if v.hasToken(line) || v.hidesToken(line) {
					return "install command that does not tokenise"
				}
				if expandedInstallLine(line) {
					return "install verb after an expansion that does not tokenise"
				}
				v.mention(strings.Fields(line))
				cur.unknown = cur.unknown || cdRE.MatchString(line)
			}
			for _, seg := range segs {
				seg.param = u.param && len(lines) == 1 || lineKind == kindData && !rl.cmd && rl.whole
				seg.script = script
				if why := v.command(seg, cur, 0); why != "" {
					return why
				}
			}
			// Shell text (a script, a package.json script value) keeps its directory from line
			// to line; a recipe line or a CI step may start back where the surface started.
			if kind == kindShell {
				carry = cur
			} else {
				carry.merge(cur)
				if inShell {
					inUnit[su.id] = cur
				}
			}
		}
	}
	return ""
}

func indent(line string) int { return len(line) - len(strings.TrimLeft(line, " \t")) }

// indentContinued reports whether the next line that is not blank is indented past lines[i].
func indentContinued(lines []string, i int) bool {
	for _, l := range lines[i+1:] {
		if strings.TrimSpace(l) != "" {
			return indent(l) > indent(lines[i])
		}
	}
	return false
}

// workingDirKeys are keys that set where a CI or platform file's commands run.
var workingDirKeys = map[string]bool{
	"working-directory": true, "working_directory": true, "workdir": true, "rootdir": true,
	"root_dir": true, "base": true,
}

// workingDirs returns each literal in-tree directory a CI or platform file's commands may be
// told to run in, relative to the build root; ok is false when one is anything else.
func (v *Veto) workingDirs(units []unit) ([]string, bool) {
	var dirs []string
	for _, u := range units {
		for _, line := range strings.Split(u.text, "\n") {
			s := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "- "))
			m := keyRE.FindStringSubmatch(s)
			if m == nil || !workingDirKeys[strings.ToLower(strings.Trim(m[1], `"'`))] {
				continue
			}
			val := strings.TrimSpace(s[len(m[0]):])
			if strings.HasPrefix(val, `"`) || strings.HasPrefix(val, "'") {
				q, ok := quotedValue(val)
				if !ok {
					return nil, false
				}
				val = q
			} else if i := strings.Index(val, " #"); i >= 0 {
				val = strings.TrimSpace(val[:i])
			}
			d := filepath.Join(v.root, val)
			if val == "" || filepath.IsAbs(val) || strings.ContainsAny(val, "$`{~*") || !v.inRoot(d) || !isDir(d) {
				return nil, false
			}
			dirs = append(dirs, d)
		}
	}
	return dirs, true
}

// maxRunDepth bounds how many run wrappers one command may nest.
const maxRunDepth = 4

// command applies the rule to one simple command run from cur, and returns why it withholds,
// or "" when it does not.
func (v *Veto) command(seg segment, cur cursor, depth int) string {
	if len(seg.words) == 0 {
		return ""
	}
	seg = v.makeProgram(seg)
	words := seg.words
	if depth == 0 {
		if !seg.and || cur != v.last {
			v.lists++
		}
		v.last = cur
	}
	at := andAt{list: v.lists, ok: depth == 0 && !v.backstopping}
	mark := cur.venv()
	if mark.chain && !seg.and {
		// The && list a cd was part of has ended: what runs now may run where the cd did not.
		mark.made, mark.lost, mark.chain = "", true, false
	}
	made := mark.made
	mark.made = venvMade(seg, cur)
	if mark.open >= 0 {
		// Below 0 a fi, done or esac closed a body the rule did not see open, such as a line
		// of a heredoc: it no longer knows which body a command is in, so it stays below 0.
		mark.open += blockDepth[words[0]]
	}
	switch words[0] {
	case "cd", "pushd", "popd":
		mark.made = made // the venv's key was taken where it was made
		// What runs after it names paths from where it went.
		v.mention(words[1:])
		if seg.expands {
			cur.cd(nil)
		} else {
			cur.cd(words)
		}
		switch {
		case seg.background || seg.end == "|" || seg.end == "||":
			// A cd before & or | runs in a subshell, and what follows a cd before || runs only
			// if it failed: the shell is not where the cd went.
			mark.made, mark.lost, mark.chain = "", true, false
		case seg.and && mark.open == 0:
			// The cd may not have run, but what follows it in its && list runs only if it did.
			mark.chain = true
		case seg.guarded || mark.open != 0:
			// The cd may not have run, so neither the venv a command before it made nor the
			// directory it moved to is known.
			mark.made, mark.lost = "", true
		}
		return ""
	case ".", "source":
		// The sourced file's commands run here; they are checked only when it is a surface
		// the walk reads itself, or when it only sets PATH. A parameter whose whole value is the
		// word alone (with: target: .) names a path or a mode, and sources nothing wherever it
		// is run; a value that only starts with it may be joined to what follows.
		if seg.param && len(words) == 1 {
			return ""
		}
		if v.spec.Library != nil && len(words) == 2 && !seg.expands && !strings.Contains(words[1], "/") &&
			v.spec.Library(words[1]) && !cur.present(words[1]) {
			return ""
		}
		if v.spec.Helper != nil {
			if at, ok := v.spec.Helper(v.file, words); ok && (at == "" || cur.foreign(at)) {
				parts := strings.Split(words[1], "/")
				if strings.HasPrefix(words[1], "$(dirname") {
					// The path runs from the sourcing file's directory, which a command may write whole.
					if d, err := filepath.Rel(v.root, filepath.Dir(v.file)); err == nil && d != "." {
						parts = append(parts, filepath.Base(d))
					}
				}
				for _, part := range parts {
					if part != "" && part != "." && part != ".." && !strings.ContainsAny(part, "$`~") {
						v.bind(part)
					}
				}
				return ""
			}
		}
		if (seg.expands || len(words) < 2 || !cur.sourced(words[1])) && !pathOnly(seg, cur, made) {
			return "sources a file not read as a script: " + strings.Join(words, " ")
		}
		return ""
	}
	if at, text, fork, sure, ok := nestedShell(words); ok {
		why, whole := v.reread(words, text, fork, cur, depth)
		if why != "" {
			return why
		}
		if at == 0 && sure && whole {
			// The shell or eval runs the text and nothing else, so the text is what is checked.
			v.mention(words[1:])
			return ""
		}
	}
	if expandedInstall(words) {
		return "install verb after an expansion: " + strings.Join(words, " ")
	}
	if !v.segmentHasToken(words) {
		if !v.readsOnly(words) && (v.spec.Inert == nil || seg.escapes || !v.spec.Inert(words)) {
			v.mention(words) // a leading NAME=VALUE, or a command run by its path, names one too
			v.mentionCode(words)
		}
		switch dir, ok := venvWrites(seg, cur); {
		case ok:
			cur.wrote(dir, mark.made == dir)
		case !nvmOnly(seg):
			cur.other()
		}
		return ""
	}
	if seg.expands || hasRedirect(words) {
		return "install command with an expansion or redirect: " + strings.Join(words, " ")
	}
	if dataOnly(seg) {
		v.mention(words[1:])
		cur.other()
		return ""
	}
	if v.spec.Concurrent != nil {
		if cmds, ok := v.spec.Concurrent(words); ok {
			return v.concurrent(words, cmds, cur, depth)
		}
	}
	if v.spec.ScriptRun != nil {
		if cmds, ok := v.spec.ScriptRun(words, cur); ok {
			return v.concurrent(words, cmds, cur, depth)
		}
	}
	if v.spec.RunWrapper != nil {
		if argv, ok := v.spec.RunWrapper(words); ok {
			if len(argv) == 0 || depth >= maxRunDepth || v.spec.RunBinds == nil || !v.spec.RunBinds(words, cur) {
				return "install command: " + strings.Join(words, " ")
			}
			return v.command(segment{words: argv}, cur, depth+1)
		}
	}
	v.at = at
	if !v.spec.Allowed(words, cur) {
		return "install command: " + strings.Join(words, " ")
	}
	return ""
}

// readsOnly reports whether the lane says a command only reads the files it names
// (Spec.ReadOnly), and nothing in it writes or runs anything else: no redirect, and no command
// substitution, whose command may name the same files.
func (v *Veto) readsOnly(words []string) bool {
	if v.spec.ReadOnly == nil || hasRedirect(words) {
		return false
	}
	for _, w := range words {
		if strings.Contains(w, "$(") || strings.Contains(w, "`") {
			return false
		}
	}
	return v.spec.ReadOnly(words)
}

// concurrent applies the rule to the commands a concurrent runner or a script run starts, each
// in a shell of its own from where it runs: shell text that does not split into whole commands
// withholds, as does a runner with none or nested too deep.
func (v *Veto) concurrent(words, cmds []string, cur cursor, depth int) string {
	why := "install command: " + strings.Join(words, " ")
	// A concurrent runner's commands are strictly shorter strings; a script's text is not, so
	// a script run that runs itself again stops here.
	if len(cmds) == 0 || depth >= maxRunDepth {
		return why
	}
	for _, c := range cmds {
		segs, ok, dangles := shellSegments(c)
		if !ok || dangles || len(segs) == 0 {
			return why
		}
		sh := cur.fork()
		for _, seg := range segs {
			if w := v.command(seg, sh, depth+1); w != "" {
				return w
			}
		}
	}
	return ""
}

// dataCommands are the programs that neither run nor install from their arguments, so an
// installer token there is text: they match or test it. The set is closed; any other program
// may run what it is given. What a command prints is the script's output, and a caller may run
// that (./gen.sh | sh), from anywhere, under any name, inside the tree or out, so each is one
// only while it prints nothing: test, [, true and false never do, and grep only when quiet.
// echo and printf print their arguments, and are never one.
var dataCommands = map[string]bool{
	"grep": true, "egrep": true, "fgrep": true,
	"test": true, "[": true, "true": true, "false": true,
}

// dataOnly reports whether a command, with no expansion or redirect, is one of dataCommands
// that prints nothing and is not piped on. Only a command split from a line of a shell script
// is one (segment.script): a value in a CI file or manifest may be an input an action splices
// into its own command (${{ inputs.cmd }} | sh), and a command a run wrapper or concurrently
// runs is never one. A $ or backtick even inside single quotes rules one out, since bash's
// test -v and ksh's arithmetic tests evaluate a subscript such as 'a[$(cmd)]'.
func dataOnly(seg segment) bool {
	head, ok := CommandName(seg.words[0])
	if !seg.script || !ok || !dataCommands[head] || seg.end == "|" || hasExpansion(seg.words) {
		return false
	}
	return !strings.HasSuffix(head, "grep") || grepQuiet(seg.words[1:])
}

// dataShadowRE finds what in a shell script's own text may make a dataCommands name run another
// program, or run a command's text: a function by that name (name() or function name), an
// alias, enable or hash, any use of PATH, a sourced file or eval, which may define either,
// BASH_COMMAND, through which a trap runs a command's text, and a heredoc, whose body another
// interpreter may read and which this reads as shell lines. The repo is the owner's own: what a
// caller's environment brings (PATH, BASH_ENV, exported functions), or a name an expansion
// builds, is out of its reach.
var dataShadowRE = regexp.MustCompile(`<<|(?:^|[^A-Za-z0-9_])PATH(?:[^A-Za-z0-9_]|$)|(?:^|[\s;&|({])(?:alias|enable|hash|source|eval|\.)(?:\s|$)|(?:^|[\s;&|({])(?:e?grep|fgrep|test|true|false|\[)\s*\(\s*\)|BASH_COMMAND|\bfunction\s+(?:e?grep|fgrep|test|true|false|\[)`)

// shadowText joins continued lines and drops quotes and backslashes, so that a name with a
// quote, a backslash or a continuation in it reads as the word the shell runs.
var shadowText = strings.NewReplacer("\\\r\n", "", "\\\n", "", `\`, "", "'", "", `"`, "")

// shadowsData reports whether a shell script's units hold anything dataShadowRE finds, so that
// none of its commands is read as data.
func shadowsData(units []unit) bool {
	for _, u := range units {
		if dataShadowRE.MatchString(shadowText.Replace(u.text)) {
			return true
		}
	}
	return false
}

// grepFlags are the short grep options that take no argument, so a cluster of them may go on to
// another option.
const grepFlags = "abcEFGHhiILlnoPrRsTUvVwxyzZ"

// grepQuiet reports whether grep's leading options include -q, --quiet or --silent, so that it
// prints nothing. It reads options only up to the first word that is not a cluster of grepFlags
// (a long option other than those two ends it), and a cluster only up to a letter that is not
// one of grepFlags, since what follows may be that option's argument (-eq matches q).
func grepQuiet(args []string) bool {
	for _, w := range args {
		if w == "--quiet" || w == "--silent" {
			return true
		}
		if len(w) < 2 || w[0] != '-' {
			return false
		}
		for _, c := range w[1:] {
			if c == 'q' {
				return true
			}
			if !strings.ContainsRune(grepFlags, c) {
				return false
			}
		}
	}
	return false
}

// pathOnlyScripts are the version-manager init scripts, as written after . or source, that
// only set PATH and functions when sourced and install nothing.
var pathOnlyScripts = map[string]bool{
	"$NVM_DIR/nvm.sh": true, "$HOME/.nvm/nvm.sh": true, "~/.nvm/nvm.sh": true,
	"$HOME/.cargo/env": true, "~/.cargo/env": true,
}

// pathOnly reports whether a . or source of a file the walk does not read only sets PATH: one
// of pathOnlyScripts, its $ expanding, or a literal <dir>/bin/activate, // and ./ aside, of
// the virtual environment that made, the previous command but for directory changes, created
// at the same place, or of one an earlier shell made there (madeVenv).
func pathOnly(seg segment, cur cursor, made string) bool {
	if len(seg.words) != 2 {
		return false
	}
	op := seg.words[1]
	if pathOnlyScripts[op] {
		return seg.expands == strings.Contains(op, "$")
	}
	bin, name := path.Split(path.Clean(op))
	if seg.expands || name != "activate" || path.Base(bin) != "bin" {
		return false
	}
	key, ok := cur.at(path.Dir(path.Clean(bin)))
	return ok && (made != "" && key == made || cur.madeVenv(key))
}

// blockDepth is how far each word opening or closing an if, case or loop moves a command into
// or out of a body that may not run.
var blockDepth = map[string]int{
	"if": 1, "case": 1, "for": 1, "while": 1, "until": 1, "select": 1,
	"fi": -1, "esac": -1, "done": -1,
}

var pythonRE = regexp.MustCompile(`^python(?:\d+(?:\.\d+)?)?$`)

// venvMade returns the key of the virtual environment a command creates: python -m venv <dir>,
// virtualenv <dir>, or uv venv [<dir>] (.venv when there is none), with flags before or after
// <dir> and -p, --python or --prompt taking the next word. "" when it is none of these, when
// its directory is not one place, when it may not run (after &&, ||, | or &, or inside an if,
// case or loop) or not finish first (before a lone &), or when <dir>/bin/activate is already a file the build holds, which a creation
// that did not run would leave in place.
func venvMade(seg segment, cur cursor) string {
	words := seg.words
	head, ok := CommandName(words[0])
	var args []string
	switch {
	case seg.expands || !ok || seg.guarded || seg.background || cur.venv().open != 0:
		return ""
	case pythonRE.MatchString(head) && len(words) >= 3 && words[1] == "-m" && words[2] == "venv":
		args = words[3:]
	case head == "virtualenv":
		args = words[1:]
	case head == "uv" && len(words) >= 2 && words[1] == "venv":
		args = words[2:]
	default:
		return ""
	}
	var dirs []string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-p" || a == "--python" || a == "--prompt":
			i++
		case strings.HasPrefix(a, "--directory") || strings.HasPrefix(a, "--project"):
			return ""
		case !strings.HasPrefix(a, "-"):
			dirs = append(dirs, a)
		}
	}
	switch {
	case len(dirs) == 0 && head == "uv":
		dirs = []string{".venv"}
	case len(dirs) != 1:
		return ""
	}
	key, ok := cur.at(dirs[0])
	if !ok || cur.present(filepath.Join(dirs[0], "bin", "activate")) || interpHeld(head, words, args, cur) {
		return ""
	}
	return key
}

// interpHeld reports whether the interpreter a venv creation copies may be a file of the build:
// its command is a path the build holds; a -p/--python value is missing, is a path the build
// holds, or has no / and is not a version request; or it is uv venv without -p/--python, which reads a
// request, perhaps a path, from a .python-version or .python-versions in the working
// directory or above it.
func interpHeld(head string, words, args []string, cur cursor) bool {
	if strings.Contains(words[0], "/") && cur.present(words[0]) {
		return true
	}
	named := false
	for i := 0; i < len(args); i++ {
		name, val, inline := strings.Cut(args[i], "=")
		if name != "-p" && name != "--python" {
			continue
		}
		if !inline {
			if i++; i == len(args) {
				return true
			}
			val = args[i]
		}
		// uv reads even a version request as a path when the working directory holds that
		// name, and virtualenv and uv read any other value as a path or a name on PATH
		named = true
		if cur.present(val) || !strings.Contains(val, "/") && !pyRequestRE.MatchString(val) {
			return true
		}
	}
	return head == "uv" && !named && cur.pinsPython()
}

// pyRequestRE matches an interpreter request that names a version or implementation: 3.12,
// python3, pypy3.10, cpython@3.12.
var pyRequestRE = regexp.MustCompile(`^(?:(?:c?python|pypy|graalpy)[-@]?)?[0-9]+(?:\.[0-9]+)*$|^(?:c?python|pypy|graalpy)$`)

// venvFlags are, per creator, the flags venvWrites accepts, each mapped to whether it takes
// the next word: none makes the creator write outside its directory.
var venvFlags = map[string]map[string]bool{
	"venv": {
		"--system-site-packages": false, "--symlinks": false, "--copies": false, "--clear": false,
		"--upgrade": false, "--without-pip": false, "--upgrade-deps": false,
		"--without-scm-ignore-files": false, "--prompt": true,
	},
	"virtualenv": {
		"--system-site-packages": false, "--symlinks": false, "--copies": false, "--clear": false,
		"--no-pip": false, "--no-setuptools": false, "--no-wheel": false, "--no-download": false,
		"--download": false, "--no-vcs-ignore": false, "--no-periodic-update": false, "-q": false,
		"--quiet": false, "-v": false, "--verbose": false, "-p": true, "--python": true,
		"--prompt": true,
	},
	"uv": {
		"--seed": false, "--clear": false, "--allow-existing": false, "--system-site-packages": false,
		"--relocatable": false, "-q": false, "--quiet": false, "-v": false, "--verbose": false,
		"--no-progress": false, "-p": true, "--python": true, "--prompt": true,
	},
}

// venvWrites returns the one place a command that creates a virtual environment writes in the
// build tree: <dir> of python -m venv <dir>, virtualenv <dir> or uv venv <dir>, with only
// flags from venvFlags. Each creator also writes its own cache and data directories (pip's,
// virtualenv's app data, uv's cache and interpreters), which hold only files it names itself.
// false when the command is none of these, when it expands or redirects, or when its
// directory is not one place. uv venv with no <dir> picks a project root above the working
// directory, or wherever UV_PROJECT_ENVIRONMENT points, so it is not one place either.
func venvWrites(seg segment, cur cursor) (string, bool) {
	words := seg.words
	head, ok := CommandName(words[0])
	if seg.expands || !ok || hasRedirect(words) {
		return "", false
	}
	var tool string
	var args []string
	switch {
	case pythonRE.MatchString(head) && len(words) >= 3 && words[1] == "-m" && words[2] == "venv":
		tool, args = "venv", words[3:]
	case head == "virtualenv":
		tool, args = head, words[1:]
	case head == "uv" && len(words) >= 2 && words[1] == "venv":
		tool, args = head, words[2:]
	default:
		return "", false
	}
	var dirs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			dirs = append(dirs, a)
			continue
		}
		name, _, inline := strings.Cut(a, "=")
		next, known := venvFlags[tool][name]
		switch {
		case !known || inline && !next:
			return "", false
		case next && !inline:
			i++
		}
	}
	if len(dirs) != 1 || interpHeld(head, words, args, cur) {
		return "", false
	}
	return cur.at(dirs[0])
}

// nvmOnly reports whether a command is nvm use or nvm install, which change PATH and write
// only under NVM_DIR, never the build tree. Its other words are versions, which may expand
// only as plain variable references, or flags from nvmFlags.
func nvmOnly(seg segment) bool {
	w := seg.words
	if len(w) < 2 || w[0] != "nvm" || w[1] != "use" && w[1] != "install" || hasRedirect(w) {
		return false
	}
	for _, a := range w[2:] {
		switch {
		case strings.HasPrefix(a, "-"):
			if name, val, _ := strings.Cut(a, "="); !nvmFlags[name] || strings.ContainsAny(val, "$`") {
				return false
			}
		case strings.ContainsAny(a, "$`") && !plainVarRE.MatchString(a):
			return false
		}
	}
	return true
}

// nvmFlags are the flags of nvm use and nvm install that write nothing outside NVM_DIR.
var nvmFlags = map[string]bool{
	"--lts": true, "--latest-npm": true, "--no-progress": true, "--silent": true, "-s": true,
	"-b": true, "--default": true,
}

// plainVarRE matches a word that is one variable reference and nothing else.
var plainVarRE = regexp.MustCompile(`^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})$`)

// installVerbs are the subcommands with which a package manager installs or re-locks.
var installVerbs = map[string]bool{
	"install": true, "i": true, "add": true, "sync": true, "ci": true, "update": true,
	"upgrade": true, "up": true, "dlx": true,
}

// expandedInstall reports whether a word that expands is followed by an install verb: a
// package manager named by a variable set outside the tree ($PM add x), which names no token.
// make's own variable is left out: the target it runs is a recipe read here.
func expandedInstall(words []string) bool {
	for i := 0; i+1 < len(words); i++ {
		if strings.ContainsAny(words[i], "$`") && installVerbs[words[i+1]] && !makeVarRE.MatchString(words[i]) {
			return true
		}
	}
	return false
}

var (
	makeVarRE = regexp.MustCompile(`^\$+(?:\(MAKE\)|\{MAKE\}|MAKE)$`)
	// expandedInstallRE finds the same in a line that does not tokenise, such as a make
	// recipe calling $(PIP); its group is the expansion.
	expandedInstallRE = regexp.MustCompile(`(?:^|[\s;&|(])(\$+(?:\([^()\s]*\)|\{[^{}\s]*\}|[A-Za-z_][A-Za-z0-9_]*)|` +
		"`[^`]*`" + `)\S*\s+(?:install|i|add|sync|ci|update|upgrade|up|dlx)\b`)
)

// expandedInstallLine is expandedInstall for a line that does not tokenise.
func expandedInstallLine(line string) bool {
	for _, m := range expandedInstallRE.FindAllStringSubmatch(line, -1) {
		if !makeVarRE.MatchString(m[1]) {
			return true
		}
	}
	return false
}

func hasRedirect(words []string) bool {
	for _, w := range words {
		if strings.ContainsAny(w, "<>") {
			return true
		}
	}
	return false
}

func hasExpansion(words []string) bool {
	for _, w := range words {
		if strings.ContainsAny(w, "$`") {
			return true
		}
	}
	return false
}

// CommandName returns the program a command word runs: the word itself, or the base
// name of an absolute path. A relative path runs whatever file sits there, so names nothing.
func CommandName(word string) (string, bool) {
	if !strings.Contains(word, "/") {
		return word, true
	}
	if path.IsAbs(word) {
		return path.Base(word), true
	}
	return "", false
}

// FlagsOnly reports whether args are all flags from allowed or need, with at least one
// of need when need is given.
func FlagsOnly(args []string, allowed map[string]bool, need ...string) bool {
	met := len(need) == 0
	for _, a := range args {
		isNeed := false
		for _, n := range need {
			isNeed = isNeed || a == n
		}
		if !allowed[a] && !isNeed {
			return false
		}
		met = met || isNeed
	}
	return met
}

// wordRE splits text into the words installer tokens are matched against.
var wordRE = regexp.MustCompile(`[A-Za-z0-9_.+-]+`)

// hasToken reports whether text names one of the lane's installer tokens (NamesToken).
func (v *Veto) hasToken(text string) bool { return NamesToken(text, v.spec.Token, v.spec.EnvKeeps) }

// NamesToken reports whether a word of text, or a part of one split at - or _, names a token,
// so a hyphenated tool or action name (npm-install, setup-uv) names its installer too. A word
// keeps reports (npm_config_production) names none; keeps may be nil.
func NamesToken(text string, token, keeps func(string) bool) bool {
	for _, w := range wordRE.FindAllString(text, -1) {
		if keeps != nil && keeps(w) {
			continue
		}
		if token(w) {
			return true
		}
		parts := strings.FieldsFunc(w, func(r rune) bool { return r == '-' || r == '_' })
		if len(parts) < 2 {
			continue
		}
		for _, p := range parts {
			if token(p) {
				return true
			}
		}
	}
	return false
}

// segmentHasToken reports whether any word of a command, not only the program it runs,
// names an installer, so sudo, env, xargs and the like do not hide one.
func (v *Veto) segmentHasToken(words []string) bool {
	for _, w := range words {
		if v.hasToken(w) {
			return true
		}
	}
	return false
}

// posixRun reports whether a shell script is one a POSIX-family shell other than zsh runs: no
// .zsh name, and no #! line or one naming such a shell. zsh ties path to PATH and lets a script
// set functions[grep] or commands[grep], and a .sh file whose #! names ruby or perl is not
// shell at all.
func posixRun(path string, units []unit) bool {
	if strings.EqualFold(filepath.Ext(path), ".zsh") || len(units) == 0 {
		return false
	}
	first, _, _ := strings.Cut(units[0].text, "\n")
	if !strings.HasPrefix(first, "#!") {
		return true
	}
	return shellShebang([]byte(first)) && !strings.Contains(first, "zsh")
}

// shells are the programs whose -c argument is shell text they read again.
var shells = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "ash": true, "mksh": true}

// shellArgOptions are the shell options that take the next word as their argument.
var shellArgOptions = map[string]bool{"--rcfile": true, "--init-file": true}

// nestedShell finds in a command's words shell text that is read a second time, with its
// quotes removed again: the argument of a shell's or su's -c, or the words after eval joined
// by spaces. at is the index of the shell or eval word, and fork is true when the text runs in a
// shell of its own. sure is false when other words may run beside the text, or a word other than
// the one found may be what runs, so the command is also checked as it is.
func nestedShell(words []string) (at int, text string, fork, sure, ok bool) {
	for i, w := range words {
		name, named := CommandName(w)
		switch {
		case !named:
		case name == "eval":
			if i == 0 || words[i-1] == "command" || words[i-1] == "builtin" {
				return i, strings.Join(words[i+1:], " "), false, true, true
			}
		case name == "su" || name == "runuser":
			if text, sure, ok := suCommand(words[i+1:]); ok {
				return i, text, true, sure, true
			}
		case shells[name]:
			c, want, sure := false, 0, true
			for j := i + 1; j < len(words); j++ {
				a := words[j]
				switch {
				case want > 0:
					// The argument of an -o or -O in an earlier cluster.
					want--
					continue
				case a == "--" || a == "-":
					if c && j+1 < len(words) {
						return i, words[j+1], true, sure, true
					}
				case shellArgOptions[a]:
					j++
					continue
				case strings.HasPrefix(a, "--"):
					continue
				case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
					c = c || strings.ContainsRune(a, 'c')
					// Each -o or -O is taken to have the next word as its argument, but zsh's
					// -O takes none and zsh and ksh take -oNAME, and zsh's -b ends the options,
					// so the text may be another word.
					want = strings.Count(a, "o") + strings.Count(a, "O")
					sure = sure && want == 0 && !strings.ContainsRune(a, 'b')
					continue
				case c:
					return i, a, true, sure, true
				}
				break
			}
		}
	}
	return 0, "", false, false, false
}

// suCommand finds the text su or runuser runs in the user's shell, the argument of its -c or
// --command, among the words after it. The scan stops at --, and at runuser's -u, past which
// the words are a command run without a shell. sure is false when -c comes after the user,
// where it is passed to the shell, is given more than once, or beside an option not known,
// such as a long option abbreviated, or when -s names a program that is not a shell by its
// absolute path, since su runs a bare name from the working directory.
func suCommand(args []string) (text string, sure, ok bool) {
	user, known, n := false, true, 0
	take := func(t string) {
		text, n, sure = t, n+1, !user
	}
	shell := func(s string) {
		if name, named := CommandName(s); !named || !shells[name] || !path.IsAbs(s) {
			known = false
		}
	}
	for j := 0; j < len(args); j++ {
		a := args[j]
		switch {
		case a == "--" || a == "--user" || strings.HasPrefix(a, "--user="):
			j = len(args)
		case suArgOptions[a]:
			j++
			if a == "--shell" && j < len(args) {
				shell(args[j])
			}
		case strings.HasPrefix(a, "--command=") || strings.HasPrefix(a, "--session-command="):
			take(a[strings.IndexByte(a, '=')+1:])
		case a == "--command" || a == "--session-command":
			if j+1 < len(args) {
				j++
				take(args[j])
			}
		case strings.HasPrefix(a, "--"):
			opt, val, _ := strings.Cut(a, "=")
			switch {
			case opt == "--shell":
				shell(val)
			case suArgOptions[opt] || suLongFlags[a]:
			default:
				known = false
			}
		case a == "-":
		case strings.HasPrefix(a, "-"):
			// A short-option cluster: its letters are read as getopt reads them.
		letters:
			for k := 1; k < len(a); k++ {
				switch l := a[k]; {
				case l == 'u':
					j = len(args)
					break letters
				case l == 'c' || strings.IndexByte(suArgFlags, l) >= 0:
					arg := a[k+1:]
					if arg == "" && j+1 < len(args) {
						j++
						arg = args[j]
					}
					switch l {
					case 'c':
						take(arg)
					case 's':
						shell(arg)
					}
					break letters
				case strings.IndexByte(suFlags, l) < 0:
					known = false
				}
			}
		default:
			user = true
		}
	}
	return text, sure && known && n == 1, n > 0
}

// reread applies the rule to shell text a command reads a second time, from cur or, when
// fork, from a shell of its own. Text nested too deep withholds. Text that expands, or does
// not split into whole commands, withholds when it names a token once its quotes are gone
// and its expansions are either dropped or split apart, since either may be what runs. whole
// is false when the text does not split into whole commands, so they are not all checked.
func (v *Veto) reread(words []string, text string, fork bool, cur cursor, depth int) (string, bool) {
	why := "install command in shell text read again: " + strings.Join(words, " ")
	if depth >= maxRunDepth {
		return why, false
	}
	segs, ok, dangles := shellSegments(text)
	if !ok || strings.ContainsAny(text, "$`") {
		if v.hidesToken(text) {
			return why, false
		}
		if !ok {
			return "", false
		}
	}
	if dangles {
		return why, false
	}
	sh := cur
	if fork {
		sh = cur.fork()
	}
	for _, seg := range segs {
		if w := v.command(seg, sh, depth+1); w != "" {
			return w, false
		}
	}
	return "", true
}

// hidesToken reports whether shell text names a token once its quotes and escapes are
// gone, with its expansions either dropped or split apart: what a shell reading it may run.
func (v *Veto) hidesToken(text string) bool {
	return v.hasToken(unquote.Replace(expansionRE.ReplaceAllString(text, ""))) || v.hasToken(splitExpansions.Replace(text)) ||
		v.hasToken(splitEscapes.Replace(text))
}

// suArgOptions are the su and runuser long options that take the next word as their argument,
// and suLongFlags those that take none.
var (
	suArgOptions = map[string]bool{"--shell": true, "--group": true, "--supp-group": true, "--whitelist-environment": true}
	suLongFlags  = map[string]bool{"--login": true, "--pty": true, "--preserve-environment": true, "--fast": true}
)

// suFlags are the su and runuser short options that take no argument, and suArgFlags those
// that take one, attached or as the next word.
var (
	suFlags    = "lmpfP"
	suArgFlags = "sgGw"
)

var (
	// expansionRE matches a parameter expansion, or a command substitution holding no other.
	expansionRE = regexp.MustCompile(`\$(?:\{[^{}]*\}|\([^()]*\)|[A-Za-z0-9_@*#?!$-]+)|` + "`[^`]*`")
	// unquote drops quotes and escapes. splitExpansions does too, and splits text at the marks
	// of an expansion, so the text inside a command substitution is kept; splitEscapes splits
	// at escapes as well, so a $'…' escape does not join a token to what follows it.
	unquote         = strings.NewReplacer(`'`, "", `"`, "", `\`, "")
	splitExpansions = strings.NewReplacer(`'`, "", `"`, "", `\`, "", "$", " ", "{", " ", "}", " ", "(", " ", ")", " ", "`", " ")
	splitEscapes    = strings.NewReplacer(`'`, "", `"`, "", `\`, " ", "$", " ", "{", " ", "}", " ", "(", " ", ")", " ", "`", " ")
)
