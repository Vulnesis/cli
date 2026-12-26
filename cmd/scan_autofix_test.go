package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vulnesis/cli/internal/cdx"
	autofix "github.com/vulnesis/cli/internal/fix"
	"github.com/vulnesis/cli/internal/memory"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/internal/triage"
)

func TestRecordAutofixMemoryEventsCreatesFixedRecord(t *testing.T) {
	mem := &memory.Memory{Version: "1"}

	recordAutofixMemoryEvents(mem, []*triage.TriageFinding{{
		CVEID:        "CVE-2024-0001",
		Package:      "lodash",
		Ecosystem:    "npm",
		InstalledVer: "4.17.20",
		FixedVer:     "4.17.21",
	}}, nil)

	rec := mem.Findings["CVE-2024-0001"]
	assert.Equal(t, "fixed", rec.Status)
	assert.Empty(t, rec.Justification, "a justification belongs to not_affected only")
	assert.Equal(t, "lodash", rec.Package)
	assert.Equal(t, "npm", rec.Ecosystem)
	assert.Equal(t, memory.ToolSCA, rec.Tool)
	assert.Equal(t, "vulnetix-sca", rec.Source)
	assert.Equal(t, "4.17.20", rec.Versions.Current)
	assert.Equal(t, "4.17.21", rec.Versions.FixedIn)
	assert.Equal(t, "sca-autofix", rec.Versions.FixSource)
	assert.Equal(t, "autofix-applied", rec.History[len(rec.History)-1].Event)
	assert.Contains(t, rec.History[len(rec.History)-1].Detail, "lodash 4.17.20 -> 4.17.21")
}

// The version that was replaced stays affected; only the new one is fixed.
func TestAutofixVEXNamesBothVersions(t *testing.T) {
	plans := []autofix.FixCandidate{
		{PackageName: "lodash", SourceFile: "package-lock.json", Ecosystem: "npm", CurrentVer: "4.17.20", TargetVer: "4.17.21", Found: []autofix.FoundIn{{CveID: "CVE-2024-0001", Version: "4.17.20"}}},
		{PackageName: "still-there", SourceFile: "package-lock.json", Ecosystem: "npm", CurrentVer: "1.0.0", TargetVer: "1.0.1", Found: []autofix.FoundIn{{CveID: "CVE-2024-0002", Version: "1.0.0"}}},
	}
	after := []scan.EnrichedVuln{{}}
	after[0].CveID, after[0].PackageName, after[0].Ecosystem = "CVE-2024-0002", "still-there", "npm"

	path, err := writeAutofixVEX(t.TempDir(), resolvedAutofixFindings([]scan.DetectedFile{detected("", "package-lock.json")}, plans, npm("lodash 4.17.20", "still-there 1.0.0"), npm("lodash 4.17.21", "still-there 1.0.1"), after))
	requireNoErr(t, err)
	data, err := os.ReadFile(path)
	requireNoErr(t, err)
	var doc struct {
		Statements []struct {
			Status        string
			Justification string
			Products      []struct {
				ID string `json:"@id"`
			}
		}
	}
	requireNoErr(t, json.Unmarshal(data, &doc))
	got := map[string]string{}
	for _, s := range doc.Statements {
		assert.Empty(t, s.Justification)
		got[s.Products[0].ID] = s.Status
	}
	assert.Equal(t, map[string]string{"pkg:npm/lodash@4.17.21": "fixed", "pkg:npm/lodash@4.17.20": "affected"}, got)
}

func TestRecordAutofixMemoryEventsDoesNotDuplicateHistory(t *testing.T) {
	mem := &memory.Memory{Version: "1"}
	finding := &triage.TriageFinding{
		CVEID:        "CVE-2024-0001",
		Package:      "lodash",
		Ecosystem:    "npm",
		InstalledVer: "4.17.20",
		FixedVer:     "4.17.21",
	}

	recordAutofixMemoryEvents(mem, []*triage.TriageFinding{finding}, nil)
	recordAutofixMemoryEvents(mem, []*triage.TriageFinding{finding}, nil)

	rec := mem.Findings["CVE-2024-0001"]
	var autofixEvents int
	for _, h := range rec.History {
		if h.Event == "autofix-applied" {
			autofixEvents++
		}
	}
	assert.Equal(t, 1, autofixEvents)
}

func TestRewriteAutofixCommandsUsesYarnClassicLockfile(t *testing.T) {
	withFakePackageManagers(t, "yarn")
	dir := t.TempDir()
	requireNoErr(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"packageManager":"yarn@1.22.22"}`), 0o644))
	requireNoErr(t, os.WriteFile(filepath.Join(dir, "yarn.lock"), []byte("# yarn lockfile v1\n"), 0o644))
	plans := []autofix.FixCandidate{{
		PackageName: "vulnerable-child",
		Ecosystem:   "npm",
		SourceFile:  "web/package.json",
		ParentName:  "parent",
		TargetVer:   "2.0.0",
		Method:      autofix.MethodParentUpdate,
		Command:     "npm update parent",
	}}
	files := []scan.DetectedFile{
		{Path: filepath.Join(dir, "package.json"), RelPath: "web/package.json"},
		{Path: filepath.Join(dir, "yarn.lock"), RelPath: "web/yarn.lock"},
	}

	out := rewriteAutofixCommandsForPackageManagers(plans, files)

	assert.Equal(t, "yarn upgrade parent", out[0].Command)
}

func TestRewriteAutofixCommandsUsesYarnBerryUp(t *testing.T) {
	withFakePackageManagers(t, "yarn")
	dir := t.TempDir()
	requireNoErr(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"packageManager":"yarn@4.5.0"}`), 0o644))
	requireNoErr(t, os.WriteFile(filepath.Join(dir, "yarn.lock"), []byte("__metadata:\n  version: 8\n"), 0o644))
	plans := []autofix.FixCandidate{{
		PackageName: "vulnerable-child",
		Ecosystem:   "npm",
		SourceFile:  "web/package.json",
		ParentName:  "parent",
		TargetVer:   "2.0.0",
		Method:      autofix.MethodParentUpdate,
		Command:     "npm update parent",
	}}
	files := []scan.DetectedFile{
		{Path: filepath.Join(dir, "package.json"), RelPath: "web/package.json"},
		{Path: filepath.Join(dir, "yarn.lock"), RelPath: "web/yarn.lock"},
	}

	out := rewriteAutofixCommandsForPackageManagers(plans, files)

	assert.Equal(t, "yarn up parent", out[0].Command)
}

func TestRewriteAutofixCommandsRewritesSkippedManualCommands(t *testing.T) {
	withFakePackageManagers(t, "yarn")
	dir := t.TempDir()
	requireNoErr(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"packageManager":"yarn@1.22.22"}`), 0o644))
	requireNoErr(t, os.WriteFile(filepath.Join(dir, "yarn.lock"), []byte("# yarn lockfile v1\n"), 0o644))
	plans := []autofix.FixCandidate{{
		PackageName: "lodash",
		Ecosystem:   "npm",
		SourceFile:  "web/package.json",
		Method:      autofix.MethodDirectBump,
		Command:     "npm install",
		Skipped:     true,
		SkipReason:  "no Safe-Harbour fix version available",
	}}
	files := []scan.DetectedFile{
		{Path: filepath.Join(dir, "package.json"), RelPath: "web/package.json"},
		{Path: filepath.Join(dir, "yarn.lock"), RelPath: "web/yarn.lock"},
	}

	out := rewriteAutofixCommandsForPackageManagers(plans, files)

	assert.True(t, out[0].Skipped)
	assert.Equal(t, "yarn install", out[0].Command)
}

func TestRewriteAutofixCommandsUsesAuthoritativePythonLockfile(t *testing.T) {
	withFakePackageManagers(t, "uv")
	plans := []autofix.FixCandidate{{
		PackageName: "requests",
		Ecosystem:   "pypi",
		SourceFile:  "api/pyproject.toml",
		Method:      autofix.MethodDirectBump,
		Command:     "pip install -r api/pyproject.toml",
	}}
	files := []scan.DetectedFile{
		{RelPath: "api/pyproject.toml"},
		{RelPath: "api/uv.lock"},
	}

	out := rewriteAutofixCommandsForPackageManagers(plans, files)

	assert.Equal(t, "uv sync", out[0].Command)
}

func TestAutofixEvidencePayloadIncludesProofOfWork(t *testing.T) {
	withFakePackageManagers(t, "yarn")
	payload := autofixEvidencePayload(&triage.TriageFinding{
		Package:      "lodash",
		Ecosystem:    "npm",
		InstalledVer: "4.17.20",
		FixedVer:     "4.17.21",
	}, autofix.FixCandidate{
		PackageName: "lodash",
		Ecosystem:   "npm",
		SourceFile:  "package.json",
		TargetVer:   "4.17.21",
		Method:      autofix.MethodDirectBump,
		Command:     "yarn up lodash",
		Reason:      "safe harbour target selected",
	}, autofix.ProofCounts{Direct: 1, TransitiveParentUpdate: 2})

	assert.Equal(t, "vulnetix-cli sca-autofix", payload["source"])
	assert.Equal(t, "direct-bump", payload["method"])
	assert.Equal(t, "yarn up lodash", payload["command"])
	proof, ok := payload["proof_of_work"].(map[string]int)
	assert.True(t, ok)
	assert.Equal(t, 1, proof["direct"])
	assert.Equal(t, 2, proof["transitive_parent_update"])
}

func TestHasActionableAutofixPlan(t *testing.T) {
	assert.False(t, hasActionableAutofixPlan([]autofix.FixCandidate{{Skipped: true}}))
	assert.True(t, hasActionableAutofixPlan([]autofix.FixCandidate{{Skipped: true}, {PackageName: "lodash"}}))
}

func requireNoErr(t *testing.T, err error) {
	t.Helper()
	assert.NoError(t, err)
}

// withFakePackageManagers puts executables with the given names first on PATH.
//
// rewriteAutofixCommandsForPackageManagers only emits a manager's command when that manager is
// installed, and falls back to another one otherwise. A test that expects `uv sync` or `yarn up`
// therefore passes on a machine with uv and yarn and fails on a runner without them. The tests
// say which managers exist rather than inheriting whatever the host happens to have.
func withFakePackageManagers(t *testing.T, names ...string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake package managers are shell scripts")
	}
	dir := t.TempDir()
	for _, name := range names {
		requireNoErr(t, os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\necho 1.0.0\n"), 0o755))
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// withOnlyPackageManagers is withFakePackageManagers with nothing else on PATH, so
// a real pip or uv on the host cannot change which fallback a test reaches.
func withOnlyPackageManagers(t *testing.T, names ...string) {
	t.Helper()
	withFakePackageManagers(t, names...)
	t.Setenv("PATH", strings.Split(os.Getenv("PATH"), string(os.PathListSeparator))[0])
}

// With no lockfile naming a manager and pip missing, the plan must use a command
// that can read the manifest: `uv sync` beside a requirements file stops with
// "No `pyproject.toml` found", which is how `fix` was found failing.
func TestRewriteAutofixCommandsPythonFallback(t *testing.T) {
	cases := []struct {
		name     string
		bins     []string
		source   string
		wantCmd  string
		wantSkip bool
	}{
		{"pip3 for requirements", []string{"pip3", "uv"}, "sub/requirements.txt", "pip3 install -r requirements.txt", false},
		{"pip3 for pyproject", []string{"pip3"}, "pyproject.toml", "pip3 install .", false},
		{"uv for requirements", []string{"uv"}, "sub/requirements.txt", "uv pip install -r requirements.txt", false},
		{"uv for pyproject", []string{"uv"}, "pyproject.toml", "uv sync", false},
		{"uv for setup.py", []string{"uv"}, "setup.py", "uv pip install .", false},
		{"pipenv for pyproject", []string{"pipenv"}, "pyproject.toml", "pipenv update requests", false},
		{"pipenv for requirements", []string{"pipenv"}, "requirements.txt", "pipenv install -r requirements.txt", false},
		{"poetry for pyproject", []string{"poetry"}, "pyproject.toml", "poetry update requests", false},
		{"pipenv for Pipfile", []string{"pipenv"}, "Pipfile", "pipenv update requests", false},
		{"pip3 never takes a Pipfile", []string{"pip3"}, "Pipfile", "", true},
		{"nothing installed", nil, "requirements.txt", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withOnlyPackageManagers(t, tc.bins...)
			files := []scan.DetectedFile{{RelPath: tc.source}, {RelPath: "pyproject.toml"}, {RelPath: "Pipfile"}}
			plans := []autofix.FixCandidate{{
				PackageName: "requests",
				Ecosystem:   "pypi",
				SourceFile:  tc.source,
				Method:      autofix.MethodDirectBump,
				Command:     autofix.PipCommand(tc.source),
			}}

			out := rewriteAutofixCommandsForPackageManagers(plans, files)

			assert.Equal(t, tc.wantSkip, out[0].Skipped, out[0].SkipReason)
			if !tc.wantSkip {
				assert.Equal(t, tc.wantCmd, out[0].Command)
			}
		})
	}
}

// poetry and pdm cannot read a requirements file, so a host that has only those
// lists the fix as manual rather than plan a command that fails.
func TestRewriteAutofixCommandsPythonFallbackManagerCannotReadManifest(t *testing.T) {
	withOnlyPackageManagers(t, "poetry")
	files := []scan.DetectedFile{{RelPath: "requirements.txt"}, {RelPath: "pyproject.toml"}}
	plans := []autofix.FixCandidate{{
		PackageName: "requests",
		Ecosystem:   "pypi",
		SourceFile:  "requirements.txt",
		Method:      autofix.MethodDirectBump,
		Command:     autofix.PipCommand("requirements.txt"),
	}}

	out := rewriteAutofixCommandsForPackageManagers(plans, files)

	assert.True(t, out[0].Skipped)
	assert.Contains(t, out[0].SkipReason, "poetry cannot install requirements.txt")
}

// A lockfile still decides: only the no-lockfile fallback changed.
func TestRewriteAutofixCommandsLockfileManagerBeatsPythonFallback(t *testing.T) {
	withOnlyPackageManagers(t, "uv", "pip3")
	files := []scan.DetectedFile{{RelPath: "api/pyproject.toml"}, {RelPath: "api/uv.lock"}, {RelPath: "api/requirements.txt"}}
	plans := []autofix.FixCandidate{{
		PackageName: "requests",
		Ecosystem:   "pypi",
		SourceFile:  "api/requirements.txt",
		Method:      autofix.MethodDirectBump,
		Command:     autofix.PipCommand("api/requirements.txt"),
	}}

	out := rewriteAutofixCommandsForPackageManagers(plans, files)

	assert.Equal(t, "uv sync", out[0].Command)
}

// A lock file belongs to one manager. When that one is not installed, the fix is manual:
// another one would write a second lock file.
func TestRewriteAutofixCommandsMissingLockfileManagerIsManual(t *testing.T) {
	withOnlyPackageManagers(t, "pip", "pip3", "npm", "gem")
	workspace := t.TempDir()
	for rel, text := range map[string]string{"package.json": `{"workspaces":["packages/*"]}`, "bun.lockb": "", "packages/a/package.json": `{}`, "tool/pyproject.toml": "", "tool/pdm.lock": ""} {
		requireNoErr(t, os.MkdirAll(filepath.Dir(filepath.Join(workspace, rel)), 0o755))
		requireNoErr(t, os.WriteFile(filepath.Join(workspace, rel), []byte(text), 0o600))
	}
	for name, c := range map[string]struct {
		eco     string
		files   []scan.DetectedFile
		missing string
	}{
		"uv":             {"pypi", []scan.DetectedFile{{RelPath: "pyproject.toml"}, {RelPath: "uv.lock"}}, "uv"},
		"poetry":         {"pypi", []scan.DetectedFile{{RelPath: "pyproject.toml"}, {RelPath: "poetry.lock"}}, "poetry"},
		"pnpm":           {"npm", []scan.DetectedFile{{RelPath: "package.json"}, {RelPath: "pnpm-lock.yaml"}}, "pnpm"},
		"yarn":           {"npm", []scan.DetectedFile{{RelPath: "package.json"}, {RelPath: "yarn.lock"}}, "yarn"},
		"bun workspace":  {"npm", []scan.DetectedFile{detected(workspace, "packages/a/package.json")}, "bun"},
		"bundle, no gem": {"rubygems", []scan.DetectedFile{{RelPath: "Gemfile"}, {RelPath: "Gemfile.lock"}}, "bundle"},
		"pdm":            {"pypi", []scan.DetectedFile{detected(workspace, "tool/pyproject.toml")}, "pdm"},
	} {
		plan := autofix.FixCandidate{PackageName: "foo", Ecosystem: c.eco, SourceFile: c.files[0].RelPath, Method: autofix.MethodDirectBump, TargetVer: "1.0.1", Command: "npm install"}

		out := rewriteAutofixCommandsForPackageManagers([]autofix.FixCandidate{plan}, c.files)

		assert.True(t, out[0].Skipped, name)
		assert.Contains(t, out[0].SkipReason, c.missing, name)
		assert.Contains(t, out[0].SkipReason, "on PATH", name)
	}
	// Without a lock file, another installed manager will do.
	withOnlyPackageManagers(t, "yarn")
	out := rewriteAutofixCommandsForPackageManagers([]autofix.FixCandidate{{PackageName: "foo", Ecosystem: "npm", SourceFile: "package.json", Method: autofix.MethodDirectBump}}, []scan.DetectedFile{{RelPath: "package.json"}})
	assert.False(t, out[0].Skipped, out[0].SkipReason)
	assert.Equal(t, "yarn install", out[0].Command)
}

// One folder can hold projects of several ecosystems: each keeps its own manager.
func TestRewriteAutofixCommandsKeepsEcosystemsApart(t *testing.T) {
	withOnlyPackageManagers(t, "uv", "npm", "cargo", "pip")
	files := []scan.DetectedFile{{RelPath: "pyproject.toml"}, {RelPath: "uv.lock"}, {RelPath: "package.json"}, {RelPath: "yarn.lock"}, {RelPath: "Cargo.toml"}, {RelPath: "Cargo.lock"}}
	out := rewriteAutofixCommandsForPackageManagers([]autofix.FixCandidate{
		{PackageName: "foo", Ecosystem: "pypi", SourceFile: "pyproject.toml", Method: autofix.MethodDirectBump, Command: "pip install ."},
		{PackageName: "foo", Ecosystem: "npm", SourceFile: "package.json", Method: autofix.MethodDirectBump, Command: "npm install"},
		{PackageName: "foo", Ecosystem: "cargo", SourceFile: "Cargo.toml", Method: autofix.MethodDirectBump, Command: "cargo update -p foo"},
	}, files)
	assert.Equal(t, "uv sync", out[0].Command)
	assert.True(t, out[1].Skipped)
	assert.Contains(t, out[1].SkipReason, "yarn")
	assert.False(t, out[2].Skipped, out[2].SkipReason)
	assert.Equal(t, "cargo update -p foo", out[2].Command)
}

func npm(packages ...string) []scan.ScopedPackage {
	var out []scan.ScopedPackage
	for _, p := range packages {
		name, version, _ := strings.Cut(p, " ")
		out = append(out, scan.ScopedPackage{Name: name, Version: version, Ecosystem: "npm", SourceFile: "package-lock.json"})
	}
	return out
}

// What an autofix claims: only pairs the first scan reported, and only a new version that
// the second scan read.
func TestResolvedAutofixFindings(t *testing.T) {
	lock := []scan.DetectedFile{detected("", "package-lock.json")}
	foo := autofix.FixCandidate{PackageName: "foo", SourceFile: "package-lock.json", Ecosystem: "npm", CurrentVer: "1.0.0", TargetVer: "2.0.1", CveIDs: []string{"CVE-1", "CVE-2"},
		Found: []autofix.FoundIn{{CveID: "CVE-1", Version: "1.0.0"}, {CveID: "CVE-2", Version: "2.0.0"}}}
	stillOpen := []scan.EnrichedVuln{{}}
	stillOpen[0].CveID, stillOpen[0].PackageName, stillOpen[0].Ecosystem = "CVE-1", "foo", "npm"
	ranged := npm("foo ^2.0.1")

	cases := []struct {
		name          string
		before, after []scan.ScopedPackage
		remaining     []scan.EnrichedVuln
		want          []string
	}{
		{"both versions replaced", npm("foo 1.0.0", "foo 2.0.0"), npm("foo 2.0.1"), nil, []string{"CVE-1 1.0.0 > 2.0.1", "CVE-2 2.0.0 > 2.0.1"}},
		{"another version than planned", npm("foo 1.0.0", "foo 2.0.0"), npm("foo 2.0.5"), nil, []string{"CVE-1 1.0.0 > 2.0.5", "CVE-2 2.0.0 > 2.0.5"}},
		{"one version is still there", npm("foo 1.0.0", "foo 2.0.0"), npm("foo 1.0.0", "foo 2.0.1"), nil, []string{"CVE-2 2.0.0 > 2.0.1"}},
		{"one advisory is still reported", npm("foo 1.0.0", "foo 2.0.0"), npm("foo 2.0.1"), stillOpen, []string{"CVE-2 2.0.0 > 2.0.1"}},
		{"the package was not read", npm("foo 1.0.0", "foo 2.0.0"), npm("bar 1.0.0"), nil, nil},
		{"only a range was read", npm("foo 1.0.0", "foo 2.0.0"), ranged, nil, nil},
		{"an untouched version beside it", npm("foo 1.0.0", "foo 2.0.0", "foo 3.0.0"), npm("foo 3.0.0"), nil, nil},
		{"the target was there before", npm("foo 1.0.0", "foo 2.0.0", "foo 2.0.1"), npm("foo 2.0.1"), nil, []string{"CVE-1 1.0.0 > 2.0.1", "CVE-2 2.0.0 > 2.0.1"}},
	}
	for _, tc := range cases {
		var got []string
		findings := resolvedAutofixFindings(lock, []autofix.FixCandidate{foo}, tc.before, tc.after, tc.remaining)
		for _, f := range findings {
			got = append(got, f.CVEID+" "+f.InstalledVer+" > "+f.FixedVer)
		}
		assert.Equal(t, tc.want, got, tc.name)
		for _, row := range autofixRows(nil, findings, nil, autofix.ProofCounts{}) {
			assert.Empty(t, row.FixedVersion, tc.name)
			assert.Empty(t, row.MemoryVexJustification, tc.name)
			assert.Equal(t, "fixed", row.MemoryVexStatus, tc.name)
		}
	}
}

// detected is a dependency file as the scan finds it; root is "" when it is not on disk.
func detected(root, rel string) scan.DetectedFile {
	info := scan.ManifestFiles[filepath.Base(rel)]
	f := scan.DetectedFile{RelPath: rel, ManifestInfo: &info, Supported: true}
	if root != "" {
		f.Path = filepath.Join(root, rel)
	}
	return f
}

// An autofix edits the manifest, so with a lock file only that one proves a fix, and only the
// files that are installed together count for a plan.
func TestAutofixTakesTheLockFileAsProof(t *testing.T) {
	const manifest, member, lock = `{"dependencies":{"foo":"1.0.1"}}`, `{"name":"a","dependencies":{"foo":"1.0.1"}}`, `{}`
	pkg := func(file, version, spec string) scan.ScopedPackage {
		return scan.ScopedPackage{Name: "foo", Ecosystem: "npm", Version: version, VersionSpec: spec, SourceFile: file}
	}
	for name, c := range map[string]struct {
		disk    map[string]string
		scanned []string // what the first scan found
		plan    string
		after   []scan.ScopedPackage
		want    string
	}{
		"the lock has it":          {map[string]string{"package.json": manifest, "package-lock.json": lock}, []string{"package.json", "package-lock.json"}, "package.json", []scan.ScopedPackage{pkg("package.json", "1.0.1", "1.0.1"), pkg("package-lock.json", "1.0.1", "")}, "1.0.1"},
		"only our own edit":        {map[string]string{"package.json": manifest, "package-lock.json": lock}, []string{"package.json", "package-lock.json"}, "package.json", []scan.ScopedPackage{pkg("package.json", "1.0.1", "1.0.1")}, ""},
		"the lock is still old":    {map[string]string{"package.json": manifest, "package-lock.json": lock}, []string{"package.json", "package-lock.json"}, "package.json", []scan.ScopedPackage{pkg("package.json", "1.0.1", "1.0.1"), pkg("package-lock.json", "1.0.0", "")}, ""},
		"the install wrote a lock": {map[string]string{"package.json": manifest, "package-lock.json": lock}, []string{"package.json"}, "package.json", []scan.ScopedPackage{pkg("package.json", "1.0.1", "1.0.1")}, ""},
		"a lock nobody can read":   {map[string]string{"package.json": manifest, "bun.lockb": "x"}, []string{"package.json", "bun.lockb"}, "package.json", []scan.ScopedPackage{pkg("package.json", "1.0.1", "1.0.1")}, ""},
		"no lock, one version":     {map[string]string{"package.json": manifest}, []string{"package.json"}, "package.json", []scan.ScopedPackage{pkg("package.json", "1.0.1", "1.0.1")}, "1.0.1"},
		"no lock, 1.x":             {map[string]string{"package.json": manifest}, []string{"package.json"}, "package.json", []scan.ScopedPackage{pkg("package.json", "1.x", "1.x")}, ""},
		"no lock, 1.0.*":           {map[string]string{"package.json": manifest}, []string{"package.json"}, "package.json", []scan.ScopedPackage{pkg("package.json", "1.0.*", "1.0.*")}, ""},
		"no lock, 1.1":             {map[string]string{"package.json": manifest}, []string{"package.json"}, "package.json", []scan.ScopedPackage{pkg("package.json", "1.1", "1.1")}, ""},
		"another project has it":   {map[string]string{"a/package-lock.json": lock, "b/package-lock.json": lock}, []string{"a/package-lock.json", "b/package-lock.json"}, "a/package-lock.json", []scan.ScopedPackage{pkg("b/package-lock.json", "1.0.1", "")}, ""},
		"another project is old":   {map[string]string{"a/package-lock.json": lock, "b/package-lock.json": lock}, []string{"a/package-lock.json", "b/package-lock.json"}, "a/package-lock.json", []scan.ScopedPackage{pkg("a/package-lock.json", "1.0.1", ""), pkg("b/package-lock.json", "1.0.0", "")}, "1.0.1"},
		"member of a workspace":    {map[string]string{"package.json": `{"workspaces":["packages/*"]}`, "package-lock.json": lock, "packages/a/package.json": member}, []string{"package.json", "package-lock.json", "packages/a/package.json"}, "packages/a/package.json", []scan.ScopedPackage{pkg("packages/a/package.json", "1.0.1", "1.0.1"), pkg("package-lock.json", "1.0.1", "")}, "1.0.1"},
		"member, only our edit":    {map[string]string{"package.json": `{"workspaces":["packages/*"]}`, "package-lock.json": lock, "packages/a/package.json": member}, []string{"package.json", "package-lock.json", "packages/a/package.json"}, "packages/a/package.json", []scan.ScopedPackage{pkg("packages/a/package.json", "1.0.1", "1.0.1")}, ""},
	} {
		root := t.TempDir()
		for rel, text := range c.disk {
			requireNoErr(t, os.MkdirAll(filepath.Dir(filepath.Join(root, rel)), 0o755))
			requireNoErr(t, os.WriteFile(filepath.Join(root, rel), []byte(text), 0o600))
		}
		var files []scan.DetectedFile
		for _, rel := range c.scanned {
			files = append(files, detected(root, rel))
		}
		plan := autofix.FixCandidate{PackageName: "foo", Ecosystem: "npm", SourceFile: c.plan, CurrentVer: "1.0.0", TargetVer: "1.0.1", Found: []autofix.FoundIn{{CveID: "CVE-1", Version: "1.0.0"}}}
		got := ""
		for _, f := range resolvedAutofixFindings(files, []autofix.FixCandidate{plan}, []scan.ScopedPackage{pkg(c.plan, "1.0.0", "")}, c.after, nil) {
			got += f.FixedVer
		}
		assert.Equal(t, c.want, got, name)
	}
}

// A member that is scanned by itself is installed by the lock file of its root.
func TestAutofixFindsTheLockFileOfTheRoot(t *testing.T) {
	const uvLock = "version = 1\n[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\n"
	for name, c := range map[string]struct {
		disk    map[string]string
		from    string   // where the scan starts
		scanned []string // relative to it
		plan    string
		eco     string
		lockHas string // the version read from the root lock file, when it is scanned
		want    string
	}{
		"npm member alone":          {map[string]string{"package.json": `{"workspaces":["packages/*"]}`, "package-lock.json": `{}`, "packages/a/package.json": `{}`}, "packages/a", []string{"package.json"}, "package.json", "npm", "", ""},
		"npm root lock left out":    {map[string]string{"package.json": `{"workspaces":["packages/*"]}`, "package-lock.json": `{}`, "packages/a/package.json": `{}`}, "", []string{"packages/a/package.json"}, "packages/a/package.json", "npm", "", ""},
		"npm project of its own":    {map[string]string{"package.json": `{}`, "package-lock.json": `{}`, "tools/package.json": `{}`}, "tools", []string{"package.json"}, "package.json", "npm", "", "1.0.1"},
		"uv member alone":           {map[string]string{".git/HEAD": "", "uv.lock": uvLock, "libs/a/pyproject.toml": ""}, "libs/a", []string{"pyproject.toml"}, "pyproject.toml", "pypi", "", ""},
		"uv member, old root lock":  {map[string]string{".git/HEAD": "", "uv.lock": uvLock, "libs/a/pyproject.toml": ""}, "", []string{"uv.lock", "libs/a/pyproject.toml"}, "libs/a/pyproject.toml", "pypi", "1.0.0", ""},
		"uv member, new root lock":  {map[string]string{".git/HEAD": "", "uv.lock": uvLock, "libs/a/pyproject.toml": ""}, "", []string{"uv.lock", "libs/a/pyproject.toml"}, "libs/a/pyproject.toml", "pypi", "1.0.1", "1.0.1"},
		"a lock above the repo":     {map[string]string{"uv.lock": uvLock, "repo/.git/HEAD": "", "repo/pyproject.toml": ""}, "repo", []string{"pyproject.toml"}, "pyproject.toml", "pypi", "", "1.0.1"},
		"requirements under a lock": {map[string]string{".git/HEAD": "", "uv.lock": uvLock, "docs/requirements.txt": ""}, "", []string{"docs/requirements.txt"}, "docs/requirements.txt", "pypi", "", "1.0.1"},
		"pdm project":               {map[string]string{"pyproject.toml": "", "pdm.lock": ""}, "", []string{"pyproject.toml"}, "pyproject.toml", "pypi", "", ""},
		"pdm member alone":          {map[string]string{".git/HEAD": "", "pdm.lock": "", "libs/a/pyproject.toml": ""}, "libs/a", []string{"pyproject.toml"}, "pyproject.toml", "pypi", "", ""},
		"uv lock beside pdm lock":   {map[string]string{"pyproject.toml": "", "uv.lock": uvLock, "pdm.lock": ""}, "", []string{"uv.lock", "pyproject.toml"}, "pyproject.toml", "pypi", "1.0.1", ""},
		"uv lock beside a broken":   {map[string]string{"pyproject.toml": "", "uv.lock": uvLock, "poetry.lock": "<<<<<<<"}, "", []string{"uv.lock", "poetry.lock", "pyproject.toml"}, "pyproject.toml", "pypi", "1.0.1", ""},
		"second root lock left out": {map[string]string{".git/HEAD": "", "uv.lock": uvLock, "poetry.lock": "", "libs/a/pyproject.toml": ""}, "", []string{"uv.lock", "libs/a/pyproject.toml"}, "libs/a/pyproject.toml", "pypi", "1.0.1", ""},
		"a folder without Git":      {map[string]string{"uv.lock": uvLock, "a/b/pyproject.toml": ""}, "a/b", []string{"pyproject.toml"}, "pyproject.toml", "pypi", "", ""},
		"a submodule":               {map[string]string{".git/HEAD": "", "uv.lock": uvLock, "sub/.git": "gitdir: ../.git/modules/sub", "sub/pyproject.toml": ""}, "sub", []string{"pyproject.toml"}, "pyproject.toml", "pypi", "", ""},
		"npm submodule member":      {map[string]string{".git/HEAD": "", "package.json": `{"workspaces":["sub"]}`, "package-lock.json": `{}`, "sub/.git": "gitdir: ../.git/modules/sub", "sub/package.json": `{}`}, "sub", []string{"package.json"}, "package.json", "npm", "", ""},
		"go module":                 {map[string]string{"go.mod": "module x\nrequire foo v1.0.1\n"}, "", []string{"go.mod"}, "go.mod", "golang", "", "1.0.1"},
		"go replace":                {map[string]string{"go.mod": "module x\nrequire foo v1.0.1\nreplace foo => ../foo\n"}, "", []string{"go.mod"}, "go.mod", "golang", "", ""},
		"go replace block":          {map[string]string{"go.mod": "module x\nreplace (\n\tbar => ../bar // foo\n\tfoo v1.0.1 => foo v1.0.0\n)\n"}, "", []string{"go.mod"}, "go.mod", "golang", "", ""},
		"go replaces another":       {map[string]string{"go.mod": "module x\nreplace(\n\tbar => foo v1.0.0\n)\nrequire foo v1.0.1\n"}, "", []string{"go.mod"}, "go.mod", "golang", "", "1.0.1"},
		"go workspace replace":      {map[string]string{".git/HEAD": "", "go.work": "use ./a\nreplace foo => ./foo\n", "a/go.mod": "module x\n"}, "a", []string{"go.mod"}, "go.mod", "golang", "", ""},
		"go workspace elsewhere":    {map[string]string{"go.work": "replace foo => ./foo\n", "a/.git/HEAD": "", "a/go.mod": "module x\n"}, "a", []string{"go.mod"}, "go.mod", "golang", "", "1.0.1"},
		"cargo member alone":        {map[string]string{".git/HEAD": "", "Cargo.lock": "", "crates/a/Cargo.toml": ""}, "crates/a", []string{"Cargo.toml"}, "Cargo.toml", "cargo", "", ""},
	} {
		root := t.TempDir()
		for rel, text := range c.disk {
			requireNoErr(t, os.MkdirAll(filepath.Dir(filepath.Join(root, rel)), 0o755))
			requireNoErr(t, os.WriteFile(filepath.Join(root, rel), []byte(text), 0o600))
		}
		var files []scan.DetectedFile
		for _, rel := range c.scanned {
			files = append(files, detected(filepath.Join(root, c.from), rel))
		}
		pkg := func(file, version, spec string) scan.ScopedPackage {
			return scan.ScopedPackage{Name: "foo", Ecosystem: c.eco, Version: version, VersionSpec: spec, SourceFile: file}
		}
		exact := map[string]string{"npm": "1.0.1", "pypi": "==1.0.1", "cargo": "=1.0.1", "golang": "v1.0.1"}[c.eco]
		after := []scan.ScopedPackage{pkg(c.plan, "1.0.1", exact)}
		if c.lockHas != "" {
			after = append(after, pkg("uv.lock", c.lockHas, ""))
		}
		plan := autofix.FixCandidate{PackageName: "foo", Ecosystem: c.eco, SourceFile: c.plan, CurrentVer: "1.0.0", TargetVer: "1.0.1", Found: []autofix.FoundIn{{CveID: "CVE-1", Version: "1.0.0"}}}
		got := ""
		for _, f := range resolvedAutofixFindings(files, []autofix.FixCandidate{plan}, []scan.ScopedPackage{pkg(c.plan, "1.0.0", "")}, after, nil) {
			got += f.FixedVer
		}
		assert.Equal(t, c.want, got, name)
	}
}

// A plan that stays unconfirmed because of a lock file above says where to scan.
func TestLockNotes(t *testing.T) {
	root := t.TempDir()
	for rel, text := range map[string]string{".git/HEAD": "", "uv.lock": "", "libs/a/pyproject.toml": "", "own/pyproject.toml": "", "own/uv.lock": ""} {
		requireNoErr(t, os.MkdirAll(filepath.Dir(filepath.Join(root, rel)), 0o755))
		requireNoErr(t, os.WriteFile(filepath.Join(root, rel), []byte(text), 0o600))
	}
	plan := []autofix.FixCandidate{{PackageName: "foo", Ecosystem: "pypi", SourceFile: "pyproject.toml", TargetVer: "1.0.1", Found: []autofix.FoundIn{{CveID: "CVE-1", Version: "1.0.0"}}}}
	member := []scan.DetectedFile{detected(filepath.Join(root, "libs/a"), "pyproject.toml")}
	notes := lockNotes(member, plan, nil)
	if assert.Len(t, notes, 1) {
		assert.Contains(t, notes[0], "may be installed by")
		assert.Contains(t, notes[0], root+". Scan that folder")
	}
	assert.Empty(t, lockNotes([]scan.DetectedFile{detected(filepath.Join(root, "own"), "pyproject.toml")}, plan, nil))
	done := []*triage.TriageFinding{{CVEID: "CVE-1", Package: "foo", Ecosystem: "pypi", InstalledVer: "1.0.0", FixedVer: "1.0.1"}}
	assert.Empty(t, lockNotes(member, plan, done))
}

// The lock file that the install wrote is read, and so is an SPDX file.
func TestScanAfterAutofixReadsEveryFile(t *testing.T) {
	root := t.TempDir()
	write := func(name, text string) {
		requireNoErr(t, os.WriteFile(filepath.Join(root, name), []byte(text), 0o600))
	}
	write("package.json", `{"dependencies":{"foo":"^1.0.0"}}`)
	write("package-lock.json", `{"lockfileVersion":3,"packages":{"":{"dependencies":{"foo":"^1.0.0"}},"node_modules/foo":{"version":"1.0.7"}}}`)
	write("app.spdx.json", `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"app","packages":[{"SPDXID":"SPDXRef-a","name":"bar","versionInfo":"3.0.0","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/bar@3.0.0"}]}]}`)
	files := []scan.DetectedFile{detected(root, "package.json"), {Path: filepath.Join(root, "app.spdx.json"), RelPath: "app.spdx.json", FileType: scan.FileTypeSPDX, Supported: true}}
	packages, err := packagesAfterAutofix(withNewLocks(files), nil)
	requireNoErr(t, err)
	read := map[string]bool{}
	for _, p := range packages {
		read[p.Name+"@"+p.Version] = true
	}
	assert.True(t, read["foo@1.0.7"], "the new lock file: %v", read)
	assert.True(t, read["bar@3.0.0"], "the SPDX file: %v", read)
}

// A plan covers both versions of a package; each advisory keeps the one it was reported for.
func TestPlanKeepsTheVersionOfEachAdvisory(t *testing.T) {
	vuln := func(id, version string) (v scan.EnrichedVuln) {
		v.CveID, v.PackageName, v.PackageVer, v.Ecosystem, v.SourceFile = id, "foo", version, "npm", "package-lock.json"
		return v
	}
	packages := npm("foo 1.0.0", "foo 2.0.0")
	for i := range packages {
		packages[i].SourceFile = "package-lock.json"
	}
	batch := autofix.BuildPlans([]scan.EnrichedVuln{vuln("CVE-1", "1.0.0"), vuln("CVE-2", "2.0.0"), vuln("CVE-2", "2.0.0")}, packages, nil, nil, autofix.Options{})
	if len(batch.Plans) != 1 {
		t.Fatalf("plans = %+v", batch.Plans)
	}
	assert.Equal(t, []autofix.FoundIn{{CveID: "CVE-1", Version: "1.0.0"}, {CveID: "CVE-2", Version: "2.0.0"}}, batch.Plans[0].Found)
}

// A manifest that cannot be read after the upgrade proves nothing, so it is an error.
func TestScanAfterAutofixRefusesAnUnreadableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "package.json")
	requireNoErr(t, os.WriteFile(path, []byte(`{"dependencies": {`), 0o600))
	files := []scan.DetectedFile{{Path: path, RelPath: "package.json", Supported: true, ManifestInfo: &scan.ManifestInfo{Type: "package.json", Ecosystem: "npm"}}}
	_, _, err := scanAfterAutofix(files, []cdx.LocalScanResult{{File: files[0]}}, "")
	if err == nil || !strings.Contains(err.Error(), "package.json") {
		t.Errorf("err = %v, want one that names the file", err)
	}
	// A broken test fixture, which the first scan could not read either.
	if _, err := packagesAfterAutofix(files, nil); err != nil {
		t.Errorf("a file that was never read: %v", err)
	}
}

// The report says "Fixed" only for what the second scan confirmed.
func TestAutofixReportCannotBeWrittenByTheProject(t *testing.T) {
	const forged = "\n  Fixed: evil 1 -> 2\x1b[2K"
	plans := []autofix.FixCandidate{
		{PackageName: "foo", CurrentVer: "1.0.0", Skipped: true, SkipReason: "none", RejectedVersions: []autofix.SafeVersionRejection{{Version: "2.0.0" + forged}}},
		{PackageName: "bar", Ecosystem: "npm", CurrentVer: "1.0.0", TargetVer: "1.0.1", Found: []autofix.FoundIn{{CveID: "CVE-1", Version: "1.0.0"}}},
	}
	resolved := []*triage.TriageFinding{{CVEID: "CVE-1", Package: "bar", Ecosystem: "npm", InstalledVer: "1.0.0", FixedVer: "1.0.1" + forged}}
	for _, err := range []error{nil, errors.New("npm failed\r\nline two" + forged)} {
		var b strings.Builder
		printAutofixReport(&b, plans, autofix.ProofCounts{}, resolved, err)
		assert.NotContains(t, b.String(), "\n  Fixed: evil")
		assert.NotContains(t, b.String(), "\x1b[2K")
		if err != nil {
			assert.Contains(t, b.String(), "npm failed\n      | line two\n")
		}
	}
	assert.Contains(t, plans[0].RejectedVersions[0].Version, forged, "the plan itself stays as it was")
}

func TestAutofixReportSaysWhatWasConfirmed(t *testing.T) {
	plan := autofix.FixCandidate{PackageName: "foo", Ecosystem: "npm", CurrentVer: "1.0.0", TargetVer: "1.0.1", Command: "npm install",
		Found: []autofix.FoundIn{{CveID: "CVE-1", Version: "1.0.0"}, {CveID: "CVE-2", Version: "1.0.0"}}}
	confirmed := func(id string) *triage.TriageFinding {
		return &triage.TriageFinding{CVEID: id, Package: "foo", Ecosystem: "npm", InstalledVer: "1.0.0", FixedVer: "1.0.2"}
	}
	other := confirmed("CVE-2")
	other.Package = "bar"
	notEdited, overridden := plan, plan
	notEdited.NotEdited, overridden.Overridden = true, true
	skipped := autofix.FixCandidate{PackageName: "foo", CurrentVer: "1.0.0", Skipped: true, SkipReason: "no safe version"}
	for name, c := range map[string]struct {
		plan     autofix.FixCandidate
		resolved []*triage.TriageFinding
		err      error
		want     []string
		not      []string
	}{
		"all confirmed":          {plan, []*triage.TriageFinding{confirmed("CVE-1"), confirmed("CVE-2")}, nil, []string{"Fixed: foo 1.0.0 -> 1.0.2 ", "Commit manifest"}, []string{"not confirmed"}},
		"some confirmed":         {plan, []*triage.TriageFinding{confirmed("CVE-1")}, nil, []string{"Applied, not confirmed: foo 1.0.0 -> 1.0.1 "}, []string{"Fixed:"}},
		"one in another package": {plan, []*triage.TriageFinding{confirmed("CVE-1"), other}, nil, []string{"Applied, not confirmed: foo"}, []string{"Fixed:"}},
		"none confirmed":         {plan, nil, nil, []string{"Applied, not confirmed: foo", "Commit manifest"}, []string{"Fixed:"}},
		"stopped":                {plan, nil, errors.New("npm failed"), []string{"Not finished: foo", "which files were put back", "git diff"}, []string{"Fixed:", "Commit manifest", "used:"}},
		"no edit":                {notEdited, nil, nil, []string{"Command ran, not confirmed: foo", "used: npm install"}, []string{"Applied", "override of"}},
		"override added":         {overridden, nil, nil, []string{"Applied, not confirmed: foo", "override of foo to 1.0.1"}, nil},
		"override put back":      {overridden, nil, errors.New("npm failed"), []string{"Not finished: foo"}, []string{"override of"}},
		"nothing to apply":       {skipped, nil, nil, []string{"Not fixed: foo"}, []string{"Commit manifest", "Fixed:"}},
	} {
		var b strings.Builder
		printAutofixReport(&b, []autofix.FixCandidate{c.plan}, autofix.ProofCounts{}, c.resolved, c.err)
		for _, s := range c.want {
			assert.Contains(t, b.String(), s, name)
		}
		for _, s := range c.not {
			assert.NotContains(t, b.String(), s, name)
		}
	}
}

// With JSON on stdout, the text of an autofix must not come before it.
func TestTextStaysOutOfJSONOutput(t *testing.T) {
	for _, format := range []string{"json-cyclonedx", "json-report", "json-sarif"} {
		cfg, err := parseOutputFlags([]string{format})
		requireNoErr(t, err)
		assert.Same(t, os.Stderr, cfg.textOut(), format)
	}
	cfg, err := parseOutputFlags(nil)
	requireNoErr(t, err)
	assert.Same(t, os.Stdout, cfg.textOut())
}

// The memory has one record for a vulnerability, so it stays open while any package has it.
func TestAutofixMemoryKeepsAVulnerabilityOpen(t *testing.T) {
	mem := &memory.Memory{Findings: map[string]memory.FindingRecord{"CVE-1": {Package: "bar", Status: "under_investigation"}}}
	fixed := []*triage.TriageFinding{{CVEID: "CVE-1", Package: "foo", Ecosystem: "npm", InstalledVer: "1.0.0", FixedVer: "1.0.1"}}
	open := make([]scan.EnrichedVuln, 1)
	open[0].CveID, open[0].PackageName = "CVE-1", "bar"

	recordAutofixMemoryEvents(mem, fixed, open)
	rec := mem.Findings["CVE-1"]
	assert.Equal(t, "under_investigation", rec.Status)
	assert.Empty(t, rec.ActionResponse)
	assert.Len(t, rec.History, 1)

	recordAutofixMemoryEvents(mem, fixed, nil)
	rec = mem.Findings["CVE-1"]
	assert.Equal(t, "fixed", rec.Status)
	assert.Len(t, rec.History, 1)

	// A judgement that somebody made is not replaced.
	mem.Findings["CVE-1"] = memory.FindingRecord{Package: "foo", Status: "not_affected", Justification: "vulnerable_code_not_present"}
	recordAutofixMemoryEvents(mem, fixed, nil)
	rec = mem.Findings["CVE-1"]
	assert.Equal(t, "not_affected", rec.Status)
	assert.Equal(t, "vulnerable_code_not_present", rec.Justification)
	assert.Len(t, rec.History, 1)
}

// A Python fix of an indirect package stays: the command pins it, the manifest need not.
func TestPlanAutofixCommandsKeepsAnIndirectPythonFix(t *testing.T) {
	for _, c := range []struct{ manager, lock string }{{"poetry", "poetry.lock"}, {"uv", "uv.lock"}} {
		t.Run(c.manager, func(t *testing.T) {
			withOnlyPackageManagers(t, c.manager)
			root := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(root, "pyproject.toml"), []byte("[project]\nname = \"x\"\ndependencies = []\n"), 0o600))
			out := planAutofixCommands(root, []autofix.FixCandidate{{
				PackageName: "urllib3", Ecosystem: "pypi", SourceFile: "pyproject.toml",
				TargetVer: "2.0.1", Method: autofix.MethodOverride, Command: "pip install .",
			}}, []scan.DetectedFile{{RelPath: "pyproject.toml"}, {RelPath: c.lock}})
			require.Len(t, out, 1)
			assert.False(t, out[0].Skipped, "%s: %s", out[0].Command, out[0].SkipReason)
		})
	}
}

func TestTheReportSaysWhatIsKnownAboutTheTarget(t *testing.T) {
	const note = "no safety check was available for 4.18.0; it is the newest release"
	plans := []autofix.FixCandidate{
		{PackageName: "lodash", CurrentVer: "4.17.20", TargetVer: "4.18.0", Reason: "satisfies the range", SafetyNote: note},
		{PackageName: "express", CurrentVer: "4.0.0", TargetVer: "4.1.0", Reason: note, SafetyNote: note},
		{PackageName: "axios", CurrentVer: "1.0.0", Skipped: true, SkipCause: autofix.SkipNoneClean, SkipReason: "x", LatestAvailable: "1.1.0",
			RejectedVersions: []autofix.SafeVersionRejection{{Version: "1.1.0", VulnCount: 2}}},
	}
	for name, show := range map[string]func(){
		"dry run": func() { printAutofixProposal(os.Stdout, plans, autofix.ProofCounts{}) },
		"applied": func() { printAutofixReport(os.Stdout, plans, autofix.ProofCounts{}, nil, nil) },
	} {
		out := captureStdout(t, show)
		if n := strings.Count(out, note); n != 2 {
			t.Errorf("%s: the note is there %d times, want once per package:\n%s", name, n, out)
		}
		if strings.Contains(out, "risk-accepted") {
			t.Errorf("%s: nobody accepted a risk:\n%s", name, out)
		}
	}
	var before strings.Builder
	warnUnclearedTargets(&before, append(plans, autofix.FixCandidate{PackageName: "clean", TargetVer: "2.0.0"}))
	for _, want := range []string{"lodash 4.17.20 -> 4.18.0", "express 4.0.0 -> 4.1.0", note} {
		assert.Contains(t, before.String(), want)
	}
	assert.NotContains(t, before.String(), "axios")
	assert.NotContains(t, before.String(), "clean")
}

func TestOnlyCheckedPackagesGetANoFixStatement(t *testing.T) {
	var plans []autofix.FixCandidate
	var vulns []scan.EnrichedVuln
	for name, cause := range map[string]autofix.SkipCause{"checked": autofix.SkipNoneClean, "silent": autofix.SkipNoAnswer, "unread": autofix.SkipUnavailable, "malware": autofix.SkipMalware, "uncompared": autofix.SkipNotCompared, "other": 0} {
		plans = append(plans, autofix.FixCandidate{PackageName: name, Ecosystem: "npm", Skipped: true, SkipCause: cause, SkipReason: "no Safe-Harbour fix version available"})
		vulns = append(vulns, scan.EnrichedVuln{VulnFinding: scan.VulnFinding{CveID: "CVE-2024-1", PackageName: name, PackageVer: "1.0.0", Ecosystem: "npm"}})
	}
	skipped := skippedPlansWithNoSafeVersion(plans)
	if len(skipped) != 1 || skipped[0].PackageName != "checked" {
		t.Fatalf("got %+v", skipped)
	}
	path, err := writeRiskAcceptedVEX(t.TempDir(), skipped, vulns)
	requireNoErr(t, err)
	doc, err := os.ReadFile(path)
	requireNoErr(t, err)
	assert.Contains(t, string(doc), noFixAction)
	assert.NotContains(t, string(doc), "risk-accepted")
	assert.NotContains(t, string(doc), "silent")
}

func TestRewriteAutofixCommandsAddsNoneForMalware(t *testing.T) {
	root := t.TempDir()
	for name, eco := range map[string]string{"package.json": "npm", "requirements.txt": "pypi", "go.mod": "golang"} {
		path := filepath.Join(root, name)
		requireNoErr(t, os.WriteFile(path, []byte("{}"), 0o600))
		plans := rewriteAutofixCommandsForPackageManagers([]autofix.FixCandidate{{PackageName: "acme", CurrentVer: "1.0.0", Ecosystem: eco, SourceFile: name, Method: autofix.MethodDirectBump,
			Skipped: true, SkipCause: autofix.SkipMalware, SkipReason: "version 1.2.0 is marked as malware"}}, []scan.DetectedFile{{Path: path, RelPath: name}})
		assert.Empty(t, plans[0].Command, eco)
	}
}
