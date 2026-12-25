package cmd

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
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
	}})

	rec := mem.Findings["CVE-2024-0001"]
	assert.Equal(t, "fixed", rec.Status)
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

func TestRecordAutofixMemoryEventsDoesNotDuplicateHistory(t *testing.T) {
	mem := &memory.Memory{Version: "1"}
	finding := &triage.TriageFinding{
		CVEID:        "CVE-2024-0001",
		Package:      "lodash",
		Ecosystem:    "npm",
		InstalledVer: "4.17.20",
		FixedVer:     "4.17.21",
	}

	recordAutofixMemoryEvents(mem, []*triage.TriageFinding{finding})
	recordAutofixMemoryEvents(mem, []*triage.TriageFinding{finding})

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

// A lockfile's manager that is not installed falls back to plain pip, whose
// command stands as planned.
func TestRewriteAutofixCommandsMissingLockfileManagerFallsBackToPip(t *testing.T) {
	withOnlyPackageManagers(t, "pip")
	files := []scan.DetectedFile{{RelPath: "pyproject.toml"}, {RelPath: "uv.lock"}}
	plans := []autofix.FixCandidate{{
		PackageName: "requests",
		Ecosystem:   "pypi",
		SourceFile:  "pyproject.toml",
		Method:      autofix.MethodDirectBump,
		Command:     autofix.PipCommand("pyproject.toml"),
	}}

	out := rewriteAutofixCommandsForPackageManagers(plans, files)

	assert.False(t, out[0].Skipped, out[0].SkipReason)
	assert.Equal(t, "pip install .", out[0].Command)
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
		"dry run": func() { printAutofixProposal(plans, autofix.ProofCounts{}) },
		"applied": func() { printAutofixReport(plans, autofix.ProofCounts{}, 1, nil) },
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
