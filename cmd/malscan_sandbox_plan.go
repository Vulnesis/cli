package cmd

// `vulnesis malscan --sandbox-plan` says which install scripts a run in a local sandbox would be for, and why it would
// be refused. It runs nothing: it reads manifests and asks bubblewrap for its version. No sandbox is started.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vulnesis/cli/internal/ecosystems"
	"github.com/vulnesis/cli/internal/hostexec"
)

// sandboxMinBwrap is the oldest bubblewrap a run would accept.
var sandboxMinBwrap = [3]int{0, 12, 0}

// sandboxBwrapPaths are the only places bubblewrap is taken from. PATH is not searched: it may hold a directory of the
// project that is being checked, and the program there would be run.
var sandboxBwrapPaths = []string{"/usr/bin/bwrap", "/usr/local/bin/bwrap"}

// sandboxHost is what the plan reads about this machine.
type sandboxHost struct {
	goos string
	root bool
	env  func(string) string
	// bwrap returns the version of the installed bubblewrap, or "" when there is none.
	bwrap func() string
}

func thisSandboxHost() sandboxHost {
	return sandboxHost{goos: runtime.GOOS, root: os.Geteuid() == 0, env: os.Getenv, bwrap: installedBwrap}
}

func installedBwrap() string {
	for _, path := range sandboxBwrapPaths {
		if info, err := os.Stat(path); err != nil || info.IsDir() {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := hostexec.Probe(ctx, path, "--version").Output()
		if err != nil {
			return ""
		}
		fields := strings.Fields(string(out))
		if len(fields) == 0 {
			return ""
		}

		return fields[len(fields)-1]
	}

	return ""
}

// versionAtLeast reads "major.minor.patch". What cannot be read is too old.
func versionAtLeast(version string, min [3]int) bool {
	parts := strings.SplitN(version, ".", 3)
	if len(parts) != 3 {
		return false
	}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil {
			return false
		}
		if n != min[i] {
			return n > min[i]
		}
	}

	return true
}

// machineRefusals are the reasons why nothing at all would run on this machine.
func machineRefusals(host sandboxHost) []string {
	var out []string
	if host.root {
		out = append(out, "This is the root account. A sandbox run is refused for root.")
	}
	switch {
	case host.env("GITHUB_ACTIONS") == "true":
		if host.env("RUNNER_ENVIRONMENT") != "github-hosted" {
			out = append(out, "This is a self-hosted CI runner. A sandbox run is refused there.")
		}
	case host.env("CI") != "" && host.env("CI") != "false":
		out = append(out, "This is a CI runner that cannot be told apart from a self-hosted one. A sandbox run is refused there.")
	}
	version := ""
	if host.goos == "linux" {
		version = host.bwrap()
	}
	switch {
	case host.goos != "linux":
		out = append(out, "There is no sandbox for this operating system. A run needs Linux with bubblewrap.")
	case version == "":
		out = append(out, "bubblewrap was not found. A run needs bubblewrap 0.12.0 or later.")
	case !versionAtLeast(version, sandboxMinBwrap):
		out = append(out, fmt.Sprintf("bubblewrap %s is too old. A run needs 0.12.0 or later.", printable(version)))
	}

	return out
}

// sandboxCandidate is one installed package with scripts that run at install.
type sandboxCandidate struct {
	Name    string
	Where   string
	Scripts []string
	// Refused is set when the scan has a finding in the package.
	Refused bool
}

// sandboxCandidates lists the installed npm packages that have install scripts. Only their names are kept: the text of
// a script is written by the package.
func sandboxCandidates(res *malscanResult, root string) (out []sandboxCandidate, cut bool) {
	spec, _ := manifestSpecFor("javascript")
	budget := malscanMaxManifests
	for _, target := range res.Targets {
		if target.Ecosystem != "javascript" {
			continue
		}
		found := discoverManifests(target.Path, spec, budget)
		budget -= len(found)
		for _, p := range found {
			scripts := installHookNames(readCapped(p.primary, malscanManifestMaxBytes))
			if len(scripts) == 0 {
				continue
			}
			name := packageUnder(target.Path, p.dir, target.EngineSlug)
			if name == "" {
				name = filepath.Base(p.dir)
			}
			out = append(out, sandboxCandidate{
				Name: name, Where: relToRoot(root, p.dir), Scripts: scripts,
				Refused: hasFindingIn(res, target, name, relToRoot(root, p.dir)),
			})
		}
		if budget <= 0 {
			cut = true
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Where < out[j].Where })

	return out, cut
}

// installHookNames are the scripts that npm runs when it installs a dependency.
func installHookNames(pkgJSON string) []string {
	var doc struct {
		Scripts map[string]string `json:"scripts"`
	}
	if json.Unmarshal([]byte(pkgJSON), &doc) != nil {
		return nil
	}
	var out []string
	for _, hook := range []string{"preinstall", "install", "postinstall"} {
		if doc.Scripts[hook] != "" {
			out = append(out, hook)
		}
	}

	return out
}

// hasFindingIn counts cleared findings too: an ignore rule hides a finding, it does not make a package safe to run.
func hasFindingIn(res *malscanResult, target ecosystems.Target, name, dir string) bool {
	in := func(f malscanFinding) bool {
		if f.Package == name && f.Location == target.Label {
			return true
		}

		return dir != "." && strings.HasPrefix(filepath.ToSlash(f.File), filepath.ToSlash(dir)+"/")
	}
	for _, f := range res.Findings {
		if in(f) {
			return true
		}
	}
	for _, c := range res.cleared {
		if in(c.malscanFinding) {
			return true
		}
	}

	return false
}

func writeSandboxPlan(w io.Writer, res *malscanResult, root string, host sandboxHost) {
	candidates, cut := sandboxCandidates(res, root)
	refusals := machineRefusals(host)

	fmt.Fprintf(w, "\nSandbox plan. Nothing was run: sandbox runs are not built yet.\n")
	if len(candidates) == 0 {
		fmt.Fprintf(w, "  No installed npm package has an install script.\n")
	} else {
		fmt.Fprintf(w, "  Installed npm packages with install scripts: %d\n", len(candidates))
		for _, c := range candidates {
			verdict := "would run"
			switch {
			case c.Refused:
				verdict = "refused: this scan has a finding in it"
			case len(refusals) > 0:
				verdict = "refused on this machine"
			}
			fmt.Fprintf(w, "    %s (%s) in %s: %s\n", printable(c.Name), strings.Join(c.Scripts, ", "), printable(c.Where), verdict)
		}
	}
	if cut {
		fmt.Fprintf(w, "  The list is not complete: there are more than %d packages.\n", malscanMaxManifests)
	}
	for _, r := range refusals {
		fmt.Fprintf(w, "  %s\n", r)
	}
	fmt.Fprintf(w, "  A run would also need your consent. Other ecosystems are not planned yet.\n")
}
