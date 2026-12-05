package cmd

import (
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func withSkillsSeams(t *testing.T, tools []string, fail bool) *[][]string {
	t.Helper()
	var calls [][]string
	sr, sh, su, sd := skillsRun, skillsHasTool, skillsUpstream, skillsDetectAll
	sa, ss := skillsAgent, skillsSkill
	t.Cleanup(func() {
		skillsRun, skillsHasTool, skillsUpstream, skillsDetectAll = sr, sh, su, sd
		skillsAgent, skillsSkill = sa, ss
	})
	skillsRun = func(name string, arg ...string) error {
		calls = append(calls, append([]string{name}, arg...))
		if fail {
			return errors.New("refused")
		}
		return nil
	}
	skillsHasTool = func(n string) bool {
		for _, x := range tools {
			if x == n {
				return true
			}
		}
		return false
	}
	skillsUpstream = func() upstreamSkills {
		return upstreamSkills{Names: map[string]bool{"fix": true, "sast-scan": true}, Tag: "v1"}
	}
	skillsDetectAll = func() []string { return []string{"claude-code"} }
	return &calls
}

func installCmd() *cobra.Command {
	c := &cobra.Command{}
	return c
}

// skills install --agent bogus printed [FAIL] for every step and exited 0.
func TestSkillsInstallRefusesUnknownAgentAndSkill(t *testing.T) {
	calls := withSkillsSeams(t, []string{"npx", "gh", "claude"}, false)
	skillsAgent = "bogus"
	if err := runSkillsInstall(installCmd(), nil); err == nil || !strings.Contains(err.Error(), "unknown --agent") {
		t.Fatalf("--agent bogus: %v", err)
	}
	skillsAgent, skillsSkill = "", "bogus"
	if err := runSkillsInstall(installCmd(), nil); err == nil || !strings.Contains(err.Error(), "unknown --skill") {
		t.Fatalf("--skill bogus: %v", err)
	}
	if len(*calls) != 0 {
		t.Fatalf("ran installers for a refused flag: %v", *calls)
	}
}

// --skill reached gh but not npx, so npx installed every skill.
func TestSkillsInstallPassesSkillToNpx(t *testing.T) {
	calls := withSkillsSeams(t, []string{"npx"}, false)
	skillsAgent, skillsSkill = "claude-code", "fix"
	if err := runSkillsInstall(installCmd(), nil); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 || !strings.Contains(strings.Join((*calls)[0], " "), "--skill fix") {
		t.Fatalf("npx call = %v", *calls)
	}
}

func TestSkillsInstallFailureExitsNonZero(t *testing.T) {
	withSkillsSeams(t, []string{"npx"}, true)
	if err := runSkillsInstall(installCmd(), nil); err == nil {
		t.Fatal("auto install: every step failed and it returned nil")
	}
	skillsAgent = "claude-code"
	if err := runSkillsInstall(installCmd(), nil); err == nil {
		t.Fatal("explicit install: every step failed and it returned nil")
	}
	withSkillsSeams(t, nil, false)
	if err := runSkillsInstall(installCmd(), nil); err == nil {
		t.Fatal("no installer: returned nil")
	}
}

// gh knows kimi-code-cli as kimi-cli; an agent gh cannot install for is
// reported as skipped rather than silently left out; and the release's skill
// list is fetched once per run.
func TestSkillsInstallGHAgentsAndUpstreamOnce(t *testing.T) {
	calls := withSkillsSeams(t, []string{"gh"}, false)
	fetches := 0
	skillsUpstream = func() upstreamSkills {
		fetches++
		return upstreamSkills{Names: map[string]bool{"fix": true}, Tag: "v1"}
	}
	skillsDetectAll = func() []string { return []string{"kimi-code-cli", "zed"} }
	skillsSkill = "fix"
	var err error
	out := captureStdout(t, func() { err = runSkillsInstall(installCmd(), nil) })
	if err != nil {
		t.Fatal(err)
	}
	if fetches != 1 {
		t.Errorf("upstream skill list fetched %d times, want 1", fetches)
	}
	if len(*calls) != 1 || !strings.Contains(strings.Join((*calls)[0], " "), "--agent kimi-cli") {
		t.Errorf("gh calls = %v, want one for --agent kimi-cli", *calls)
	}
	if !strings.Contains(out, "does not support zed; skipped") {
		t.Errorf("zed was left out silently:\n%s", out)
	}

	// The automatic path says so too.
	*calls = nil
	skillsSkill = ""
	out = captureStdout(t, func() { err = runSkillsInstall(installCmd(), nil) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "does not support zed; skipped") {
		t.Errorf("auto install left zed out silently:\n%s", out)
	}
	if len(*calls) != 1 || !strings.Contains(strings.Join((*calls)[0], " "), "--agent kimi-cli") {
		t.Errorf("auto gh calls = %v", *calls)
	}
}
