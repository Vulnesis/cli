package scan

import (
	"os/exec"
	"strings"
	"testing"
)

// UAT F7: "cargo metadata failed in .: exit status 1" gave no reason.
func TestToolFailureReasonNamesTheToolsError(t *testing.T) {
	_, err := exec.Command("sh", "-c", "echo 'warning: x' >&2; echo 'error: failed to parse manifest at Cargo.toml' >&2; echo '  no targets specified' >&2; exit 101").Output()
	if got := toolFailureReason(err); got != "error: failed to parse manifest at Cargo.toml" {
		t.Errorf("reason = %q", got)
	}
	_, err = exec.Command("sh", "-c", "echo 'something broke' >&2; exit 1").Output()
	if got := toolFailureReason(err); got != "something broke" {
		t.Errorf("reason = %q", got)
	}
	_, err = exec.Command("definitely-not-a-tool-vx").Output()
	if got := toolFailureReason(err); !strings.Contains(got, "not installed") {
		t.Errorf("reason = %q", got)
	}
}
