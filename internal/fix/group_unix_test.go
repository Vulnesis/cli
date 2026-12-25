//go:build unix

package fix

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Nobody can answer a question of a package manager, so it must not wait for one.
func TestInstallHasNoTerminal(t *testing.T) {
	cmd := exec.Command("sh", "-c", ": < /dev/tty")
	endWithChildren(cmd)
	require.Error(t, cmd.Run())
	sid, err := exec.Command("sh", "-c", "ps -o sid= -p $$").Output()
	if err != nil {
		t.Skipf("ps: %v", err)
	}
	cmd = exec.Command("sh", "-c", "ps -o sid= -p $$")
	endWithChildren(cmd)
	own, err := cmd.Output()
	require.NoError(t, err)
	require.NotEqual(t, strings.TrimSpace(string(sid)), strings.TrimSpace(string(own)))
}

// An interrupt ends the package manager with the programs it started ("go run" starts the
// one that writes), and then the files are put back.
func TestInterruptEndsTheWholeGroup(t *testing.T) {
	root := project(t, map[string]string{"package.json": fooManifest})
	done := make(chan error, 1)
	go func() {
		_, err := Run(context.Background(), root, []FixCandidate{npmPlan("foo", "package.json", "go run fake.go slow")}, io.Discard)
		done <- err
	}()
	started := func() bool { _, err := os.Stat(filepath.Join(root, "started")); return err == nil }
	require.Eventually(t, started, 2*time.Minute, 20*time.Millisecond)
	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGTERM))
	require.ErrorIs(t, <-done, context.Canceled)
	require.Equal(t, fooManifest, fileText(t, root, "package.json"))
	time.Sleep(4 * time.Second) // longer than the program would have waited
	require.NoFileExists(t, filepath.Join(root, "package-lock.json"))
}
