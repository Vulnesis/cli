//go:build unix

package fix

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// endWithChildren makes the end of cmd's context also end the programs that cmd started. They
// get a session without a terminal: one that asks for a password fails at once, where in a mere
// process group it would wait for the time limit.
func endWithChildren(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}
