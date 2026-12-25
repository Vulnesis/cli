//go:build !unix

package fix

import (
	"context"
	"os/exec"
	"strconv"

	"github.com/vulnesis/cli/internal/hostexec"
)

// endWithChildren makes the end of cmd's context also end the programs that cmd started: on
// Windows npm is a script whose node would go on and write after the files were put back.
func endWithChildren(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		kill := hostexec.Command(context.Background(), "taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid))
		if err := kill.Run(); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
}
