//go:build !unix

package fix

import "os/exec"

// endWithChildren does nothing here: the end of the context ends cmd alone.
func endWithChildren(*exec.Cmd) {}
