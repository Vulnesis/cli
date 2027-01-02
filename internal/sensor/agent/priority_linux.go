package agent

import "golang.org/x/sys/unix"

// lowPriority lets every other program on the host go first, for the processor
// and for the disk. It holds for the calling thread. A kernel that refuses it
// changes nothing but the speed.
func lowPriority() {
	const (
		whoProcess = 1       // IOPRIO_WHO_PROCESS
		idleClass  = 3 << 13 // IOPRIO_CLASS_IDLE
	)
	_ = unix.Setpriority(unix.PRIO_PROCESS, 0, 19)
	_, _, _ = unix.Syscall(unix.SYS_IOPRIO_SET, whoProcess, 0, idleClass)
}
