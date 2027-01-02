package bom

import (
	"io/fs"
	"syscall"
)

// fileIdentity is a file's device, inode and change time. Zero when not known.
func fileIdentity(info fs.FileInfo) (dev, inode uint64, changed int64) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, 0
	}

	return uint64(st.Dev), st.Ino, st.Ctim.Nano()
}
