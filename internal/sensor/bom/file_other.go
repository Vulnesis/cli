//go:build !linux

package bom

import "io/fs"

// fileIdentity is not known: the sensor runs on Linux, and this lets the package
// build elsewhere.
func fileIdentity(fs.FileInfo) (dev, inode uint64, changed int64) { return 0, 0, 0 }
