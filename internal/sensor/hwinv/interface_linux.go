package hwinv

import "golang.org/x/sys/unix"

// interfaceFirmware asks the kernel for the driver version and the firmware
// version of a network interface, which is what "ethtool -i" shows.
func interfaceFirmware(name string) (version, firmware string) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return "", ""
	}
	defer func() { _ = unix.Close(fd) }()
	info, err := unix.IoctlGetEthtoolDrvinfo(fd, name)
	if err != nil {
		return "", ""
	}

	return unix.ByteSliceToString(info.Version[:]), unix.ByteSliceToString(info.Fw_version[:])
}
