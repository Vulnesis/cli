//go:build !linux

package hwinv

func interfaceFirmware(string) (version, firmware string) { return "", "" }
