package sysinv

import (
	"regexp"
	"strings"
)

var (
	ubiImage     = regexp.MustCompile(`^ubi([0-9]+)(-|$)`)
	alpineTag    = regexp.MustCompile(`^alpine([0-9]+\.[0-9]+)?$`)
	imageRelease = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
)

// imageDistros are the distributions' own images, by the name they are pulled by.
var imageDistros = map[string]string{
	"debian": "debian", "ubuntu": "ubuntu", "alpine": "alpine", "fedora": "fedora",
	"rockylinux": "rocky", "almalinux": "almalinux", "amazonlinux": "amzn", "centos": "centos",
	"leap": "opensuse-leap", "tumbleweed": "opensuse-tumbleweed", "bci-base": "sles",
}

// FromImage is the distribution an image reference names: debian:12-slim,
// python:3.12-slim-bookworm, node:22-alpine3.20, ubi9/ubi-minimal. The release is
// empty when the tag gives none (debian:latest), and the whole answer is empty for
// an image that does not say what it is built on (python:3.12).
func FromImage(ref string) Distro {
	ref, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(ref)), "@")
	path, tag := ref, ""
	if i := strings.LastIndexByte(ref, ':'); i > strings.LastIndexByte(ref, '/') {
		path, tag = ref[:i], ref[i+1:]
	}
	segments := strings.Split(path, "/")
	parts := strings.Split(tag, "-")
	for _, s := range segments {
		if m := ubiImage.FindStringSubmatch(s); m != nil {
			return Distro{ID: "rhel", VersionID: m[1]}
		}
	}
	for _, p := range parts {
		if v, ok := debianReleases[p]; ok {
			return Distro{ID: "debian", VersionID: v}
		}
		if v, ok := ubuntuReleases[p]; ok {
			return Distro{ID: "ubuntu", VersionID: v}
		}
		if m := alpineTag.FindStringSubmatch(p); m != nil {
			return Distro{ID: "alpine", VersionID: m[1]}
		}
	}
	id := imageDistros[segments[len(segments)-1]]
	if id == "" {
		return Distro{}
	}
	d := Distro{ID: id}
	if imageRelease.MatchString(parts[0]) {
		d.VersionID = parts[0]
	}
	// Advisories are filed by the major release, and Amazon Linux's tags carry a date.
	switch id {
	case "debian", "rocky", "almalinux", "amzn", "centos":
		d.VersionID, _, _ = strings.Cut(d.VersionID, ".")
	}
	return d
}
