package sysinv

import "testing"

func TestFromImage(t *testing.T) {
	for ref, want := range map[string]string{
		"debian:12-slim": "debian-12",
		"debian:12.5":    "debian-12",
		"docker.io/library/debian:trixie-20251103":    "debian-13",
		"python:3.12-slim-bookworm":                   "debian-12",
		"eclipse-temurin:21-jre-noble":                "ubuntu-24.04",
		"ubuntu:22.04@sha256:abc":                     "ubuntu-22.04",
		"alpine:3.20.3":                               "alpine-3.20",
		"node:22-alpine3.20":                          "alpine-3.20",
		"rockylinux/rockylinux:9.4-minimal":           "rocky-9",
		"almalinux:9":                                 "almalinux-9",
		"public.ecr.aws/amazonlinux/amazonlinux:2023": "amazon-2023",
		"registry.access.redhat.com/ubi9/ubi-minimal": "redhat-9",
		"localhost:5000/debian:12":                    "debian-12",
	} {
		if got := FromImage(ref).Release(); got != want {
			t.Errorf("%s: release %q, want %q", ref, got, want)
		}
	}
	for ref, want := range map[string]string{
		"debian": "debian", "debian:stable-slim": "debian", "node:22-alpine": "alpine", "alpine:edge": "alpine",
		"python:3.12": "", "localhost:5000/app": "", "": "", "my-debian:12": "", "scratch": "",
	} {
		d := FromImage(ref)
		if d.Namespace() != want || d.Release() != "" {
			t.Errorf("%q: %q release %q, want %q and none", ref, d.Namespace(), d.Release(), want)
		}
	}
}
