package sysinv

import (
	"strings"
	"testing"
)

// What the databases say about where a package came from.
func TestOriginFields(t *testing.T) {
	t.Run("dpkg", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, "var/lib/dpkg/status", "Package: jq\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\nMaintainer: A B <a@example.org>\nHomepage: https://jq.example\n")
		if p := Collect(root).Packages[0]; p.Homepage != "https://jq.example" || p.Packager != "A B <a@example.org>" {
			t.Errorf("%+v", p)
		}
	})
	t.Run("apk", func(t *testing.T) {
		root := t.TempDir()
		// Q1 is a SHA-1; anything else is not one and is left out.
		write(t, root, "lib/apk/db/installed", "C:Q12jmj7l5rSw0yVb/vlWAYkK/YBwk=\nP:jq\nV:1\nU:https://jq.example\nm:P Q <p@example.org>\nc:cda909a2\n\nC:Q1abc=\nP:short\nV:1\n\nC:Q2AAAA\nP:other\nV:1\n")
		got := byName(Collect(root).Packages)
		if p := got["jq"]; p.Checksum != "SHA-1:da39a3ee5e6b4b0d3255bfef95601890afd80709" || p.Commit != "cda909a2" || p.Homepage != "https://jq.example" || p.Packager != "P Q <p@example.org>" {
			t.Errorf("%+v", p)
		}
		if got["short"].Checksum != "" || got["other"].Checksum != "" {
			t.Errorf("checksums %q %q", got["short"].Checksum, got["other"].Checksum)
		}
	})
	t.Run("pacman", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, "var/lib/pacman/local/jq-1-1/desc", "%NAME%\njq\n\n%VERSION%\n1-1\n\n%URL%\nhttps://jq.example\n\n%PACKAGER%\nP Q\n\n%REASON%\n1\n\n%INSTALLED_DB%\nextra\n\n%VALIDATION%\npgp\n")
		if p := Collect(root).Packages[0]; !p.Dependency || p.Repository != "extra" || p.Validation != "pgp" || p.Packager != "P Q" || p.Homepage != "https://jq.example" {
			t.Errorf("%+v", p)
		}
	})
}

// The container image of a rolling distribution has the day it was built as its
// version: with it, each new image would rename all packages.
func TestArchHasNoRelease(t *testing.T) {
	d := Distro{ID: "arch", VersionID: "20270101.0.1"}
	if p := (Package{Name: "jq", Version: "1-1", Arch: "x86_64", Ecosystem: "arch"}).Purl(d); strings.Contains(p, "distro=") {
		t.Error(p)
	}
}

func TestRPMRecords(t *testing.T) {
	root := linkRPM(t, rpmFixture(t, "fedora35/rpmdb.sqlite"), "var/lib/rpm/rpmdb.sqlite")
	p := byName(Collect(root).Packages)["bash"]
	if p.Packager != "Fedora Project" || !strings.HasPrefix(p.Checksum, "MD5:") || p.Validation == "" {
		t.Errorf("packager %q, checksum %q, signature %q", p.Packager, p.Checksum, p.Validation)
	}
	got := RPMDigests(root, map[string]bool{"/usr/bin/bash": true, "/etc/skel/.bashrc": true, "/usr/bin/none": true})
	if len(got["/usr/bin/bash"]) != 64 {
		t.Errorf("bash: %q", got["/usr/bin/bash"])
	}
	if len(got) != 1 {
		t.Errorf("a configuration file or an unknown one has a digest: %v", got)
	}
}
