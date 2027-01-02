package main

import (
	"flag"
	"testing"

	"github.com/vulnesis/cli/internal/sensor/provision"
)

func TestBomSettingsOfAProfile(t *testing.T) {
	off := false
	read := func(cfg provision.Config, args ...string) *options {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		o := defineFlags(fs)
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		if err := applySnapshot(fs, explicitFlags(fs), cfg); err != nil {
			t.Fatal(err)
		}

		return o
	}
	if o := read(provision.Config{}); !*o.sbom || !*o.hbom || !*o.readHomes || *o.serials {
		t.Error("a profile from before these settings: lists on, serial numbers off")
	}
	if o := read(provision.Config{SBOM: &off, HBOM: &off, ReadHomes: &off, SerialNumbers: true}); *o.sbom || *o.hbom || *o.readHomes || !*o.serials {
		t.Error("the profile's choices are not used")
	}
	if o := read(provision.Config{SBOM: &off}, "--sbom=true"); !*o.sbom {
		t.Error("the command line comes first")
	}
	changed := provision.Config{HBOM: &off}
	if !diffConfig(provision.Config{}, changed, nil).Restart {
		t.Error("a changed setting needs a restart")
	}
	if diffConfig(provision.Config{}, changed, map[string]bool{"hbom": true}).Restart || diffConfig(provision.Config{}, provision.Config{}, nil).Restart {
		t.Error("a restart without a change")
	}
}
