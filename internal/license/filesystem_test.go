package license

import (
	"strings"
	"testing"
)

func TestClassifyLicenseText(t *testing.T) {
	tests := []struct {
		name string
		text string
		want string
	}{
		{"MIT", "MIT License\n\nPermission is hereby granted, free of charge", "MIT"},
		{"Apache-2.0", "Apache License\nVersion 2.0, January 2004", "Apache-2.0"},
		{"BSD-3", "Redistribution and use in source and binary forms\nRedistributions of source code\nRedistributions in binary form\nNeither the name", "BSD-3-Clause"},
		{"BSD-2", "Redistribution and use in source and binary forms\nRedistributions of source code\nRedistributions in binary form", "BSD-2-Clause"},
		{"GPL-3", "GNU GENERAL PUBLIC LICENSE\nVersion 3", "GPL-3.0-only"},
		{"GPL-2", "GNU GENERAL PUBLIC LICENSE\nVersion 2", "GPL-2.0-only"},
		{"LGPL-2.1", "GNU LESSER GENERAL PUBLIC LICENSE\nVersion 2.1", "LGPL-2.1-only"},
		{"AGPL-3", "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3", "AGPL-3.0-only"},
		{"MPL-2.0", "Mozilla Public License Version 2.0", "MPL-2.0"},
		{"ISC", "ISC License\n\nPermission to use, copy, modify, and/or distribute", "ISC"},
		{"Unlicense", "This is free and unencumbered software released into the public domain", "Unlicense"},
		{"CC0", "CC0 1.0 Universal", "CC0-1.0"},
		{"empty", "", ""},
		{"random", "This is just some random text", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ClassifyLicenseText(tt.text)
			if got != tt.want {
				t.Errorf("ClassifyLicenseText(%q...) = %q, want %q", tt.text[:min(len(tt.text), 40)], got, tt.want)
			}
		})
	}
}

// The MPL-2.0 text names the GNU licences in its "Secondary License"
// definition, wrapped across lines. It must still read as MPL-2.0, not as the
// GPL-3.0-only the body-wide search used to return for hashicorp/golang-lru.
func TestClassifyLicenseTextMPLNamingGNULicences(t *testing.T) {
	mpl := "Mozilla Public License, version 2.0\n\n1. Definitions\n\n" +
		strings.Repeat("1.1. \"Contributor\" means each individual or legal entity that creates.\n", 12) +
		"1.12. \"Secondary License\"\n      means either the GNU General Public License, Version 2.0, the GNU Lesser\n" +
		"      General Public License, Version 2.1, the GNU Affero General Public\n      License, Version 3.0, or any later versions of those licenses.\n"
	if got := ClassifyLicenseText(mpl); got != "MPL-2.0" {
		t.Errorf("MPL-2.0 text classified as %q", got)
	}
}

func TestClassifyLicenseTextSPDXIdentifier(t *testing.T) {
	text := "## COPYING ##\n\n`SPDX-License-Identifier: BSD-3-Clause AND MPL-2.0`\n\n" +
		"### `MPL-2.0` ###\n\nMozilla Public License Version 2.0 ... GNU General Public License, Version 3.0\n"
	if got := ClassifyLicenseText(text); got != "BSD-3-Clause AND MPL-2.0" {
		t.Errorf("SPDX identifier line: got %q", got)
	}
}

// A BSD-3-Clause file whose "Neither the name" clause sits past the heading
// is still BSD-3-Clause: only titled licences are decided by the heading.
func TestClassifyLicenseTextLongBSDHeading(t *testing.T) {
	text := strings.Repeat("Copyright (c) 2009 The Go Authors. All rights reserved.\n", 12) +
		"Redistribution and use in source and binary forms, with or without modification, are permitted provided that:\n" +
		"   * Redistributions of source code must retain the above copyright notice.\n" +
		"   * Redistributions in binary form must reproduce the above copyright notice.\n" +
		"   * Neither the name of Google Inc. nor the names of its contributors may be used.\n"
	if got := ClassifyLicenseText(text); got != "BSD-3-Clause" {
		t.Errorf("long-heading BSD: got %q", got)
	}
}
