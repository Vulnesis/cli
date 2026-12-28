package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vulnesis/cli/internal/cdx"
	"github.com/vulnesis/cli/internal/defences"
	"github.com/vulnesis/cli/internal/pipeline"
	"github.com/vulnesis/cli/internal/report"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/pkg/vdb"
)

func TestLookupPurlsNameTheDistribution(t *testing.T) {
	root := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("Dockerfile", `ARG BASE=debian:12-slim
FROM ${BASE} AS base
RUN apt-get install -y openssl=3.0.7-1 && pip install flask==3.0.0
FROM base
RUN apt-get install curl=7.88.1-10+deb12u5
FROM alpine:3.20
RUN apk add --no-cache musl=1.2.5-r0
FROM python:3.12
RUN apt-get install git=1:2.39.2-1.1
FROM ubuntu:24.04
RUN apt-get install zlib1g=1 bash=5.2
FROM debian:12
RUN apt-get install zlib1g=1
`)
	const inSBOM = "pkg:rpm/almalinux/openssl-libs@3.0.7-6.el9_2?arch=x86_64&distro=almalinux-9.2&epoch=1&upstream=openssl"
	write("image.cdx.json", `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"openssl-libs","version":"3.0.7-6.el9_2","purl":"`+inSBOM+`"}]}`)

	pkgs, err := scan.ParseManifestWithScope(filepath.Join(root, "Dockerfile"), "Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	for i := range pkgs {
		pkgs[i].SourceFile = "Dockerfile"
	}
	bom, err := parseCDXForScan(filepath.Join(root, "image.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	pkgs = append(pkgs, buildPackagesFromCDX(bom.Components, "image.cdx.json")...)

	got := lookupPurls(pkgs, root)
	for _, want := range []string{
		"pkg:deb/debian/openssl@3.0.7-1?distro=debian-12",
		"pkg:deb/debian/curl@7.88.1-10+deb12u5?distro=debian-12",
		"pkg:apk/alpine/musl@1.2.5-r0?distro=alpine-3.20",
		"pkg:deb/ubuntu/bash@5.2?distro=ubuntu-24.04",
		"pkg:pypi/flask@3.0.0",
		"pkg:deb/git@1:2.39.2-1.1", // python:3.12 names no distribution
		"pkg:deb/zlib1g@1",         // on two distributions
		inSBOM,
	} {
		if !slices.Contains(got, want) {
			t.Errorf("no %s", want)
		}
	}
	if t.Failed() {
		t.Log(strings.Join(got, "\n"))
	}
	if back := lookupToLocal(pkgs, got); back["pkg:deb/debian/openssl@3.0.7-1?distro=debian-12"] != "pkg:deb/openssl@3.0.7-1" || back["pkg:pypi/flask@3.0.0"] != "" {
		t.Errorf("%v", back)
	}
}

func TestScanReportsWhatTheServerDidNotCompare(t *testing.T) {
	const curl = "pkg:deb/debian/curl@7.88.1-10?distro=debian-12"
	reason := "unknown_distribution"
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, reqPurls(r)...)
		fmt.Fprintf(w, `{"meta":{"tier":"pro"},"data":{"cyclonedx":{
			"components":[{"bom-ref":"c","name":"curl","version":"7.88.1-10","purl":"%[1]s"}],
			"vulnerabilities":[{"id":"CVE-2026-1","affects":[{"ref":"c"}]}]},
			"packageInsights":[{"purl":"%[1]s","isEol":true}],
			"notMatched":[{"purl":"pkg:deb/git@1","reason":"%[2]s"}],
			"uncheckedAdvisories":{"%[1]s":5}}}`, curl, reason)
	}))
	defer srv.Close()
	t.Setenv("VULNESIS_API_URL", srv.URL)
	t.Cleanup(func() { lastSCANotCompared, lastSCALeftOut = nil, nil })

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "Dockerfile"), []byte("FROM debian:12\nRUN apt install curl=7.88.1-10\nFROM python:3\nRUN apt install git=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pkgs := []scan.ScopedPackage{
		{Name: "curl", Version: "7.88.1-10", Ecosystem: "deb", SourceFile: "Dockerfile"},
		{Name: "git", Version: "1", Ecosystem: "deb", SourceFile: "Dockerfile"},
	}
	var out bytes.Buffer
	ok, _, enriched, insights, _, _, _ := tryCliSCA(pkgs, nil, nil, nil, nil, root, "", cliSCAGateOptions{Ephemeral: true}, &out)
	if !ok || !slices.Contains(asked, curl) {
		t.Fatalf("served %v, asked %v\n%s", ok, asked, out.String())
	}
	if len(enriched) != 1 || enriched[0].PackageName != "curl" {
		t.Errorf("the finding is not tied to its package: %+v", enriched)
	}
	if len(insights) != 1 || insights[0].Purl != "pkg:deb/curl@7.88.1-10" {
		t.Errorf("the gates cannot find the insight: %+v", insights)
	}
	if want := []report.NotCompared{{Purl: "pkg:deb/git@1", Reason: reason}}; !slices.Equal(lastSCANotCompared, want) {
		t.Errorf("not compared %v, want %v", lastSCANotCompared, want)
	}
	left := map[string]int{curl: 5}
	if !maps.Equal(lastSCALeftOut, left) {
		t.Errorf("left out %v, want %v", lastSCALeftOut, left)
	}

	// The stored document says so too, and only for the last run.
	bom := &cdx.BOM{BOMFormat: "CycloneDX", SpecVersion: "1.6"}
	stampNotCompared(bom, lastSCANotCompared)
	stampLeftOut(bom, lastSCALeftOut)
	data, _ := json.Marshal(bom)
	var read cdx.BOM
	if err := json.Unmarshal(data, &read); err != nil || !slices.Equal(storedNotCompared(&read), lastSCANotCompared) {
		t.Errorf("read back %v, %v", storedNotCompared(&read), err)
	}
	if !maps.Equal(storedLeftOut(&read), left) {
		t.Errorf("left out, read back: %v", storedLeftOut(&read))
	}
	if stampLeftOut(&read, nil); storedLeftOut(&read) != nil {
		t.Error("an old left-out value stays")
	}
	if stampNotCompared(&read, nil); storedNotCompared(&read) != nil {
		t.Error("an old value stays")
	}

	// After a fix, a lookup that failed does not count as a repaired package.
	if _, err := confirmVulnsViaCliSCA(pkgs, root); err != nil {
		t.Errorf("a package that is never compared must not stop the check: %v", err)
	}
	reason = "lookup_failed"
	if _, err := confirmVulnsViaCliSCA(pkgs, root); err == nil {
		t.Error("a failed lookup reads as fixed")
	}

	none := report.Report{Meta: report.Meta{ScannedPackages: 1, NotCompared: lastSCANotCompared}}
	if got := scaPublishableKinds([]string{"sca"}, none, &out); len(got) != 0 {
		t.Errorf("published %v with nothing compared", got)
	}
}

func TestGatesLeaveOutWhatTheDistributionDidNotConfirm(t *testing.T) {
	confirmed := scan.EnrichedVuln{VersionStatus: "affected"}
	confirmed.CveID, confirmed.PackageName, confirmed.PackageVer = "CVE-1", "curl", "7.88.1-10"
	open := confirmed
	open.CveID, open.DistroUnconfirmed = "CVE-2", true
	for _, strict := range []bool{false, true} {
		got := gateVulns([]scan.EnrichedVuln{confirmed, open}, pipeline.Options{Strict: strict}, defences.ControlSet{}, time.Now())
		if len(got) != 1 || got[0].CveID != "CVE-1" {
			t.Errorf("strict %v: %v", strict, got)
		}
	}
}

// A server from before the distributions finds nothing for such an address and does not say so.
func TestAnOlderServerNeverMakesAnOSPackageClean(t *testing.T) {
	const curl = "pkg:deb/debian/curl@7.88.1-10?distro=debian-12"
	list := ""
	var finalized []vdb.CliFinalizeRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "cli.finalize") {
			var req struct {
				Payload vdb.CliFinalizeRequest `json:"payload"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
			}
			finalized = append(finalized, req.Payload)
			fmt.Fprint(w, `{"data":{"persisted":true}}`)
			return
		}
		fmt.Fprintf(w, `{"meta":{"tier":"pro"},"data":{"cyclonedx":{"components":[],"vulnerabilities":[]},
			"ingestionSnapshot":{"uuid":"snap","scannerRunUuid":"run"}%s}}`, list)
	}))
	defer srv.Close()
	t.Setenv("VULNESIS_API_URL", srv.URL)
	t.Cleanup(func() { lastSCANotCompared = nil; incompleteSnapshots.Clear() })

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "Dockerfile"), []byte("FROM debian:12\nRUN apt install curl=7.88.1-10\nFROM python:3\nRUN apt install git=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pkgs := []scan.ScopedPackage{
		{Name: "curl", Version: "7.88.1-10", Ecosystem: "deb", SourceFile: "Dockerfile"},
		{Name: "git", Version: "1", Ecosystem: "deb", SourceFile: "Dockerfile"},
		{Name: "lodash", Version: "4.17.20", Ecosystem: "npm", SourceFile: "package.json"},
	}
	for _, c := range []struct {
		name, list string
		want       []report.NotCompared
		incomplete bool
	}{
		{"no list", "", []report.NotCompared{{Purl: curl, Reason: oldServer}}, true},
		{"an empty list", `,"notMatched":[]`, nil, false},
		{"a package that is never compared", `,"notMatched":[{"purl":"pkg:deb/git@1","reason":"unknown_distribution"}]`,
			[]report.NotCompared{{Purl: "pkg:deb/git@1", Reason: "unknown_distribution"}}, false},
		{"a failed lookup", `,"notMatched":[{"purl":"pkg:deb/git@1","reason":"lookup_failed"}]`,
			[]report.NotCompared{{Purl: "pkg:deb/git@1", Reason: "lookup_failed"}}, true},
	} {
		list = c.list
		incompleteSnapshots.Clear()
		finalized = nil
		var out bytes.Buffer
		if ok, _, _, _, uuid, _, _ := tryCliSCA(pkgs, nil, nil, nil, nil, root, "", cliSCAGateOptions{}, &out); !ok || uuid != "snap" {
			t.Fatalf("%s: served %v, snapshot %q\n%s", c.name, ok, uuid, out.String())
		}
		if !slices.Equal(lastSCANotCompared, c.want) {
			t.Errorf("%s: not compared %v, want %v", c.name, lastSCANotCompared, c.want)
		}
		waitBackground()
		reportScanFinalization("snap", nil, nil, nil, nil)
		if len(finalized) != 1 || (finalized[0].CoverageComplete != nil) != c.incomplete || c.incomplete && *finalized[0].CoverageComplete {
			t.Errorf("%s: finalize sent %+v, want coverageComplete false: %v", c.name, finalized, c.incomplete)
		}
		if _, err := confirmVulnsViaCliSCA(pkgs, root); (err != nil) != c.incomplete {
			t.Errorf("%s: the check after a fix says %v", c.name, err)
		}
		incompleteSnapshots.Clear()
		if ok, _, uuid, _, _ := postCliSCABOM(pkgs, nil, nil, nil, nil, root, "", &out); !ok || uuid != "snap" {
			t.Fatalf("%s: package list served %v, snapshot %q", c.name, ok, uuid)
		}
		if _, incomplete := incompleteSnapshots.Load("snap"); incomplete != c.incomplete {
			t.Errorf("%s: package list marked incomplete %v, want %v", c.name, incomplete, c.incomplete)
		}
		waitBackground()
	}
}
