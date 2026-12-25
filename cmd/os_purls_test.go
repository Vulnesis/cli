package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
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
			"notMatched":[{"purl":"pkg:deb/git@1","reason":"%[2]s"}]}}`, curl, reason)
	}))
	defer srv.Close()
	t.Setenv("VULNESIS_API_URL", srv.URL)
	t.Cleanup(func() { lastSCANotCompared = nil })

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

	// The stored document says so too, and only for the last run.
	bom := &cdx.BOM{BOMFormat: "CycloneDX", SpecVersion: "1.6"}
	stampNotCompared(bom, lastSCANotCompared)
	data, _ := json.Marshal(bom)
	var read cdx.BOM
	if err := json.Unmarshal(data, &read); err != nil || !slices.Equal(storedNotCompared(&read), lastSCANotCompared) {
		t.Errorf("read back %v, %v", storedNotCompared(&read), err)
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
