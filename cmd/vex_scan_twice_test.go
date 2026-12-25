package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/vulnesis/cli/internal/cdx"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/internal/vex"
)

// The gates close the package a statement reached. Another package with the same
// short name, of another scope, another ecosystem or another version, stays.
func TestFilterVEXSuppressedTellsPackagesApart(t *testing.T) {
	type found struct{ name, version, ecosystem string }
	for _, c := range []struct {
		purl  string
		found found
		stays bool
	}{
		{"pkg:npm/%40x/core@1.0.0", found{"@x/core", "1.0.0", "npm"}, false},
		{"pkg:npm/x/core@1.0.0", found{"@x/core", "1.0.0", "npm"}, false},
		{"pkg:npm/%40x/core@1.0.0", found{"core", "1.0.0", "npm"}, true},
		{"pkg:npm/%40x/core@1.0.0", found{"@y/core", "1.0.0", "npm"}, true},
		{"pkg:npm/lodash@1.0.0", found{"lodash", "2.0.0", "npm"}, true},
		{"pkg:maven/org.webjars/jquery@3.0.0", found{"org.webjars:jquery", "3.0.0", "maven"}, false},
		{"pkg:maven/org.webjars/jquery@3.0.0", found{"jquery", "3.0.0", "npm"}, true},
		{"pkg:npm/jquery@3.0.0", found{"jQuery", "3.0.0", "nuget"}, true},
		{"pkg:nuget/jQuery@3.0.0", found{"jquery", "3.0.0", "nuget"}, false},
		{"pkg:pypi/typing-extensions@4.0", found{"typing_extensions", "4.0", "pypi"}, false},
		{"pkg:golang/github.com/foo/bar@v1.0.0", found{"github.com/foo/bar", "1.0.0", "golang"}, false},
		{"pkg:golang/github.com/foo/bar@v1.0.0", found{"github.com/baz/bar", "v1.0.0", "golang"}, true},
		{"pkg:composer/a/log@1.0", found{"b/log", "1.0", "composer"}, true},
		{"pkg:deb/debian/curl@8.0-1?arch=amd64", found{"curl", "8.0-1", "deb"}, false},
		{"pkg:deb/debian/curl@8.0-1", found{"curl", "8.0-1", "npm"}, true},
		{"pkg:deb/debian/curl@8.0-1?arch=amd64", found{"debian/curl", "8.0-1", "deb"}, false},
		{"pkg:deb/debian/curl@8.0-1", found{"ubuntu/curl", "8.0-1", "deb"}, true},
		{"pkg:rpm/redhat/curl@8.0-1", found{"redhat/curl", "8.0-1", "rpm"}, false},
		{"pkg:apk/alpine/curl@8.0-r1", found{"alpine/curl", "8.0-r1", "apk"}, false},
		{"pkg:apk/alpine/curl@8.0-r1", found{"wolfi/curl", "8.0-r1", "apk"}, true},
		{"pkg:apk/alpine/curl@8.0-r1", found{"curl", "8.0-r1", "apk"}, false},
		{"pkg:github/actions/checkout@v4", found{"actions/checkout", "v4", "github-actions"}, false},
		// Without an ecosystem it is not known which package the finding means.
		{"pkg:npm/jquery@3.0.0", found{"jquery", "3.0.0", ""}, true},
	} {
		pass := &VEXPassResult{Result: &vex.Result{Suppressed: 1, Applied: []vex.AppliedStatement{
			{VulnID: "CVE-1", Suppressed: true, Packages: []vex.AffectedPackage{{Purl: c.purl}}},
		}}}
		got := filterVEXSuppressed([]scan.EnrichedVuln{{VulnFinding: scan.VulnFinding{
			CveID: "CVE-1", PackageName: c.found.name, PackageVer: c.found.version, Ecosystem: c.found.ecosystem,
		}}}, pass)
		if stays := len(got) == 1; stays != c.stays {
			t.Errorf("a statement about %s and a finding of %+v: stays = %v, want %v", c.purl, c.found, stays, c.stays)
		}
	}
}

// A component that has a name and no purl is of an unknown ecosystem.
func TestFilterVEXSuppressedDoesNotGoByNameAlone(t *testing.T) {
	pass := &VEXPassResult{Result: &vex.Result{Suppressed: 1, Applied: []vex.AppliedStatement{
		{VulnID: "CVE-1", Suppressed: true, Packages: []vex.AffectedPackage{{Name: "core", Version: "1"}}},
	}}}
	got := filterVEXSuppressed([]scan.EnrichedVuln{
		{VulnFinding: scan.VulnFinding{CveID: "CVE-1", PackageName: "core", PackageVer: "1", Ecosystem: "npm"}},
		{VulnFinding: scan.VulnFinding{CveID: "CVE-1"}},
	}, pass)
	if len(got) != 2 || !slices.Equal(pass.Unplaced, []string{"CVE-1"}) {
		t.Errorf("kept %+v, unplaced %v", got, pass.Unplaced)
	}
}

// vulnerableServer answers a scan with CVE-2024-1 for every package it is asked about.
func vulnerableServer(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "token") {
			_, _ = io.WriteString(w, `{"token":"t","iss":"x","sub":"x","exp":4102444800}`)
			return
		}
		if !strings.Contains(r.URL.Path, "cli.sca") {
			http.Error(w, `{"error":"not here"}`, http.StatusNotFound)
			return
		}
		var components, vulns []string
		for _, p := range reqPurls(r) {
			components = append(components, fmt.Sprintf(`{"type":"library","name":"x","bom-ref":%q,"purl":%q}`, p, p))
			vulns = append(vulns, fmt.Sprintf(`{"id":"CVE-2024-1","bom-ref":"CVE-2024-1","ratings":[{"score":9.8,"severity":"critical","method":"CVSSv31"}],"affects":[{"ref":%q}]}`, p))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, fmt.Sprintf(`{"meta":{"tier":"community"},"data":{"cyclonedx":{"components":[%s],"vulnerabilities":[%s]},"findings":[]}}`,
			strings.Join(components, ","), strings.Join(vulns, ",")))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("VULNESIS_API_URL", srv.URL)
}

// A whole scan, twice over the same folder, with a document of another tool in it
// whose one entry names several packages, and with a statement about one of them.
// The gates must stop on the others both times, and the second scan must be able to
// write its document.
func TestScanTwiceWithAStatementAboutOnePackage(t *testing.T) {
	vulnerableServer(t)
	root := t.TempDir()
	seedVuln := `{"bom-ref":"v1","id":"CVE-2024-1","affects":[{"ref":"pkg:npm/core@1.0.0"},{"ref":"pkg:npm/%40x/core@1.0.0"},{"ref":"pkg:npm/lodash@1.0.0"},{"ref":"pkg:npm/lodash@2.0.0"}]}`
	component := func(name, version, purl string) string {
		return fmt.Sprintf(`{"type":"library","bom-ref":%q,"name":%q,"version":%q,"purl":%q}`, purl, name, version, purl)
	}
	files := map[string]string{
		"package.json": `{"name":"demo","version":"1.0.0","dependencies":{"core":"1.0.0","@x/core":"1.0.0","lodash":"1.0.0","old":"1.0.0"}}`,
		"package-lock.json": `{"name":"demo","version":"1.0.0","lockfileVersion":3,"packages":{
			"":{"name":"demo","version":"1.0.0","dependencies":{"core":"1.0.0","@x/core":"1.0.0","lodash":"1.0.0","old":"1.0.0"}},
			"node_modules/core":{"version":"1.0.0"},"node_modules/@x/core":{"version":"1.0.0"},
			"node_modules/lodash":{"version":"1.0.0"},"node_modules/old":{"version":"1.0.0","dependencies":{"lodash":"2.0.0"}},
			"node_modules/old/node_modules/lodash":{"version":"2.0.0"}}}`,
		"other-tool.cdx.json": `{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[` + strings.Join([]string{
			component("core", "1.0.0", "pkg:npm/core@1.0.0"), component("@x/core", "1.0.0", "pkg:npm/%40x/core@1.0.0"),
			component("lodash", "1.0.0", "pkg:npm/lodash@1.0.0"), component("lodash", "2.0.0", "pkg:npm/lodash@2.0.0"),
		}, ",") + `],"vulnerabilities":[` + seedVuln + `]}`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	statement := func(products ...string) string {
		path := filepath.Join(t.TempDir(), "vendor.openvex.json")
		var list []string
		for _, p := range products {
			list = append(list, fmt.Sprintf(`{"@id":%q}`, p))
		}
		doc := fmt.Sprintf(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"urn:x:1","author":"vendor","timestamp":"2026-01-01T00:00:00Z","version":1,
			"statements":[{"vulnerability":{"name":"CVE-2024-1"},"products":[%s],"status":"not_affected","justification":"vulnerable_code_not_present"}]}`, strings.Join(list, ","))
		if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}

	// The server reports 13 findings: each package once for every file that names it.
	resetVEXFiles := func() {
		cmd, _, _ := rootCmd.Find([]string{"sca"})
		_ = cmd.Flags().Lookup("vex-file").Value.(pflag.SliceValue).Replace(nil)
		resetScanFamilyFlags(t, "sca")
	}
	t.Cleanup(resetVEXFiles)
	for i, scan := range []struct {
		about []string
		gate  int
	}{
		{[]string{"pkg:npm/%40x/core@1.0.0", "pkg:npm/lodash@1.0.0"}, 7},
		{[]string{"pkg:npm/%40x/core@1.0.0", "pkg:npm/lodash@1.0.0"}, 7},
		{[]string{"pkg:npm/core@1.0.0"}, 10},
	} {
		about := scan.about
		resetVEXFiles()
		out, err := executeCommand(t, rootCmd, "sca", "--path", root, "--vex-file", statement(about...),
			"--severity", "critical", "--no-analytics", "--no-banner", "--no-progress")
		if want := fmt.Sprintf("critical: %d vulnerabilities", scan.gate); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("scan %d: the gate said %v, want %q", i+1, err, want)
		}
		if strings.Contains(out, "could not write BOM") || strings.Contains(out, "could not rewrite BOM") {
			t.Errorf("scan %d: the document was not written\n%s", i+1, out)
		}
		data, rerr := os.ReadFile(filepath.Join(root, ".vulnesis", "sbom.cdx.json"))
		if rerr != nil {
			t.Fatalf("scan %d: %v\n%s", i+1, rerr, out)
		}
		var bom cdx.BOM
		if err := json.Unmarshal(data, &bom); err != nil {
			t.Fatal(err)
		}
		open := map[string]bool{}
		for _, v := range bom.Vulnerabilities {
			for _, a := range v.Affects {
				open[a.Ref] = open[a.Ref] || v.Analysis == nil
			}
		}
		for _, ref := range about {
			if open[ref] {
				t.Errorf("scan %d: %s is still open in the document", i+1, ref)
			}
		}
		if i < 2 && (!open["pkg:npm/core@1.0.0"] || !open["pkg:npm/lodash@2.0.0"]) {
			t.Errorf("scan %d: a package no statement names was closed: %v", i+1, open)
		}
		refs := map[string]bool{}
		for _, v := range bom.Vulnerabilities {
			if strings.HasPrefix(v.BOMRef, "v1") && refs[v.BOMRef] {
				t.Errorf("scan %d: bom-ref %s twice", i+1, v.BOMRef)
			}
			refs[v.BOMRef] = true
		}
	}
}

// A statement in the ordinary spelling reaches a Go module of a scan that has no
// other document to go by, and leaves the other module in the gates.
func TestScanWithAStatementAboutAGoModule(t *testing.T) {
	vulnerableServer(t)
	root := t.TempDir()
	vendor := filepath.Join(t.TempDir(), "vendor.openvex.json")
	for path, body := range map[string]string{
		filepath.Join(root, "go.mod"): "module example.com/app\n\ngo 1.24\n\nrequire (\n\tgithub.com/foo/bar v1.2.3\n\tgithub.com/baz/bar v1.2.3\n)\n",
		filepath.Join(root, "go.sum"): "github.com/foo/bar v1.2.3 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\ngithub.com/baz/bar v1.2.3 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n",
		vendor: `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"urn:x:1","author":"vendor","timestamp":"2026-01-01T00:00:00Z","version":1,
			"statements":[{"vulnerability":{"name":"CVE-2024-1"},"products":[{"@id":"pkg:golang/github.com/foo/bar@v1.2.3"}],"status":"not_affected","justification":"vulnerable_code_not_present"}]}`,
	} {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd, _, _ := rootCmd.Find([]string{"sca"})
	reset := func() {
		_ = cmd.Flags().Lookup("vex-file").Value.(pflag.SliceValue).Replace(nil)
		resetScanFamilyFlags(t, "sca")
	}
	reset()
	t.Cleanup(reset)
	gate := func(args ...string) int {
		out, err := executeCommand(t, rootCmd, append([]string{"sca", "--path", root, "--severity", "critical",
			"--no-analytics", "--no-banner", "--no-progress"}, args...)...)
		var n int
		if err != nil {
			if _, after, ok := strings.Cut(err.Error(), "critical: "); ok {
				_, _ = fmt.Sscanf(after, "%d", &n)
			}
		}
		if n == 0 {
			t.Fatalf("no findings in the gate: %v\n%s", err, out)
		}
		return n
	}
	all := gate()
	if left := gate("--vex-file", vendor); left*2 != all {
		t.Errorf("%d of %d findings left, want those of the other module: half", left, all)
	}
}

// Two images of one name are one package to a finding. A statement about the image of
// one repository leaves it open.
func TestFilterVEXSuppressedKeepsWhatIsClosedAndOpen(t *testing.T) {
	bom := &cdx.BOM{
		Components: []cdx.Component{
			{BOMRef: "a", Name: "app", Version: "1", Purl: "pkg:oci/app@1?repository_url=ghcr.io/a/app"},
			{BOMRef: "b", Name: "app", Version: "1", Purl: "pkg:oci/app@1?repository_url=ghcr.io/b/app"},
		},
		Vulnerabilities: []cdx.Vulnerability{{ID: "CVE-1", Affects: []cdx.Affect{{Ref: "a"}, {Ref: "b"}}}},
	}
	found := []scan.EnrichedVuln{{VulnFinding: scan.VulnFinding{CveID: "CVE-1", PackageName: "app", PackageVer: "1", Ecosystem: "oci"}}}
	statement := func(products ...string) *vex.Document {
		st := vex.Statement{VulnID: "CVE-1", Status: vex.StatusNotAffected, ImpactStatement: "not built in"}
		for _, p := range products {
			st.Products = append(st.Products, vex.Product{Purl: p})
		}
		return &vex.Document{Statements: []vex.Statement{st}}
	}
	one, both := "pkg:oci/app@1?repository_url=ghcr.io/a/app", "pkg:oci/app@1?repository_url=ghcr.io/b/app"
	for _, c := range []struct {
		doc  *vex.Document
		left int
	}{{statement(one), 1}, {statement(one, both), 0}} {
		b := *bom
		b.Vulnerabilities = slices.Clone(bom.Vulnerabilities)
		pass := &VEXPassResult{Result: vex.Apply(&b, vex.NewSet([]*vex.Document{c.doc}))}
		if got := filterVEXSuppressed(found, pass); len(got) != c.left {
			t.Errorf("%d products: %d findings left, want %d", len(c.doc.Statements[0].Products), len(got), c.left)
		}
	}
}
