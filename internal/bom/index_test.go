package bom

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnesis/cli/internal/cdx"
)

// corpusFixture writes a small multi-document corpus and returns its directory.
//
// Three services sharing dependencies at different versions, which is the shape
// every corpus question is about.
func corpusFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	write("payments.cdx.json", testCDX(t, cdxTestDoc{
		SerialNumber: "urn:uuid:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		Metadata: &cdxTestMetadata{
			Timestamp: "2026-08-01T00:00:00Z",
			Component: &cdxTestComponent{Type: "application", BOMRef: "root", Name: "payment-service", Version: "2.4.0"},
			Properties: []cdxTestProperty{
				{Name: "vulnetix:deployment/cluster", Value: "prod-eu"},
				{Name: "vulnetix:deployment/project", Value: "payment-service"},
			},
		},
		Components: []cdxTestComponent{
			{Type: "library", BOMRef: "pkg:npm/lodash@4.17.20", Name: "lodash", Version: "4.17.20", Purl: "pkg:npm/lodash@4.17.20", Licenses: []cdxTestLicense{{License: &cdxTestLicenseID{ID: "MIT"}}}},
			{Type: "library", BOMRef: "pkg:npm/express@4.18.2", Name: "express", Version: "4.18.2", Purl: "pkg:npm/express@4.18.2"},
			{Type: "library", BOMRef: "pkg:npm/left-pad@1.3.0", Name: "left-pad", Version: "1.3.0", Purl: "pkg:npm/left-pad@1.3.0"},
		},
		Dependencies: []cdxTestDependency{
			{Ref: "root", DependsOn: []string{"pkg:npm/lodash@4.17.20", "pkg:npm/express@4.18.2"}},
			{Ref: "pkg:npm/express@4.18.2", DependsOn: []string{"pkg:npm/left-pad@1.3.0"}},
		},
		Vulnerabilities: []cdxTestVulnerability{
			{
				ID: "CVE-2021-44228", Description: "Log4Shell remote code execution",
				Ratings: []cdxTestRating{{Score: 10.0, Severity: "critical"}},
				Affects: []cdxTestAffect{{Ref: "pkg:npm/lodash@4.17.20"}},
			},
		},
	}))

	write("checkout.cdx.json", testCDX(t, cdxTestDoc{
		SerialNumber: "urn:uuid:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		Metadata: &cdxTestMetadata{
			Timestamp: "2026-08-02T00:00:00Z",
			Component: &cdxTestComponent{Type: "application", BOMRef: "root", Name: "checkout-service", Version: "1.9.0"},
			Properties: []cdxTestProperty{
				{Name: "vulnetix:deployment/cluster", Value: "prod-us"},
			},
		},
		Components: []cdxTestComponent{
			{Type: "library", BOMRef: "pkg:npm/lodash@4.17.21", Name: "lodash", Version: "4.17.21", Purl: "pkg:npm/lodash@4.17.21", Licenses: []cdxTestLicense{{License: &cdxTestLicenseID{ID: "MIT"}}}},
			{Type: "library", BOMRef: "pkg:npm/chalk@5.3.0", Name: "chalk", Version: "5.3.0", Purl: "pkg:npm/chalk@5.3.0", Licenses: []cdxTestLicense{{License: &cdxTestLicenseID{ID: "AGPL-3.0-only"}}}},
		},
		Dependencies: []cdxTestDependency{
			{Ref: "root", DependsOn: []string{"pkg:npm/lodash@4.17.21", "pkg:npm/chalk@5.3.0"}},
		},
	}))

	// SPDX, so the corpus proves it queries across formats.
	write("docs.spdx.json", testSPDX(t, spdxTestDoc{
		Name:              "docs-site",
		DocumentNamespace: "https://example.com/spdx/docs",
		CreationInfo: spdxTestCreationInfo{
			Created:  "2026-08-03T00:00:00Z",
			Creators: []string{"Tool: syft-1.18.1"},
		},
		DocumentDescribes: []string{"SPDXRef-Package-root"},
		Packages: []spdxTestPackage{
			{
				SPDXID: "SPDXRef-Package-root", Name: "docs-site", VersionInfo: "3.0.0",
				DownloadLocation: "NOASSERTION", LicenseConcluded: "NOASSERTION", LicenseDeclared: "NOASSERTION",
				CopyrightText: "NOASSERTION", FilesAnalyzed: false, PrimaryPackagePurpose: "APPLICATION",
			},
			{
				SPDXID: "SPDXRef-Package-lodash", Name: "lodash", VersionInfo: "3.10.1",
				DownloadLocation: "NOASSERTION", LicenseConcluded: "MIT", LicenseDeclared: "MIT",
				CopyrightText: "NOASSERTION", FilesAnalyzed: false,
				ExternalRefs: []spdxTestExternalRef{
					{ReferenceCategory: "PACKAGE-MANAGER", ReferenceType: "purl", ReferenceLocator: "pkg:npm/lodash@3.10.1"},
				},
			},
		},
		Relationships: []spdxTestRelationship{
			{SPDXElementID: "SPDXRef-DOCUMENT", RelationshipType: "DESCRIBES", RelatedSPDXElement: "SPDXRef-Package-root"},
			{SPDXElementID: "SPDXRef-Package-root", RelationshipType: "DEPENDS_ON", RelatedSPDXElement: "SPDXRef-Package-lodash"},
		},
	}))

	// Not an SBOM: a corpus directory in the wild holds these too.
	write("notes.json", `{"todo":"nothing"}`)

	return dir
}

func buildIndex(t *testing.T, dir string) (*Index, *Collected) {
	t.Helper()
	collected, err := Collect(CollectOptions{Paths: []string{dir}})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	return NewIndex(collected.Documents), collected
}

func TestCollect(t *testing.T) {
	dir := corpusFixture(t)
	_, collected := buildIndex(t, dir)

	if len(collected.Documents) != 3 {
		t.Fatalf("collected %d documents, want 3", len(collected.Documents))
	}
	if len(collected.Failed) != 0 {
		t.Errorf("unexpected failures: %+v", collected.Failed)
	}
	// notes.json does not look like an SBOM, so a walk never reads it.
	for _, d := range collected.Documents {
		if filepath.Base(d.Source.Path) == "notes.json" {
			t.Error("a non-SBOM file was collected")
		}
	}
}

func TestCollectGlobAndMissingPath(t *testing.T) {
	dir := corpusFixture(t)

	collected, err := Collect(CollectOptions{Paths: []string{filepath.Join(dir, "*.cdx.json")}})
	if err != nil {
		t.Fatal(err)
	}
	if len(collected.Documents) != 2 {
		t.Errorf("glob collected %d, want the 2 CycloneDX documents", len(collected.Documents))
	}

	if _, err := Collect(CollectOptions{Paths: []string{filepath.Join(dir, "nope.json")}}); err == nil {
		t.Error("a missing path was accepted")
	}
	if _, err := Collect(CollectOptions{Paths: []string{filepath.Join(dir, "*.nope")}}); err == nil {
		t.Error("a glob matching nothing was accepted")
	}
}

// TestCollectReportsUnreadable pins that a corpus query says what it could not
// read. Silently answering from fewer documents than the user pointed at turns
// "no results" into a wrong answer.
func TestCollectReportsUnreadable(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "broken.cdx.json"),
		[]byte(testCDXTruncated()), 0o644); err != nil {
		t.Fatal(err)
	}
	collected, err := Collect(CollectOptions{Paths: []string{filepath.Join(dir, "broken.cdx.json")}})
	if err != nil {
		t.Fatal(err)
	}
	if len(collected.Failed) != 1 {
		t.Fatalf("Failed = %+v, want the truncated document", collected.Failed)
	}
	if collected.Failed[0].Reason == "" {
		t.Error("a failure was reported with no reason")
	}
}

// TestWhereBlastRadius is the question a triage session asks: which of our
// services carry this package, and where can it actually be changed.
func TestWhereBlastRadius(t *testing.T) {
	idx, _ := buildIndex(t, corpusFixture(t))

	br := idx.Where("lodash")
	if len(br.Locations) != 3 {
		t.Fatalf("lodash found in %d documents, want 3", len(br.Locations))
	}
	// Three versions, ordered oldest-first.
	want := []string{"3.10.1", "4.17.20", "4.17.21"}
	if len(br.Versions) != len(want) {
		t.Fatalf("versions = %v, want %v", br.Versions, want)
	}
	for i, v := range want {
		if br.Versions[i] != v {
			t.Errorf("versions = %v, want %v (ordered oldest-first)", br.Versions, want)
			break
		}
	}
	// Every document depends on lodash directly.
	if br.DirectCount != 3 {
		t.Errorf("DirectCount = %d, want 3", br.DirectCount)
	}
	if br.TransitiveCount != 0 || br.UnknownCount != 0 {
		t.Errorf("transitive = %d, unknown = %d, want 0 and 0", br.TransitiveCount, br.UnknownCount)
	}

	// left-pad is pulled in by express, not by the service.
	lp := idx.Where("left-pad")
	if lp.DirectCount != 0 || lp.TransitiveCount != 1 {
		t.Errorf("left-pad direct = %d transitive = %d, want 0 and 1",
			lp.DirectCount, lp.TransitiveCount)
	}

	// Deployment labels travel with the answer, which is the point of tagging.
	var sawCluster bool
	for _, l := range br.Locations {
		if l.Deployment.Cluster != "" {
			sawCluster = true
		}
	}
	if !sawCluster {
		t.Error("no location carried a deployment label")
	}
}

func TestWhereByPurlAndMiss(t *testing.T) {
	idx, _ := buildIndex(t, corpusFixture(t))

	// A versioned purl still resolves to the package, not to nothing: the
	// question is about the package, and pinning the version would make the
	// answer depend on which version the asker happened to type.
	if br := idx.Where("pkg:npm/lodash@4.17.20"); len(br.Locations) != 3 {
		t.Errorf("a versioned purl found %d locations, want all 3", len(br.Locations))
	}
	if br := idx.Where("pkg:npm/lodash"); len(br.Locations) != 3 {
		t.Errorf("a versionless purl found %d locations, want 3", len(br.Locations))
	}
	if br := idx.Where("not-a-real-package"); len(br.Locations) != 0 {
		t.Errorf("a miss returned %d locations", len(br.Locations))
	}
}

// TestWhereMatchesEveryPurlSpelling is the UAT false clean: cdx wrote
// pkg:golang/github.com%2Fgin-gonic%2Fgin, the user asked for the canonical
// pkg:golang/github.com/gin-gonic/gin, and "not present" let --fail-on-found
// pass a document that held the package. Both sides are canonicalised now.
func TestWhereMatchesEveryPurlSpelling(t *testing.T) {
	dir := t.TempDir()
	body := testCDX(t, cdxTestDoc{
		SerialNumber: "urn:uuid:dddddddd-dddd-4ddd-8ddd-dddddddddddd",
		Components: []cdxTestComponent{
			{Type: "library", BOMRef: "a", Name: "github.com/gin-gonic/gin", Version: "1.6.0", Purl: "pkg:golang/github.com%2Fgin-gonic%2Fgin@1.6.0"},
			{Type: "library", BOMRef: "b", Name: "@babel/core", Version: "7.0.0", Purl: "pkg:npm/%40babel/core@7.0.0"},
			{Type: "library", BOMRef: "c", Name: "monolog/monolog", Version: "1.25.1", Purl: "pkg:composer/monolog/monolog@1.25.1"},
		},
	})
	if err := os.WriteFile(filepath.Join(dir, "x.cdx.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	idx, _ := buildIndex(t, dir)
	for _, sel := range []string{
		"pkg:golang/github.com/gin-gonic/gin",
		"pkg:golang/github.com%2Fgin-gonic%2Fgin@1.6.0",
		"pkg:npm/@babel/core",
		"pkg:npm/%40babel/core@7.0.0",
		"pkg:composer/monolog%2Fmonolog",
	} {
		if br := idx.Where(sel); len(br.Locations) != 1 {
			t.Errorf("Where(%q) found %d locations, want 1", sel, len(br.Locations))
		}
	}
	if res := idx.Search("pkg:npm/%40babel", 10); res.Totals["components"] != 1 {
		t.Errorf("Search of an escaped purl prefix found %d components, want 1", res.Totals["components"])
	}
}

// A purl search with a version was canonicalised with the version kept, and a
// component key has none, so pkg:npm/@babel/core@7.0.0 found nothing.
func TestSearchWithAVersionedPurl(t *testing.T) {
	dir := t.TempDir()
	body := testCDX(t, cdxTestDoc{
		SerialNumber: "urn:uuid:eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
		Components: []cdxTestComponent{
			{Type: "library", BOMRef: "b", Name: "@babel/core", Version: "7.0.0", Purl: "pkg:npm/%40babel/core@7.0.0"},
		},
	})
	if err := os.WriteFile(filepath.Join(dir, "x.cdx.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	idx, _ := buildIndex(t, dir)
	for _, q := range []string{"pkg:npm/%40babel/core@7.0.0", "pkg:npm/@babel/core@7.0.0", "pkg:npm/@babel/core"} {
		if res := idx.Search(q, 10); res.Totals["components"] != 1 {
			t.Errorf("Search(%q) found %d components, want 1", q, res.Totals["components"])
		}
	}
}

// Documents written before cdx.SBOMPurl spell a scoped npm package
// pkg:npm/babel/core (the %40 dropped, the slash sometimes escaped). The
// component's name says @babel/core, so where, skew and diff treat it as the
// scoped package rather than an unrelated one named core in namespace babel.
func TestOlderScopedNpmPurlsAreTheScopedPackage(t *testing.T) {
	dir := t.TempDir()
	for name, purl := range map[string]string{
		"old.cdx.json":     "pkg:npm/babel/core@7.0.0",
		"escaped.cdx.json": "pkg:npm/babel%2Fcore@7.1.0",
		"new.cdx.json":     "pkg:npm/%40babel/core@7.2.0",
	} {
		ver := purl[strings.LastIndex(purl, "@")+1:]
		body := testCDX(t, cdxTestDoc{
			SerialNumber: "urn:uuid:" + map[string]string{"old.cdx.json": "11111111", "escaped.cdx.json": "22222222", "new.cdx.json": "33333333"}[name] + "-ffff-4fff-8fff-ffffffffffff",
			Components:   []cdxTestComponent{{Type: "library", BOMRef: "b", Name: "@babel/core", Version: ver, Purl: purl}},
		})
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	idx, _ := buildIndex(t, dir)
	if br := idx.Where("pkg:npm/@babel/core"); len(br.Locations) != 3 {
		t.Errorf("Where found %d documents, want all 3", len(br.Locations))
	}
	// A name that does not start with @ is left as written.
	plain := &cdx.Component{Name: "core", Purl: "pkg:npm/babel/core@1.0.0"}
	if got := componentPurlKey(plain); got != "pkg:npm/babel/core" {
		t.Errorf("unscoped component keyed %q", got)
	}
}

// TestSkew is the "why do we have five versions of this" question.
func TestSkew(t *testing.T) {
	idx, _ := buildIndex(t, corpusFixture(t))

	entries := idx.Skew()
	if len(entries) != 1 {
		t.Fatalf("skew = %d packages, want just lodash: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Name != "lodash" {
		t.Errorf("skewed package = %q", e.Name)
	}
	if len(e.Versions) != 3 {
		t.Fatalf("lodash at %d versions, want 3", len(e.Versions))
	}
	if e.DocumentCount != 3 {
		t.Errorf("DocumentCount = %d, want 3", e.DocumentCount)
	}
	// Direct count is where the version can actually be changed.
	if e.DirectCount != 3 {
		t.Errorf("DirectCount = %d, want 3", e.DirectCount)
	}
	// Versions ordered, each naming the documents that carry it.
	if e.Versions[0].Version != "3.10.1" {
		t.Errorf("versions not ordered oldest-first: %+v", e.Versions)
	}
	for _, v := range e.Versions {
		if len(v.Documents) == 0 {
			t.Errorf("version %s names no documents", v.Version)
		}
	}
}

// TestSkewIgnoresUnversioned pins that a component with no version is not a
// version disagreement — otherwise every document that omits versions would
// report skew.
func TestSkewIgnoresUnversioned(t *testing.T) {
	dir := t.TempDir()
	for i, body := range []string{
		testCDX(t, cdxTestDoc{Components: []cdxTestComponent{
			{Type: "library", Name: "thing", Purl: "pkg:npm/thing"},
		}}),
		testCDX(t, cdxTestDoc{Components: []cdxTestComponent{
			{Type: "library", Name: "thing", Purl: "pkg:npm/thing"},
		}}),
	} {
		name := filepath.Join(dir, "doc"+string(rune('a'+i))+".cdx.json")
		if err := os.WriteFile(name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	idx, _ := buildIndex(t, dir)
	if entries := idx.Skew(); len(entries) != 0 {
		t.Errorf("unversioned components reported as skew: %+v", entries)
	}
}

func TestSearchFacets(t *testing.T) {
	idx, _ := buildIndex(t, corpusFixture(t))

	hits := idx.Search("lodash", 25)
	if len(hits.Components) != 1 {
		t.Fatalf("components = %+v, want lodash", hits.Components)
	}
	if hits.Components[0].Documents != 3 {
		t.Errorf("lodash documents = %d, want 3", hits.Components[0].Documents)
	}

	// A vulnerability search must match the description, not only the id:
	// "log4shell" is how people refer to CVE-2021-44228.
	byName := idx.Search("log4shell", 25)
	if len(byName.Vulnerabilities) != 1 || byName.Vulnerabilities[0].ID != "CVE-2021-44228" {
		t.Errorf("description search = %+v, want CVE-2021-44228", byName.Vulnerabilities)
	}
	if byName.Vulnerabilities[0].Severity != "critical" {
		t.Errorf("severity = %q", byName.Vulnerabilities[0].Severity)
	}

	// Licences are a facet, so "which of our services ship AGPL" is answerable.
	lic := idx.Search("AGPL", 25)
	if len(lic.Licenses) != 1 || lic.Licenses[0].License != "AGPL-3.0-only" {
		t.Errorf("licence search = %+v", lic.Licenses)
	}

	// Documents match on subject.
	docs := idx.Search("checkout", 25)
	if len(docs.Documents) != 1 {
		t.Errorf("document search = %+v", docs.Documents)
	}
}

// TestSearchLimitsPerFacet pins that a facet with many hits does not bury the
// facets with few.
func TestSearchLimitsPerFacet(t *testing.T) {
	idx, _ := buildIndex(t, corpusFixture(t))

	hits := idx.Search("lo", 1)
	if len(hits.Components) > 1 {
		t.Errorf("limit not applied to components: %d", len(hits.Components))
	}
	// The total is still reported, so a truncated answer says how much it cut.
	if hits.Totals["components"] < len(hits.Components) {
		t.Errorf("Totals = %v, want at least the shown count", hits.Totals)
	}
}

func TestSearchRejectsTooShort(t *testing.T) {
	idx, _ := buildIndex(t, corpusFixture(t))
	hits := idx.Search("l", 25)
	if len(hits.Components)+len(hits.Documents)+len(hits.Vulnerabilities)+len(hits.Licenses) != 0 {
		t.Error("a one-character query returned results; it matches most of a corpus")
	}
}

func TestSummaries(t *testing.T) {
	idx, _ := buildIndex(t, corpusFixture(t))
	summaries := idx.Summaries()
	if len(summaries) != 3 {
		t.Fatalf("summaries = %d, want 3", len(summaries))
	}

	bySubject := map[string]DocumentSummary{}
	for _, s := range summaries {
		bySubject[s.Subject] = s
	}
	payments, ok := bySubject["payment-service"]
	if !ok {
		t.Fatalf("payment-service missing from %+v", summaries)
	}
	if payments.Components != 3 || payments.Vulnerabilities != 1 {
		t.Errorf("payment-service = %+v", payments)
	}
	if payments.Deployment.Cluster != "prod-eu" {
		t.Errorf("deployment = %+v, want cluster prod-eu", payments.Deployment)
	}
	// The SPDX document is summarised alongside the CycloneDX ones.
	if docs, ok := bySubject["docs-site"]; !ok || docs.Format != FormatSPDX {
		t.Errorf("docs-site = %+v, want an SPDX document", docs)
	}
}
