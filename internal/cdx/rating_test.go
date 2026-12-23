package cdx

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulnesis/cli/internal/scan"
)

func TestRatingMethodFollowsTheVector(t *testing.T) {
	for vector, want := range map[string]string{
		"CVSS:4.0/AV:N/AC:L":   "CVSSv4",
		"CVSS:3.1/AV:N/AC:L":   "CVSSv31",
		"CVSS:3.0/AV:N/AC:L":   "CVSSv3",
		"AV:N/AC:L/Au:N":       "CVSSv2",
		"(AV:N/AC:L/Au:N/C:C)": "CVSSv2",
		"":                     "CVSSv3",
	} {
		assert.Equal(t, want, ratingMethod("CVSSv3", vector), vector)
	}
	assert.Equal(t, "other", ratingMethod("unknown", ""))
}

func TestLocalSBOMKeepsTheVectorAndItsVersion(t *testing.T) {
	const vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N"
	finding := scan.VulnFinding{
		CveID: "CVE-2020-14343", PackageName: "PyYAML", PackageVer: "5.3.1", Ecosystem: "pypi",
		Severity: "critical", Score: 9.3, MetricType: "CVSSv3", VectorString: vector,
	}
	enriched := scan.EnrichedVuln{VulnFinding: finding, CVSSScore: 9.3, CVSSSeverity: "critical"}
	for name, list := range map[string][]scan.EnrichedVuln{"enriched": {enriched}, "raw": nil} {
		bom := BuildFromLocalScan([]LocalScanResult{{Vulns: []scan.VulnFinding{finding}, EnrichedVulns: list}}, "1.7", nil, nil)
		require.Len(t, bom.Vulnerabilities, 1, name)
		require.NotEmpty(t, bom.Vulnerabilities[0].Ratings, name)
		r := bom.Vulnerabilities[0].Ratings[0]
		assert.Equal(t, "CVSSv4", r.Method, name)
		assert.Equal(t, vector, r.Vector, name)
	}
}
