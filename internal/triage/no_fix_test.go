package triage

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vulnesis/cli/pkg/auth"
	"github.com/vulnesis/cli/pkg/vdb"
)

// That no fix is known is no decision to accept the risk: the finding stays open,
// and the VEX document must not say "will_not_fix", which would suppress it.
func TestNoKnownFixIsNoDecision(t *testing.T) {
	plan := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/affected"):
			_, _ = w.Write([]byte(`{"affected":true}`))
		case strings.Contains(r.URL.Path, "remediation"):
			_, _ = w.Write([]byte(plan))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	client := vdb.NewClientFromCredentials(&auth.Credentials{OrgID: "00000000-0000-0000-0000-000000000000", APIKey: "k", Method: auth.DirectAPIKey})
	client.BaseURL, client.Cache = srv.URL, nil
	p := &VulnetixProvider{client: client, v2: client}

	for _, c := range []struct{ plan, action, choice string }{
		{`{"fixAvailability":"no_fix"}`, "", ""},
		{`{"fixAvailability":""}`, "", ""},
		{`{"fixAvailability":"available"}`, "will_fix", "deferred"},
	} {
		plan = c.plan
		f, err := p.TriageCVE(context.Background(), "CVE-2021-23337", "lodash", "4.17.20", "npm", nil)
		if err != nil {
			t.Fatal(err)
		}
		choice := ""
		if f.Decision != nil {
			choice = f.Decision.Choice
		}
		if f.Status != "affected" || f.ActionResponse != c.action || choice != c.choice {
			t.Errorf("%s: status %q, action %q, decision %q", c.plan, f.Status, f.ActionResponse, choice)
		}
		doc, err := GenerateCDXVEX([]*TriageFinding{f}, "1.5")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(doc), "will_not_fix") {
			t.Errorf("%s: the document says will_not_fix:\n%s", c.plan, doc)
		}
	}
}
