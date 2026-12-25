package brand_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/vulnesis/cli/internal/upload"
	"github.com/vulnesis/cli/pkg/aifirewall"
	"github.com/vulnesis/cli/pkg/auth"
	"github.com/vulnesis/cli/pkg/brand"
	"github.com/vulnesis/cli/pkg/packagefirewall"
	"github.com/vulnesis/cli/pkg/tea"
	"github.com/vulnesis/cli/pkg/vdb"
)

// TestConsumersUseVulnesisHosts checks that the default endpoints of the public
// packages are vulnes.is hosts under either name.
func TestConsumersUseVulnesisHosts(t *testing.T) {
	cases := []struct {
		brand                              brand.Brand
		vdbBase, machine, gateway, teaRoot string
		firewall                           string
	}{
		{brand.Vulnetix, "https://api-vdb.vulnes.is", "packages.vulnes.is", "guardrails.vulnes.is", "https://www.vulnes.is/tea/v1.0.0", "https://packages.vulnes.is/npm"},
		{brand.Vulnesis, "https://api-vdb.vulnes.is", "packages.vulnes.is", "guardrails.vulnes.is", "https://www.vulnes.is/tea/v1.0.0", "https://packages.vulnes.is/npm"},
	}
	for _, c := range cases {
		t.Run(c.brand.String(), func(t *testing.T) {
			brand.Set(c.brand)
			t.Cleanup(brand.Reset)
			if got := vdb.NewClient("", "").BaseURL; got != c.vdbBase {
				t.Errorf("vdb base = %q, want %q", got, c.vdbBase)
			}
			if got := auth.PackageFirewallMachine(); got != c.machine {
				t.Errorf("netrc machine = %q, want %q", got, c.machine)
			}
			if got, err := aifirewall.GatewayHost(""); err != nil || got != c.gateway {
				t.Errorf("gateway host = %q, %v; want %q", got, err, c.gateway)
			}
			if got := tea.New("", nil).BaseURL; got != c.teaRoot {
				t.Errorf("tea root = %q, want %q", got, c.teaRoot)
			}
			if got := packagefirewall.ProxyURL("", packagefirewall.Ecosystem{Prefix: "npm"}); got != c.firewall {
				t.Errorf("firewall = %q, want %q", got, c.firewall)
			}
			// An explicit base always wins over the brand.
			if got := packagefirewall.ProxyURL("http://localhost:8080", packagefirewall.Ecosystem{}); got != "http://localhost:8080" {
				t.Errorf("explicit proxy overridden: %q", got)
			}
			pub, _ := tea.ServerForCatalogue(tea.CataloguePublic)
			if !tea.IsPublicServer(pub) || !tea.IsPublicServer(tea.PublicServer) {
				t.Errorf("public catalogue root %q not recognised", pub)
			}
		})
	}
}

// TestFormerAddressesGetNoCredential points each client at an address on an
// earlier domain: vulnetix.com becomes the vulnes.is host, vulnetix.app is
// refused before anything is sent.
func TestFormerAddressesGetNoCredential(t *testing.T) {
	var hosts []string
	rt := roundTrip(func(r *http.Request) (*http.Response, error) {
		hosts = append(hosts, r.URL.Host)
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
	})
	creds := &auth.Credentials{OrgID: "org", APIKey: "key", Method: auth.DirectAPIKey}

	c := tea.New("https://www.vulnetix.com/tea/v1.0.0", creds)
	c.HTTP = &http.Client{Transport: rt}
	if err := c.Do(context.Background(), http.MethodGet, "/x", nil, nil, nil); err != nil || strings.Join(hosts, ",") != "www.vulnes.is" {
		t.Errorf("tea: hosts %v, err %v", hosts, err)
	}
	hosts = nil
	c = tea.New("https://www.vulnetix.app/tea", creds)
	c.HTTP = &http.Client{Transport: rt}
	if err := c.Do(context.Background(), http.MethodGet, "/x", nil, nil, nil); err == nil || len(hosts) != 0 {
		t.Errorf("tea: an earlier address was called: hosts %v, err %v", hosts, err)
	}

	for _, base := range []string{"https://api.vdb.vulnetix.com", "https://api.vulnetix.app"} {
		hosts = nil
		v := vdb.NewClientFromCredentials(creds)
		v.BaseURL, v.HTTPClient = base, &http.Client{Transport: rt}
		if err := v.VerifyAuth(); err == nil || len(hosts) != 0 {
			t.Errorf("vdb %s: hosts %v, err %v", base, hosts, err)
		}
	}
	if got, err := vdb.ValidateBaseURL("https://api.vdb.vulnetix.com/v1"); err != nil || got != "https://api-vdb.vulnes.is" {
		t.Errorf("ValidateBaseURL = %q, %v", got, err)
	}
	if got, err := vdb.ValidateBaseURL("https://api.vulnetix.app"); err == nil {
		t.Errorf("ValidateBaseURL accepted %q", got)
	}

	for _, base := range []string{"https://www.vulnetix.com/api", "https://www.vulnetix.app/api"} {
		hosts = nil
		up := upload.NewClient(base, creds)
		up.BaseURL, up.HTTPClient = base, &http.Client{Transport: rt}
		if _, err := up.UploadChunk("s", 1, []byte("x")); err == nil || len(hosts) != 0 {
			t.Errorf("upload %s: hosts %v, err %v", base, hosts, err)
		}
	}

	hosts = nil
	vault := aifirewall.VaultClient{BaseURL: "https://www.vulnetix.com", Authorization: "ApiKey org:key", HTTP: &http.Client{Transport: rt}}
	if _, err := vault.Entries(context.Background()); err == nil || len(hosts) != 0 {
		t.Errorf("vault: hosts %v, err %v", hosts, err)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
