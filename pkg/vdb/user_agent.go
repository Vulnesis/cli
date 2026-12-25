package vdb

import (
	"net/http"

	"github.com/vulnesis/cli/internal/buildinfo"
)

// userAgentRT names this CLI and its version on each request to the API. A request
// that follows a redirect can go to another host and keeps Go's default name.
type userAgentRT struct{ next http.RoundTripper }

func (t userAgentRT) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Response == nil && r.Header.Get("User-Agent") == "" {
		r = r.Clone(r.Context())
		r.Header.Set("User-Agent", "vulnesis-cli/"+buildinfo.Version)
	}
	return t.next.RoundTrip(r)
}
