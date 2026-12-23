package tea

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Public and private each reach the server with the confirmation they need, and
// a private that nobody confirmed goes without one, so the server keeps it
// internal.
func TestSetAccessPolicyConfirms(t *testing.T) {
	for _, tc := range []struct {
		policy AccessPolicy
		query  string
	}{
		{AccessPolicy{Visibility: "internal"}, ""},
		{AccessPolicy{Visibility: "shared"}, ""},
		{AccessPolicy{Visibility: "private"}, ""},
		{AccessPolicy{Visibility: "private", Authenticated: true}, "confirm=authenticated"},
		{AccessPolicy{Visibility: "public"}, "confirm=public"},
	} {
		var query, body string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			query, body = r.URL.RawQuery, string(b)
			_, _ = w.Write([]byte(`{"uuid":"u","effective":{"visibility":"internal"},"notice":"stored as internal"}`))
		}))
		status, err := New(srv.URL, nil).SetAccessPolicy(context.Background(), "u", tc.policy)
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		if query != tc.query {
			t.Errorf("%+v sent %q, want %q", tc.policy, query, tc.query)
		}
		// The body is closed to unknown members: the confirmation is not in it.
		if strings.Contains(strings.ToLower(body), "authenticated") {
			t.Errorf("%+v sent the confirmation in the body: %s", tc.policy, body)
		}
		if status.Notice == "" {
			t.Error("the server's notice was dropped")
		}
	}
}

// Timestamps are date-times, so a grant that expires has to be readable.
func TestAccessPolicyReadsAGrantThatExpires(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"uuid":"u","effective":{"visibility":"shared","sharedWith":[{"organizationUuid":"o","expiresAt":"2030-01-31T00:00:00Z"}]}}`))
	}))
	defer srv.Close()
	status, err := New(srv.URL, nil).AccessPolicy(context.Background(), "u")
	if err != nil {
		t.Fatal(err)
	}
	if got := status.Effective.SharedWith[0].ExpiresAt; got != "2030-01-31T00:00:00Z" {
		t.Errorf("expiresAt %q", got)
	}
}

func TestPublicationsReadsEveryPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("pageToken") == "" {
			_, _ = w.Write([]byte(`{"hasNext":true,"nextPageToken":"n","results":[{"product":{"uuid":"a","name":"A"},"accessPolicy":{"effective":{"visibility":"internal"}},"releaseCount":2}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"hasNext":false,"nextPageToken":"","results":[{"product":{"uuid":"b","name":"B"},"accessPolicy":{"effective":{"visibility":"public"}},"releaseCount":1}]}`))
	}))
	defer srv.Close()
	got, err := New(srv.URL, nil).Publications(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].AccessPolicy.Effective.Visibility != "internal" || got[0].ReleaseCount != 2 || got[1].Product.Name != "B" {
		t.Errorf("got %+v", got)
	}
}
