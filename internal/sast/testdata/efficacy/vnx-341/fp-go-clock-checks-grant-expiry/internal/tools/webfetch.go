package tools

import (
	"net/http"
	"net/url"
	"time"

	"example.com/agent/internal/forge"
)

// The vault's GitHub token goes only to the GitHub API. The clock passed
// beside the URL decides whether the vault's grant is still valid; it is not
// part of the token.
func authorize(req *http.Request, u *url.URL) {
	token := githubAPIToken(u, time.Now())
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
}

func authorizeTwoLines(req *http.Request, u *url.URL) {
	now := time.Now()
	token := githubAPIToken(u, now)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
}

func cachedSecret(store *forge.Store, name string) string {
	secret := store.Lookup(name, time.Now().UTC())
	return secret
}

func githubAPIToken(u *url.URL, now time.Time) string {
	if u.Host != "api.github.com" {
		return ""
	}
	return forge.VaultGitHubToken(now)
}
