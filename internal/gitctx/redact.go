package gitctx

import (
	"net/url"
	"strings"
)

// SanitizeRemoteURL removes credentials from a git remote URL.
//
// A remote such as https://oauth2:TOKEN@github.com/acme/demo.git carries a
// live credential in its userinfo, and every consumer of GitContext prints,
// uploads or embeds RemoteURLs (env, the cli.* envelope, SARIF, CycloneDX).
// Collect therefore cleans the URL once, at the source, so no consumer can
// leak it.
//
// For http, https, ftp and any other non-SSH scheme the whole userinfo is
// dropped: a bare user there (https://TOKEN@host) is a token as often as a
// name. For ssh:// and git+ssh:// the user name is kept (git@ is part of the
// address, not a secret) and only a password is dropped. An SCP-style address
// (git@host:path) cannot carry a password and is returned as it is.
//
// A non-SSH URL also loses its query and fragment: GitLab and others accept
// a token as ?private_token= or ?access_token=, which git keeps in the remote
// exactly as typed. A git remote never needs either to identify a repository.
func SanitizeRemoteURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return s
	}
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok {
		return s
	}
	keepUser := isSSHScheme(scheme)
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		if !keepUser {
			u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = "", false, "", ""
		}
		if u.User == nil {
			return u.String()
		}
		if keepUser {
			u.User = url.User(u.User.Username())
		} else {
			u.User = nil
		}
		return u.String()
	}
	// Unparseable (e.g. a password with characters url.Parse rejects):
	// strip by hand. The authority ends at the first '/', '?' or '#'.
	end := strings.IndexAny(rest, "/?#")
	authority, tail := rest, ""
	if end >= 0 {
		authority, tail = rest[:end], rest[end:]
	}
	if !keepUser {
		if i := strings.IndexAny(tail, "?#"); i >= 0 {
			tail = tail[:i]
		}
	}
	at := strings.LastIndexByte(authority, '@')
	if at < 0 {
		return scheme + "://" + authority + tail
	}
	userinfo, host := authority[:at], authority[at+1:]
	if keepUser {
		name, _, _ := strings.Cut(userinfo, ":")
		if name != "" {
			host = name + "@" + host
		}
	}
	return scheme + "://" + host + tail
}

func isSSHScheme(scheme string) bool {
	switch strings.ToLower(scheme) {
	case "ssh", "git+ssh", "ssh+git":
		return true
	}
	return false
}
