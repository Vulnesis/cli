// Package brand holds the CLI's brand, Vulnesis (vulnes.is), and its addresses.
//
// VULNESIS_BRAND selects the display name only ("vulnetix" or "vulnesis", in any
// case; anything else, or nothing, is Vulnesis). It never selects a host: every
// address the CLI builds is under vulnes.is.
//
// The code still names its endpoints by their earlier vulnetix.com host and passes
// them through URL (or Host for a bare hostname):
//
//	vulnetix.com          -> vulnes.is
//	www.vulnetix.com      -> www.vulnes.is
//	api.vdb.vulnetix.com  -> api-vdb.vulnes.is
//
// No other host changes, and nothing but the host changes. An address that a
// person gave (a flag, a variable, a saved file) goes through Endpoint, which also
// says that it was changed. CheckHost is the last check before a credential is
// sent.
package brand

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"

	"golang.org/x/net/idna"
)

// Brand is one of the brands the CLI can speak for.
type Brand int

const (
	// Vulnetix is the earlier name (opt in with VULNESIS_BRAND=vulnetix).
	Vulnetix Brand = iota
	// Vulnesis is vulnes.is.
	Vulnesis
)

// EnvVar selects the brand.
const EnvVar = "VULNESIS_BRAND"

// Program is the name of the CLI binary and its root command, whatever the
// brand. Environment variables are VULNESIS_* and state lives in .vulnesis/; the
// vulnetix.com/v1 apiVersion keeps its name.
const Program = "vulnesis"

const (
	vulnetixDomain = "vulnetix.com"
	vulnesisDomain = "vulnes.is"
)

// formerDomains are the domains of earlier addresses, which are not in use.
var formerDomains = []string{vulnetixDomain, "vulnetix.app"}

var (
	mu      sync.Mutex
	once    sync.Once
	current Brand
)

// Parse reads a brand name, case-insensitively and ignoring surrounding space.
// ok is false for anything that is not a brand, and b is then Vulnesis.
func Parse(s string) (b Brand, ok bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "vulnetix":
		return Vulnetix, true
	case "vulnesis":
		return Vulnesis, true
	}
	return Vulnesis, false
}

// FromEnv is the brand the environment selects, read now.
func FromEnv() Brand {
	b, _ := Parse(os.Getenv(EnvVar))
	return b
}

// Current is the brand of this process. The environment is read once, on the
// first call; Set and Reset change that.
func Current() Brand {
	mu.Lock()
	defer mu.Unlock()
	once.Do(func() { current = FromEnv() })
	return current
}

// Set fixes the brand for the rest of the process, overriding the environment.
func Set(b Brand) {
	mu.Lock()
	defer mu.Unlock()
	once.Do(func() {})
	current = b
}

// Reset forgets the brand, so the next Current reads the environment again.
// It exists for tests.
func Reset() {
	mu.Lock()
	defer mu.Unlock()
	once = sync.Once{}
	current = Vulnesis
}

// Name is the display name: "Vulnetix" or "Vulnesis".
func (b Brand) Name() string {
	if b == Vulnesis {
		return "Vulnesis"
	}
	return "Vulnetix"
}

// String is the lower-case name VULNESIS_BRAND takes.
func (b Brand) String() string {
	return strings.ToLower(b.Name())
}

// Domain is the apex domain, the same for every brand.
func (b Brand) Domain() string { return vulnesisDomain }

// IsFormer is whether host (a name, optionally with a port) is an earlier
// domain, or below one.
func IsFormer(host string) bool {
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	host = strings.TrimSpace(host)
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil && strings.ContainsFunc(host, func(r rune) bool { return r > 127 }) {
		return true // no name that can be looked up
	}
	for _, h := range []string{host, ascii} {
		h = strings.ToLower(strings.TrimRight(h, "."))
		for _, d := range formerDomains {
			if h == d || strings.HasSuffix(h, "."+d) {
				return true
			}
		}
	}
	return false
}

// CheckHost refuses a host on an earlier domain. Every request that
// carries a credential passes it first.
func CheckHost(host string) error {
	if !IsFormer(host) {
		return nil
	}
	return fmt.Errorf("%s is an earlier address that is not in use: use the %s address", host, vulnesisDomain)
}

// CheckURL is CheckHost for the host of a URL. What does not parse is refused by
// the request itself.
func CheckURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil
	}
	return CheckHost(u.Host)
}

// noted holds the addresses Endpoint has already reported.
var noted sync.Map

// Endpoint maps an address that a person gave, and says so once on stderr when it
// changed. from names where the address came from.
func Endpoint(raw, from string) string {
	mapped := URL(strings.TrimSpace(raw))
	if mapped == strings.TrimSpace(raw) {
		return raw
	}
	if u, err := url.Parse(mapped); err == nil {
		if _, seen := noted.LoadOrStore(from+"\x00"+u.Host, true); !seen {
			fmt.Fprintf(os.Stderr, "note: %s names an earlier address, using %s; please update it\n", from, u.Host)
		}
	}
	return mapped
}

// Host maps a hostname, optionally with a port.
func Host(h string) string { return Current().Host(h) }

// URL maps the host of an absolute URL.
func URL(raw string) string { return Current().URL(raw) }

// Text maps every http(s) URL in free text.
func Text(s string) string { return Current().Text(s) }

// Host maps a hostname, optionally with a port. Any host that is not vulnetix.com
// or below it is returned unchanged.
func (b Brand) Host(h string) string {
	if h == "" {
		return h
	}
	if strings.ContainsAny(h, "[]") || strings.Count(h, ":") > 1 {
		return h // an IPv6 literal, never ours
	}
	name, port := h, ""
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		name, port = h[:i], h[i:]
	}
	dot := ""
	if strings.HasSuffix(name, ".") {
		name, dot = name[:len(name)-1], "."
	}
	lower := strings.ToLower(name)
	switch {
	case lower == vulnetixDomain:
		return vulnesisDomain + dot + port
	case strings.HasSuffix(lower, "."+vulnetixDomain):
		sub := strings.TrimSuffix(lower, "."+vulnetixDomain)
		if sub == "" || strings.HasPrefix(sub, ".") || strings.HasSuffix(sub, ".") || strings.Contains(sub, "..") {
			return h
		}
		return strings.ReplaceAll(sub, ".", "-") + "." + vulnesisDomain + dot + port
	}
	return h
}

// URL maps the host of an absolute (or scheme-relative) URL. Scheme,
// userinfo, port, path, query and fragment are kept byte for byte; only the
// host changes, and only when it is vulnetix.com or below it. Anything that is
// not such a URL is returned unchanged.
func (b Brand) URL(raw string) string {
	start := authorityStart(raw)
	if start < 0 {
		return raw
	}
	end := len(raw)
	if i := strings.IndexAny(raw[start:], "/?#"); i >= 0 {
		end = start + i
	}
	authority := raw[start:end]
	hostStart := start
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		hostStart = start + i + 1
	}
	hostport := raw[hostStart:end]
	if !validHostPort(hostport) {
		return raw
	}
	mapped := b.Host(hostport)
	if mapped == hostport {
		return raw
	}
	return raw[:hostStart] + mapped + raw[end:]
}

// authorityStart is the index just past "scheme://" (or a leading "//"), or -1.
func authorityStart(raw string) int {
	if strings.HasPrefix(raw, "//") {
		return 2
	}
	i := strings.Index(raw, "://")
	if i <= 0 {
		return -1
	}
	for j, c := range raw[:i] {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case j > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return -1
		}
	}
	return i + 3
}

// validHostPort accepts a DNS name with an optional numeric port: the only
// shape a vulnetix.com host can take. Anything else is left alone.
func validHostPort(hp string) bool {
	if hp == "" {
		return false
	}
	name := hp
	if i := strings.LastIndexByte(hp, ':'); i >= 0 {
		name = hp[:i]
		for _, c := range hp[i+1:] {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	if name == "" {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.':
		default:
			return false
		}
	}
	return true
}

// urlInText finds http(s) URLs in prose: the scheme and the authority are
// enough, since only the host is rewritten.
var urlInText = regexp.MustCompile(`(?i)\bhttps?://[^\s/?#"'<>(),;\x60]+`)

// Text maps the host of every http(s) URL in s. Bare hostnames and
// non-URL identifiers (urn:tei:..., apiVersion vulnetix.com/v1) are untouched.
func (b Brand) Text(s string) string {
	return urlInText.ReplaceAllStringFunc(s, b.URL)
}
