package vdb

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/vulnesis/cli/internal/notice"
	"github.com/vulnesis/cli/pkg/auth"
	"github.com/vulnesis/cli/pkg/brand"
)

// APIURLEnv points every VDB API client at another deployment (a self-hosted
// or staging vdb-api, a local mock) without a rebuild.
const APIURLEnv = "VULNESIS_API_URL"

// ConfigAPIURLKey is the key in <auth.Dir()>/config.json that persists the
// API base, written by `vulnesis auth login --api-url`.
const ConfigAPIURLKey = "api_url"

// Sources of the resolved API base, reported by BaseURLSource.
const (
	SourceFlag    = "flag"
	SourceEnv     = "env"
	SourceConfig  = "config"
	SourceDefault = "default"
)

var (
	overrideMu  sync.RWMutex
	overrideURL string
	warnOnce    sync.Map
)

// SetBaseURLOverride sets the API base for every client built after it (the
// global --api-url flag). An empty string clears it.
func SetBaseURLOverride(raw string) {
	overrideMu.Lock()
	defer overrideMu.Unlock()
	overrideURL = NormalizeBaseURL(brand.Endpoint(raw, "--api-url"))
}

// BaseURL is the API base new clients use, without a version segment.
// Precedence: --api-url, then VULNESIS_API_URL, then api_url in config.json,
// then the built-in default.
func BaseURL() string {
	u, _ := resolveBaseURL()
	return u
}

// BaseURLSource names where BaseURL came from: flag, env, config or default.
func BaseURLSource() string {
	_, s := resolveBaseURL()
	return s
}

func resolveBaseURL() (string, string) {
	overrideMu.RLock()
	o := overrideURL
	overrideMu.RUnlock()
	if o != "" {
		return o, SourceFlag
	}
	if u := validBaseURL(os.Getenv(APIURLEnv), APIURLEnv); u != "" {
		return u, SourceEnv
	}
	if raw := ConfigAPIURL(); raw != "" {
		if u := validBaseURL(raw, ConfigPath()+" "+ConfigAPIURLKey); u != "" {
			return u, SourceConfig
		}
	}
	return brand.URL(DefaultBaseURL), SourceDefault
}

// NormalizeBaseURL trims whitespace, trailing slashes and a trailing /v1 or
// /v2, so ".../v1" as documented for --base-url and a bare host both work.
func NormalizeBaseURL(raw string) string {
	base := strings.TrimRight(strings.TrimSpace(raw), "/")
	base = strings.TrimSuffix(base, "/v1")
	base = strings.TrimSuffix(base, "/v2")
	return strings.TrimRight(base, "/")
}

// MaskLogin replaces the user part of an address, also of one that is written wrongly, so that
// it can be shown.
func MaskLogin(raw string) string {
	at := strings.LastIndex(raw, "@")
	if at < 0 {
		return raw
	}
	start := 0
	if i := strings.Index(raw[:at], "://"); i >= 0 {
		start = i + len("://")
	}
	return raw[:start] + "***" + raw[at:]
}

// ValidateBaseURL checks raw is an absolute http(s) URL and returns it
// normalised. An earlier Vulnesis address becomes the present one.
func ValidateBaseURL(raw string) (string, error) {
	return validateBaseURL(raw, "the API URL")
}

func validateBaseURL(raw, from string) (string, error) {
	raw = brand.Endpoint(raw, from)
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("API URL must be an absolute http(s) URL, got: %q", MaskLogin(raw))
	}
	if err := brand.CheckHost(u.Host); err != nil {
		return "", err
	}
	return NormalizeBaseURL(raw), nil
}

// validBaseURL returns the normalised raw, or "" (with one warning per bad
// value) when it is set but not an http(s) URL. A typo must not silently send
// requests to the production API, but it must not abort every command either.
func validBaseURL(raw, from string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	u, err := validateBaseURL(raw, from)
	if err != nil {
		if _, seen := warnOnce.LoadOrStore(from+"\x00"+raw, true); !seen {
			if from == APIURLEnv {
				err = errors.New("it is not an http(s) URL of an address in use") // no value of a variable
			}
			notice.Warnf(os.Stderr, "ignoring %s: %v", from, err)
		}
		return ""
	}
	return u
}

// ConfigPath is the CLI settings file holding api_url.
func ConfigPath() string { return filepath.Join(auth.Dir(), "config.json") }

// ConfigAPIURL returns api_url from config.json as written, or "".
func ConfigAPIURL() string {
	raw, err := readConfig()
	if err != nil {
		return ""
	}
	var s string
	if v, ok := raw[ConfigAPIURLKey]; ok {
		_ = json.Unmarshal(v, &s)
	}
	return strings.TrimSpace(s)
}

// SaveConfigAPIURL persists the API base to config.json, keeping every other
// key (the dirmigrate ledger lives in the same file). An empty value removes it.
func SaveConfigAPIURL(raw string) error {
	if !auth.HasDir() {
		return errors.New("there is no home folder to save the API URL in")
	}
	cfg, err := readConfig()
	if err != nil {
		return err
	}
	if strings.TrimSpace(raw) == "" {
		delete(cfg, ConfigAPIURLKey)
	} else {
		u, err := ValidateBaseURL(raw)
		if err != nil {
			return err
		}
		b, _ := json.Marshal(u)
		cfg[ConfigAPIURLKey] = b
	}
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	path := ConfigPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(out, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readConfig() (map[string]json.RawMessage, error) {
	cfg := map[string]json.RawMessage{}
	if !auth.HasDir() {
		return cfg, nil // no home folder, no settings file
	}
	b, err := os.ReadFile(ConfigPath())
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return cfg, nil
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", ConfigPath(), err)
	}
	return cfg, nil
}
