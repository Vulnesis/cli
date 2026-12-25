// Package retiredenv keeps the environment variable names from before v0.2.0
// working. Each VULNETIX_X that has a current counterpart is read as VULNESIS_X
// when VULNESIS_X is not set; the new name wins. Any other VULNETIX_ variable
// is ignored. Both are warned about on stderr.
//
// The aliases are applied when the package is initialised, so that every later
// read sees them, including reads made while other packages are initialised
// (they sort after this one). Only the two programs import it.
//
// No message holds the value of a variable: an address can carry a login.
package retiredenv

import (
	"os"
	"runtime"
	"slices"
	"strings"
)

const (
	oldPrefix = "VULNETIX_"
	newPrefix = "VULNESIS_"
)

// settings are the names, without the prefix, that the programs and the shipped
// scripts read. A test fails when one is read that is not here.
var settings = []string{
	"API_KEY",
	"API_TOKEN",
	"ALLOW_REPOSITORY_MALWARE_RULES",
	"API_URL",
	"ARTIFACT_MANIFEST",
	"BOM_AUTHORS",
	"BOM_LICENSES",
	"BOM_MANUFACTURER",
	"BOM_MANUFACTURER_URL",
	"BOM_OVERLAY",
	"BOM_PROPERTIES",
	"BOM_SERIAL",
	"BOM_SUPPLIER",
	"BOM_SUPPLIER_URL",
	"BOM_VERSION",
	"BRAND",
	"CLUSTER",
	"COMPONENT_GROUP",
	"COMPONENT_NAME",
	"COMPONENT_PURL",
	"COMPONENT_TYPE",
	"COMPONENT_VERSION",
	"CREDENTIALS_DIR",
	"ENDPOINT",
	"ENVIRONMENT",
	"FEED_KEY",
	"GRAPH_CACHE_DIR",
	"GRAPH_WORKERS",
	"HTTP_TRACE",
	"INSECURE_SKIP_VERIFY",
	"MALSCAN_DEFS_DIR",
	"NAMESPACE",
	"NO_ANALYTICS",
	"NO_BINARY_CACHE",
	"NO_LICENSE_CACHE",
	"NO_SETTINGS_WARNING",
	"NO_TOKEN_CACHE",
	"ORG_ID",
	"PPROF_DIR",
	"PROJECT",
	"PROVENANCE_WAIT_TRIES",
	"REACHABILITY_CONCURRENCY",
	"REQUIRE_PROVENANCE",
	"SAST_CACHE_DIR",
	"SAST_NO_LANG_FILTER",
	"SAST_SHARDS",
	"SAST_WORKERS",
	"SCA_CONCURRENCY",
	"SCA_TIMEOUT",
	"SENSOR_EGRESS",
	"SENSOR_FEEDS",
	"SENSOR_MODE",
	"SENSOR_PORT",
	"SENSOR_VERSION",
	"SIEM_TOKEN",
	"SIEM_URL",
	"WEB_URL",
}

// hasCounterpart is whether VULNESIS_<setting> is a current name.
func hasCounterpart(setting string) bool {
	// The AI Firewall setup writes one of these for each provider.
	if p, ok := strings.CutPrefix(setting, "AIFW_"); ok {
		return len(p) > len("_BASE_URL") && strings.HasSuffix(p, "_BASE_URL")
	}
	return slices.Contains(settings, setting)
}

var warnings []string

func init() {
	environ := os.Environ()
	if runtime.GOOS == "windows" { // names have no case there
		for i, kv := range environ {
			name, value, _ := strings.Cut(kv, "=")
			environ[i] = strings.ToUpper(name) + "=" + value
		}
	}
	warnings = apply(environ, os.Setenv)
}

// Warnings returns what there is to say about the old names that this process
// was started with. The program prints each line once, to stderr.
func Warnings() []string { return slices.Clone(warnings) }

// apply sets the new name of every old one that needs it, and returns the
// warnings. An empty value is the same as unset: a GitHub Action sets the new
// name to nothing for an input that was not given.
func apply(environ []string, setenv func(name, value string) error) []string {
	env := map[string]string{}
	for _, kv := range environ {
		if name, value, ok := strings.Cut(kv, "="); ok && value != "" {
			env[name] = value
		}
	}
	var names []string
	for name := range env {
		if strings.HasPrefix(name, oldPrefix) {
			names = append(names, name)
		}
	}
	slices.Sort(names)

	var out, ignored []string
	for _, old := range names {
		setting := strings.TrimPrefix(old, oldPrefix)
		if !hasCounterpart(setting) {
			ignored = append(ignored, old)
			continue
		}
		name := newPrefix + setting
		switch now := env[name]; {
		case now == "":
			if err := setenv(name, env[old]); err != nil {
				out = append(out, old+" is deprecated and could not be read as "+name+". Rename it")
				continue
			}
			out = append(out, old+" is deprecated: it is read as "+name+". Rename it")
		case now != env[old]:
			out = append(out, old+" is deprecated and not used, because "+name+" is set. Unset it")
		}
		// With both the same nothing changes, and it is what a program started by
		// this one finds after the alias, which has been reported.
	}
	if len(ignored) > 0 {
		out = append(out, "ignored, because no current setting has the name: "+strings.Join(ignored, ", "))
	}
	return out
}
