// Package retiredenv reports settings that are given only under their name from before
// v0.2.0. Those names are not read. For most of them that costs a sign-in, which people
// notice; the ones here would change where data goes or what is kept, without a sign.
//
// No message holds the value of a variable: an address can carry a login.
package retiredenv

import (
	"fmt"
	"os"
	"slices"
	"strings"
)

const (
	oldPrefix = "VULNETIX_"
	newPrefix = "VULNESIS_"
)

// Only reports whether a setting (its name without the prefix) is given under the old name
// and not under the new one.
func Only(setting string) bool {
	return strings.TrimSpace(os.Getenv(oldPrefix+setting)) != "" &&
		strings.TrimSpace(os.Getenv(newPrefix+setting)) == ""
}

// Message says what to rename.
func Message(setting string) string {
	return fmt.Sprintf("%s is an old name and is not read. Rename it to %s, or unset it",
		oldPrefix+setting, newPrefix+setting)
}

// Error returns an error that names every one of the settings that Only reports, or nil.
func Error(settings ...string) error {
	if found := Messages(settings...); len(found) > 0 {
		return fmt.Errorf("%s", strings.Join(found, "; "))
	}
	return nil
}

// Messages returns the message of every one of the settings that Only reports.
func Messages(settings ...string) []string {
	var out []string
	for _, s := range settings {
		if Only(s) {
			out = append(out, Message(s))
		}
	}
	return out
}

// settings are the current names, without the prefix, that the programs and the shipped scripts
// read. They say which old name has a new one to move to. A test fails when one is read that is
// not here.
var settings = []string{
	"API_KEY",
	"API_TOKEN",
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

// Rest returns one line for every old name that is set in environ, apart from the settings in
// said, which the caller reports itself. No old name is read. No line holds a value.
func Rest(environ []string, said ...string) []string {
	env := map[string]string{}
	for _, kv := range environ {
		if name, value, ok := strings.Cut(kv, "="); ok && strings.TrimSpace(value) != "" {
			env[name] = value
		}
	}
	var out []string
	for name := range env {
		setting, old := strings.CutPrefix(name, oldPrefix)
		if !old || slices.Contains(said, setting) {
			continue
		}
		switch {
		// Still read: whoever turned analytics off with it stays opted out.
		case setting == "NO_ANALYTICS":
			out = append(out, name+" is an old name. It still turns analytics off: rename it to "+newPrefix+setting)
		case !hasCounterpart(setting):
			out = append(out, name+" is an old name and is not read. No current setting has the name: unset it")
		// Never suggest switching the download check off.
		case setting == "INSECURE_SKIP_VERIFY" || strings.TrimSpace(env[newPrefix+setting]) != "":
			out = append(out, name+" is an old name and is not read. Unset it")
		default:
			out = append(out, Message(setting))
		}
	}
	slices.Sort(out)
	return out
}
