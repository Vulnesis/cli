package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// vulnCommandPaths lists every vulnerability-keyed command under c.
func vulnCommandPaths(c *cobra.Command) []string {
	var out []string
	for _, sub := range c.Commands() {
		out = append(out, vulnCommandPaths(sub)...)
		if vulnArgUse.MatchString(sub.Use) && sub.RunE != nil {
			out = append(out, sub.CommandPath())
		}
	}
	return out
}

func findCommand(t *testing.T, path string) *cobra.Command {
	t.Helper()
	parts := strings.Fields(path)
	c, _, err := rootCmd.Find(parts[1:])
	if err != nil || c.CommandPath() != path {
		t.Fatalf("no command %q", path)
	}
	return c
}

// Every vulnerability-keyed vdb command must be wrapped. A command registered
// after the wrapping ran (a file sorting after vdb_zz_inputs.go) would silently
// miss the input kinds; this catches it.
func TestEveryVulnCommandTakesInputKinds(t *testing.T) {
	want := vulnCommandPaths(vdbCmd)
	got := append([]string{}, wrappedVulnCommands...)
	sort.Strings(want)
	sort.Strings(got)
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("wrapped %v\nwant %v", got, want)
	}
	if len(got) < 15 {
		t.Fatalf("only %d vulnerability-keyed commands wrapped: %v", len(got), got)
	}
	for _, path := range []string{"vulnesis vdb workarounds", "vulnesis vdb kev get", "vulnesis vdb exploits", "vulnesis vdb fixes"} {
		c := findCommand(t, path)
		for _, name := range []string{"vuln-id", "cpe", "swid", "tei", "cel", "package-version"} {
			if c.Flags().Lookup(name) == nil {
				t.Errorf("%s has no --%s", path, name)
			}
		}
	}
}

// A command's own flag of an input's name keeps its meaning: the wrapper adds
// only the flags a command does not define.
func TestWrapperKeepsACommandsOwnFlags(t *testing.T) {
	c := &cobra.Command{Use: "probe <vuln-id>", RunE: func(*cobra.Command, []string) error { return nil }}
	c.Flags().String("purl", "", "the command's own purl")
	added, _ := addMissingInputFlags(c.Flags(), &inputFlags{})
	for _, n := range added {
		if n == "purl" {
			t.Fatal("the command's own --purl must not be replaced")
		}
	}
	if c.Flags().Lookup("purl").Usage != "the command's own purl" || c.Flags().Lookup("cpe") == nil {
		t.Error("own flag kept, missing input flags added")
	}
}

// A vulnerability id still reaches the command unchanged, with no request.
func TestWrapperPassesAVulnIDStraightThrough(t *testing.T) {
	var got []string
	c := &cobra.Command{Use: "probe <vuln-id>", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
		got = args
		return nil
	}}
	wrapVulnCommand(c)
	c.SetArgs([]string{"CVE-2021-44228"})
	if err := c.Execute(); err != nil || len(got) != 1 || got[0] != "CVE-2021-44228" {
		t.Fatalf("got %v, %v", got, err)
	}
	c.SetArgs([]string{"--vuln-id", "GHSA-jfh8-c2jp-5v3q"})
	if err := c.Execute(); err != nil || got[0] != "GHSA-jfh8-c2jp-5v3q" {
		t.Fatalf("--vuln-id alone: %v, %v", got, err)
	}
	// An id format nothing here anticipates still reaches the command, which
	// reads it itself.
	for _, id := range []string{"BDU:2024-00390", "RHSA-2025:1730", "PATCHSTACK/spectrum/wordpress-theme", "not an input"} {
		fresh := &cobra.Command{Use: "probe <vuln-id>", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
			got = args
			return nil
		}}
		wrapVulnCommand(fresh)
		fresh.SetArgs([]string{id})
		if err := fresh.Execute(); err != nil || got[0] != id {
			t.Fatalf("%s: got %v, %v", id, got, err)
		}
	}
}

// The capped fan-out runs the ids that matter first: CVE, GHSA and CNVD ids
// ahead of the other families. The server ranks /v2/inputs/resolve (known
// exploited first), so its order stands within a family; an unranked
// (alphabetical) list gets newest first.
func TestFanoutOrderRanksCVEGHSAAndCNVDFirst(t *testing.T) {
	// As the server ranks them: the known-exploited CVE-2024-3400 first.
	got := fanoutOrder([]string{"PAN-SA-2024-0015", "CVE-2024-3400", "BDU:2024-02984", "CVE-2025-0108", "CVE-2017-15944"})
	want := []string{"CVE-2024-3400", "CVE-2025-0108", "CVE-2017-15944", "PAN-SA-2024-0015", "BDU:2024-02984"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("ranked: fanoutOrder = %v\nwant %v", got, want)
	}
	// Unranked, as an older server sends them: newest first.
	got = fanoutOrder([]string{"BDU:2022-01628", "CNVD-2022-23944", "CVE-2021-10001", "CVE-2021-9999", "CVE-2022-22963", "GHSA-6v73-fgf6-w5j7", "PYSEC-2022-1"})
	want = []string{"GHSA-6v73-fgf6-w5j7", "CVE-2022-22963", "CVE-2021-10001", "CVE-2021-9999", "CNVD-2022-23944", "PYSEC-2022-1", "BDU:2022-01628"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("unranked: fanoutOrder = %v\nwant %v", got, want)
	}
}

func TestInapplicableAnswersAreTheNothingHereKind(t *testing.T) {
	for msg, want := range map[string]bool{
		"snort-rules get: API error (400): Invalid vulnerability identifier. Traffic filter rules support CVE, GHSA, and CNVD identifiers only.": true,
		"failed to get timeline: API error (404): Vulnerability not found":                                                                       true,
		"CVE CVE-2022-22963 is not in the Vulnetix KEV catalogue":                                                                                true,
		"API error (500): boom":         false,
		"API error (401): unauthorized": false,
	} {
		if got := inapplicable(errors.New(msg)); got != want {
			t.Errorf("inapplicable(%q) = %v, want %v", msg, got, want)
		}
	}
}

// A purl names advisories in several families. An id the command cannot read
// (a BDU id on a CVE-only route) is skipped, not reported as a failure; a real
// failure still fails the command.
func TestFanoutSkipsIdsTheCommandCannotRead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/auth/token"):
			_, _ = w.Write([]byte(`{"token":"test-token"}`))
		case strings.HasSuffix(r.URL.Path, "/inputs/resolve"):
			_, _ = w.Write([]byte(`{"resolved":{"kinds":["purl"],"vulnIds":["BDU:2022-01628","CVE-2022-22963","cisco-sa-x"]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("VULNETIX_API_KEY", "")
	oldURL, oldOrg, oldKey, oldCache, oldComm, oldCreds := vdbBaseURL, vdbOrgID, vdbSecretKey, vdbNoCache, vdbNoCommunity, vdbCreds
	t.Cleanup(func() {
		vdbBaseURL, vdbOrgID, vdbSecretKey, vdbNoCache, vdbNoCommunity, vdbCreds = oldURL, oldOrg, oldKey, oldCache, oldComm, oldCreds
	})
	vdbBaseURL, vdbOrgID, vdbSecretKey, vdbNoCache, vdbNoCommunity, vdbCreds = srv.URL, "00000000-0000-0000-0000-000000000000", "test", true, true, nil

	run := func(fail map[string]error) ([]string, error) {
		var ran []string
		c := &cobra.Command{Use: "probe <vuln-id>", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
			ran = append(ran, args[0])
			return fail[args[0]]
		}}
		wrapVulnCommand(c)
		c.SetErr(io.Discard)
		c.SetArgs([]string{"pkg:maven/org.springframework.cloud/spring-cloud-function-core@3.1.6"})
		return ran, c.Execute()
	}

	ran, err := run(map[string]error{
		"BDU:2022-01628": errors.New("API error (400): Invalid vulnerability identifier. Traffic filter rules support CVE, GHSA, and CNVD identifiers only."),
		"cisco-sa-x":     errors.New("failed to get timeline: API error (404): Vulnerability not found"),
	})
	if err != nil {
		t.Fatalf("inapplicable ids failed the command: %v", err)
	}
	if strings.Join(ran, " ") != "CVE-2022-22963 cisco-sa-x BDU:2022-01628" {
		t.Errorf("ran %v, want the CVE first", ran)
	}

	if _, err := run(map[string]error{"CVE-2022-22963": errors.New("API error (500): boom")}); err == nil || !strings.Contains(err.Error(), "1 of 3 failed") {
		t.Errorf("a real failure must fail the command, got %v", err)
	}
}

// fakeResolveServer answers /inputs/resolve with ids and records the query.
func fakeResolveServer(t *testing.T, ids string, query *string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/auth/token"):
			_, _ = w.Write([]byte(`{"token":"test-token"}`))
		case strings.HasSuffix(r.URL.Path, "/inputs/resolve"):
			if query != nil {
				*query = r.URL.RawQuery
			}
			_, _ = w.Write([]byte(`{"resolved":{"kinds":["purl"],"vulnIds":` + ids + `}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("VULNETIX_API_KEY", "")
	oldURL, oldOrg, oldKey, oldCache, oldComm, oldCreds := vdbBaseURL, vdbOrgID, vdbSecretKey, vdbNoCache, vdbNoCommunity, vdbCreds
	t.Cleanup(func() {
		vdbBaseURL, vdbOrgID, vdbSecretKey, vdbNoCache, vdbNoCommunity, vdbCreds = oldURL, oldOrg, oldKey, oldCache, oldComm, oldCreds
	})
	vdbBaseURL, vdbOrgID, vdbSecretKey, vdbNoCache, vdbNoCommunity, vdbCreds = srv.URL, "00000000-0000-0000-0000-000000000000", "test", true, true, nil
}

// A JSON run over several ids printed one document per id, concatenated:
// jq rejected it. It is one document now, with every id's result in order.
func TestFanoutJSONIsOneDocument(t *testing.T) {
	fakeResolveServer(t, `["CVE-2021-1","GHSA-aaaa-bbbb-cccc","CVE-2021-2"]`, nil)
	for _, viewFlag := range []bool{true, false} {
		c := &cobra.Command{Use: "probe <vuln-id>", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
			if args[0] == "CVE-2021-2" {
				return errors.New("API error (404): Vulnerability not found")
			}
			fmt.Printf("{\n  \"id\": %q\n}\n", args[0]) // printed the way printOutput prints
			return nil
		}}
		args := []string{"pkg:npm/lodash@4.17.20"}
		if viewFlag {
			c.Flags().StringP("output", "o", "pretty", "Output format (json, yaml, pretty)")
			args = append(args, "-o", "json")
		} else {
			c.Flags().StringP("output", "o", "", "Write JSON to this file instead of stdout")
		}
		wrapVulnCommand(c)
		var out bytes.Buffer
		c.SetOut(&out)
		c.SetErr(io.Discard)
		c.SetArgs(args)
		if err := c.Execute(); err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Input   string
			Results []struct {
				VulnID string
				Result map[string]string
			}
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("view flag %v: not one JSON document: %v\n%s", viewFlag, err, out.String())
		}
		if len(doc.Results) != 2 || doc.Results[0].VulnID != "CVE-2021-1" || doc.Results[1].Result["id"] != "GHSA-aaaa-bbbb-cccc" || doc.Input == "" {
			t.Errorf("view flag %v: got %+v", viewFlag, doc)
		}
	}
}

// A purl that resolved to one id printed that id's raw document, and to two
// ids the envelope: a script reading .results broke on packages with one
// advisory. A non-id input always answers in the envelope; an id named
// directly keeps the command's own document.
func TestFanoutEnvelopeForEveryNonIDInput(t *testing.T) {
	fakeResolveServer(t, `["CVE-2021-1"]`, nil)
	run := func(args ...string) string {
		c := &cobra.Command{Use: "probe <vuln-id>", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, a []string) error {
			fmt.Printf("{\n  \"id\": %q\n}\n", a[0])
			return nil
		}}
		c.Flags().StringP("output", "o", "pretty", "Output format (json, yaml, pretty)")
		wrapVulnCommand(c)
		var out bytes.Buffer
		c.SetOut(&out)
		c.SetErr(io.Discard)
		c.SetArgs(append(args, "-o", "json"))
		// A command that is not captured prints to the real stdout; capture it
		// here the same way so both shapes can be read.
		got, err := captureFanoutStdout(c, c.Execute)
		if err != nil {
			t.Fatal(err)
		}
		return out.String() + string(got)
	}

	var env struct {
		Input   string
		Results []struct {
			VulnID string
			Result map[string]string
		}
	}
	got := run("pkg:npm/lodash@4.17.20")
	if err := json.Unmarshal([]byte(got), &env); err != nil || len(env.Results) != 1 || env.Results[0].VulnID != "CVE-2021-1" || env.Input == "" {
		t.Fatalf("a purl resolving to one id: want the envelope, got %s (%v)", got, err)
	}

	var raw map[string]any
	got = run("CVE-2021-44228")
	if err := json.Unmarshal([]byte(got), &raw); err != nil || raw["id"] != "CVE-2021-44228" || raw["results"] != nil {
		t.Fatalf("an id named directly: want the raw document, got %s (%v)", got, err)
	}
}

// A YAML run over several ids printed the documents back to back, which reads
// as one document with duplicate keys. They are a YAML stream now.
func TestFanoutYAMLSeparatesDocuments(t *testing.T) {
	fakeResolveServer(t, `["CVE-2021-1","CVE-2021-2","CVE-2021-3"]`, nil)
	c := &cobra.Command{Use: "probe <vuln-id>", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, a []string) error {
		if a[0] == "CVE-2021-2" {
			return errors.New("API error (404): Vulnerability not found")
		}
		fmt.Printf("id: %s\n", a[0])
		return nil
	}}
	c.Flags().StringP("output", "o", "pretty", "Output format (json, yaml, pretty)")
	wrapVulnCommand(c)
	var out bytes.Buffer
	c.SetOut(&out)
	c.SetErr(io.Discard)
	c.SetArgs([]string{"pkg:npm/lodash@4.17.20", "-o", "yaml"})
	if err := c.Execute(); err != nil {
		t.Fatal(err)
	}
	if want := "id: CVE-2021-3\n---\nid: CVE-2021-1\n"; out.String() != want {
		t.Errorf("yaml stream = %q, want %q", out.String(), want)
	}
}

// --vuln-id A --vuln-id B (or A,B) runs A and B. It used to send "A,B" to
// resolve, which widened both through their alias groups to 85 ids.
func TestRepeatedVulnIDsRunAsNamed(t *testing.T) {
	for _, args := range [][]string{
		{"--vuln-id", "CVE-2021-44228", "--vuln-id", "CVE-2021-45046"},
		{"--vuln-id", "CVE-2021-44228,CVE-2021-45046"},
		{`{"vulnIds":["CVE-2021-44228, CVE-2021-45046"]}`},
	} {
		var ran []string
		c := &cobra.Command{Use: "probe <vuln-id>", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, a []string) error {
			ran = append(ran, a[0])
			return nil
		}}
		wrapVulnCommand(c)
		c.SetErr(io.Discard)
		c.SetArgs(args)
		if err := c.Execute(); err != nil {
			t.Fatal(err)
		}
		if strings.Join(ran, " ") != "CVE-2021-44228 CVE-2021-45046" {
			t.Errorf("%v ran %v", args, ran)
		}
	}
}

// fixes defines its own --purl, --vendor and --product. With no id they name
// the input: --purl printed help, and --vendor/--product with
// --package-version sent the version to resolve alone (400).
func TestOwnInputFlagsNameTheInputWithoutAnID(t *testing.T) {
	var query string
	fakeResolveServer(t, `["CVE-2021-44228"]`, &query)
	for _, args := range [][]string{
		{"--purl", "pkg:npm/lodash@4.17.20"},
		{"--vendor", "apache", "--product", "log4j", "--package-version", "2.14.1"},
	} {
		var ran []string
		c := &cobra.Command{Use: "probe [vuln-id]", Args: cobra.ArbitraryArgs, RunE: func(cmd *cobra.Command, a []string) error {
			if len(a) != 1 {
				return cmd.Help()
			}
			ran = append(ran, a[0])
			return nil
		}}
		c.Flags().String("purl", "", "own")
		c.Flags().String("vendor", "", "own")
		c.Flags().String("product", "", "own")
		wrapVulnCommand(c)
		c.SetOut(io.Discard)
		c.SetErr(io.Discard)
		c.SetArgs(args)
		query = ""
		if err := c.Execute(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if len(ran) != 1 || ran[0] != "CVE-2021-44228" {
			t.Errorf("%v: ran %v (resolve query %q)", args, ran, query)
		}
		if args[0] == "--vendor" && (!strings.Contains(query, "vendor=apache") || !strings.Contains(query, "product=log4j")) {
			t.Errorf("resolve query %q lacks the vendor and product", query)
		}
	}
}
