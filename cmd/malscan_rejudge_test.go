package cmd

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnesis/cli/internal/ecosystems"
	"github.com/vulnesis/cli/internal/sast"
	"github.com/vulnesis/cli/internal/suppress"
	"github.com/vulnesis/malscan-engine/curation"
	"github.com/vulnesis/malscan-engine/detect"
	"github.com/vulnesis/malscan-engine/iocscan"
)

func iocFinding(file, class, typ, value string) malscanFinding {
	return malscanFinding{RuleID: "IOC-STIX-MATCH", Ecosystem: "pypi", File: file, Class: class, IOCType: typ, IOCValue: value, Fingerprint: "fp-" + file + "-" + value}
}

// detectedFinding is one that the engine judges together with the others of its package.
func detectedFinding(id, class string) malscanFinding {
	f := detect.Finding{ID: id, Class: detect.Class(class), Description: id}
	return malscanFinding{RuleID: id, Ecosystem: "npm", File: "p/package.json", Class: class, Fingerprint: "fp-" + id, detected: &f}
}

// The verdict is about the findings that are left after clears and ignore rules.
func TestRejudgeMalscan(t *testing.T) {
	payload := detectedFinding(detect.EntropyTriggerID, "trigger")
	owner := detectedFinding(detect.TriggerNewMaintainer, "trigger")
	for _, tc := range []struct {
		name     string
		findings []malscanFinding
		want     bool
		note     string
	}{
		{"nothing left", nil, false, ""},
		{"evidence left", []malscanFinding{iocFinding("a/METADATA", "evidence", "domain", "bad.example")}, true, "pypi:a/METADATA"},
		{"only context left", []malscanFinding{iocFinding("a/METADATA", "context", "domain", "bad.example")}, false, ""},
		{"malware together, both are left", []malscanFinding{payload, owner}, true, "npm:p/package.json"},
		{"malware together, only one is left", []malscanFinding{payload}, false, ""},
		{"malware together, only the other is left", []malscanFinding{owner}, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := &malscanResult{Findings: tc.findings, Malicious: true, MaliciousNote: "before"}
			rejudgeMalscan(res)
			if res.Malicious != tc.want || res.MaliciousNote != tc.note {
				t.Errorf("got %v %q, want %v %q", res.Malicious, res.MaliciousNote, tc.want, tc.note)
			}
		})
	}
}

// A cleared indicator takes the verdict with it, and another one keeps it.
func TestCurationThenRejudge(t *testing.T) {
	set := curation.FromWire(curation.Wire{FalsePositiveIOCs: []curation.IOCRef{{Type: "domain", Value: "docs.example"}}})
	res := &malscanResult{Malicious: true, Findings: []malscanFinding{
		iocFinding("a/METADATA", "evidence", "domain", "docs.example"),
		iocFinding("b/x.py", "evidence", "domain", "bad.example"),
	}}
	if n := filterMalscanByCuration(res, set); n != 1 {
		t.Fatalf("dropped %d, want 1", n)
	}
	rejudgeMalscan(res)
	if !res.Malicious || res.MaliciousNote != "pypi:b/x.py" {
		t.Errorf("got %v %q", res.Malicious, res.MaliciousNote)
	}
}

// curationServer answers the two reads a malware verdict depends on. An empty curation reply
// makes that read fail.
func curationServer(t *testing.T, suppressions, curationReply string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/auth/token":
			_, _ = w.Write([]byte(`{"token":"t","exp":4102444800}`))
		case r.URL.Path == "/v2/cli.suppressions-get":
			_, _ = w.Write([]byte(`{"meta":{},"data":{"suppressions":[` + suppressions + `]}}`))
		case r.URL.Path == "/v2/cli.malware-curation-get" && curationReply != "":
			_, _ = w.Write([]byte(`{"meta":{},"data":{"curation":` + curationReply + `}}`))
		case r.URL.Path == "/v2/cli.malware-curation-get":
			http.Error(w, `{"error":"no"}`, http.StatusBadRequest)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("VULNESIS_API_URL", srv.URL)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	resetRemoteSuppressions(t)
	asOrg(t)
}

// What `vulnesis malscan` exits with and what --block-malware stops on both follow the findings
// that are left. The second is what `vulnesis scan` and `vulnesis sca` run.
func TestClearsAndIgnoreRulesReachTheVerdict(t *testing.T) {
	const clearsDocs = `{"falsePositiveIocs":[{"type":"domain","value":"docs.example"}]}`
	const ignoresA = `{"uuid":"i-1","ruleId":"IOC-STIX-MATCH","category":"malware","suppressionType":"false_positive","targetValue":"docs.example","filePath":"a/METADATA","isActive":true,"sourceKind":"cli_ignore"}`
	docs := iocFinding("a/METADATA", "evidence", "domain", "docs.example")
	bad := iocFinding("a/METADATA", "evidence", "domain", "bad.example")
	badElsewhere := iocFinding("b/x.py", "evidence", "domain", "bad.example")
	hook := malscanFinding{RuleID: "P-CURL-PIPE", Ecosystem: "npm", File: "p/package.json", Class: string(detect.ClassEvidence), Fingerprint: "fp-hook"}

	rule := func(fields string) string {
		return `{"uuid":"i-2","category":"malware","isActive":true,"sourceKind":"cli_ignore",` + fields + `}`
	}
	// docs.example, as the rule for it is written
	named := func(fields string) string {
		return rule(`"ruleId":"IOC-STIX-MATCH","targetValue":"docs.example"` + fields)
	}
	badHash := malscanFinding{RuleID: detect.KnownBadHashID, Ecosystem: "pypi", File: "a/METADATA", StartLine: 1, Class: string(detect.ClassEvidence), Fingerprint: "fp-hash"}
	at := func(f malscanFinding, line int) malscanFinding { f.StartLine = line; return f }
	payload, owner := detectedFinding(detect.EntropyTriggerID, "trigger"), detectedFinding(detect.TriggerNewMaintainer, "trigger")
	rootManifest, nested := hook, hook
	rootManifest.File, nested.File = "package.json", "node_modules/evil/package.json"

	for _, tc := range []struct {
		name          string
		findings      []malscanFinding
		rules, clears string
		blockedOn     []string
	}{
		{"the only indicator is cleared", []malscanFinding{docs}, "", clearsDocs, nil},
		{"one of two in the same file is cleared", []malscanFinding{docs, bad}, "", clearsDocs, []string{"a/METADATA"}},
		{"malware beside a cleared package", []malscanFinding{docs, badElsewhere}, "", clearsDocs, []string{"b/x.py"}},
		{"an install script beside a cleared indicator", []malscanFinding{docs, hook}, "", clearsDocs, []string{"p/package.json"}},
		{"the read of the clears fails", []malscanFinding{docs}, "", "", []string{"a/METADATA"}},
		{"nothing is cleared", []malscanFinding{docs}, "", `{}`, []string{"a/METADATA"}},
		{"an ignore rule for the file", []malscanFinding{docs}, ignoresA, `{}`, nil},
		{"an ignore rule for another file", []malscanFinding{badElsewhere}, ignoresA, `{}`, []string{"b/x.py"}},
		{"an ignored line and malware on another", []malscanFinding{at(docs, 12), at(bad, 99)}, named(`,"filePath":"a/METADATA","lineNumber":12`), `{}`, []string{"a/METADATA"}},
		{"an ignored range that has the finding", []malscanFinding{at(docs, 12)}, named(`,"filePath":"a/METADATA","lineRange":"10-14"`), `{}`, nil},
		{"an ignored line and a finding without one", []malscanFinding{docs}, named(`,"filePath":"a/METADATA","lineRange":"12"`), `{}`, []string{"a/METADATA"}},
		{"a line range nobody can read", []malscanFinding{at(docs, 12)}, named(`,"filePath":"a/METADATA","lineRange":"12-x"`), `{}`, []string{"a/METADATA"}},
		{"the root manifest is ignored", []malscanFinding{rootManifest}, rule(`"filePath":"./package.json","targetValue":"fp-hook"`), `{}`, nil},
		{"the root manifest is ignored, not that of a package", []malscanFinding{rootManifest, nested}, rule(`"filePath":"package.json","targetValue":"fp-hook"`), `{}`, []string{"node_modules/evil/package.json"}},
		{"one indicator is ignored", []malscanFinding{docs}, named(""), `{}`, nil},
		{"one indicator is ignored, not the other", []malscanFinding{docs, bad}, named(""), `{}`, []string{"a/METADATA"}},
		{"malware only together", []malscanFinding{payload, owner}, "", `{}`, []string{"p/package.json"}},
		{"malware only together, one is ignored", []malscanFinding{payload, owner}, rule(`"targetValue":"fp-` + detect.TriggerNewMaintainer + `"`), `{}`, nil},
		{"evidence is ignored, the rest is malware together", []malscanFinding{hook, payload, owner}, rule(`"targetValue":"fp-hook"`), `{}`, []string{"p/package.json"}},
		{"two indicators on one line, one is ignored", []malscanFinding{at(docs, 1), at(bad, 1)}, named(`,"filePath":"a/METADATA","lineNumber":1`), `{}`, []string{"a/METADATA"}},
		{"a rule for the line names no finding", []malscanFinding{at(docs, 1), at(bad, 1)}, rule(`"filePath":"a/METADATA","lineNumber":1`), `{}`, []string{"a/METADATA"}},
		{"a rule for the line and the rule id names no finding", []malscanFinding{at(docs, 1)}, rule(`"ruleId":"IOC-STIX-MATCH","filePath":"a/METADATA","lineNumber":1`), `{}`, []string{"a/METADATA"}},
		{"a known-bad hash on an ignored line", []malscanFinding{at(docs, 1), badHash}, named(`,"filePath":"a/METADATA","lineNumber":1`), `{}`, []string{"a/METADATA"}},
		{"a known-bad hash and a rule for its line", []malscanFinding{badHash}, rule(`"filePath":"a/METADATA","lineNumber":1`), `{}`, []string{"a/METADATA"}},
		{"a value without the rule id names no finding", []malscanFinding{docs}, rule(`"targetValue":"docs.example"`), `{}`, []string{"a/METADATA"}},
		{"a rule id alone names no finding", []malscanFinding{hook}, rule(`"ruleId":"P-CURL-PIPE"`), `{}`, []string{"p/package.json"}},
		{"an old rule without a category", []malscanFinding{docs}, `{"uuid":"i-3","isActive":true,"sourceKind":"cli_ignore","ruleId":"IOC-STIX-MATCH","targetValue":"docs.example","filePath":"a/METADATA"}`, `{}`, []string{"a/METADATA"}},
		{"a rule of another scanner for the file", []malscanFinding{docs}, `{"uuid":"i-3","isActive":true,"sourceKind":"cli_ignore","category":"secrets","filePath":"a/METADATA"}`, `{}`, []string{"a/METADATA"}},
		{"the fingerprint of another finding", []malscanFinding{docs}, rule(`"targetValue":"fp-hook"`), `{}`, []string{"a/METADATA"}},
	} {
		run := func() *malscanResult {
			return &malscanResult{Malicious: true, MaliciousNote: "before", Findings: append([]malscanFinding(nil), tc.findings...)}
		}
		t.Run(tc.name+"/malscan", func(t *testing.T) {
			curationServer(t, tc.rules, tc.clears)
			res := run()
			dropMalscanFalsePositives(res, t.TempDir(), nil)
			if res.Malicious != (len(tc.blockedOn) > 0) {
				t.Errorf("malicious = %v (%s), want blocked on %v", res.Malicious, res.MaliciousNote, tc.blockedOn)
			}
		})
		t.Run(tc.name+"/block-malware", func(t *testing.T) {
			curationServer(t, tc.rules, tc.clears)
			root := t.TempDir()
			_, labels := finishMalscanForGate(root, nil, run(), nil)
			breach := malscanGateBreach(true, labels)
			if (breach != nil) != (len(tc.blockedOn) > 0) || strings.Join(labels, ",") != strings.Join(tc.blockedOn, ",") {
				t.Errorf("breach %+v on %v, want %v", breach, labels, tc.blockedOn)
			}
			sarif, err := os.ReadFile(filepath.Join(root, ".vulnesis", "malscan.sarif"))
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Runs []struct{ Results []map[string]any }
			}
			if err := json.Unmarshal(sarif, &doc); err != nil {
				t.Fatal(err)
			}
			for _, r := range doc.Runs[0].Results {
				if text, _ := json.Marshal(r); len(tc.blockedOn) == 0 && r["suppressions"] == nil && strings.Contains(string(text), "docs.example") {
					t.Errorf("the report still counts the dropped finding: %s", text)
				}
			}
		})
	}
}

// A file is read and kept once, however many indicators are in it.
func TestOneSamplePerFile(t *testing.T) {
	root := t.TempDir()
	big, small := filepath.Join(root, "a.js"), filepath.Join(root, "b.js")
	if err := os.WriteFile(big, []byte(strings.Repeat("x", malscanSampleMaxBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(small, []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	ev := func(path, value string) iocscan.Evidence {
		return iocscan.Evidence{FilePath: path, IndicatorType: iocscan.TypeDomain, IndicatorValue: value}
	}
	res := &malscanResult{}
	foldTargetIOC(ecosystems.Target{Path: root}, malscanOptions{Root: root}, res, map[string]bool{},
		&iocscan.Report{Evidence: []iocscan.Evidence{ev(big, "a.example"), ev(small, "a.example"), ev(big, "b.example")}}, nil)
	if len(res.IOCs) != 3 {
		t.Fatalf("got %d indicators", len(res.IOCs))
	}
	if a, b := res.IOCs[0].Sample, res.IOCs[2].Sample; a == nil || a != b || cap(a.Content) > malscanSampleMaxBytes*5/4 {
		t.Errorf("the samples of one file are not one capped copy: %p %p", a, b)
	}
	if s := res.IOCs[1].Sample; s == nil || string(s.Content) != "y" {
		t.Errorf("sample of the other file = %+v", s)
	}
}

// A cleared finding is still in the tree. The VEX document says that it was ignored and why,
// and never that it was fixed.
func TestClearedMalwareIsNeverFixed(t *testing.T) {
	const falsePositive = `{"uuid":"i-1","category":"malware","suppressionType":"false_positive","reason":"documentation host","ruleId":"IOC-STIX-MATCH","targetValue":"docs.example","isActive":true,"sourceKind":"cli_ignore"}`
	const accepted = `{"uuid":"i-1","category":"malware","suppressionType":"risk_accepted","reason":"test lab","ruleId":"IOC-STIX-MATCH","targetValue":"docs.example","isActive":true,"sourceKind":"cli_ignore"}`
	docs := iocFinding("a/METADATA", "evidence", "domain", "docs.example")
	docs.Fingerprint = "fp-docs"
	root := t.TempDir()
	vexFile := filepath.Join(root, ".vulnesis", "vex-malscan.openvex.json")
	for _, step := range []struct {
		name, rules, clears string
		findings            []malscanFinding
		want                []string // in the VEX document; nil means that no document is written
	}{
		{"found", "", `{}`, []malscanFinding{docs}, nil},
		{"ignored as a false positive", falsePositive, `{}`, []malscanFinding{docs}, []string{`"not_affected"`, "documentation host", "file:a/METADATA"}},
		{"ignored again", falsePositive, `{}`, []malscanFinding{docs}, nil},
		{"the rule is gone", "", `{}`, []malscanFinding{docs}, []string{`"affected"`}},
		{"risk accepted", accepted, `{}`, []malscanFinding{docs}, []string{`"affected"`, "risk_accepted", "test lab"}},
		{"cleared by curation", "", `{"falsePositiveIocs":[{"type":"domain","value":"docs.example"}]}`, []malscanFinding{docs}, []string{`"under_investigation"`, "curation", "file:a/METADATA"}},
		{"the rule is gone again", "", `{}`, []malscanFinding{docs}, []string{`"affected"`}},
		{"the package is gone", "", `{}`, nil, []string{`"fixed"`}},
	} {
		_ = os.Remove(vexFile)
		curationServer(t, step.rules, step.clears)
		finishMalscanForGate(root, nil, &malscanResult{Findings: append([]malscanFinding(nil), step.findings...)}, nil)
		doc, err := os.ReadFile(vexFile)
		if (err == nil) != (step.want != nil) {
			t.Fatalf("%s: document written = %v\n%s", step.name, err == nil, doc)
		}
		for _, w := range step.want {
			if !strings.Contains(string(doc), w) {
				t.Errorf("%s: no %s in\n%s", step.name, w, doc)
			}
		}
		if len(step.findings) > 0 && strings.Contains(string(doc), `"fixed"`) {
			t.Errorf("%s: called fixed\n%s", step.name, doc)
		}
	}
}

// A rule that comes close is named to the person, with the command that would work. The text of
// a package cannot act in it.
func TestUnnamedMalwareRuleIsReported(t *testing.T) {
	var out strings.Builder
	f := iocFinding("a/it's\x1b[2J.js", "evidence", "url", "https://bad.example/$(id)")
	warnUnnamedMalware(&out, []malscanFinding{f, f, f, f, f, f})
	want := `vulnesis ignore add --category malware --rule IOC-STIX-MATCH --value 'https://bad.example/$(id)' --file 'a/it'\''s` + "\uFFFD" + `[2J.js'`
	if !strings.Contains(out.String(), want) || !strings.Contains(out.String(), "and 1 more") {
		t.Errorf("got\n%s", out.String())
	}
	out.Reset()
	if warnUnnamedMalware(&out, nil); out.Len() != 0 {
		t.Errorf("got %q", out.String())
	}
}

func TestOneRuleForSeveralHitsOnALineIsReported(t *testing.T) {
	hit := clearedMalscanFinding{malscanFinding: malscanFinding{RuleID: "P-CURL-PIPE", File: "a.min.js", StartLine: 1, Fingerprint: "fp-1"}, reason: "Ignored by a rule."}
	other := hit
	other.StartLine, other.Fingerprint = 9, "fp-9"
	dropped := []clearedMalscanFinding{hit, other, hit}
	var out strings.Builder
	noteSharedLines(&out, dropped)
	if want := "  1 ignore rule covers 2 hits of P-CURL-PIPE on one line: a.min.js:1\n"; out.String() != want {
		t.Errorf("got %q, want %q", out.String(), want)
	}
	for i, want := range []string{"Ignored by a rule. The rule covers 2 hits on this line.", "Ignored by a rule.", "Ignored by a rule. The rule covers 2 hits on this line."} {
		if dropped[i].reason != want {
			t.Errorf("%d: got %q, want %q", i, dropped[i].reason, want)
		}
	}
}

// An ignored indicator says so in the JSON output and in the upload, and its file stays here.
func TestIgnoredIndicatorsAreMarked(t *testing.T) {
	sample := &malscanSample{Name: "METADATA", Content: []byte("x"), SHA256: "00"}
	ioc := func(rule, file, value string) malscanIOC {
		return malscanIOC{Type: "domain", Value: value, FilePath: file, RuleID: rule, Sample: sample}
	}
	docs, bad := iocFinding("a/METADATA", "evidence", "domain", "docs.example"), iocFinding("a/METADATA", "evidence", "domain", "bad.example")
	docsAgain := docs
	docsAgain.Fingerprint = "fp-other-line"
	hash := malscanFinding{RuleID: detect.KnownBadHashID, File: "a/METADATA", Snippet: "abc123", Class: string(detect.ClassEvidence)}
	for _, tc := range []struct {
		name          string
		cleared, left []malscanFinding
		iocs          []malscanIOC
		want          []bool
	}{
		{"one of two", []malscanFinding{docs}, []malscanFinding{bad}, []malscanIOC{ioc("IOC-STIX-MATCH", "a/METADATA", "docs.example"), ioc("IOC-STIX-MATCH", "a/METADATA", "bad.example")}, []bool{true, false}},
		{"on one of two lines", []malscanFinding{docs}, []malscanFinding{docsAgain}, []malscanIOC{ioc("IOC-STIX-MATCH", "a/METADATA", "docs.example")}, []bool{false}},
		{"in another file", []malscanFinding{docs}, nil, []malscanIOC{ioc("IOC-STIX-MATCH", "b/x.py", "docs.example")}, []bool{false}},
		{"a hash that is left", []malscanFinding{docs}, []malscanFinding{hash}, []malscanIOC{ioc(detect.KnownBadHashID, "a/METADATA", "abc123")}, []bool{false}},
		{"a hash that is ignored", []malscanFinding{hash}, nil, []malscanIOC{ioc(detect.KnownBadHashID, "a/METADATA", "abc123")}, []bool{true}},
		{"taken from the text, no malware left", []malscanFinding{docs}, nil, []malscanIOC{ioc(malscanExtracted, "a/METADATA", "text.example")}, []bool{true}},
		{"taken from the text, malware left", []malscanFinding{docs}, []malscanFinding{bad}, []malscanIOC{ioc(malscanExtracted, "a/METADATA", "text.example")}, []bool{false}},
	} {
		res := &malscanResult{Findings: tc.left, IOCs: tc.iocs}
		for _, f := range tc.cleared {
			res.cleared = append(res.cleared, clearedMalscanFinding{malscanFinding: f, reason: "test host"})
		}
		markIgnoredIOCs(res)
		sent, shown := malscanToAPIIOCs(res), malscanJSONView(res)["iocs"].([]map[string]any)
		for i, want := range tc.want {
			if sent[i].Ignored != want || (sent[i].SampleBase64 == "") != want || (shown[i]["ignored"] == true) != want || (sent[i].IgnoredWhy == "test host") != want {
				t.Errorf("%s: %s: sent %+v, shown %v, want ignored = %v", tc.name, sent[i].Value, sent[i], shown[i], want)
			}
		}
	}
}

// A scan of a folder that can not be written still gives its result.
func TestClearedFindingWithoutWritableMemory(t *testing.T) {
	const rules = `{"uuid":"i-1","category":"malware","suppressionType":"false_positive","ruleId":"IOC-STIX-MATCH","targetValue":"docs.example","isActive":true,"sourceKind":"cli_ignore"}`
	curationServer(t, rules, `{}`)
	root := t.TempDir()
	// Nothing can be created at the end of this link, and no memory.yaml is found there.
	if err := os.Symlink(filepath.Join(root, "missing", "dir"), filepath.Join(root, ".vulnesis")); err != nil {
		t.Skip(err)
	}
	res := &malscanResult{Findings: []malscanFinding{iocFinding("a/METADATA", "evidence", "domain", "docs.example")}}
	finishMalscanForGate(root, nil, res, nil)
	if len(res.cleared) != 1 {
		t.Errorf("cleared %d", len(res.cleared))
	}
}

// An ignored finding is named, with who ignored it, also one without an indicator.
func TestIgnoredFindingsAreListed(t *testing.T) {
	f := malscanFinding{RuleID: "P-CURL-PIPE", File: "a\x1b[2J/package.json", StartLine: 3, Fingerprint: "fp"}
	cleared := []clearedMalscanFinding{ignoredByRule(f, suppress.Rule{Type: "risk_accepted", Reason: "lab\x1b]0;x", Source: suppress.SourceMemory}), ignoredByRule(f, suppress.Rule{Source: suppress.SourceRemote, Organisation: true})}
	var out strings.Builder
	printIgnored(&out, cleared)
	for _, want := range []string{"P-CURL-PIPE in ", ":3: repository rule. Ignored by a rule (risk_accepted): lab", "organisation rule."} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in %q", want, out.String())
		}
	}
	if strings.Contains(out.String(), "\x1b") {
		t.Errorf("%q", out.String())
	}
	res := &malscanResult{cleared: cleared}
	if listed := malscanJSONView(res)["ignored"].([]map[string]any); len(listed) != 2 || listed[0]["source"] != ignoredByRepository || listed[1]["source"] != ignoredByOrganisation {
		t.Errorf("%v", listed)
	}
	doc, err := buildMalscanSARIFBytes(res, "/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	res.omitIgnored = true
	if without, err := buildMalscanSARIFBytes(res, "/x", nil); err != nil || strings.Contains(string(without), "P-CURL-PIPE") {
		t.Errorf("%v %s", err, without)
	}
	var sarif struct {
		Runs []struct {
			Results []struct {
				RuleID       string `json:"ruleId"`
				Suppressions []struct{ Kind string }
			}
		}
	}
	if err := json.Unmarshal(doc, &sarif); err != nil {
		t.Fatal(err)
	}
	if r := sarif.Runs[0].Results; len(r) != 2 || r[0].RuleID != "P-CURL-PIPE" || len(r[0].Suppressions) != 1 {
		t.Errorf("%s", doc)
	}
}

func TestMalwareRuleNamesAFingerprint(t *testing.T) {
	const fp = "0123456789abcdef0123456789abcdef"
	for _, c := range []struct {
		rule, finding, value, scope string
		ok                          bool
	}{
		{finding: fp, ok: true},
		{finding: "CVE-2024-1"},
		{finding: "x", rule: "R", value: "v"},
		{finding: fp, scope: suppressScopeOrg},
		{finding: fp, value: fp, scope: suppressScopeOrg, ok: true},
		{rule: "R", value: "v", ok: true},
		{value: fp, ok: true},
		{value: "v"},
		{rule: "R"},
	} {
		if err := validateMalwareRule(c.rule, c.finding, c.value, c.scope); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// The report keeps an ignored finding, and our own upload to GitHub leaves it out.
func TestIgnoredMalwareIsNotPublishedToCodeScanning(t *testing.T) {
	left := malscanFinding{RuleID: "P-LEFT", File: "a.js", StartLine: 1, Fingerprint: "1", Level: "error"}
	gone := malscanFinding{RuleID: "P-GONE", File: "b.js", StartLine: 1, Fingerprint: "2", Level: "error"}
	ignored := []clearedMalscanFinding{ignoredByRule(gone, suppress.Rule{Type: "false_positive"})}
	for name, c := range map[string]struct {
		res  *malscanResult
		want int
	}{
		"one of each": {&malscanResult{Findings: []malscanFinding{left}, cleared: ignored}, 1},
		"all ignored": {&malscanResult{cleared: ignored}, 0},
	} {
		doc, err := buildMalscanSARIFBytes(c.res, "/x", nil)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "malscan.sarif")
		if err := os.WriteFile(path, doc, 0o644); err != nil {
			t.Fatal(err)
		}
		log, err := sast.LoadExistingSARIF(path)
		if err != nil {
			t.Fatal(err)
		}
		byKind := codeScanningLogs([]*sast.SARIFLog{log}, nil)
		if len(byKind) != 1 || byKind["malware"] == nil || len(byKind["malware"].Runs) != 1 || len(byKind["malware"].Runs[0].Results) != c.want {
			got, _ := json.Marshal(byKind)
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestCleanMalscanPublishesAsMalware(t *testing.T) {
	load := func(doc []byte) *sast.SARIFLog {
		path := filepath.Join(t.TempDir(), "x.sarif")
		if err := os.WriteFile(path, doc, 0o644); err != nil {
			t.Fatal(err)
		}
		log, err := sast.LoadExistingSARIF(path)
		if err != nil {
			t.Fatal(err)
		}
		return log
	}
	doc, err := buildMalscanSARIFBytes(&malscanResult{omitIgnored: true}, "/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	clean := load(doc)
	other := sast.BuildSARIF([]sast.Finding{{RuleID: "S-1", ArtifactURI: "a.go", StartLine: 1, Level: "error"}}, nil, version)
	for name, c := range map[string]struct {
		logs []*sast.SARIFLog
		want map[string]int // results per kind
	}{
		"alone":       {[]*sast.SARIFLog{clean}, map[string]int{"malware": 0}},
		"beside SAST": {[]*sast.SARIFLog{clean, other}, map[string]int{"malware": 0, "sast": 1}},
	} {
		got := map[string]int{}
		for kind, log := range codeScanningLogs(c.logs, nil) {
			for _, run := range log.Runs {
				got[kind] += len(run.Results)
			}
		}
		if !maps.Equal(got, c.want) {
			t.Errorf("%s: %v", name, got)
		}
	}
}
