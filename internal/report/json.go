package report

import (
	"encoding/json"
	"strings"

	"github.com/vulnesis/cli/internal/cdx"
)

// JSONSchema names the shape RenderJSON emits. It changes only by adding fields.
const JSONSchema = "vulnetix/report/v1"

type jsonAdvisory struct {
	ID            string   `json:"id"`
	Severity      string   `json:"severity"`
	Verdict       string   `json:"verdict"`
	Basis         string   `json:"basis"`
	Confidence    string   `json:"confidence"`
	Range         string   `json:"range,omitempty"`
	FixedIn       string   `json:"fixedIn,omitempty"`
	FixedInSource string   `json:"fixedInSource,omitempty"`
	MatchedBy     string   `json:"matchedBy"`
	Detail        string   `json:"detail"`
	Fix           string   `json:"fix,omitempty"`
	FixSource     string   `json:"fixSource,omitempty"`
	KEV           bool     `json:"kev,omitempty"`
	Exploits      int      `json:"exploits,omitempty"`
	CVSS          float64  `json:"cvss,omitempty"`
	Aliases       []string `json:"aliases,omitempty"`
	Signals       []string `json:"signals,omitempty"`
	// CodeUsage is what the project's own code does with the package: function_used, imported or no_import. It is not
	// a reachability verdict. Absent when it was not checked.
	CodeUsage   string `json:"codeUsage,omitempty"`
	CodeUsageAt string `json:"codeUsageAt,omitempty"`
}

type jsonPackage struct {
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	Ecosystem  string         `json:"ecosystem"`
	Purl       string         `json:"purl"`
	Source     string         `json:"source,omitempty"`
	Direct     bool           `json:"direct"`
	Via        []string       `json:"via,omitempty"`
	Group      string         `json:"group"`
	Severity   string         `json:"severity"`
	Fix        jsonFix        `json:"fix"`
	Advisories []jsonAdvisory `json:"advisories"`
	RuledOut   []jsonAdvisory `json:"ruledOut,omitempty"`
}

type jsonFix struct {
	State  string `json:"state"`
	Target string `json:"target,omitempty"`
	Clears int    `json:"clears,omitempty"`
	Of     int    `json:"of,omitempty"`
}

type jsonReport struct {
	Schema   string         `json:"schema"`
	Counts   jsonCounts     `json:"counts"`
	Packages []jsonPackage  `json:"packages"`
	Code     []jsonCode     `json:"code,omitempty"`
	Meta     map[string]any `json:"meta"`
}

type jsonCounts struct {
	Advisories int            `json:"advisories"`
	Packages   int            `json:"packages"`
	ByGroup    map[string]int `json:"byGroup"`
	// Unconfirmed counts the advisories that no gate reads, see Counts.
	Unconfirmed int `json:"notConfirmedByDistribution,omitempty"`
	// Code counts the rule engine's findings, when it ran.
	Code *int `json:"code,omitempty"`
}

// jsonCode is one rule-engine finding (sast, secrets, iac, containers). It
// never carries the matched source, and for a secret not the message either:
// a secret's value is never printed, in any view.
type jsonCode struct {
	RuleID    string `json:"ruleId"`
	Name      string `json:"name,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Severity  string `json:"severity"`
	Path      string `json:"path"`
	Line      int    `json:"line,omitempty"`
	EndLine   int    `json:"endLine,omitempty"`
	Message   string `json:"message,omitempty"`
	CWE       []int  `json:"cwe,omitempty"`
	TestSuite bool   `json:"testSuite,omitempty"`
}

// RenderJSON is the machine-readable view: every package with its group, fix and,
// for each advisory, the verdict and the working behind it. Findings the verdict
// rules out are included under ruledOut; nothing is dropped.
func RenderJSON(r Report) ([]byte, error) {
	return RenderRunJSON(r, nil)
}

// RenderRunJSON is RenderJSON for a whole run: the packages, and when the rule
// engine ran (code is non-nil), its findings under "code". --view json and
// -o json-report print it, so a sast, secrets, iac or containers run has a JSON
// report too rather than an empty package list.
func RenderRunJSON(r Report, code *CodeReport) ([]byte, error) {
	c := r.Counts()
	out := jsonReport{
		Schema: JSONSchema,
		Counts: jsonCounts{Advisories: c.Advisories, Packages: c.Packages, Unconfirmed: c.Unconfirmed, ByGroup: map[string]int{}},
		Meta: map[string]any{
			"scannedPackages": r.Meta.ScannedPackages, "manifests": r.Meta.Manifests,
			"kinds": r.Meta.Kinds, "strict": r.Meta.Strict,
		},
	}
	if len(r.Meta.Unchecked) > 0 {
		out.Meta["unchecked"] = r.Meta.Unchecked
	}
	if len(r.Meta.Unresolved) > 0 {
		out.Meta["unresolved"] = r.Meta.Unresolved
	}
	if len(r.Meta.CooldownNotChecked) > 0 {
		out.Meta["cooldownNotChecked"] = r.Meta.CooldownNotChecked
	}
	if len(r.Meta.VersionLagNotChecked) > 0 {
		out.Meta["versionLagNotChecked"] = r.Meta.VersionLagNotChecked
	}
	if len(r.Meta.NotCompared) > 0 {
		out.Meta["notCompared"] = r.Meta.NotCompared
	}
	if len(r.Meta.LeftOut) > 0 {
		out.Meta["uncheckedAdvisories"] = r.Meta.LeftOut
	}
	for g, n := range c.ByGroup {
		out.Counts.ByGroup[string(g)] = n
	}
	for _, p := range r.Packages {
		jp := jsonPackage{
			Name: p.Name, Version: p.Version, Ecosystem: p.Ecosystem,
			Purl:   cdx.BuildLocalPurl(p.Name, p.Version, p.Ecosystem),
			Source: p.Source, Direct: p.Direct, Via: p.Via, Group: string(p.Group), Severity: p.Severity,
			Fix:        jsonFix{State: fixStateName(p.Fix.State), Target: p.Fix.Target, Clears: p.Fix.Clears, Of: p.Fix.Of},
			Advisories: []jsonAdvisory{},
		}
		for _, a := range p.Advisories {
			jp.Advisories = append(jp.Advisories, toJSONAdvisory(a))
		}
		for _, a := range p.RuledOut {
			jp.RuledOut = append(jp.RuledOut, toJSONAdvisory(a))
		}
		out.Packages = append(out.Packages, jp)
	}
	if out.Packages == nil {
		out.Packages = []jsonPackage{}
	}
	if code != nil {
		n := len(code.Findings)
		secretRun := strings.EqualFold(code.Label, "Secrets")
		out.Counts.Code = &n
		for _, f := range code.Findings {
			jc := jsonCode{
				RuleID: f.RuleID, Name: f.Name, Kind: f.Kind, Severity: f.Severity,
				Path: f.Path, Line: f.Line, EndLine: f.EndLine, CWE: f.CWE, TestSuite: f.TestSuite,
			}
			if !secretRun && !isSecretKind(f.Kind) {
				jc.Message = f.Message
			}
			out.Code = append(out.Code, jc)
		}
	}
	return json.MarshalIndent(out, "", "  ")
}

func toJSONAdvisory(a Advisory) jsonAdvisory {
	ja := jsonAdvisory{
		ID: a.ID, Severity: a.Severity, Verdict: string(a.Verdict.Verdict), Basis: a.Verdict.Basis,
		Confidence: a.Verdict.Confidence, Range: a.Verdict.Range, FixedIn: a.Verdict.FixedIn,
		FixedInSource: a.Verdict.FixedInSource, MatchedBy: a.Verdict.MatchedBy, Detail: a.Verdict.Detail,
		Fix: a.Fix, FixSource: a.FixSource, KEV: a.KEV, Exploits: a.Exploits, CVSS: a.CVSS,
		Aliases: a.AlsoKnownAs, CodeUsage: a.Ev.CodeUsage, CodeUsageAt: a.Ev.CodeUsageAt,
	}
	for _, s := range a.Signals {
		ja.Signals = append(ja.Signals, s.Label)
	}
	return ja
}

func fixStateName(s FixState) string {
	switch s {
	case FixAvailable:
		return "available"
	case FixPartial:
		return "partial"
	case FixNone:
		return "none"
	}
	return "unknown"
}

func isSecretKind(kind string) bool {
	k := strings.ToLower(strings.TrimSpace(kind))
	return k == "secrets" || k == "secret"
}
