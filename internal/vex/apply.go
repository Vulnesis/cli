package vex

import (
	"fmt"
	"maps"
	"slices"
	"sort"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"
	"github.com/vulnesis/cli/internal/cdx"
)

// apply.go folds matched statements onto a CycloneDX document.
//
// The governing rule: a suppressed finding is annotated, never deleted. A VEX
// statement is an argument that a vulnerability does not apply — it is not
// evidence the vulnerability was never there, and a document that quietly loses
// the entry cannot be audited, cannot be re-evaluated when the statement
// expires, and cannot tell a reader why the count went down. So the entry stays
// with an analysis block naming the status, the justification and the document
// that asserted it, and the counts report total, effective and suppressed
// separately.

// statusToCDXState maps a VEX status onto a CycloneDX analysis state.
//
// under_investigation has no CycloneDX equivalent by that name — the state is
// spelled in_triage — and emitting the OpenVEX spelling would fail schema
// validation, which is exactly the bug the shared writer was created to stop.
var statusToCDXState = map[Status]string{
	StatusNotAffected:        "not_affected",
	StatusAffected:           "exploitable",
	StatusFixed:              "resolved",
	StatusUnderInvestigation: "in_triage",
}

// Property names recording VEX provenance on an annotated vulnerability.
//
// Provenance is not decoration. Once a finding is suppressed, the only
// remaining question a reader has is "who said so, and on what grounds" — and
// without these the answer is nowhere in the document.
const (
	PropVEXSource  = "vulnetix:vex/source"
	PropVEXAuthor  = "vulnetix:vex/author"
	PropVEXBasis   = "vulnetix:vex/match-basis"
	PropVEXExplain = "vulnetix:vex/explain"
	PropVEXDocID   = "vulnetix:vex/document-id"
)

// Result reports what applying a statement set did.
type Result struct {
	// Total is every vulnerability entry considered.
	Total int `json:"total"`
	// Effective is the count still live after VEX.
	Effective int `json:"effective"`
	// Suppressed is the count a not_affected or fixed statement closed.
	Suppressed int `json:"suppressed"`
	// Annotated is the count that gained an analysis block without being
	// suppressed — an `affected` statement adds an action statement, which is
	// useful, but does not close anything.
	Annotated int `json:"annotated"`
	// Applied lists each finding a statement reached, for reporting.
	Applied []AppliedStatement `json:"applied,omitempty"`
	// Unmatched is the number of statements that matched no finding. A high
	// count usually means the documents are about a different product, which
	// is worth telling the user rather than silently doing nothing.
	Unmatched int `json:"unmatchedStatements"`
}

// AffectedPackage is one package of a vulnerability entry.
type AffectedPackage struct {
	Purl    string
	Name    string
	Version string
}

// AppliedStatement records one statement reaching one finding.
type AppliedStatement struct {
	VulnID     string     `json:"vulnId"`
	Purl       string     `json:"purl,omitempty"`
	Status     Status     `json:"status"`
	Suppressed bool       `json:"suppressed"`
	Basis      MatchBasis `json:"basis"`
	Explain    string     `json:"explain"`
	Source     string     `json:"source,omitempty"`
	// Packages are the ones the statement reached, and no others.
	Packages []AffectedPackage `json:"-"`

	// What the statement itself says, for a document written from it. It is not
	// part of the JSON report.
	Justification   string `json:"-"`
	ImpactStatement string `json:"-"`
	ActionStatement string `json:"-"`
}

// SuppressedIDs returns the vulnerability ids VEX closed.
func (r *Result) SuppressedIDs() []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range r.Applied {
		if a.Suppressed && !seen[a.VulnID] {
			seen[a.VulnID] = true
			out = append(out, a.VulnID)
		}
	}
	sort.Strings(out)
	return out
}

// Apply folds a statement set into a BOM's vulnerability entries.
//
// The BOM is modified in place: each matched entry gains an analysis block and
// provenance properties. An entry of which only some packages match is split
// (matchEntry). Nothing is removed.
func Apply(bom *cdx.BOM, set *Set) *Result {
	res := &Result{}
	if bom == nil || set.Empty() {
		if bom != nil {
			res.Total = len(bom.Vulnerabilities)
			res.Effective = res.Total
		}
		return res
	}

	purlByRef, nameVerByRef := componentIndex(bom)

	matchedStatements := map[string]bool{}

	entries := make([]cdx.Vulnerability, 0, len(bom.Vulnerabilities))
	for i := range bom.Vulnerabilities {
		for _, part := range matchEntry(&bom.Vulnerabilities[i], set, purlByRef, nameVerByRef) {
			v := part.entry
			if !part.matched {
				res.Effective++
				entries = append(entries, v)
				continue
			}

			best := part.match
			annotate(&v, best)
			entries = append(entries, v)
			matchedStatements[statementKey(best.Statement)] = true

			res.Applied = append(res.Applied, AppliedStatement{
				VulnID:     v.ID,
				Purl:       firstPurl(part.packages),
				Status:     best.Statement.Status,
				Suppressed: best.Suppresses(),
				Basis:      best.Basis,
				Explain:    best.Explain,
				Source:     best.Statement.Source.Path,
				Packages:   part.packages,

				Justification:   best.Statement.Justification,
				ImpactStatement: best.Statement.ImpactStatement,
				ActionStatement: best.Statement.ActionStatement,
			})
			if best.Suppresses() {
				res.Suppressed++
			} else {
				res.Annotated++
				res.Effective++
			}
		}
	}
	bom.Vulnerabilities = entries
	res.Total = len(entries)

	for _, st := range set.Statements() {
		// The console holds every statement of the organisation for this
		// repository, so most match nothing here and that says nothing about
		// the document being about another product.
		if st.Source.Format == FormatConsole {
			continue
		}
		if !matchedStatements[statementKey(st)] {
			res.Unmatched++
		}
	}
	return res
}

// componentIndex maps each bom-ref to its purl and its name and version, so an
// `affects` ref resolves to a product identity a statement can be matched against.
func componentIndex(bom *cdx.BOM) (purlByRef map[string]string, nameVerByRef map[string][2]string) {
	purlByRef = make(map[string]string, len(bom.Components))
	nameVerByRef = make(map[string][2]string, len(bom.Components))
	for i := range bom.Components {
		c := &bom.Components[i]
		if c.BOMRef == "" {
			continue
		}
		if c.Purl != "" {
			purlByRef[c.BOMRef] = c.Purl
		}
		nameVerByRef[c.BOMRef] = [2]string{c.Name, c.Version}
	}
	return purlByRef, nameVerByRef
}

// entryPart is the packages of one entry that a single statement reaches, or
// those that none does.
type entryPart struct {
	entry    cdx.Vulnerability
	packages []AffectedPackage
	match    Match
	matched  bool
}

// matchEntry matches each package an entry affects by itself, and gives back
// the entry in as many parts as there are different answers.
//
// A statement speaks about the packages it names. An entry has one analysis for
// everything it affects, so an entry that names a cleared package and another
// one is split: written on the whole entry, the statement would clear both.
// An entry whose packages all get the same answer stays as it is.
func matchEntry(
	v *cdx.Vulnerability,
	set *Set,
	purlByRef map[string]string,
	nameVerByRef map[string][2]string,
) []entryPart {
	if len(v.Affects) == 0 {
		m, ok := set.Match(Finding{VulnID: v.ID})
		return []entryPart{{entry: *v, match: m, matched: ok}}
	}

	var parts []entryPart
	byAnswer := map[string]int{}
	for _, a := range v.Affects {
		p := affectedPackage(a.Ref, purlByRef, nameVerByRef)
		m, ok := set.Match(Finding{VulnID: v.ID, Purl: p.Purl, Name: p.Name, Version: p.Version})
		answer := ""
		if ok {
			answer = statementKey(m.Statement) + "\x00" + m.Statement.Justification + "\x00" + m.Statement.Timestamp.String()
		}
		i, seen := byAnswer[answer]
		if !seen {
			i = len(parts)
			byAnswer[answer] = i
			parts = append(parts, entryPart{entry: *v, match: m, matched: ok})
			parts[i].entry.Affects = nil
		}
		if ok && better(m, parts[i].match) {
			parts[i].match = m
		}
		parts[i].entry.Affects = append(parts[i].entry.Affects, a)
		parts[i].packages = append(parts[i].packages, p)
	}
	for i := 1; i < len(parts); i++ {
		e := &parts[i].entry
		// Each part is annotated on its own, so it shares nothing with the first.
		e.Properties = slices.Clone(e.Properties)
		e.Extra = maps.Clone(e.Extra)
		if e.BOMRef != "" {
			e.BOMRef = fmt.Sprintf("%s#vex-%d", e.BOMRef, i+1)
		}
	}
	return parts
}

// affectedPackage resolves an `affects` ref to the package it stands for.
func affectedPackage(ref string, purlByRef map[string]string, nameVerByRef map[string][2]string) AffectedPackage {
	p := AffectedPackage{Purl: purlByRef[ref]}
	if p.Purl == "" && isPurl(ref) {
		p.Purl = ref
	}
	if nv, ok := nameVerByRef[ref]; ok {
		p.Name, p.Version = nv[0], nv[1]
	}
	if p.Version == "" {
		p.Version = purlVersion(p.Purl)
	}
	return p
}

// annotate writes the analysis block and provenance onto an entry.
func annotate(v *cdx.Vulnerability, m Match) {
	st := m.Statement
	state := statusToCDXState[st.Status]
	if state == "" {
		// An unmapped status must not be written into the schema-constrained
		// state field. in_triage is the honest fallback: something was said,
		// but not something this CLI can render as a verdict.
		state = "in_triage"
	}

	analysis := &cdx.Analysis{State: state, Detail: firstNonEmpty(st.ImpactStatement, st.ActionStatement)}
	// justification is only meaningful for not_affected; putting it anywhere
	// else fails CycloneDX schema validation.
	if st.Status == StatusNotAffected {
		cdx.AddJustification(analysis, st.Justification)
	}
	v.Analysis = analysis

	setProp(v, PropVEXSource, st.Source.Path)
	setProp(v, PropVEXAuthor, st.Source.Author)
	setProp(v, PropVEXBasis, string(m.Basis))
	setProp(v, PropVEXExplain, m.Explain)
	setProp(v, PropVEXDocID, st.Source.DocumentID)
}

// setProp writes or replaces a namespaced property on an entry.
//
// Upsert, not append: applying VEX twice to one document must leave one
// provenance property per name, or the entry asserts two different bases for the
// same suppression and a consumer picks between them arbitrarily.
func setProp(v *cdx.Vulnerability, name, value string) {
	if value == "" {
		return
	}
	v.Properties = cyclonedx.SetProperty(v.Properties, name, value)
}

// firstPurl is the purl a report names for a statement that reached several packages.
func firstPurl(packages []AffectedPackage) string {
	for _, p := range packages {
		if p.Purl != "" {
			return p.Purl
		}
	}
	return ""
}

func isPurl(s string) bool { return len(s) > 4 && s[:4] == "pkg:" }

// statementKey identifies a statement for the unmatched tally.
func statementKey(st Statement) string {
	key := st.Source.Path + "\x00" + st.VulnID + "\x00" + string(st.Status)
	for _, p := range st.Products {
		key += "\x00" + firstNonEmpty(p.Purl, p.ID)
	}
	return key
}
