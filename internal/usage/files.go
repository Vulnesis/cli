package usage

import (
	"context"
	"path"
	"regexp"
	"strings"

	"github.com/vulnesis/cli/internal/reachability"
	"github.com/vulnesis/cli/internal/treesitter"
)

// imported is one name that an import brings into a file.
type imported struct {
	spec  string // the module, as written
	local string // how the file calls it, "" when it is imported for its effect alone
	name  string // what it is called in the module, "" when local is the module itself
	line  int
}

type call struct {
	receiver string
	name     string
	line     int
}

type fileFacts struct {
	path, family string
	imports      []imported
	calls        []call
}

// language is how the imports and calls of one language are read. The queries give @spec with
// @local or @name and @local, and @call with @receiver.
type language struct {
	family  string
	queries []string
}

var js = &language{familyJS, []string{
	`(import_statement source: (string) @spec)`,
	`(import_statement (import_clause (identifier) @local) source: (string) @spec)`,
	`(import_statement (import_clause (namespace_import (identifier) @local)) source: (string) @spec)`,
	`(import_statement (import_clause (named_imports (import_specifier name: (identifier) @name alias: (identifier) @local))) source: (string) @spec)`,
	`(import_statement (import_clause (named_imports (import_specifier name: (identifier) @name !alias))) source: (string) @spec)`,
	`(export_statement source: (string) @spec)`,
	`(call_expression function: (identifier) @require arguments: (arguments . (string) @spec))`,
	`(call_expression function: (import) arguments: (arguments . (string) @spec))`,
	`(variable_declarator name: (identifier) @local value: (call_expression function: (identifier) @require arguments: (arguments . (string) @spec)))`,
	`(variable_declarator name: (object_pattern (shorthand_property_identifier_pattern) @name) value: (call_expression function: (identifier) @require arguments: (arguments . (string) @spec)))`,
	`(variable_declarator name: (object_pattern (pair_pattern key: (property_identifier) @name value: (identifier) @local)) value: (call_expression function: (identifier) @require arguments: (arguments . (string) @spec)))`,
	`(variable_declarator name: (identifier) @local value: (member_expression object: (call_expression function: (identifier) @require arguments: (arguments . (string) @spec)) property: (property_identifier) @name))`,
	`(call_expression function: (identifier) @call)`,
	`(call_expression function: (member_expression object: (_) @receiver property: (property_identifier) @call))`,
	`(new_expression constructor: (identifier) @call)`,
	`(new_expression constructor: (member_expression object: (_) @receiver property: (property_identifier) @call))`,
}}

var languages = map[treesitter.LanguageID]*language{
	treesitter.LangJavaScript: js,
	treesitter.LangTypeScript: js,
	treesitter.LangTSX:        js,
	treesitter.LangPython: {familyPython, []string{
		`(import_statement name: (dotted_name) @spec)`,
		`(import_statement name: (aliased_import name: (dotted_name) @spec alias: (identifier) @local))`,
		`(import_from_statement module_name: (dotted_name) @spec)`,
		`(import_from_statement module_name: (dotted_name) @spec name: (dotted_name) @name)`,
		`(import_from_statement module_name: (dotted_name) @spec name: (aliased_import name: (dotted_name) @name alias: (identifier) @local))`,
		`(call function: (identifier) @call)`,
		`(call function: (attribute object: (_) @receiver attribute: (identifier) @call))`,
	}},
	treesitter.LangGo: {familyGo, []string{
		`(import_spec !name path: (interpreted_string_literal) @spec)`,
		`(import_spec name: (_) @local path: (interpreted_string_literal) @spec)`,
		`(call_expression function: (identifier) @call)`,
		`(call_expression function: (selector_expression operand: (_) @receiver field: (field_identifier) @call))`,
	}},
	treesitter.LangRust: {familyRust, []string{
		`(use_declaration argument: (_) @use)`,
		`(call_expression function: (identifier) @call)`,
		`(call_expression function: (scoped_identifier path: (_) @receiver name: (identifier) @call))`,
		`(call_expression function: (field_expression value: (_) @receiver field: (field_identifier) @call))`,
	}},
	treesitter.LangJava: {familyJava, []string{
		`(import_declaration (scoped_identifier) @spec)`,
		`(method_invocation !object name: (identifier) @call)`,
		`(method_invocation object: (_) @receiver name: (identifier) @call)`,
		`(object_creation_expression type: (type_identifier) @call)`,
	}},
}

var goVersion = regexp.MustCompile(`^v[0-9]+$`)

// goName is the name that an import has without another one: the last part of its path, without a version.
func goName(spec string) string {
	base := path.Base(spec)
	if goVersion.MatchString(base) {
		base = path.Base(path.Dir(spec))
	}
	if i := strings.Index(base, ".v"); i > 0 { // gopkg.in/yaml.v3
		base = base[:i]
	}
	return strings.TrimSuffix(strings.TrimPrefix(base, "go-"), "-go")
}

func lastPart(s, sep string) string { return s[strings.LastIndex(s, sep)+len(sep):] }

func readFile(ctx context.Context, engine *reachability.Engine, id treesitter.LanguageID, src []byte) *fileFacts {
	l := languages[id]
	if l == nil {
		return nil
	}
	matches, errs := engine.RunAll(ctx, id, src, l.queries)
	f, ran := &fileFacts{family: l.family}, false
	for i, found := range matches {
		if errs[i] != nil {
			continue
		}
		ran = true
		for _, m := range found {
			c := m.Captures
			if r := c["require"]; r != "" && r != "require" {
				continue
			}
			if name := c["call"]; name != "" {
				receiver := c["receiver"]
				if len(receiver) > 200 {
					receiver = receiver[:200]
				}
				f.calls = append(f.calls, call{receiver: strings.TrimSpace(receiver), name: name, line: m.StartLine})
				if l.family == familyRust && receiver != "" && !strings.ContainsAny(receiver, ".( \n") {
					// a path from the crate, without a use
					crate, _, _ := strings.Cut(receiver, "::")
					f.imports = append(f.imports, imported{spec: receiver, local: crate, line: m.StartLine})
				}
				continue
			}
			if use := c["use"]; use != "" {
				for _, im := range rustUses("", use) {
					im.line = m.StartLine
					f.imports = append(f.imports, im)
				}
				continue
			}
			im := imported{spec: strings.Trim(strings.TrimSpace(c["spec"]), "\"'`"), local: c["local"], name: c["name"], line: m.StartLine}
			if im.spec == "" {
				continue
			}
			switch {
			case l.family == familyGo && im.local == "":
				im.local = goName(im.spec)
			case l.family == familyJava:
				im.name = lastPart(im.spec, ".")
				im.local = im.name
			case l.family == familyPython && im.name == "" && im.local == "":
				im.local, _, _ = strings.Cut(im.spec, ".") // import a.b is used as a.b.c()
			case im.name != "" && im.local == "":
				im.local = im.name
			}
			f.imports = append(f.imports, im)
		}
	}
	if !ran {
		return nil
	}
	return f
}

// rustUses takes `a::{b, c::d as e}` apart.
func rustUses(prefix, use string) []imported {
	use = strings.TrimSpace(use)
	if open := strings.IndexByte(use, '{'); open >= 0 && strings.HasSuffix(use, "}") {
		prefix += use[:open]
		var out []imported
		depth, from, inner := 0, 0, use[open+1:len(use)-1]
		for i, r := range inner + "," {
			switch {
			case r == '{':
				depth++
			case r == '}':
				depth--
			case r == ',' && depth == 0:
				if part := strings.TrimSpace(inner[from:min(i, len(inner))]); part != "" {
					out = append(out, rustUses(prefix, part)...)
				}
				from = i + 1
			}
		}
		return out
	}
	full, local, _ := strings.Cut(prefix+use, " as ")
	full = strings.TrimPrefix(strings.TrimSpace(full), "::")
	if local = strings.TrimSpace(local); local == "" {
		local = lastPart(full, "::")
	}
	im := imported{spec: full, local: local}
	if strings.Contains(full, "::") {
		im.name = lastPart(full, "::")
	}
	return []imported{im}
}
