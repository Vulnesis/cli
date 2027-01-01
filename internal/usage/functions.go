package usage

import (
	"encoding/json"
	"regexp"
	"strings"
	"unicode"
)

// function is a vulnerable function as a record names it, taken apart.
type function struct {
	full  string
	owner string // the class or type, "" for a function of the package
	last  string // the name that a caller writes
}

func (f function) isConstructor() bool {
	return f.last == "__init__" || f.last == "constructor" || f.last == "<init>" || f.last == f.owner
}

// common are method names of the built-in types, or of nearly every library. They say nothing about whose method it is.
var common = map[string]bool{
	"get": true, "set": true, "add": true, "remove": true, "delete": true, "update": true, "create": true, "save": true, "load": true,
	"open": true, "close": true, "read": true, "write": true, "send": true, "run": true, "start": true, "stop": true, "init": true,
	"push": true, "pop": true, "map": true, "filter": true, "forEach": true, "reduce": true, "find": true, "join": true, "split": true,
	"replace": true, "match": true, "test": true, "exec": true, "parse": true, "format": true, "toString": true, "on": true, "emit": true,
	"apply": true, "call": true, "bind": true, "then": true, "catch": true, "end": true, "next": true, "keys": true, "values": true, "items": true,
	"append": true, "extend": true, "insert": true, "copy": true, "clear": true, "index": true, "count": true, "sort": true, "Close": true,
	"Get": true, "Set": true, "Read": true, "Write": true, "String": true, "Error": true, "Run": true, "New": true, "equals": true, "hashCode": true,
	"clone": true, "new": true, "len": true, "unwrap": true, "into": true, "from": true, "process": true, "execute": true, "handle": true, "decode": true, "encode": true,
}

// arguments are what a name has in brackets, also in the middle: joi.object().rename
var arguments = regexp.MustCompile(`\([^()]*\)`)

// parseFunctions reads the names of a record. The API gives most as the text of a JSON object with a name.
func parseFunctions(names []string) []function {
	var out []function
	seen := map[string]bool{}
	for _, name := range names {
		if f, ok := parseFunction(name); ok && !seen[f.owner+"."+f.last] {
			seen[f.owner+"."+f.last] = true
			out = append(out, f)
		}
	}
	return out
}

func parseFunction(name string) (function, bool) {
	name = strings.TrimSpace(name)
	if strings.HasPrefix(name, "{") {
		var o struct {
			Name string `json:"name"`
		}
		if json.Unmarshal([]byte(name), &o) != nil {
			return function{}, false
		}
		name = strings.TrimSpace(o.Name)
	}
	full := name
	name = arguments.ReplaceAllString(name, "")
	name = strings.NewReplacer("::", ".", "#", ".", "->", ".", ".prototype.", ".").Replace(name)
	name = strings.Trim(name, ". *&")
	if name == "" || strings.ContainsFunc(name, func(r rune) bool {
		return r != '.' && r != '_' && r != '$' && r != '<' && r != '>' && r != '/' && r != '-' && r != '@' && !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		return function{}, false // a sentence, not a name
	}
	f := function{full: full}
	parts := strings.Split(name[strings.LastIndexByte(name, '/')+1:], ".")
	f.last = parts[len(parts)-1]
	if len(parts) > 1 {
		// The owner is a class when it starts with a capital; a lower-case one is a module or the package.
		if owner := parts[len(parts)-2]; strings.Trim(owner, "_") != "" && unicode.IsUpper([]rune(strings.TrimLeft(owner, "_"))[0]) {
			f.owner = owner
		}
	}
	return f, f.last != ""
}
