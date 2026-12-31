package usage

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/vulnesis/cli/internal/reachability"
)

func TestLevels(t *testing.T) {
	wrapped := func(name string) []string { return []string{`{"name":"` + name + `"}`} }
	tests := []struct {
		what, file, code, eco, pkg string
		functions                  []string
		want                       Level
	}{
		{"module call", "a.js", "const _ = require('lodash')\n_.template(x)", "npm", "lodash", wrapped("lodash.template"), FunctionCalled},
		{"named import", "a.ts", "import { template as t } from 'lodash'\nt(x)", "npm", "lodash", wrapped("template"), FunctionCalled},
		{"named require", "a.js", "const { template } = require('lodash')\ntemplate(x)", "npm", "lodash", wrapped("template"), FunctionCalled},
		{"one file of a package", "a.js", "import template from 'lodash/template'\ntemplate(x)", "npm", "lodash", wrapped("template"), FunctionCalled},
		{"another function", "a.js", "import _ from 'lodash'\n_.map(x)", "npm", "lodash", wrapped("template"), Imported},
		{"import() alone", "a.mjs", "const m = await import('lodash')", "npm", "lodash", nil, Imported},
		{"another package with that start", "a.js", "import x from 'lodash-es'\nx.template()", "npm", "lodash", wrapped("template"), NoImport},
		{"a scope", "a.ts", "import {A} from '@angular/core'\nnew A()", "npm", "@angular/core", wrapped("A.constructor"), FunctionCalled},
		{"the same name, not imported from there", "a.js", "function template() {}\ntemplate()", "npm", "lodash", wrapped("template"), NoImport},
		{"a common method on some value", "a.js", "import q from 'qs'\nfoo.parse(x)", "npm", "qs", wrapped("Thing.parse"), Imported},
		{"no source of that language", "a.go", "package a", "npm", "lodash", nil, NotChecked},
		{"python module", "a.py", "import yaml\nyaml.load(x)", "pypi", "PyYAML", wrapped("yaml.load"), FunctionCalled},
		{"python class", "a.py", "from django.contrib.auth.forms import PasswordResetForm\nPasswordResetForm()", "pypi", "Django", wrapped("PasswordResetForm"), FunctionCalled},
		{"python method", "a.py", "from django.db import models\nq.annotate(x)", "pypi", "Django", wrapped("QuerySet.annotate"), MethodNamed},
		{"python super", "a.py", "import django\nclass A(B):\n  def __init__(self):\n    super().__init__()", "pypi", "Django", wrapped("QuerySet.__init__"), Imported},
		{"a common name on an imported class", "a.py", "from django.db import models\nmodels.values(x)", "pypi", "Django", wrapped("values"), Imported},
		{"a function at the end of a chain", "a.js", "const Joi = require('joi')\nJoi.object({})", "npm", "joi", wrapped("joi.object().rename"), Imported},
		{"a signature", "a.js", "const q = require('qs')\nq.stringify(x)", "npm", "qs", wrapped("stringify(value, options)"), FunctionCalled},
		{"python relative import", "a.py", "from .yaml import load\nload(x)", "pypi", "PyYAML", wrapped("load"), NoImport},
		{"go", "a.go", "package a\nimport \"golang.org/x/net/html\"\nfunc f() { html.Parse(nil) }", "golang", "golang.org/x/net", wrapped("html.Parse"), FunctionCalled},
		{"go with a version", "a.go", "package a\nimport \"github.com/golang-jwt/jwt/v5\"\nfunc f() { jwt.ParseUnverified() }", "golang", "github.com/golang-jwt/jwt/v5", wrapped("ParseUnverified"), FunctionCalled},
		{"go method", "a.go", "package a\nimport \"github.com/gin-gonic/gin\"\nfunc f(c *gin.Context) { c.ClientIP() }", "golang", "github.com/gin-gonic/gin", wrapped("Context.ClientIP"), MethodNamed},
		{"rust use", "a.rs", "use tokio::{io, time::{sleep as nap}};\nfn f() { nap(1); }", "cargo", "tokio", wrapped("sleep"), FunctionCalled},
		{"rust path", "a.rs", "fn f() { serde_json::from_str(x); }", "cargo", "serde-json", wrapped("from_str"), FunctionCalled},
		{"java", "A.java", "import org.apache.commons.lang3.StringUtils;\nclass A { void f() { StringUtils.stripAccents(x); } }", "maven", "org.apache.commons:commons-lang3", wrapped("StringUtils.stripAccents"), FunctionCalled},
		{"ruby is not read", "a.rb", "require 'rack'", "rubygems", "rack", nil, NotChecked},
	}
	for _, tt := range tests {
		t.Run(tt.what, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, tt.file), []byte(tt.code), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := Analyze(context.Background(), dir, []Target{{ID: "x", Ecosystem: tt.eco, Package: tt.pkg, Functions: tt.functions}})
			if err != nil {
				t.Fatal(err)
			}
			if got["x"].Level != tt.want {
				t.Errorf("%s, want %s (%+v)", got["x"].Level, tt.want, got["x"].Sites)
			}
		})
	}
}

// A query that a grammar does not know finds nothing and says nothing, so each one is tried.
func TestQueriesCompile(t *testing.T) {
	for id, l := range languages {
		_, errs := reachability.NewEngine().RunAll(context.Background(), id, []byte("x"), l.queries)
		for i, err := range errs {
			if err != nil {
				t.Errorf("%s: %s: %v", id, l.queries[i], err)
			}
		}
	}
}

func TestVendoredCodeIsNotTheProjects(t *testing.T) {
	dir := t.TempDir()
	at := filepath.Join(dir, "node_modules", "x")
	if err := os.MkdirAll(at, 0o750); err != nil {
		t.Fatal(err)
	}
	for p, code := range map[string]string{filepath.Join(at, "i.js"): "require('lodash').template()", filepath.Join(dir, "a.js"): "f()"} {
		if err := os.WriteFile(p, []byte(code), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Analyze(context.Background(), dir, []Target{{ID: "x", Ecosystem: "npm", Package: "lodash"}})
	if err != nil || got["x"].Level != NoImport {
		t.Errorf("%v %v", got, err)
	}
}
