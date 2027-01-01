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
		{"go method", "a.go", "package a\nimport \"github.com/gin-gonic/gin\"\nfunc f(c *gin.Context) { c.ClientIP() }", "golang", "github.com/gin-gonic/gin", wrapped("Engine.ClientIP"), MethodNamed},
		{"rust use", "a.rs", "use tokio::{io, time::{sleep as nap}};\nfn f() { nap(1); }", "cargo", "tokio", wrapped("sleep"), FunctionCalled},
		{"rust path", "a.rs", "fn f() { serde_json::from_str(x); }", "cargo", "serde-json", wrapped("from_str"), FunctionCalled},
		{"java", "A.java", "import org.apache.commons.lang3.StringUtils;\nclass A { void f() { StringUtils.stripAccents(x); } }", "maven", "org.apache.commons:commons-lang3", wrapped("StringUtils.stripAccents"), FunctionCalled},
		{"rust type", "a.rs", "struct A { b: Mutex<lru::LruCache<String, u8>> }", "cargo", "lru", nil, Imported},
		{"rust result", "a.rs", "fn f() -> anyhow::Result<u8> { g() }", "cargo", "anyhow", nil, Imported},
		{"rust generic", "a.rs", "fn f() { let b = heapless::Vec::<u8, 50>::new(); }", "cargo", "heapless", nil, Imported},
		{"rust value", "a.rs", "fn f() { let mut zip = zip::read::ZipArchive::new(c)?; zip.extract(d); }", "cargo", "zip", wrapped("ZipArchive::extract"), FunctionCalled},
		{"rust variable with the name of the crate", "a.rs", "fn f() { let mut zip = zip::read::ZipArchive::new(c)?; zip.extract(d); }", "cargo", "zip", wrapped("ZipStreamReader::extract"), MethodNamed},
		{"another class of the module", "a.py", "import jwt\njwt.algorithms.RSAAlgorithm.from_jwk(x)", "pypi", "pyjwt", wrapped("HMACAlgorithm.from_jwk"), MethodNamed},
		{"a function with the name of a method", "a.py", "from django.core.serializers import deserialize\ndeserialize(x)", "pypi", "django", wrapped("BaseGeometryWidget.deserialize"), Imported},
		{"constructor of another class", "a.py", "from rest_framework.serializers import Serializer\nSerializer.__init__(self)", "pypi", "djangorestframework", wrapped("_MediaType.__init__"), Imported},
		{"another ruby class", "a.rb", "Nokogiri::HTML::DocumentFragment.parse(x)", "rubygems", "nokogiri", wrapped("CSS::Parser#parse"), Imported},
		{"a value of the package", "a.js", "const AdmZip = require('adm-zip')\nconst zip = new AdmZip(x)\nzip.extractAllTo(y)", "npm", "adm-zip", wrapped("extractAllTo"), FunctionCalled},
		{"a value of another class", "a.js", "import {A, B} from 'x'\nconst b = new B()\nb.doThing()", "npm", "x", wrapped("A.doThing"), MethodNamed},
		{"a value of something else", "a.js", "import {A} from 'x'\nconst b = new Map()\nb.get()", "npm", "x", wrapped("A.get"), Imported},
		{"python value", "a.py", "from jinja2 import Environment\ne = Environment()\ne.from_string(x)", "pypi", "Jinja2", wrapped("Environment.from_string"), FunctionCalled},
		{"go parameter", "a.go", "package a\nimport \"github.com/gin-gonic/gin\"\nfunc f(c *gin.Context) { c.ClientIP() }", "golang", "github.com/gin-gonic/gin", wrapped("Context.ClientIP"), FunctionCalled},
		{"java variable", "A.java", "import com.fasterxml.jackson.databind.ObjectMapper;\nclass A { ObjectMapper m; void f() { m.readValue(x); } }", "maven", "com.fasterxml.jackson.core:jackson-databind", wrapped("ObjectMapper.readValue"), FunctionCalled},
		{"php without a lock file", "a.php", "<?php\nuse Twig\\Environment;", "composer", "twig/twig", nil, NotChecked},
		{"ruby require", "a.rb", "require 'nokogiri'\nNokogiri.parse(x)", "rubygems", "nokogiri", wrapped("Nokogiri.scrub"), Imported},
		{"ruby constant", "a.rb", "Loofah.scrub_fragment(x)", "rubygems", "loofah", wrapped("Loofah.scrub_fragment"), FunctionCalled},
		{"rails", "a.rb", "class A < ActionController::Base\nend", "rubygems", "actionpack", nil, Imported},
		{"gem with a dash", "a.rb", "Rack::Session::Cookie.new(x)", "rubygems", "rack-session", nil, Imported},
		{"rack is not rack-session", "a.rb", "Rack::Utils.parse_query(x)", "rubygems", "rack-session", nil, NoImport},
		{"gem with another name", "a.rb", "Concurrent::Map.new", "rubygems", "concurrent-ruby", nil, Imported},
		{"used through a method of Rails", "a.rb", "class A < B\nhas_one_attached :x\nend", "rubygems", "activestorage", nil, NotChecked},
		{"a guessed gem name", "a.rb", "Foo.bar(x)", "rubygems", "foo-thing", nil, NotChecked},
		{"a guessed python name", "a.py", "import foo", "pypi", "foo-client", nil, NotChecked},
		{"a guessed .NET name", "a.cs", "using Foo;", "nuget", "Foo.Extensions", nil, NotChecked},
		{"rack is not Racket", "a.rb", "Racket.new", "rubygems", "rack", nil, NoImport},
		{"another gem", "a.rb", "Foo.scrub_fragment(x)", "rubygems", "loofah", wrapped("Loofah.scrub_fragment"), NoImport},
		{"dotnet", "a.cs", "using Newtonsoft.Json;\nclass A { void F() { JsonConvert.DeserializeObject(x); } }", "nuget", "Newtonsoft.Json", wrapped("JsonConvert.DeserializeObject"), FunctionCalled},
		{"dotnet variable", "a.cs", "using RestSharp;\nclass A { void F(RestClient c) { c.Execute(x); } }", "nuget", "RestSharp", wrapped("RestClient.Execute"), FunctionCalled},
		{"dotnet, another class", "a.cs", "using RestSharp;\nclass A { void F(Runner c) { c.Execute(x); } }", "nuget", "RestSharp", wrapped("RestClient.Execute"), MethodNamed},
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

func TestPHPReadsTheLockFile(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"composer.lock": `{"packages":[{"name":"twig/twig","autoload":{"psr-4":{"Twig\\\\":"src/"}}},{"name":"a/b","autoload":{"psr-4":[]}}]}`,
		"a.php":         "<?php\nuse Twig\\{Loader\\ArrayLoader, Environment as Env};\n$t = new Env($l);\n$t->createTemplate($x);",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Analyze(context.Background(), dir, []Target{
		{ID: "called", Ecosystem: "composer", Package: "twig/twig", Functions: []string{"Environment::createTemplate"}},
		{ID: "unknown", Ecosystem: "composer", Package: "a/b"},
	})
	if err != nil || got["called"].Level != FunctionCalled || got["unknown"].Level != NotChecked {
		t.Errorf("%v %v", got, err)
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

func TestSourceFolderCalledTarget(t *testing.T) {
	dir := t.TempDir()
	for p, code := range map[string]string{
		"event/target/a.go": "package target\nimport \"example.com/m/mqtt\"\nvar _ = mqtt.X",
		"rust/Cargo.toml":   "", "rust/target/b.go": "package b\nimport \"example.com/m/built\"\nvar _ = built.X",
	} {
		p = filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(code), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Analyze(context.Background(), dir, []Target{{ID: "source", Ecosystem: "golang", Package: "example.com/m/mqtt"}, {ID: "built", Ecosystem: "golang", Package: "example.com/m/built"}})
	if err != nil || got["source"].Level != Imported || got["built"].Level != NoImport {
		t.Errorf("%v %v", got, err)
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

// A project often has files beside the ones that are parsed. An import that stands only there is an import.
func TestFilesOfOtherKinds(t *testing.T) {
	tests := []struct {
		file, code, beside, eco, pkg string
		want                         Level
		line                         int
	}{
		{"App.vue", "<template>\n <p/>\n</template>\n<script setup lang=\"ts\">\nimport axios from 'axios'\naxios.get(1)\n</script>", "m.ts", "npm", "axios", FunctionCalled, 6},
		{"App.svelte", "<script>\n import axios from 'axios'\n</script>\n<p>it's</p>", "m.ts", "npm", "axios", Imported, 2},
		{"page.astro", "---\nimport axios from 'axios'\n---\n<p>don't</p>", "m.ts", "npm", "axios", Imported, 2},
		{"App.vue", "<template>import axios from 'axios'</template>", "m.ts", "npm", "axios", NoImport, 0},
		{"page.mdx", "import x from 'axios'", "m.ts", "npm", "axios", NotChecked, 0},
		{"page.mdx", "import x from 'axios-retry'", "m.ts", "npm", "axios", NoImport, 0},
		{"a.ipynb", `{"source": ["import os, yaml\\n"]}`, "m.py", "pypi", "PyYAML", NotChecked, 0},
		{"a.ipynb", `{"source": ["import os\\n"]}`, "m.py", "pypi", "PyYAML", NoImport, 0},
		{"A.kt", "import org.apache.logging.log4j.core.Logger", "B.java", "maven", "org.apache.logging.log4j:log4j-core", NotChecked, 0},
		{"a.html.erb", "<%= Loofah.fragment(x) %>", "b.rb", "rubygems", "loofah", NotChecked, 0},
		{"a.html.erb", "<%= Other.fragment(x) %>", "b.rb", "rubygems", "loofah", NoImport, 0},
		{"a.templ", `import "github.com/a/b/c"`, "b.go", "golang", "github.com/a/b", NotChecked, 0},
	}
	beside := map[string]string{"m.ts": "f()", "m.py": "f()", "B.java": "class B { void f() { g(); } }", "b.rb": "f(1)", "b.go": "package b\nfunc f() { g() }"}
	for _, tt := range tests {
		t.Run(tt.file+" "+tt.pkg, func(t *testing.T) {
			dir := t.TempDir()
			for name, code := range map[string]string{tt.file: tt.code, tt.beside: beside[tt.beside]} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(code), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := Analyze(context.Background(), dir, []Target{{ID: "x", Ecosystem: tt.eco, Package: tt.pkg, Functions: []string{"axios.get"}}})
			if err != nil {
				t.Fatal(err)
			}
			if r := got["x"]; r.Level != tt.want || tt.line > 0 && r.Sites[0].Line != tt.line {
				t.Errorf("%s %+v, want %s in line %d", r.Level, r.Sites, tt.want, tt.line)
			}
		})
	}
}
