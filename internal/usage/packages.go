package usage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

// The families of languages whose imports name packages.
const (
	familyJS     = "js"
	familyPython = "python"
	familyGo     = "go"
	familyRust   = "rust"
	familyJava   = "java"
	familyRuby   = "ruby"
	familyPHP    = "php"
	familyDotNet = "dotnet"
)

// pythonModules are packages that are imported under another name than the one they are installed by.
var pythonModules = map[string][]string{
	"pyyaml": {"yaml"}, "pillow": {"PIL"}, "beautifulsoup4": {"bs4"}, "scikit-learn": {"sklearn"}, "python-dateutil": {"dateutil"},
	"opencv-python": {"cv2"}, "opencv-python-headless": {"cv2"}, "djangorestframework": {"rest_framework"}, "pyjwt": {"jwt"},
	"pycrypto": {"Crypto"}, "pycryptodome": {"Crypto"}, "pycryptodomex": {"Cryptodome"}, "attrs": {"attr", "attrs"}, "protobuf": {"google.protobuf"},
	"python-jose": {"jose"}, "mysqlclient": {"MySQLdb"}, "psycopg2-binary": {"psycopg2"}, "pyopenssl": {"OpenSSL"}, "gitpython": {"git"},
	"python-multipart": {"multipart", "python_multipart"}, "setuptools": {"setuptools", "pkg_resources"}, "msgpack-python": {"msgpack"},
	"python-dotenv": {"dotenv"}, "pymysql": {"pymysql"}, "ruamel-yaml": {"ruamel.yaml"}, "pynacl": {"nacl"}, "django-cors-headers": {"corsheaders"},
	"grpcio": {"grpc"}, "python-magic": {"magic"}, "scikit-image": {"skimage"}, "pyzmq": {"zmq"}, "dnspython": {"dns"}, "pysaml2": {"saml2"},
	"python-ldap": {"ldap"}, "faiss-cpu": {"faiss"}, "langchain-core": {"langchain_core"}, "llama-index-core": {"llama_index.core"}, "social-auth-core": {"social_core"},
	"django-allauth": {"allauth"}, "strawberry-graphql": {"strawberry"}, "opentelemetry-api": {"opentelemetry"}, "pymongo": {"pymongo", "bson", "gridfs"},
	"pdfminer-six": {"pdfminer"}, "python-json-logger": {"pythonjsonlogger"}, "azure-core": {"azure.core"}, "fonttools": {"fontTools"},
	"lxml-html-clean": {"lxml_html_clean", "lxml.html.clean"}, "sqlalchemy": {"sqlalchemy"},
}

// loadedElsewhere are Python packages that are run or loaded, not imported.
var loadedElsewhere = map[string]bool{"pip": true, "wheel": true, "gunicorn": true, "uvicorn": true, "waitress": true, "uwsgi": true, "black": true, "virtualenv": true,
	"uv": true, "granian": true, "daphne": true, "mkdocs-material": true, "pymdown-extensions": true}

var separators = regexp.MustCompile(`[-_.]+`)

// matcher tells which imports are of a package. It is nil when that cannot be said.
// known is false when the names are a guess by convention: then a miss does not mean that there is no import.
func matcher(ecosystem, name string, namespaces map[string][]string) (family string, match func(spec string) bool, known bool) {
	under := func(sep string, names ...string) func(string) bool {
		return func(spec string) bool {
			for _, n := range names {
				if spec == n || strings.HasPrefix(spec, n+sep) {
					return true
				}
			}
			return false
		}
	}
	switch strings.ToLower(ecosystem) {
	case "npm":
		own := under("/", name)
		return familyJS, func(spec string) bool { return own(strings.TrimPrefix(spec, "npm:")) }, true
	case "pypi":
		normal := separators.ReplaceAllString(strings.ToLower(name), "-")
		if loadedElsewhere[normal] {
			return "", nil, false
		}
		if modules := pythonModules[normal]; modules != nil {
			return familyPython, under(".", modules...), true
		}
		module := strings.ReplaceAll(normal, "-", "_")
		own := under(".", module)
		return familyPython, func(spec string) bool { return own(strings.ToLower(spec)) }, !strings.Contains(normal, "-")
	case "golang", "go":
		if name == "stdlib" || name == "toolchain" {
			return "", nil, false
		}
		return familyGo, under("/", name), true
	case "cargo", "crates.io":
		return familyRust, under("::", strings.ReplaceAll(name, "-", "_")), true
	case "composer", "packagist":
		// Only the lock file says which namespaces a package has.
		own := namespaces[strings.ToLower(name)]
		if len(own) == 0 {
			return "", nil, false
		}
		return familyPHP, func(spec string) bool {
			for _, n := range own {
				if strings.HasPrefix(strings.TrimPrefix(spec, "\\")+"\\", n) {
					return true
				}
			}
			return false
		}, true
	case "nuget":
		return familyDotNet, under(".", name), false
	case "rubygems", "gem":
		names := gemConstants[name]
		known := names != nil || !strings.ContainsAny(name, "-_") && !railsLoads[name]
		if names == nil {
			names = []string{name}
		}
		gems := make([]string, len(names))
		for i, n := range names {
			gems[i] = plain(n)
		}
		return familyRuby, func(spec string) bool {
			for _, n := range gems {
				if gemHas(n, spec) {
					return true
				}
			}
			return false
		}, known
	case "maven":
		group, artifact, ok := strings.Cut(name, ":")
		if !ok {
			group, artifact, ok = strings.Cut(name, "/")
		}
		if !ok || strings.Count(group, ".") < 1 {
			return "", nil, false
		}
		// A group has many artifacts, and only some of them have their name in the Java package.
		names := []string{group + "." + strings.ReplaceAll(artifact, "-", ".")}
		if i := strings.LastIndexByte(artifact, '-'); i >= 0 {
			names = append(names, group+"."+artifact[i+1:])
		}
		special := javaPackages[name]
		if special != nil {
			names = special
		}
		return familyJava, under(".", names...), special != nil
	}
	return "", nil, false
}

// plain makes active_support, active-support, ActiveSupport and active/support the same.
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune("-_.:/", r) {
			return -1
		}
		return unicode.ToLower(r)
	}, s)
}

// gemHas says that a constant or a require is of a gem, whose name is plain: racksession has Rack::Session::Cookie and rack/session.
func gemHas(gem, spec string) bool {
	rest, ok := strings.CutPrefix(plain(spec), gem)
	if !ok || rest == "" {
		return ok
	}
	// The gem's name has to end where a part of the constant ends: rack is not Racket.
	sum := 0
	for _, part := range strings.FieldsFunc(spec, func(r rune) bool { return r == ':' || r == '/' }) {
		if sum += len(plain(part)); sum >= len(gem) {
			return sum == len(gem)
		}
	}
	return false
}

// railsLoads are gems that a framework loads or that work through its own methods, such as has_one_attached.
var railsLoads = map[string]bool{
	"rails": true, "railties": true, "actionview": true, "activestorage": true, "actionmailbox": true, "actionmailer": true, "actioncable": true,
	"actiontext": true, "activerecord": true, "activesupport": true, "activemodel": true, "activejob": true, "puma": true, "unicorn": true,
	"sqlite3": true, "pg": true, "mysql2": true, "debug": true, "shakapacker": true, "sprockets": true, "bootsnap": true, "devise": true, "kaminari": true,
}

// gemConstants are gems whose constant is not their name.
var gemConstants = map[string][]string{
	"actionpack":           {"ActionController", "ActionDispatch", "action_controller", "action_dispatch"},
	"rails-html-sanitizer": {"Rails::HTML", "RailsHTMLSanitizer"}, "bcrypt": {"BCrypt"}, "jwt": {"JWT"}, "rubyzip": {"Zip", "zip"},
	"ruby-saml": {"OneLogin", "RubySaml"}, "omniauth-saml": {"OmniAuth"}, "carrierwave": {"CarrierWave"},
	"graphql": {"GraphQL"}, "net-imap": {"Net::IMAP"}, "concurrent-ruby": {"Concurrent"}, "msgpack": {"MessagePack"}, "rack-session": {"Rack::Session"},
	"websocket-driver": {"WebSocket::Driver"}, "aws-sdk-s3": {"Aws", "aws-sdk-s3"},
}

// composerNamespaces reads from composer.lock which namespaces each package has.
func composerNamespaces(root string) map[string][]string {
	src, err := os.ReadFile(filepath.Join(root, "composer.lock")) // #nosec G304 -- a file of the project that is scanned
	if err != nil {
		return nil
	}
	type locked struct {
		Name     string `json:"name"`
		Autoload struct {
			PSR4 json.RawMessage `json:"psr-4"`
			PSR0 json.RawMessage `json:"psr-0"`
		} `json:"autoload"`
	}
	var lock struct {
		Packages []locked `json:"packages"`
		Dev      []locked `json:"packages-dev"`
	}
	if json.Unmarshal(src, &lock) != nil {
		return nil
	}
	out := map[string][]string{}
	for _, p := range append(lock.Packages, lock.Dev...) {
		for _, raw := range []json.RawMessage{p.Autoload.PSR4, p.Autoload.PSR0} {
			var names map[string]json.RawMessage // an empty one is written as a list
			if json.Unmarshal(raw, &names) != nil {
				continue
			}
			for n := range names {
				if n = strings.Trim(n, "\\"); n != "" {
					out[strings.ToLower(p.Name)] = append(out[strings.ToLower(p.Name)], n+"\\")
				}
			}
		}
	}
	return out
}

// javaPackages are artifacts whose Java package does not follow from their name.
var javaPackages = map[string][]string{
	"org.apache.logging.log4j:log4j-core":         {"org.apache.logging.log4j.core"},
	"org.apache.logging.log4j:log4j-api":          {"org.apache.logging.log4j"},
	"com.fasterxml.jackson.core:jackson-databind": {"com.fasterxml.jackson.databind"},
	"com.fasterxml.jackson.core:jackson-core":     {"com.fasterxml.jackson.core"},
	"commons-collections:commons-collections":     {"org.apache.commons.collections"},
	"commons-fileupload:commons-fileupload":       {"org.apache.commons.fileupload"},
	"commons-io:commons-io":                       {"org.apache.commons.io"},
	"org.apache.commons:commons-lang3":            {"org.apache.commons.lang3"},
	"org.apache.struts:struts2-core":              {"org.apache.struts2", "com.opensymphony.xwork2"},
	"com.thoughtworks.xstream:xstream":            {"com.thoughtworks.xstream"},
	"org.springframework:spring-webmvc":           {"org.springframework.web.servlet"},
	"org.springframework:spring-web":              {"org.springframework.web", "org.springframework.http"},
	"org.springframework:spring-core":             {"org.springframework.core", "org.springframework.util"},
	"org.yaml:snakeyaml":                          {"org.yaml.snakeyaml"},
	"org.hibernate:hibernate-core":                {"org.hibernate"},
	"mysql:mysql-connector-java":                  {"com.mysql"},
}
