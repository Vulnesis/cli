package usage

import (
	"regexp"
	"strings"
)

// The families of languages whose imports name packages.
const (
	familyJS     = "js"
	familyPython = "python"
	familyGo     = "go"
	familyRust   = "rust"
	familyJava   = "java"
	familyRuby   = "ruby"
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
	"python-ldap": {"ldap"}, "faiss-cpu": {"faiss"}, "langchain-core": {"langchain_core"}, "llama-index-core": {"llama_index.core"}, "sqlalchemy": {"sqlalchemy"},
}

// loadedElsewhere are Python packages that are run or loaded, not imported.
var loadedElsewhere = map[string]bool{"pip": true, "wheel": true, "gunicorn": true, "uvicorn": true, "waitress": true, "uwsgi": true, "black": true, "virtualenv": true}

var separators = regexp.MustCompile(`[-_.]+`)

// matcher tells which imports are of a package. It is nil when that cannot be said.
func matcher(ecosystem, name string) (family string, match func(spec string) bool) {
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
		return familyJS, func(spec string) bool { return own(strings.TrimPrefix(spec, "npm:")) }
	case "pypi":
		normal := separators.ReplaceAllString(strings.ToLower(name), "-")
		if loadedElsewhere[normal] {
			return "", nil
		}
		if modules := pythonModules[normal]; modules != nil {
			return familyPython, under(".", modules...)
		}
		module := strings.ReplaceAll(normal, "-", "_")
		own := under(".", module)
		return familyPython, func(spec string) bool { return own(strings.ToLower(spec)) }
	case "golang", "go":
		if name == "stdlib" || name == "toolchain" {
			return "", nil
		}
		return familyGo, under("/", name)
	case "cargo", "crates.io":
		return familyRust, under("::", strings.ReplaceAll(name, "-", "_"))
	case "maven":
		group, artifact, ok := strings.Cut(name, ":")
		if !ok {
			group, artifact, ok = strings.Cut(name, "/")
		}
		if !ok || strings.Count(group, ".") < 1 {
			return "", nil
		}
		// A group has many artifacts, and only some of them have their name in the Java package.
		names := []string{group + "." + strings.ReplaceAll(artifact, "-", ".")}
		if i := strings.LastIndexByte(artifact, '-'); i >= 0 {
			names = append(names, group+"."+artifact[i+1:])
		}
		if special := javaPackages[name]; special != nil {
			names = special
		}
		return familyJava, under(".", names...)
	}
	return "", nil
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
