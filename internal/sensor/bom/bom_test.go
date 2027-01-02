package bom

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5" // nosec GOSEC-G501 -- dpkg records MD5
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"
	"github.com/pierrec/lz4/v4"

	"github.com/vulnesis/cli/internal/sysinv"
)

// put writes one file of a host under root.
func put(t *testing.T, root, rel, body string) {
	t.Helper()
	putMode(t, root, rel, body, 0o644)
}

func putMode(t *testing.T, root, rel, body string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, root, to, rel string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(to, p); err != nil {
		t.Skip("no symbolic links here:", err)
	}
}

func gz(t *testing.T, data []byte) string {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if _, err := z.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}

	return b.String()
}

func tarOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for name, body := range files {
		if err := w.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	return b.Bytes()
}

// named indexes a list by component name.
func named(pkgs []cyclonedx.SBOMPackage) map[string]cyclonedx.SBOMPackage {
	out := map[string]cyclonedx.SBOMPackage{}
	for _, p := range pkgs {
		out[p.Name] = p
	}

	return out
}

func refs(p cyclonedx.SBOMPackage, kind string) []string {
	var out []string
	for _, r := range p.ExternalReferences {
		if r.Type == kind {
			out = append(out, r.URL)
		}
	}

	return out
}

func wantProps(t *testing.T, p cyclonedx.SBOMPackage, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if p.Properties[k] != v {
			t.Errorf("%s: %s = %q, want %q", p.Name, k, p.Properties[k], v)
		}
	}
}

func installArch(t *testing.T, root, name, version, extra string) {
	t.Helper()
	put(t, root, "var/lib/pacman/local/"+name+"-"+version+"/desc", "%NAME%\n"+name+"\n\n%VERSION%\n"+version+"\n\n%ARCH%\nx86_64\n\n"+extra)
}

const archRelease = "ID=arch\nPRETTY_NAME=\"Arch Linux\"\n"

func TestPacmanAndYayOrigins(t *testing.T) {
	root := t.TempDir()
	put(t, root, "etc/os-release", archRelease)
	put(t, root, "etc/passwd", "root:x:0:0::/root:/bin/sh\nann:x:1000:1000::/home/ann:/bin/sh\ndaemon:x:2:2::/:/bin/false\n")
	put(t, root, "etc/pacman.conf", "[options]\nServer = https://wrong.example\n[extra]\nInclude = /etc/pacman.d/mirrorlist\n")
	put(t, root, "etc/pacman.d/mirrorlist", "#Server = https://off.example/$repo\nServer = https://mirror.example/$repo/os/$arch\n")
	sum := strings.Repeat("a", 64)
	put(t, root, "var/lib/pacman/sync/extra.db", gz(t, tarOf(t, map[string]string{
		"jq-1.8-1/desc":   "%NAME%\njq\n\n%VERSION%\n1.8-1\n\n%SHA256SUM%\n" + sum + "\n\n%PGPSIG%\nc2ln\n",
		"curl-9.0-1/desc": "%NAME%\ncurl\n\n%VERSION%\n9.0-1\n\n%SHA256SUM%\n" + sum + "\n",
	})))
	installArch(t, root, "jq", "1.8-1", "%URL%\nhttps://github.com/jqlang/jq\n\n%VALIDATION%\npgp\n")
	// The list is ahead of the host: its hash is of another archive.
	installArch(t, root, "curl", "8.0-1", "%VALIDATION%\npgp\n\n%REASON%\n1\n")
	installArch(t, root, "tool-bin", "2:1.0-3", "%VALIDATION%\nnone\n")
	installArch(t, root, "stale", "1.0-1", "")
	installArch(t, root, "unknown", "1.0-1", "")

	git := "home/ann/.cache/yay/tool-bin/.git/"
	commit := strings.Repeat("b", 40)
	put(t, root, git+"config", "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = https://ann:secret@aur.archlinux.org/tool-bin.git\n")
	put(t, root, git+"HEAD", "ref: refs/heads/master\n")
	put(t, root, git+"packed-refs", "# pack-refs\n"+commit+" refs/heads/master\n")
	put(t, root, "home/ann/.cache/yay/tool-bin/.SRCINFO", "pkgbase = tool-bin\n\tpkgver = 1.0\n\tpkgrel = 3\n\tepoch = 2\n\tsource_x86_64 = tool.tgz::https://github.com/acme/tool/releases/download/v1.0/tool.tgz\n")
	// Updated since the build, so its commit and sources are not those of the package.
	stale := "home/ann/.cache/yay/stale/"
	put(t, root, stale+".git/config", "[remote \"origin\"]\n\turl = https://aur.archlinux.org/stale.git\n")
	put(t, root, stale+".git/HEAD", commit+"\n")
	put(t, root, stale+".SRCINFO", "\tpkgver = 2.0\n\tpkgrel = 1\n\tsource = https://github.com/acme/stale/archive/2.0.tgz\n")

	r := Collect(Options{Root: root, UserPrograms: true})
	if !r.Complete || len(r.Warnings) > 0 {
		t.Fatalf("complete %v, warnings %v", r.Complete, r.Warnings)
	}
	got := named(r.Inventory.Packages)

	jq := got["jq"]
	wantProps(t, jq, map[string]string{
		PropRegistry: "extra", PropSignature: SignatureChecked, PropHashOf: "archive",
		PropTEI: "urn:tei:purl:vulnes.is:" + jq.Purl, cyclonedx.PropHostRole: "",
	})
	if len(jq.Hashes) != 1 || jq.Hashes[0].Content != sum || len(jq.Signatures) != 1 {
		t.Errorf("jq: hashes %v, signatures %v", jq.Hashes, jq.Signatures)
	}
	if d, v := refs(jq, "distribution"), refs(jq, "vcs"); len(d) != 1 || d[0] != "https://mirror.example/extra/os/x86_64" || len(v) != 1 || v[0] != "https://github.com/jqlang/jq" {
		t.Errorf("jq: distribution %v, vcs %v", d, v)
	}
	if jq.SWID == nil || jq.SWIDOrigin != cyclonedx.SWIDGenerated {
		t.Errorf("jq: SWID %v from %q", jq.SWID, jq.SWIDOrigin)
	}

	if c := got["curl"]; len(c.Hashes) != 0 || c.Properties[PropRegistry] != "" || c.Properties[cyclonedx.PropHostRole] != cyclonedx.HostRoleDependency {
		t.Errorf("curl has what belongs to another version: %v %v", c.Hashes, c.Properties)
	}

	tool := got["tool-bin"]
	wantProps(t, tool, map[string]string{PropRegistry: "aur", PropSignature: SignatureNone, PropCommit: commit})
	if d, v := refs(tool, "distribution"), refs(tool, "vcs"); len(d) != 1 || d[0] != "https://aur.archlinux.org/packages/tool-bin" || len(v) != 1 || v[0] != "https://github.com/acme/tool" {
		t.Errorf("tool-bin: distribution %v, vcs %v", d, v)
	}
	if s := got["stale"]; s.Properties[PropRegistry] != "aur" || s.Properties[PropCommit] != "" || refs(s, "vcs") != nil {
		t.Errorf("stale has the sources of a newer version: %v %v", s.Properties, s.ExternalReferences)
	}
	if u := got["unknown"]; u.Properties[PropRegistry] != "" || u.Properties[PropSignature] != "" {
		t.Errorf("an origin was guessed: %v", u.Properties)
	}

	doc, err := Render(r, "host", "test", "2027-01-01T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(doc, []byte("secret")) {
		t.Error("a password from a Git address is in the document")
	}
	if n := named(Collect(Options{Root: root}).Inventory.Packages)["tool-bin"]; n.Properties[PropRegistry] != "" {
		t.Error("a home folder was read with user programs off")
	}
}

func TestAptOrigins(t *testing.T) {
	root := t.TempDir()
	put(t, root, "etc/os-release", "ID=debian\nVERSION_ID=\"13\"\n")
	stanza := func(name, version, arch string) string {
		return "Package: " + name + "\nStatus: install ok installed\nVersion: " + version + "\nArchitecture: " + arch + "\n\n"
	}
	put(t, root, "var/lib/dpkg/status", stanza("jq", "1.7-6", "amd64")+stanza("docs", "1", "all")+stanza("repo-tool", "2.0", "amd64")+stanza("flat", "3.0", "amd64")+stanza("local", "1", "amd64"))
	sum := strings.Repeat("c", 64)
	list := func(name, version, arch, file string) string {
		return "Package: " + name + "\nVersion: " + version + "\nArchitecture: " + arch + "\nDescription: x\n Package: trap\nFilename: " + file + "\nSHA256: " + sum + "\n\n"
	}
	var packed bytes.Buffer
	z := lz4.NewWriter(&packed)
	if _, err := z.Write([]byte(list("jq", "1.7-5", "amd64", "old.deb") + list("jq", "1.7-6", "amd64", "pool/j/jq.deb") + list("docs", "1", "all", "pool/d.deb"))); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	dir := "var/lib/apt/lists/"
	put(t, root, dir+"deb.debian.org_debian_dists_trixie_main_binary-amd64_Packages.lz4", packed.String())
	put(t, root, dir+"deb.debian.org_debian_dists_trixie_InRelease", "Origin: Debian\n")
	// A third party without a signature.
	put(t, root, dir+"pkgs.acme.io_apt_dists_any%5fversion_main_binary-amd64_Packages", list("repo-tool", "2.0", "amd64", "../../etc/passwd"))
	put(t, root, dir+"pkgs.acme.io_apt_dists_any%5fversion_Release", "Origin: Acme\n")
	put(t, root, dir+"flat.example_._Packages", list("flat", "3.0", "amd64", "./flat.deb"))
	put(t, root, "var/lib/apt/extended_states", "Package: docs\nArchitecture: amd64\nAuto-Installed: 1\n\nPackage: jq\nArchitecture: amd64\nAuto-Installed: 0\n")

	got := named(Collect(Options{Root: root}).Inventory.Packages)
	wantProps(t, got["jq"], map[string]string{PropRegistry: "Debian trixie/main", PropSignature: SignatureChecked, PropHashOf: "archive", cyclonedx.PropHostRole: ""})
	if d := refs(got["jq"], "distribution"); len(d) != 1 || d[0] != "https://deb.debian.org/debian/pool/j/jq.deb" {
		t.Errorf("jq: distribution %v", d)
	}
	wantProps(t, got["docs"], map[string]string{cyclonedx.PropHostRole: cyclonedx.HostRoleDependency})
	wantProps(t, got["repo-tool"], map[string]string{PropRegistry: "Acme any_version/main", PropSignature: SignatureNone})
	if d := refs(got["repo-tool"], "distribution"); len(d) != 1 || d[0] != "https://pkgs.acme.io/apt" {
		t.Errorf("repo-tool: distribution %v", d)
	}
	wantProps(t, got["flat"], map[string]string{PropSignature: SignatureNone})
	if p := got["local"].Properties; p[PropRegistry] != "" || p[PropSignature] != "" {
		t.Errorf("a package from a file has an origin: %v", p)
	}
}

func rpm(name, version string) map[string][]sysinv.Package {
	return map[string][]sysinv.Package{name: {{Name: name, Version: version, Arch: "x86_64", Ecosystem: "rpm"}}}
}

func TestRpmOrigins(t *testing.T) {
	const key = "rpm|jq|1.8-3.fc43|x86_64"
	read := func(root string) origin {
		out := map[string]origin{}
		rpmOrigins(root, "43", rpm("jq", "1.8-3.fc43"), out)

		return out[key]
	}

	t.Run("dnf5", func(t *testing.T) {
		root := t.TempDir()
		put(t, root, "etc/yum.repos.d/f.repo", "[updates]\nname=x\n#baseurl=https://off\nmetalink=https://m.example/$releasever/$basearch\n")
		put(t, root, "usr/lib/sysimage/libdnf5/nevras.toml", "[nevras]\n\"jq-0:1.8-3.fc43.x86_64\" = {from_repo = \"updates\"}\n")
		put(t, root, "usr/lib/sysimage/libdnf5/packages.toml", "\"jq.x86_64\" = {reason = \"Weak Dependency\"}\n")
		if o := read(root); o.registry != "updates" || o.url != "https://m.example/43/x86_64" || !o.dependency {
			t.Errorf("%+v", o)
		}
	})
	t.Run("dnf5 image build", func(t *testing.T) {
		root := t.TempDir()
		put(t, root, "usr/lib/sysimage/libdnf5/nevras.toml", "\"jq-1.8-3.fc43.x86_64\" = {from_repo = \""+strings.Repeat("0f", 16)+"\"}\n")
		if o := read(root); o.registry != "" {
			t.Errorf("a generated repository id is shown: %+v", o)
		}
	})
	t.Run("dnf4", func(t *testing.T) {
		root := t.TempDir()
		put(t, root, "var/lib/dnf/history.sqlite", "")
		db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(root, "var/lib/dnf/history.sqlite")))
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{
			`CREATE TABLE rpm (item_id INTEGER, name TEXT, version TEXT, release TEXT, arch TEXT)`,
			`CREATE TABLE repo (id INTEGER, repoid TEXT)`,
			`CREATE TABLE trans_item (id INTEGER, item_id INTEGER, repo_id INTEGER, reason INTEGER)`,
			`INSERT INTO rpm VALUES (1, 'jq', '1.8', '3.fc43', 'x86_64')`,
			`INSERT INTO repo VALUES (1, 'old'), (2, 'baseos')`,
			`INSERT INTO trans_item VALUES (1, 1, 1, 1), (2, 1, 2, 2)`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		if o := read(root); o.registry != "baseos" || o.dependency {
			t.Errorf("not the last transaction: %+v", o)
		}
	})
	t.Run("zypper", func(t *testing.T) {
		root := t.TempDir()
		put(t, root, "etc/zypp/repos.d/o.repo", "[oss]\nbaseurl=http://d.example/oss\n")
		put(t, root, "var/log/zypp/history", "# x\n2027-01-01|install|jq|1.8-3.fc43|x86_64|root@h|oss|abc|\n")
		if o := read(root); o.registry != "oss" || o.url != "http://d.example/oss" || o.dependency {
			t.Errorf("%+v", o)
		}
	})
}

func TestApkOrigins(t *testing.T) {
	for _, c := range []struct{ name, repos, registry string }{
		{"one repository", "https://dl.example/alpine/v3.22/main\n", "v3.22/main"},
		{"two repositories", "https://dl.example/alpine/v3.22/main\nhttps://dl.example/alpine/v3.22/community\n", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			put(t, root, "etc/os-release", "ID=alpine\nVERSION_ID=3.22.1\n")
			put(t, root, "etc/apk/repositories", c.repos)
			put(t, root, "etc/apk/world", "jq>1\nbusybox\n")
			put(t, root, "lib/apk/db/installed", "C:Q1zW/1rVR\nP:jq\nV:1.8-r0\nA:x86_64\nc:cda909a2\n\nP:oniguruma\nV:6.9-r0\nA:x86_64\n\n")
			got := named(Collect(Options{Root: root}).Inventory.Packages)
			wantProps(t, got["jq"], map[string]string{PropRegistry: c.registry, PropCommit: "cda909a2", cyclonedx.PropHostRole: ""})
			wantProps(t, got["oniguruma"], map[string]string{cyclonedx.PropHostRole: cyclonedx.HostRoleDependency})
		})
	}
}

func TestSplitNEVRA(t *testing.T) {
	for in, want := range map[string][3]string{
		"bash-0:5.2.26-3.fc40.x86_64":  {"bash", "5.2.26-3.fc40", "x86_64"},
		"gcc-c++-15.1-2.fc43.noarch":   {"gcc-c++", "15.1-2.fc43", "noarch"},
		"nothing":                      {},
		"two-parts.x86_64":             {},
		"java-21-openjdk-21.0-1.s390x": {"java-21-openjdk", "21.0-1", "s390x"},
	} {
		n, v, a, _ := splitNEVRA(in)
		if got := [3]string{n, v, a}; got != want {
			t.Errorf("%s: %v, want %v", in, got, want)
		}
	}
}

// elfFile is the start of an ELF file, which is enough to count as a program.
const elfFile = "\x7fELF\x02\x01\x01 program"

func TestFolderPrograms(t *testing.T) {
	root := t.TempDir()
	put(t, root, "etc/os-release", archRelease)
	put(t, root, "etc/passwd", "ann:x:1000:1000::/home/ann:/bin/sh\n")
	putMode(t, root, "usr/local/bin/loose", elfFile, 0o755)
	putMode(t, root, "usr/local/bin/script", "#!/bin/sh\n", 0o755)
	putMode(t, root, "usr/local/bin/notes.txt", "text", 0o755)
	putMode(t, root, "usr/local/bin/data", elfFile, 0o644)
	putMode(t, root, "usr/local/bin/"+ownPrevious, elfFile, 0o755)
	putMode(t, root, "opt/app/2.1.0/app", elfFile, 0o755)
	putMode(t, root, "opt/app/2.1.0/run.sh", "#!/bin/sh\n", 0o755)
	putMode(t, root, "opt/app/lib/x.so.1", elfFile, 0o755)
	put(t, root, "opt/app/app.jar", "PK\x03\x04")
	putMode(t, root, "opt/app/node_modules/esbuild/bin", elfFile, 0o755)
	putMode(t, root, "home/ann/go/bin/mine", elfFile, 0o755)
	putMode(t, root, "home/ann/project/secret", elfFile, 0o755)
	putMode(t, root, "opt/owned/tool", elfFile, 0o755)
	installArch(t, root, "owned", "1-1", "")
	put(t, root, "var/lib/pacman/local/owned-1-1/files", "%FILES%\nopt/\nopt/owned/\nopt/owned/tool\n")
	link(t, root, "/opt/app/2.1.0/app", "usr/local/bin/app")
	link(t, root, "bin", "usr/local/sbin")
	link(t, root, "/nowhere", "usr/local/bin/broken")

	paths := func(r Result) string {
		var out []string
		for _, p := range r.Inventory.Packages {
			if p.SourceType == "program" && p.InstalledPath != "" {
				out = append(out, p.InstalledPath)
			}
		}

		return strings.Join(out, " ")
	}
	// The linked program is listed once, by where it really is.
	r := Collect(Options{Root: root, UserPrograms: true})
	if got, want := paths(r), "/home/ann/go/bin/mine /opt/app/*/app /opt/app/app.jar /usr/local/bin/loose /usr/local/bin/script"; got != want {
		t.Errorf("programs:\n %s\nwant\n %s", got, want)
	}
	if got := paths(Collect(Options{Root: root})); strings.Contains(got, "/home/") {
		t.Errorf("with user programs off: %s", got)
	}
	if v := named(r.Inventory.Packages)["app"].Version; v != "2.1.0" {
		t.Errorf("the version of a program in a version folder is %q", v)
	}
}

// An update and a new temporary file are not new software.
func TestSteadyPaths(t *testing.T) {
	for in, want := range map[string]string{
		"/opt/tool/2.1.358/tool":                            "/opt/tool/*/tool",
		"/opt/node/v20.11.0-linux-x64/bin/node":             "/opt/node/*/bin/node",
		"/opt/python3.12/bin/python":                        "/opt/python3.12/bin/python",
		"/opt/jdk-21.0.2/bin/java":                          "/opt/jdk-*/bin/java",
		"/opt/2048/game":                                    "/opt/2048/game",
		"/tmp/go-build3141592/b001/exe/main":                "/tmp/go-build*",
		"/tmp/upload-8841/x":                                "/tmp/upload-*/x",
		"/srv/app-20270101/app":                             "/srv/app-20270101/app",
		"/home/a/x/target/debug/deps/ring-eae70ea60116f9cb": "/home/a/x/target/debug/deps/ring-*",
	} {
		if got := steady(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	for in, want := range map[string]string{"/home/a/share/tool/versions/2.1.358": "tool", "/usr/local/bin/x": "x", "/1.2.3": "1.2.3"} {
		if got := programName(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestProgramInARepository(t *testing.T) {
	root := t.TempDir()
	put(t, root, "etc/os-release", archRelease)
	putMode(t, root, "opt/tool/bin/tool", elfFile, 0o755)
	put(t, root, "opt/tool/bin/tool.minisig", "x")
	commit := strings.Repeat("d", 40)
	put(t, root, "opt/tool/.git/HEAD", "ref: refs/heads/main\n")
	put(t, root, "opt/tool/.git/refs/heads/main", commit+"\n")
	put(t, root, "opt/tool/.git/config", "[remote \"upstream\"]\n\turl = https://github.com/other/tool\n[remote \"origin\"]\n\turl = https://token@github.com/acme/tool.git\n")
	p := named(Collect(Options{Root: root}).Inventory.Packages)["tool"]
	wantProps(t, p, map[string]string{PropCommit: commit, PropSignature: SignaturePresent, PropHashOf: "file"})
	if v := refs(p, "vcs"); len(v) != 1 || v[0] != "https://github.com/acme/tool.git" {
		t.Errorf("vcs %v", v)
	}
}

// A Go program names its source: the module path and the commit of the build. A
// checkout around it does not change that.
func TestGoProgramNamesItsSource(t *testing.T) {
	src, root := t.TempDir(), t.TempDir()
	put(t, src, "go.mod", "module github.com/acme/tool/v2\n\ngo 1.24\n")
	put(t, src, "main.go", "package main\n\nfunc main() {}\n")
	put(t, root, "etc/os-release", archRelease)
	run := func(name string, args ...string) string {
		cmd := exec.Command(name, args...)
		cmd.Dir = src
		cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Skipf("%s is not usable here: %v: %s", name, err, out)
		}

		return strings.TrimSpace(string(out))
	}
	run("git", "init", "-q")
	run("git", "add", ".")
	run("git", "-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "commit.gpgsign=false", "commit", "-qm", "one")
	commit := run("git", "rev-parse", "HEAD")
	run("go", "build", "-buildvcs=true", "-o", filepath.Join(root, "usr/local/bin/tool"), ".")
	run("go", "build", "-buildvcs=true", "-o", filepath.Join(root, "opt/other/bin/inside"), ".")
	put(t, root, "opt/other/.git/HEAD", strings.Repeat("e", 40)+"\n")
	put(t, root, "opt/other/.git/config", "[remote \"origin\"]\n\turl = https://github.com/other/thing\n")
	got := named(Collect(Options{Root: root}).Inventory.Packages)
	for _, name := range []string{"tool", "inside"} {
		wantProps(t, got[name], map[string]string{PropCommit: commit})
		if v := refs(got[name], "vcs"); len(v) != 1 || v[0] != "https://github.com/acme/tool" {
			t.Errorf("%s: vcs %v", name, v)
		}
	}
}

func TestHashCache(t *testing.T) {
	root := t.TempDir()
	put(t, root, "a", "one")
	file := filepath.Join(root, "a")
	c := NewHashCache(nil)
	before, err := c.Sum(file)
	if err != nil {
		t.Fatal(err)
	}
	kept := c.Next()
	if _, ok := kept[file]; !ok || len(kept) != 1 {
		t.Fatalf("kept %v", kept)
	}
	raw, err := json.Marshal(kept)
	if err != nil {
		t.Fatal(err)
	}
	var loaded map[string]FileHash
	if err := json.Unmarshal(raw, &loaded); err != nil {
		t.Fatal(err)
	}
	c = NewHashCache(loaded)
	if same, _ := c.Sum(file); same != before {
		t.Error("the same file has another hash")
	}
	// Same size, and the modification time set back, as an attacker would.
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond) // the file system's clock is coarse
	put(t, root, "a", "two")
	if err := os.Chtimes(file, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if after, _ := c.Sum(file); after == before && runtime.GOOS == "linux" {
		t.Error("a replaced file kept its old hash")
	}
	c.Next()
	if left := c.Next(); len(left) != 0 {
		t.Errorf("files that were not read again are kept: %v", left)
	}
}

func TestLanguagePackages(t *testing.T) {
	root := t.TempDir()
	put(t, root, "etc/os-release", archRelease)
	put(t, root, "usr/local/lib/python3.12/site-packages/Foo_Bar-1.2.dist-info/METADATA", "Metadata-Version: 2.1\nName: Foo_Bar\nVersion: 1.2\nHome-page: https://github.com/acme/foo/tree/main\n\nVersion: 9\n")
	put(t, root, "usr/lib/python3.12/site-packages/owned-3.dist-info/METADATA", "Name: owned\nVersion: 3\n")
	installArch(t, root, "python-owned", "3-1", "")
	put(t, root, "var/lib/pacman/local/python-owned-3-1/files", "%FILES%\nusr/lib/python3.12/site-packages/owned-3.dist-info/METADATA\n")
	put(t, root, "usr/local/lib/node_modules/@acme/cli/package.json", `{"name":"@acme/cli","version":"4.0.0","license":"MIT"}`)
	put(t, root, "usr/local/lib/node_modules/@acme/cli/test/package.json", `{"name":"fixture","version":"0.0.1"}`)
	put(t, root, "var/lib/gems/3.2.0/specifications/nokogiri-1.16.2-x86_64-linux.gemspec", "")
	put(t, root, "usr/share/dotnet/shared/Microsoft.NETCore.App/8.0.1/.version", "x")
	got := named(Collect(Options{Root: root}).Inventory.Packages)
	for name, purl := range map[string]string{
		"foo-bar": "pkg:pypi/foo-bar@1.2", "@acme/cli": "pkg:npm/%40acme/cli@4.0.0",
		"nokogiri": "pkg:gem/nokogiri@1.16.2", "Microsoft.NETCore.App": "pkg:nuget/Microsoft.NETCore.App@8.0.1",
	} {
		if got[name].Purl != purl {
			t.Errorf("%s: %q, want %q", name, got[name].Purl, purl)
		}
	}
	for _, name := range []string{"owned", "fixture"} {
		if _, ok := got[name]; ok {
			t.Errorf("%s is listed", name)
		}
	}
	if v := refs(got["foo-bar"], "vcs"); len(v) != 1 || v[0] != "https://github.com/acme/foo" {
		t.Errorf("foo-bar: vcs %v", v)
	}
}

func TestOtherManagers(t *testing.T) {
	root := t.TempDir()
	put(t, root, "etc/os-release", archRelease)
	put(t, root, "snap/core22/current/meta/snap.yaml", "name: core22\nversion: '2024'\ntype: base\n")
	put(t, root, "snap/hello/current/meta/snap.yaml", "name: hello\nversion: 2.10\napps:\n  name: trap\n")
	brew := "home/linuxbrew/.linuxbrew/Cellar/jq/1.8.1/"
	sum := strings.Repeat("e", 64)
	put(t, root, brew+"INSTALL_RECEIPT.json", `{"installed_as_dependency":true,"installed_on_request":false,"source":{"tap":"homebrew/core"}}`)
	put(t, root, brew+"sbom.spdx.json", `{"packages":[{"name":"jq","downloadLocation":"https://ghcr.io/v2/x","checksums":[{"algorithm":"SHA256","checksumValue":"`+sum+`"}]}]}`)
	put(t, root, "var/db/pkg/app-misc/jq-1.7.1-r1/HOMEPAGE", "https://jqlang.org https://github.com/jqlang/jq\n")
	put(t, root, "var/db/pkg/app-misc/jq-1.7.1-r1/repository", "gentoo\n")
	put(t, root, "var/db/pkg/dev-libs/oniguruma-6.9.9/repository", "gentoo\n")
	put(t, root, "var/lib/portage/world", "app-misc/jq\n")
	put(t, root, "nix/var/nix/profiles/default/manifest.json", `{"elements":{"hello":{"storePaths":["/nix/store/`+strings.Repeat("a", 32)+`-hello-2.12.1"]}}}`)
	put(t, root, "var/lib/flatpak/repo/config", "[core]\nmode=bare\n[remote \"flathub\"]\nurl=https://dl.flathub.org/repo/\n")
	app := "var/lib/flatpak/app/org.acme.App/x86_64/stable/"
	put(t, root, app+"abc123/files/share/metainfo/org.acme.App.metainfo.xml", `<release date="2026-01-01" version="5.1"/><release version="5.0"/>`)
	link(t, root, "abc123", app+"active")
	put(t, root, "usr/share/swidtag/acme/hello.swidtag", `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="hello" tagId="acme.example-hello" version="2.10"/>`)

	got := map[string]cyclonedx.SBOMPackage{}
	for _, p := range Collect(Options{Root: root}).Inventory.Packages {
		got[p.Purl] = p
	}
	for purl, props := range map[string]map[string]string{
		"pkg:snap/core22@2024":                {cyclonedx.PropHostRole: cyclonedx.HostRoleDependency},
		"pkg:snap/hello@2.10":                 {cyclonedx.PropHostRole: ""},
		"pkg:brew/jq@1.8.1":                   {PropRegistry: "homebrew/core", PropHashOf: "archive", cyclonedx.PropHostRole: cyclonedx.HostRoleDependency},
		"pkg:ebuild/app-misc/jq@1.7.1-r1":     {PropRegistry: "gentoo", cyclonedx.PropHostRole: ""},
		"pkg:ebuild/dev-libs/oniguruma@6.9.9": {cyclonedx.PropHostRole: cyclonedx.HostRoleDependency},
		"pkg:nix/hello@2.12.1":                {},
		"pkg:flatpak/org.acme.App@5.1":        {PropRegistry: "flathub", PropCommit: "abc123"},
	} {
		p, ok := got[purl]
		if !ok {
			t.Errorf("%s is not listed", purl)

			continue
		}
		wantProps(t, p, props)
	}
	// The vendor's own tag is used for its version, and only for that one.
	if p := got["pkg:snap/hello@2.10"]; p.SWID == nil || p.SWID.TagID != "acme.example-hello" || p.SWIDOrigin != cyclonedx.SWIDFromVendor {
		t.Errorf("SWID %+v from %q", p.SWID, p.SWIDOrigin)
	}
	if p := got["pkg:nix/hello@2.12.1"]; p.SWIDOrigin != cyclonedx.SWIDGenerated {
		t.Errorf("another version has the vendor's tag: %+v", p.SWID)
	}
}

func TestRecordedDigests(t *testing.T) {
	root := t.TempDir()
	put(t, root, "etc/os-release", archRelease)
	sum := strings.Repeat("f", 64)
	installArch(t, root, "curl", "8-1", "")
	put(t, root, "var/lib/pacman/local/curl-8-1/files", "%FILES%\nusr/bin/curl\n")
	put(t, root, "var/lib/pacman/local/curl-8-1/mtree", gz(t, []byte("#mtree\n/set type=file\n./usr/bin/curl time=1.0 size=3 sha256digest="+sum+"\n")))
	m := md5.Sum([]byte("jq")) // nosec GOSEC-G401
	put(t, root, "var/lib/dpkg/status", "Package: jq\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\n")
	put(t, root, "var/lib/dpkg/info/jq.list", "/usr\n/usr/bin/jq\n")
	put(t, root, "var/lib/dpkg/info/jq.md5sums", hex.EncodeToString(m[:])+"  usr/bin/jq\n")
	got := recordedDigests(root, map[string]bool{"/bin/curl": true, "/usr/bin/jq": true, "/usr/bin/none": true})
	if d := got["/bin/curl"]; d.sum != sum || d.alg != "SHA-256" || d.name != "curl" {
		t.Errorf("curl: %+v", d)
	}
	if d := got["/usr/bin/jq"]; d.sum != hex.EncodeToString(m[:]) || d.alg != "MD5" {
		t.Errorf("jq: %+v", d)
	}
	if len(got) != 2 {
		t.Errorf("%d records", len(got))
	}
}

// An unreadable database must not look like a host without software.
func TestIncompleteRead(t *testing.T) {
	root := t.TempDir()
	put(t, root, "etc/os-release", "ID=fedora\nVERSION_ID=43\n")
	put(t, root, "usr/lib/sysimage/rpm/rpmdb.sqlite", "not a database")
	if r := Collect(Options{Root: root}); r.Complete || len(r.Warnings) == 0 {
		t.Errorf("complete %v, warnings %v", r.Complete, r.Warnings)
	}
}
