package bom

import (
	"archive/tar"
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"database/sql"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"

	"github.com/vulnesis/cli/internal/sysinv"
)

// origin is where one installed package came from, as the package manager's own
// files state it.
type origin struct {
	registry string // the repository's name
	url      string // the repository's address, or the package's page
	source   string // the source repository
	commit   string
	sha256   string // of the package archive
	// signature is the archive's detached signature, base64.
	signature string
	// signed is one of the Signature constants, "" when not known.
	signed string
	// list is the file that states it, and method how it was read.
	list, method string
	dependency   bool
}

func originKey(p sysinv.Package) string {
	return p.Ecosystem + "|" + p.Name + "|" + p.Version + "|" + p.Arch
}

// readOrigins finds the origin of the installed packages. A package without an
// entry has an origin that the host does not state.
func readOrigins(root string, sys sysinv.Result, homes []string) map[string]origin {
	out := map[string]origin{}
	by := map[string]map[string][]sysinv.Package{}
	for _, p := range sys.Packages {
		if by[p.Ecosystem] == nil {
			by[p.Ecosystem] = map[string][]sysinv.Package{}
		}
		by[p.Ecosystem][p.Name] = append(by[p.Ecosystem][p.Name], p)
	}
	if m := by["arch"]; m != nil {
		pacmanOrigins(root, m, homes, out)
	}
	if m := by["deb"]; m != nil {
		aptOrigins(root, m, out)
	}
	if m := by["rpm"]; m != nil {
		rpmOrigins(root, sys.Distro.VersionID, m, out)
	}
	if m := by["apk"]; m != nil {
		apkOrigins(root, m, out)
	}

	return out
}

// ── pacman, yay and paru ────────────────────────────────────────────────────

func pacmanOrigins(root string, pkgs map[string][]sysinv.Package, homes []string, out map[string]origin) {
	servers := pacmanServers(root)
	lists, _ := filepath.Glob(under(root, "var/lib/pacman/sync/*.db"))
	sort.Strings(lists)
	inSync := map[string]bool{}
	for _, list := range lists {
		repo := strings.TrimSuffix(filepath.Base(list), ".db")
		rel := "var/lib/pacman/sync/" + filepath.Base(list)
		_ = eachTarFile(list, "/desc", func(data []byte) {
			d := pacmanFields(data)
			name := first(d["NAME"])
			inSync[name] = true
			for _, p := range pkgs[name] {
				if p.Version != first(d["VERSION"]) || (p.Repository != "" && p.Repository != repo) {
					continue
				}
				k := originKey(p)
				if _, ok := out[k]; ok {
					continue
				}
				o := origin{
					registry: repo, sha256: first(d["SHA256SUM"]), signature: first(d["PGPSIG"]),
					list: rel, method: "repository-list",
				}
				if s := servers[repo]; s != "" {
					o.url = strings.NewReplacer("$repo", repo, "$arch", p.Arch).Replace(s)
				}
				out[k] = o
			}
		})
	}
	builds := buildFolders(root, homes)
	for name, list := range pkgs {
		for _, p := range list {
			k := originKey(p)
			if _, ok := out[k]; ok {
				continue
			}
			// The repository has a newer version by now: the name of the repository
			// still holds, its hashes do not.
			if p.Repository != "" {
				o := origin{registry: p.Repository}
				if s := servers[p.Repository]; s != "" {
					o.url = strings.NewReplacer("$repo", p.Repository, "$arch", p.Arch).Replace(s)
				}
				out[k] = o

				continue
			}
			if inSync[name] {
				continue
			}
			for _, folder := range []string{p.SourceName, name} {
				if b, ok := builds[folder]; ok && folder != "" {
					out[k] = b.origin(p)

					break
				}
			}
		}
	}
}

// pacmanServers is the first server of each repository in pacman.conf.
func pacmanServers(root string) map[string]string {
	out := map[string]string{}
	section := ""
	var read func(rel string, depth int)
	read = func(rel string, depth int) {
		eachLine(under(root, rel), func(line string) {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				section = strings.Trim(line, "[]")

				return
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok || strings.HasPrefix(line, "#") || section == "" || section == "options" {
				return
			}
			switch k, v = strings.TrimSpace(k), strings.TrimSpace(v); {
			case k == "Server" && out[section] == "":
				out[section] = v
			case k == "Include" && depth < 3 && out[section] == "":
				read(v, depth+1)
			}
		})
	}
	read("etc/pacman.conf", 0)

	return out
}

// pacmanFields reads the %FIELD% blocks of a pacman desc file.
func pacmanFields(data []byte) map[string][]string {
	out := map[string][]string{}
	field := ""
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case len(line) > 2 && line[0] == '%' && line[len(line)-1] == '%':
			field = line[1 : len(line)-1]
		case line == "":
			field = ""
		case field != "":
			out[field] = append(out[field], line)
		}
	}

	return out
}

// buildFolder is a folder an AUR helper built a package in.
type buildFolder struct{ dir, rel string }

func buildFolders(root string, homes []string) map[string]buildFolder {
	out := map[string]buildFolder{}
	for _, h := range homes {
		for _, sub := range []string{".cache/yay", ".cache/paru/clone"} {
			entries, err := os.ReadDir(under(root, h+"/"+sub))
			if err != nil {
				continue
			}
			for _, e := range entries {
				if _, ok := out[e.Name()]; e.IsDir() && !ok {
					rel := strings.TrimPrefix(h, "/") + "/" + sub + "/" + e.Name()
					out[e.Name()] = buildFolder{dir: under(root, rel), rel: rel}
				}
			}
		}
	}

	return out
}

// origin reads the folder's Git remote and its .SRCINFO. The .SRCINFO counts only
// when it is of the installed version: the folder is updated before a build.
func (b buildFolder) origin(p sysinv.Package) origin {
	o := origin{list: b.rel, method: "build-folder", signed: SignatureNone}
	remote, commit := gitState(b.dir)
	if strings.Contains(remote, "aur.archlinux.org") {
		o.registry, o.url = "aur", "https://aur.archlinux.org/packages/"+url.PathEscape(p.Name)
	} else {
		o.url = remote
	}
	o.commit = commit
	var epoch, ver, rel string
	var sources []string
	eachLine(filepath.Join(b.dir, ".SRCINFO"), func(line string) {
		k, v, ok := strings.Cut(strings.TrimSpace(line), " = ")
		if !ok {
			return
		}
		switch {
		case k == "epoch":
			epoch = v + ":"
		case k == "pkgver":
			ver = v
		case k == "pkgrel":
			rel = v
		case k == "source" || strings.HasPrefix(k, "source_"):
			sources = append(sources, v)
		}
	})
	if epoch+ver+"-"+rel != p.Version {
		o.commit = ""

		return o
	}
	for _, s := range sources {
		if _, after, ok := strings.Cut(s, "::"); ok {
			s = after
		}
		s = strings.TrimPrefix(s, "git+")
		if src := repositoryOf(s); src != "" {
			o.source = src

			break
		}
	}

	return o
}

// ── apt ─────────────────────────────────────────────────────────────────────

func aptOrigins(root string, pkgs map[string][]sysinv.Package, out map[string]origin) {
	const dir = "var/lib/apt/lists"
	entries, _ := os.ReadDir(under(root, dir))
	for _, e := range entries {
		base, packed := e.Name(), ""
		for _, ext := range []string{".lz4", ".gz", ".zst", ".bz2"} {
			if strings.HasSuffix(base, ext) {
				base, packed = strings.TrimSuffix(base, ext), ext
			}
		}
		if e.IsDir() || !strings.HasSuffix(base, "_Packages") {
			continue
		}
		rel := dir + "/" + e.Name()
		repo := readAptRepository(root, dir, base)
		_ = eachStanza(under(root, rel), packed, []string{"Package", "Version", "Architecture", "SHA256", "Filename"}, func(f map[string]string) {
			for _, p := range pkgs[f["Package"]] {
				k := originKey(p)
				if _, ok := out[k]; ok || p.Version != f["Version"] || p.Arch != f["Architecture"] {
					continue
				}
				o := origin{registry: repo.name, sha256: f["SHA256"], list: rel, method: "repository-list", signed: repo.signed}
				if repo.base != "" {
					o.url = repo.base
					if f["Filename"] != "" && !strings.Contains(f["Filename"], "..") {
						o.url = repo.base + "/" + strings.TrimPrefix(f["Filename"], "./")
					}
				}
				out[k] = o
			}
		})
	}
	// The packages apt added for others.
	auto := map[string]bool{}
	_ = eachStanza(under(root, "var/lib/apt/extended_states"), "", []string{"Package", "Architecture", "Auto-Installed"}, func(f map[string]string) {
		if f["Auto-Installed"] == "1" {
			auto[f["Package"]+"|"+f["Architecture"]] = true
		}
	})
	if len(auto) == 0 {
		return
	}
	for name, list := range pkgs {
		for _, p := range list {
			// apt files a package for all architectures under the host's own.
			dep := auto[name+"|"+p.Arch]
			if p.Arch == "all" {
				for k := range auto {
					dep = dep || strings.HasPrefix(k, name+"|")
				}
			}
			if dep {
				o := out[originKey(p)]
				o.dependency = true
				out[originKey(p)] = o
			}
		}
	}
}

type aptRepository struct{ name, base, signed string }

// readAptRepository reads a list's name, which is its address with "/" written as
// "_", and the Release file beside it.
func readAptRepository(root, dir, list string) aptRepository {
	head, tail, ok := strings.Cut(list, "_dists_")
	if !ok {
		return aptRepository{signed: SignatureNone}
	}
	// "%5f" is a real underscore.
	path := func(s string) string {
		s = strings.ReplaceAll(s, "_", "/")
		if u, err := url.PathUnescape(s); err == nil {
			return u
		}

		return s
	}
	r := aptRepository{signed: SignatureNone, base: "https://" + path(head)}
	suite, component := tail, ""
	if i := strings.Index(tail, "_binary-"); i >= 0 {
		suite = tail[:i]
	}
	// The suite can hold underscores itself, so the Release file decides.
	for i := len(suite); i > 0; i = strings.LastIndexByte(suite[:i], '_') {
		for _, name := range []string{"InRelease", "Release"} {
			file := under(root, dir+"/"+head+"_dists_"+suite[:i]+"_"+name)
			if _, err := os.Stat(file); err != nil {
				continue
			}
			_, sigErr := os.Stat(file + ".gpg")
			if name == "InRelease" || sigErr == nil {
				r.signed = SignatureChecked
			}
			vendor := ""
			eachLine(file, func(line string) {
				if v, ok := strings.CutPrefix(line, "Origin: "); ok && vendor == "" {
					vendor = strings.TrimSpace(v)
				}
			})
			component = strings.TrimPrefix(suite[i:], "_")
			r.name = strings.TrimSpace(vendor + " " + path(suite[:i]))
			if component != "" {
				r.name += "/" + path(component)
			}

			return r
		}
	}
	r.name = path(suite)

	return r
}

// ── dnf, yum and zypper ─────────────────────────────────────────────────────

func rpmOrigins(root string, release string, pkgs map[string][]sysinv.Package, out map[string]origin) {
	urls := rpmRepositories(root)
	address := func(repo, arch string) string {
		if arch == "noarch" {
			arch = map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
		}

		return strings.NewReplacer("$releasever", release, "${releasever}", release, "$basearch", arch, "${basearch}", arch, "$arch", arch).Replace(urls[repo])
	}
	add := func(name, version, arch, repo, list string, dependency bool) {
		for _, p := range pkgs[name] {
			k := originKey(p)
			if p.Version != version || p.Arch != arch {
				continue
			}
			o := out[k]
			o.dependency = o.dependency || dependency
			if repo = strings.TrimPrefix(repo, "@"); repo != "" && repo != "System" && o.registry == "" {
				o.registry, o.url, o.list, o.method = repo, address(repo, p.Arch), list, "package-history"
			}
			out[k] = o
		}
	}

	// dnf5 writes the repository of each installed package, and why it is there.
	const nevras = "usr/lib/sysimage/libdnf5/nevras.toml"
	eachLine(under(root, nevras), func(line string) {
		m := dnf5Entry.FindStringSubmatch(line)
		if m == nil || m[2] != "from_repo" || generatedID.MatchString(m[3]) {
			return
		}
		if name, version, arch, ok := splitNEVRA(m[1]); ok {
			add(name, version, arch, m[3], nevras, false)
		}
	})
	eachLine(under(root, "usr/lib/sysimage/libdnf5/packages.toml"), func(line string) {
		m := dnf5Entry.FindStringSubmatch(line)
		if m == nil || m[2] != "reason" || (m[3] != "Dependency" && m[3] != "Weak Dependency") {
			return
		}
		i := strings.LastIndexByte(m[1], '.')
		if i < 0 {
			return
		}
		for _, p := range pkgs[m[1][:i]] {
			if p.Arch == m[1][i+1:] {
				add(p.Name, p.Version, p.Arch, "", "", true)
			}
		}
	})
	dnf4History(root, add)

	// zypper: date|install|name|version|arch|user|repository|checksum|
	const zypp = "var/log/zypp/history"
	eachLine(under(root, zypp), func(line string) {
		f := strings.Split(line, "|")
		if len(f) >= 7 && f[1] == "install" {
			// It names a requester only for what a person asked for.
			add(f[2], f[3], f[4], f[6], zypp, f[5] == "")
		}
	})
}

// dnf4History reads dnf 4's history database: the last transaction of each
// package names its repository and why it was installed.
func dnf4History(root string, add func(name, version, arch, repo, list string, dependency bool)) {
	const history = "var/lib/dnf/history.sqlite"
	path := under(root, history)
	if _, err := os.Stat(path); err != nil {
		return
	}
	// immutable: the database is on a read-only mount for the sensor, and sqlite
	// would want to write its side files.
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: path}).EscapedPath()+"?immutable=1&mode=ro")
	if err != nil {
		return
	}
	defer func() { _ = db.Close() }()
	rows, err := db.Query(`SELECT r.name, r.version, r.release, r.arch, COALESCE(p.repoid, ''), t.reason
		FROM trans_item t JOIN rpm r ON r.item_id = t.item_id LEFT JOIN repo p ON p.id = t.repo_id ORDER BY t.id DESC`)
	if err != nil {
		return
	}
	defer func() { _ = rows.Close() }()
	seen := map[string]bool{}
	for rows.Next() {
		var name, version, release, arch, repo string
		var reason int
		if rows.Scan(&name, &version, &release, &arch, &repo, &reason) != nil {
			return
		}
		k := name + "|" + version + "-" + release + "|" + arch
		if seen[k] {
			continue
		}
		seen[k] = true
		// 1 is a dependency and 4 a weak one.
		add(name, version+"-"+release, arch, repo, history, reason == 1 || reason == 4)
	}
	_ = rows.Err()
}

// rpmRepositories is the address of each configured repository.
func rpmRepositories(root string) map[string]string {
	out := map[string]string{}
	for _, pattern := range []string{"etc/yum.repos.d/*.repo", "etc/zypp/repos.d/*.repo"} {
		files, _ := filepath.Glob(under(root, pattern))
		sort.Strings(files)
		for _, f := range files {
			id := ""
			eachLine(f, func(line string) {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
					id = strings.Trim(line, "[]")

					return
				}
				k, v, ok := strings.Cut(line, "=")
				if k = strings.TrimSpace(k); ok && (k == "baseurl" || k == "metalink" || k == "mirrorlist") && out[id] == "" {
					out[id] = first(strings.Fields(v))
				}
			})
		}
	}

	return out
}

// splitNEVRA reads "bash-0:5.2.26-3.fc40.x86_64".
func splitNEVRA(s string) (name, version, arch string, ok bool) {
	i := strings.LastIndexByte(s, '.')
	if i < 0 {
		return "", "", "", false
	}
	s, arch = s[:i], s[i+1:]
	parts := strings.Split(s, "-")
	if len(parts) < 3 {
		return "", "", "", false
	}
	n := len(parts)
	v := parts[n-2]
	if _, after, has := strings.Cut(v, ":"); has {
		v = after
	}

	return strings.Join(parts[:n-2], "-"), v + "-" + parts[n-1], arch, true
}

// dnf5Entry is one entry of dnf5's state: "jq.x86_64" = {reason = "User"}.
// generatedID is a repository that an image build made up for itself.
var (
	dnf5Entry   = regexp.MustCompile(`^"([^"]+)" = \{.*?\b(from_repo|reason) = "([^"]*)"`)
	generatedID = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// ── apk ─────────────────────────────────────────────────────────────────────

func apkOrigins(root string, pkgs map[string][]sysinv.Package, out map[string]origin) {
	// etc/apk/world is what someone asked for.
	world := map[string]bool{}
	eachLine(under(root, "etc/apk/world"), func(line string) {
		for _, w := range strings.Fields(line) {
			if i := strings.IndexAny(w, "=<>~@"); i > 0 {
				w = w[:i]
			}
			world[w] = true
		}
	})
	var repos []string
	eachLine(under(root, "etc/apk/repositories"), func(line string) {
		f := strings.Fields(line)
		if len(f) > 0 && !strings.HasPrefix(f[0], "#") {
			repos = append(repos, f[len(f)-1])
		}
	})
	for name, list := range pkgs {
		for _, p := range list {
			o := origin{dependency: len(world) > 0 && !world[name]}
			// The database does not name the repository, so it is stated only when
			// there is one it can be.
			if len(repos) == 1 {
				o.url, o.registry, o.list, o.method = repos[0], lastParts(repos[0], 2), "etc/apk/repositories", "repository-list"
			}
			out[originKey(p)] = o
		}
	}
}

func lastParts(s string, n int) string {
	p := strings.Split(strings.Trim(s, "/"), "/")

	return strings.Join(p[max(0, len(p)-n):], "/")
}

// ── files ───────────────────────────────────────────────────────────────────

// eachLine calls visit for each line of a file. A file that cannot be read has
// none: it is evidence, and the component stands without it.
func eachLine(path string, visit func(string)) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		visit(sc.Text())
	}
}

// eachStanza streams the paragraphs of a Debian control file, keeping the named
// fields. The lists of a full mirror are over 50 MB.
func eachStanza(path, packed string, fields []string, visit func(map[string]string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	r, done, err := unpack(f, packed)
	if err != nil {
		return err
	}
	defer done()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	cur := map[string]string{}
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			if len(cur) > 0 {
				visit(cur)
				clear(cur)
			}

			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		for _, k := range fields {
			if len(line) > len(k) && line[len(k)] == ':' && string(line[:len(k)]) == k {
				cur[k] = strings.TrimSpace(string(line[len(k)+1:]))
			}
		}
	}
	if len(cur) > 0 {
		visit(cur)
	}

	return sc.Err()
}

func unpack(r io.Reader, packed string) (io.Reader, func(), error) {
	switch packed {
	case ".gz":
		z, err := gzip.NewReader(r)
		if err != nil {
			return nil, nil, err
		}

		return z, func() { _ = z.Close() }, nil
	case ".zst":
		z, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true), zstd.WithDecoderMaxMemory(64<<20))
		if err != nil {
			return nil, nil, err
		}

		return z, z.Close, nil
	case ".lz4":
		return lz4.NewReader(r), func() {}, nil
	case ".bz2":
		return bzip2.NewReader(r), func() {}, nil
	}

	return r, func() {}, nil
}

// maxListedFile bounds one file in a repository list.
const maxListedFile = 1 << 20

// eachTarFile visits the files of a compressed tar whose name has the suffix.
func eachTarFile(path, suffix string, visit func([]byte)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	br := bufio.NewReaderSize(f, 64*1024)
	magic, err := br.Peek(4)
	if err != nil {
		return err
	}
	packed := ""
	switch {
	case magic[0] == 0x1f && magic[1] == 0x8b:
		packed = ".gz"
	case slices.Equal(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		packed = ".zst"
	case string(magic[:3]) == "BZh":
		packed = ".bz2"
	}
	r, done, err := unpack(br, packed)
	if err != nil {
		return err
	}
	defer done()
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg || !strings.HasSuffix(h.Name, suffix) {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxListedFile))
		if err != nil {
			return err
		}
		visit(data)
	}
}

func first(s []string) string {
	if len(s) == 0 {
		return ""
	}

	return s[0]
}

// cleanURL drops a user name and password from an address. It is "" for what is
// not an http address.
func cleanURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	u.User = nil

	return u.String()
}
