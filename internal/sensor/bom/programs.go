package bom

import (
	"bufio"
	"bytes"
	"crypto/md5"  // nosec GOSEC-G501 -- dpkg records MD5
	"crypto/sha1" // nosec GOSEC-G505 -- apk records SHA-1
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"

	"github.com/vulnesis/cli/internal/binpkg"
)

// Program is a program that is not part of an installed package: a file in a
// program folder, or something that was seen running.
type Program struct {
	// Path names the program on the host and is its identity: a new version at
	// the same path is an update. Folders that are a version or a random number
	// are "*" in it. File is where the program really is.
	Path string `json:"path"`
	File string `json:"file,omitempty"`
	// RunsFrom is "" for a file of the host, else why there is none: see PropRuns.
	RunsFrom string `json:"runsFrom,omitempty"`
	// What was read while it ran, for a program without a file to read again.
	SHA256  string           `json:"sha256,omitempty"`
	Version string           `json:"version,omitempty"`
	Commit  string           `json:"commit,omitempty"`
	Source  string           `json:"source,omitempty"`  // address of the source repository
	Package string           `json:"package,omitempty"` // purl of the package in its container
	Name    string           `json:"name,omitempty"`
	Parts   []binpkg.Package `json:"parts,omitempty"`
	// LastSeen is when it last ran, in ms.
	LastSeen int64 `json:"lastSeen,omitempty"`
}

// Where a program without a host file runs from.
const (
	RunsFromMemory    = "memory"
	RunsFromDeleted   = "deleted-file"
	RunsFromTemporary = "temporary-file"
	RunsFromContainer = "container"
	// RunsFromHidden is a file of the host that the sensor may not open.
	RunsFromHidden = "unreadable-file"
)

const (
	// maxProgramSize bounds what is hashed: a larger file is listed without one.
	maxProgramSize = 1 << 30
	// maxFolderFiles bounds one walk, so that a data folder under /opt cannot
	// keep the sensor busy for hours.
	maxFolderFiles = 200000
)

// homeDirs is the home folder of every account that a person or a service can
// have programs in.
func homeDirs(root string) []string {
	var out []string
	eachLine(under(root, "etc/passwd"), func(line string) {
		f := strings.Split(line, ":")
		if len(f) < 6 {
			return
		}
		h := path.Clean(f[5])
		if !strings.HasPrefix(h, "/home/") && h != "/root" {
			return
		}
		if info, err := os.Stat(under(root, h)); err == nil && info.IsDir() && !slices.Contains(out, h) {
			out = append(out, h)
		}
	})
	slices.Sort(out)

	return out
}

// flatFolders hold programs side by side; homeFolders are those of one person.
var (
	flatFolders = []string{"/usr/local/bin", "/usr/local/sbin", "/usr/local/games"}
	homeFolders = []string{".local/bin", "bin", "go/bin", ".cargo/bin", ".bun/bin", ".deno/bin", ".npm-global/bin", "Applications", ".krew/bin", ".dotnet/tools"}
	// toolFolders are where the version managers of languages keep what they installed.
	// The scripts there are parts of it and not programs of their own.
	toolFolders = []string{
		".rustup/toolchains/*/bin", ".nvm/versions/node/*/bin", ".local/share/fnm/node-versions/*/installation/bin", ".volta/tools/image/*/*/bin",
		".pyenv/versions/*/bin", ".local/share/uv/python/*/bin", ".rbenv/versions/*/bin", ".sdkman/candidates/*/*/bin",
		".asdf/installs/*/*/bin", ".local/share/mise/installs/*/*/bin",
	}
	treeFolders = []string{"/opt", "/srv", "/usr/local/lib", "/usr/local/libexec"}
	// managedFolders belong to a package manager that is read elsewhere.
	managedFolders = []string{"/snap/", "/var/lib/snapd/", "/var/lib/flatpak/", "/nix/store/", "/gnu/store/", "/home/linuxbrew/.linuxbrew/", "/opt/homebrew/"}
)

// ownPrevious is the sensor's own way back after an update, not a program of the
// host.
const ownPrevious = "vulnesis-sensor.prev"

func managed(p string) bool {
	return slices.ContainsFunc(managedFolders, func(m string) bool { return strings.HasPrefix(p, m) })
}

// folderPrograms finds the programs in the host's program folders. A script
// counts in a folder of commands, and is an ordinary file elsewhere.
func folderPrograms(root string, homes []string) []Program {
	var out []Program
	flat := slices.Clone(flatFolders)
	for _, h := range homes {
		for _, f := range homeFolders {
			flat = append(flat, h+"/"+f)
		}
	}
	read, tools := map[string]bool{}, map[string]bool{}
	for _, h := range homes {
		for _, f := range toolFolders {
			found, _ := filepath.Glob(under(root, h+"/"+f))
			for _, d := range found {
				dir := "/" + binpkg.RelativePath(root, d)
				flat, tools[dir] = append(flat, dir), true
			}
		}
	}
	for _, dir := range flat {
		// Fedora links /usr/local/sbin to bin.
		id := identity(under(root, dir))
		if id != "" && read[id] {
			continue
		}
		read[id] = true
		entries, err := os.ReadDir(under(root, dir))
		if err != nil {
			continue
		}
		for _, e := range entries {
			p := dir + "/" + e.Name()
			target := resolveLink(root, p)
			if target == "" || managed(target) || e.Name() == ownPrevious {
				continue
			}
			if isProgram(under(root, target), !tools[dir]) {
				// Named by where it really is, as a running one is: else the first
				// start of a linked program would look like new software.
				out = append(out, Program{Path: steady(target), File: target, Name: e.Name()})
			}
		}
	}
	for _, dir := range treeFolders {
		files := 0
		_ = filepath.WalkDir(under(root, dir), func(full string, d fs.DirEntry, err error) error {
			if err != nil {
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}

				return nil
			}
			rel := "/" + binpkg.RelativePath(root, full)
			if d.IsDir() {
				if d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "site-packages" || managed(rel+"/") {
					return fs.SkipDir
				}

				return nil
			}
			if files++; files > maxFolderFiles {
				return fs.SkipAll
			}
			if d.Type().IsRegular() && isProgram(full, false) {
				out = append(out, Program{Path: steady(rel), File: rel})
			}

			return nil
		})
	}

	return out
}

// resolveLink follows symbolic links without leaving the root. "" when the path
// does not lead to a regular file.
func resolveLink(root, p string) string {
	for range 10 {
		info, err := os.Lstat(under(root, p))
		if err != nil {
			return ""
		}
		if info.Mode().IsRegular() {
			return p
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			return ""
		}
		to, err := os.Readlink(under(root, p))
		if err != nil {
			return ""
		}
		if !path.IsAbs(to) {
			to = path.Join(path.Dir(p), to)
		}
		p = path.Clean(to)
	}

	return ""
}

// isProgram tells an executable from a library and from data: an ELF file that is
// executable and not named like a shared library, a Java archive, or a script
// where scripts count.
func isProgram(full string, scripts bool) bool {
	info, err := os.Stat(full)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 4 {
		return false
	}
	name := strings.ToLower(filepath.Base(full))
	if strings.HasSuffix(name, ".jar") || strings.HasSuffix(name, ".war") {
		return true
	}
	if info.Mode()&0o111 == 0 || strings.HasSuffix(name, ".so") || strings.Contains(name, ".so.") || strings.HasSuffix(name, ".node") {
		return false
	}
	f, err := os.Open(full)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return false
	}

	return bytes.Equal(magic[:], []byte("\x7fELF")) || (scripts && magic[0] == '#' && magic[1] == '!')
}

// component describes the program and the packages built into it.
func (p Program) component(root string, hashes *HashCache) (cyclonedx.SBOMPackage, []cyclonedx.SBOMPackage, bool) {
	if p.RunsFrom == "" {
		full := under(root, p.File)
		sum, err := hashes.Sum(full)
		if err != nil {
			return cyclonedx.SBOMPackage{}, nil, false
		}
		p.SHA256 = sum
		p.read(full)
		// What the build recorded is about this file. The checkout that the file
		// lies in may have moved on since.
		if r, commit := repositoryAbove(root, p.File); r != "" {
			if p.Commit == "" {
				p.Source, p.Commit = r, commit
			}
			p.Source = firstOf(p.Source, r)
		}
	}
	name := firstOf(p.Name, programName(firstOf(p.File, p.Path)))
	p.Version = firstOf(p.Version, versionInPath(p.File))
	c := cyclonedx.SBOMPackage{
		Type: "application", Name: name, Version: p.Version, Ecosystem: "generic", Scope: "production",
		SourceType: "program", InstalledPath: p.Path,
		Evidence: []cyclonedx.SBOMEvidence{{Method: "program-file", Locator: firstOf(p.File, p.Path), Confidence: "high"}},
	}
	setProp(&c, PropRuns, p.RunsFrom)
	setProp(&c, PropCommit, p.Commit)
	if p.RunsFrom != "" {
		c.Evidence[0].Method = "running-process"
	}
	if p.Package != "" {
		c.Purl, c.Ecosystem = p.Package, "container"
	} else {
		// The path and the hash are in the package URL, because two programs with
		// one name are two programs.
		q := url.Values{"path": {p.Path}}
		if p.SHA256 != "" {
			q.Set("checksum", "sha256:"+p.SHA256)
		}
		c.Purl = "pkg:generic/" + url.PathEscape(name)
		if p.Version != "" {
			c.Purl += "@" + url.PathEscape(p.Version)
		}
		c.Purl += "?" + q.Encode()
		c.BOMRef = "program:" + p.Path
	}
	if p.SHA256 != "" {
		c.Hashes = []cyclonedx.SBOMHash{{Alg: "SHA-256", Content: p.SHA256}}
		setProp(&c, PropHashOf, "file")
	}
	addRef(&c, "vcs", p.Source)
	if p.RunsFrom == "" {
		c.Signatures = signaturesBeside(root, p.File)
		if len(c.Signatures) > 0 {
			setProp(&c, PropSignature, SignaturePresent)
		} else {
			setProp(&c, PropSignature, SignatureNone)
		}
	}
	parts := make([]cyclonedx.SBOMPackage, 0, len(p.Parts))
	for _, in := range p.Parts {
		q := cyclonedx.SBOMPackage{
			Type: "library", Name: in.Name, Version: in.Version, Ecosystem: in.Ecosystem, Scope: "production",
			Purl: partPurl(in), SourceType: "program", Properties: map[string]string{cyclonedx.PropHostRole: cyclonedx.HostRolePart},
			Evidence: []cyclonedx.SBOMEvidence{{Method: in.Method, Confidence: in.Confidence}},
		}
		if q.Purl == "" {
			continue
		}
		q.BOMRef = q.Purl
		if in.Checksum != "" {
			q.Hashes = []cyclonedx.SBOMHash{{Alg: "h1", Content: in.Checksum}}
		}
		if src := repositoryOf("https://" + in.Name); in.Ecosystem == "golang" && src != "" {
			addRef(&q, "vcs", src)
		}
		parts = append(parts, q)
	}

	return c, parts, true
}

// versionFolder is a path part that is a version: "2.1.358", "v20.11.0",
// "0.180.0-x86_64-unknown-linux-musl". versionedName can have a name before it:
// "jdk-21.0.2". randomPart is a part that differs each
// time a temporary file is made.
var (
	versionFolder = regexp.MustCompile(`^v?(\d+(?:\.\d+)+)(?:[-_+].*)?$`)
	versionedName = regexp.MustCompile(`^(.*[-_])?v?(\d+(?:\.\d+)+)(?:[-_+].*)?$`)
	randomPart    = regexp.MustCompile(`\d{4,}|[0-9a-f]{12,}`)
	// buildHash is what Cargo ends the name of a built file or folder with.
	buildHash = regexp.MustCompile(`-[0-9a-f]{16}$`)
)

// steady is a path without the parts that change with each version or each run,
// so that an update is not new software.
func steady(p string) string {
	// "go run" and "go test" build a new program for each package, many a minute
	// on a developer's computer. Together they are one entry.
	if strings.HasPrefix(p, "/tmp/go-build") {
		return "/tmp/go-build*"
	}
	segs := strings.Split(p, "/")
	temporary := isTemporary(p)
	for i, s := range segs {
		if m := versionedName.FindStringSubmatch(s); m != nil {
			segs[i] = m[1] + "*"
		} else if temporary {
			segs[i] = randomPart.ReplaceAllString(s, "*")
		} else {
			segs[i] = buildHash.ReplaceAllString(s, "-*")
		}
	}

	return strings.Join(segs, "/")
}

func isTemporary(p string) bool {
	return slices.ContainsFunc([]string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/"}, func(d string) bool { return strings.HasPrefix(p, d) })
}

// versionInPath is the version a program's folder or file is named for.
func versionInPath(p string) string {
	segs := strings.Split(p, "/")
	for i := len(segs) - 1; i >= 0; i-- {
		if m := versionedName.FindStringSubmatch(segs[i]); m != nil {
			return m[2]
		}
	}

	return ""
}

// programName is the file's name, or the folder's when the file is named for its
// version ("claude/versions/2.1.358").
func programName(p string) string {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	for i := len(segs) - 1; i >= 0; i-- {
		if !versionFolder.MatchString(segs[i]) && segs[i] != "versions" && segs[i] != "releases" {
			return segs[i]
		}
	}

	return path.Base(p)
}

// read fills in what the file says about itself.
func (p *Program) read(full string) {
	r := binpkg.FromArtifact(full)
	p.Parts = p.Parts[:0:0]
	for _, in := range r.Packages {
		// Build and test tools of a program are not in it.
		if in.Scope == binpkg.ScopeDevelopment {
			continue
		}
		in.BinaryPath, in.Detail = "", ""
		p.Parts = append(p.Parts, in)
		if p.Version == "" && in.IsDirect && in.Name != "stdlib" {
			p.Version = in.Version
		}
	}
	p.Commit = firstOf(p.Commit, r.Attributes["go-build/vcs.revision"])
	// A Go module is named for the repository it is in.
	p.Source = firstOf(p.Source, repositoryOf("https://"+r.Attributes["go-main-module"]))
}

// partPurl spells a namespace with "/", as the package URL specification does.
func partPurl(in binpkg.Package) string {
	if in.Ecosystem == "maven" {
		return cyclonedx.SBOMPurl(in.Name, in.Version, in.Ecosystem)
	}
	if in.Name == "" || in.Ecosystem == "" {
		return ""
	}
	segs := strings.Split(in.Name, "/")
	for i := range segs {
		segs[i] = strings.ReplaceAll(url.PathEscape(segs[i]), "@", "%40")
	}
	out := "pkg:" + in.Ecosystem + "/" + strings.Join(segs, "/")
	if in.Version != "" {
		out += "@" + url.PathEscape(in.Version)
	}

	return out
}

// signaturesBeside finds a detached signature next to a program, and the one an
// AppImage carries inside.
func signaturesBeside(root, p string) []cyclonedx.SBOMSignature {
	var out []cyclonedx.SBOMSignature
	for _, s := range []struct{ ext, alg string }{{".sig", "detached"}, {".asc", "pgp"}, {".minisig", "minisign"}, {".sigstore", "sigstore"}, {".sigstore.json", "sigstore"}, {".bundle", "sigstore"}} {
		if info, err := os.Stat(under(root, p+s.ext)); err == nil && info.Mode().IsRegular() {
			out = append(out, cyclonedx.SBOMSignature{Algorithm: s.alg, SourceFile: p + s.ext})
		}
	}
	if f, err := elf.Open(under(root, p)); err == nil {
		defer func() { _ = f.Close() }()
		if sec := f.Section(".sha256_sig"); sec != nil && sec.Size < 64*1024 {
			if data, err := sec.Data(); err == nil {
				if v := strings.TrimSpace(strings.Trim(string(data), "\x00")); v != "" {
					out = append(out, cyclonedx.SBOMSignature{Algorithm: "pgp", Value: v, SourceFile: p})
				}
			}
		}
	}

	return out
}

// repositoryAbove is the Git repository a program lies in, if any.
func repositoryAbove(root, p string) (remote, commit string) {
	for dir := path.Dir(p); dir != "/" && dir != "." && strings.Count(dir, "/") > 1; dir = path.Dir(dir) {
		if _, err := os.Stat(under(root, dir+"/.git/HEAD")); err == nil {
			return gitState(under(root, dir))
		}
	}

	return "", ""
}

// gitState reads the address of "origin" and the checked-out commit from the
// repository's own files.
func gitState(dir string) (remote, commit string) {
	section := ""
	eachLine(filepath.Join(dir, ".git", "config"), func(line string) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = line

			return
		}
		if k, v, ok := strings.Cut(line, "="); ok && section == `[remote "origin"]` && strings.TrimSpace(k) == "url" {
			remote = cleanURL(v)
		}
	})
	head := strings.TrimSpace(readSmall(filepath.Join(dir, ".git", "HEAD")))
	if ref, ok := strings.CutPrefix(head, "ref: "); ok && !strings.Contains(ref, "..") {
		head = strings.TrimSpace(readSmall(filepath.Join(dir, ".git", filepath.FromSlash(ref))))
		if head == "" {
			eachLine(filepath.Join(dir, ".git", "packed-refs"), func(line string) {
				if sum, name, ok := strings.Cut(line, " "); ok && name == ref {
					head = sum
				}
			})
		}
	}
	if _, err := hex.DecodeString(head); err == nil && len(head) >= 40 {
		commit = head
	}

	return remote, commit
}

func readSmall(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	b, _ := io.ReadAll(io.LimitReader(f, 1<<20))

	return string(b)
}

// HashCache keeps the SHA-256 of files that have not changed.
type HashCache struct {
	mu   sync.Mutex
	was  map[string]FileHash
	used map[string]FileHash
}

// FileHash is one file's hash, with what says that the file is still the same.
// The change time counts too: unlike the modification time nobody can set it.
type FileHash struct {
	Size    int64  `json:"size"`
	Inode   uint64 `json:"inode"`
	Changed int64  `json:"changed"`
	Sum     string `json:"sum"`
}

// NewHashCache starts from the hashes of an earlier run.
func NewHashCache(was map[string]FileHash) *HashCache {
	return &HashCache{was: maps.Clone(was), used: map[string]FileHash{}}
}

// Next is the hashes used since the last call, to keep. Files that were not read
// again are dropped.
func (c *HashCache) Next() map[string]FileHash {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.was, c.used = c.used, map[string]FileHash{}

	return maps.Clone(c.was)
}

// Sum is a file's SHA-256, "" for one too large to read.
func (c *HashCache) Sum(full string) (string, error) { return c.Digest(full, "SHA-256") }

// Digest is a file's hash by the named algorithm. Package databases have MD5 and
// SHA-1 records, and those can only be compared with their own kind.
func (c *HashCache) Digest(full, alg string) (string, error) {
	var h hash.Hash
	switch alg {
	case "SHA-256":
		h = sha256.New()
	case "SHA-1":
		h = sha1.New() // nosec GOSEC-G401 -- compares with apk's own record
	case "MD5":
		h = md5.New() // nosec GOSEC-G401 -- compares with dpkg's own record
	default:
		return "", fmt.Errorf("no such hash: %s", alg)
	}
	key := full
	if alg != "SHA-256" {
		key = alg + " " + full
	}
	f, err := os.Open(full)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if info.Size() > maxProgramSize {
		return "", nil
	}
	now := FileHash{Size: info.Size()}
	_, now.Inode, now.Changed = fileIdentity(info)
	c.mu.Lock()
	for _, m := range []map[string]FileHash{c.used, c.was} {
		if old, ok := m[key]; ok && now.Inode != 0 && old.Size == now.Size && old.Inode == now.Inode && old.Changed == now.Changed {
			c.used[key] = old
			c.mu.Unlock()

			return old.Sum, nil
		}
	}
	c.mu.Unlock()
	if _, err := io.Copy(h, bufio.NewReaderSize(f, 256*1024)); err != nil {
		return "", err
	}
	now.Sum = hex.EncodeToString(h.Sum(nil))
	c.mu.Lock()
	c.used[key] = now
	c.mu.Unlock()

	return now.Sum, nil
}
