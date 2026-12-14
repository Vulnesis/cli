package analyze

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/require"
)

// legacyHistorySecrets is the history pass as it was before #414, kept verbatim apart from the
// commit cap becoming a parameter: it listed every commit's whole tree through c.Files(), which
// loads every blob, and used only the names. The parity tests hold the new pass to exactly
// its findings, in its order.
func legacyHistorySecrets(repo *git.Repository, maxCommits int) []secretFinding {
	head, err := repo.Head()
	if err != nil {
		return nil
	}
	iter, err := repo.Log(&git.LogOptions{From: head.Hash()})
	if err != nil {
		return nil
	}
	defer iter.Close()

	var findings []secretFinding
	seenPath := map[string]bool{}
	walked := 0

	_ = iter.ForEach(func(c *object.Commit) error {
		if walked >= maxCommits {
			return errStopWalk
		}
		walked++

		for _, re := range messageSecrets {
			if m := re.FindString(c.Message); m != "" {
				findings = append(findings, secretFinding{
					rule:    "secret-in-commit-message",
					message: fmt.Sprintf("A credential appears in the message of commit %s. It is in the object database permanently and is readable by anyone who can clone the repository — removing it from the file it was in does not remove it from here. Rotate the credential.", c.Hash.String()[:12]),
					sha:     c.Hash.String(),
				})

				break
			}
		}

		files, ferr := c.Files()
		if ferr != nil {
			return nil
		}
		_ = files.ForEach(func(f *object.File) error {
			base := f.Name
			if i := strings.LastIndex(base, "/"); i >= 0 {
				base = base[i+1:]
			}
			for _, re := range secretishNames {
				if !re.MatchString(base) {
					continue
				}
				if seenPath[f.Name] {
					return nil
				}
				seenPath[f.Name] = true

				findings = append(findings, secretFinding{
					rule:    "secret-file-in-history",
					message: fmt.Sprintf("%s was committed. Even if it has since been deleted, the blob remains reachable in the object database and the credential it held must be treated as disclosed. Rotate it, and rewrite history if the repository is public.", f.Name),
					sha:     c.Hash.String(),
					path:    f.Name,
				})

				return nil
			}

			return nil
		})

		return nil
	})

	return findings
}

// historyFixture writes commits straight into the object store, so a tree of thousands of
// files costs milliseconds rather than a worktree add per file.
type historyFixture struct {
	repo *git.Repository
	when time.Time
}

func newHistoryFixture(t testing.TB) *historyFixture {
	repo, err := git.PlainInit(t.TempDir(), false)
	require.NoError(t, err)

	return &historyFixture{repo: repo, when: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)}
}

// snapshot is a whole tree: path -> content. A path whose content is "@submodule" becomes a
// gitlink entry pointing at a commit that is not in this repository, as a real submodule is.
type snapshot map[string]string

func (s snapshot) clone() snapshot {
	out := make(snapshot, len(s))
	for k, v := range s {
		out[k] = v
	}

	return out
}

func (f *historyFixture) store(tb testing.TB, o plumbing.EncodedObject) plumbing.Hash {
	h, err := f.repo.Storer.SetEncodedObject(o)
	require.NoError(tb, err)

	return h
}

func (f *historyFixture) blob(tb testing.TB, content string) plumbing.Hash {
	o := f.repo.Storer.NewEncodedObject()
	o.SetType(plumbing.BlobObject)
	w, err := o.Writer()
	require.NoError(tb, err)
	_, err = w.Write([]byte(content))
	require.NoError(tb, err)
	require.NoError(tb, w.Close())

	return f.store(tb, o)
}

func (f *historyFixture) tree(tb testing.TB, s snapshot, prefix string) plumbing.Hash {
	children := map[string]bool{}
	files := map[string]string{}
	for p, c := range s {
		if !strings.HasPrefix(p, prefix) {
			continue
		}
		rest := p[len(prefix):]
		if i := strings.Index(rest, "/"); i >= 0 {
			children[rest[:i]] = true
		} else {
			files[rest] = c
		}
	}

	var entries []object.TreeEntry
	for name := range children {
		entries = append(entries, object.TreeEntry{Name: name, Mode: filemode.Dir, Hash: f.tree(tb, s, prefix+name+"/")})
	}
	for name, content := range files {
		if content == "@submodule" {
			entries = append(entries, object.TreeEntry{Name: name, Mode: filemode.Submodule,
				Hash: plumbing.NewHash("0123456789abcdef0123456789abcdef01234567")})

			continue
		}
		entries = append(entries, object.TreeEntry{Name: name, Mode: filemode.Regular, Hash: f.blob(tb, content)})
	}
	sort.Sort(object.TreeEntrySorter(entries))

	o := f.repo.Storer.NewEncodedObject()
	require.NoError(tb, (&object.Tree{Entries: entries}).Encode(o))

	return f.store(tb, o)
}

func (f *historyFixture) commit(tb testing.TB, msg string, s snapshot, parents ...plumbing.Hash) plumbing.Hash {
	f.when = f.when.Add(time.Hour)
	sig := object.Signature{Name: "Ada", Email: "ada@example.com", When: f.when}
	c := &object.Commit{Author: sig, Committer: sig, Message: msg,
		TreeHash: f.tree(tb, s, ""), ParentHashes: parents}
	o := f.repo.Storer.NewEncodedObject()
	require.NoError(tb, c.Encode(o))

	return f.store(tb, o)
}

func (f *historyFixture) setHead(tb testing.TB, h plumbing.Hash) {
	require.NoError(tb, f.repo.Storer.SetReference(plumbing.NewHashReference("refs/heads/main", h)))
	require.NoError(tb, f.repo.Storer.SetReference(plumbing.NewSymbolicReference(plumbing.HEAD, "refs/heads/main")))
}

// buildSecretHistory is a data repository in miniature: many JSON files under nested
// directories, a few changed per commit, with secret-shaped names added in a middle commit and
// deleted later, a side branch merged back, a revert to an earlier tree, a base name repeated
// in two directories, and a submodule.
func buildSecretHistory(tb testing.TB, dirs, filesPerDir, commits int) *git.Repository {
	f := newHistoryFixture(tb)

	s := snapshot{"README.md": "readme", "src/main.go": "package main", "vendor/lib": "@submodule"}
	for d := 0; d < dirs; d++ {
		for i := 0; i < filesPerDir; i++ {
			s[fmt.Sprintf("advisories/%04d/%02d/GHSA-%04d-%04d.json", 2000+d, d%12, d, i)] = fmt.Sprintf(`{"id":%d}`, i)
		}
	}
	// A secret-shaped name present from the first commit to HEAD.
	s["deploy/.npmrc"] = "registry=https://example.invalid"

	head := f.commit(tb, "initial import", s)
	var revertTo snapshot
	for n := 1; n < commits; n++ {
		s = s.clone()
		d := n % dirs
		s[fmt.Sprintf("advisories/%04d/%02d/GHSA-%04d-%04d.json", 2000+d, d%12, d, n%filesPerDir)] = fmt.Sprintf(`{"id":%d,"rev":%d}`, n, n)
		msg := fmt.Sprintf("update advisories %d", n)

		switch n {
		case commits / 4:
			revertTo = s.clone()
		case commits / 3:
			s["config/id_rsa"] = "-----BEGIN OPENSSH PRIVATE KEY-----"
			s[".env.production"] = "X=1"
			s["a/.env"] = "A=1"
			s["b/.env"] = "B=1"
			s["advisories/2000/00/credentials.json"] = "{}"
			msg = "add deploy config, password=hunter2hunter2"
		case commits/3 + 2:
			delete(s, "config/id_rsa")
			delete(s, ".env.production")
			delete(s, "advisories/2000/00/credentials.json")
			msg = "remove keys"
		case commits / 2:
			// A side branch adds a key; the merge brings it in and a later commit drops it.
			side := s.clone()
			side["keys/server.pem"] = "pem"
			sideHead := f.commit(tb, "side: add tls key", side, head)
			s["keys/server.pem"] = "pem"
			head = f.commit(tb, "merge side", s, head, sideHead)

			continue
		case commits/2 + 1:
			delete(s, "keys/server.pem")
		case commits - 2:
			// Back to an earlier tree, byte for byte: the root tree hash repeats.
			s = revertTo.clone()
			msg = "revert to an earlier state; token: ghp_abcdefghijklmnopqrstuvwxyz0123456789AB"
		}
		head = f.commit(tb, msg, s, head)
	}
	f.setHead(tb, head)

	return f.repo
}

func TestHistorySecretsMatchLegacy(t *testing.T) {
	repo := buildSecretHistory(t, 12, 40, 40)

	want := legacyHistorySecrets(repo, defaultHistorySecretCommits)
	got := scanHistorySecrets(repo, historySecretOptions{}, reporter{})

	require.Empty(t, got.truncated)
	require.Equal(t, want, got.findings, "same findings, same commits, same order")

	var paths []string
	msgs := 0
	for _, f := range got.findings {
		if f.path != "" {
			paths = append(paths, f.path)
		} else {
			msgs++
		}
	}
	require.ElementsMatch(t, []string{"deploy/.npmrc", "config/id_rsa", ".env.production", "a/.env", "b/.env",
		"advisories/2000/00/credentials.json", "keys/server.pem"}, paths)
	require.Equal(t, 2, msgs, "the password and the GitHub token in commit messages")
}

func TestHistorySecretsMatchLegacyAtEveryCommitCap(t *testing.T) {
	repo := buildSecretHistory(t, 4, 10, 24)

	for limit := 1; limit <= 26; limit++ {
		got := scanHistorySecrets(repo, historySecretOptions{maxCommits: limit}, reporter{})
		require.Equal(t, legacyHistorySecrets(repo, limit), got.findings, "cap %d", limit)
		if limit < 25 { // 24 commits on main plus the side commit
			require.Contains(t, got.truncated, fmt.Sprintf("--max-commits limit of %d", limit))
		}
	}
}

func TestHistorySecretsTimeBudgetStopsAndSaysHowFar(t *testing.T) {
	repo := buildSecretHistory(t, 4, 10, 24)

	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := func() time.Time {
		clock = clock.Add(time.Minute)

		return clock
	}
	got := scanHistorySecrets(repo, historySecretOptions{budget: 5 * time.Minute, now: now}, reporter{})

	// start reads the clock once, then each commit reads it once: the fifth check is at +5m.
	require.Equal(t, 4, got.walked)
	require.Equal(t, "history scan stopped at its 5m0s time budget after 4 commits; older commits were not searched for secrets", got.truncated)
	require.Equal(t, legacyHistorySecrets(repo, 4), got.findings, "what it did read is reported in full")
}

func TestCollectSecretsDeclaresABudgetTruncation(t *testing.T) {
	repo := buildSecretHistory(t, 2, 5, 6)

	b := newTestBuilder()
	opts := DefaultOptions()
	opts.HistorySecretsBudget = time.Nanosecond
	collectSecrets(b, repo, opts, nil, nil, reporter{})

	r, _, err := b.Finish(time.Now())
	require.NoError(t, err)
	var found bool
	for _, m := range r.Metrics {
		if m.ID != "security.secrets.history" {
			continue
		}
		found = true
		require.Equal(t, "truncated", m.EvidenceCompleteness)
		require.Contains(t, m.TruncationReason, "time budget")
	}
	require.True(t, found)
}

func TestHistorySecretsExclude(t *testing.T) {
	repo := buildSecretHistory(t, 4, 10, 24)

	opts := DefaultOptions()
	opts.HistoryExclude = []string{"config/", "advisories/", "*.pem"}
	got := scanHistorySecrets(repo, historySecretOptionsFrom(opts), reporter{})

	var paths []string
	for _, f := range got.findings {
		if f.path != "" {
			paths = append(paths, f.path)
		}
	}
	require.ElementsMatch(t, []string{"deploy/.npmrc", ".env.production", "a/.env", "b/.env"}, paths)
}

// The pass reads names, never contents: a repository whose blobs are absent (a partial clone,
// `--filter=blob:none`) is listed in full, where c.Files() stopped at the first missing blob.
func TestHistorySecretsReadsNoBlobs(t *testing.T) {
	f := newHistoryFixture(t)
	s := snapshot{"a.txt": "a", "z/id_ed25519": "key"}
	head := f.commit(t, "one", s)
	f.setHead(t, head)

	blob := f.blob(t, "a")
	require.NoError(t, f.repo.Storer.(interface {
		DeleteLooseObject(plumbing.Hash) error
	}).DeleteLooseObject(blob))

	got := scanHistorySecrets(f.repo, historySecretOptions{}, reporter{})
	require.Len(t, got.findings, 1)
	require.Equal(t, "z/id_ed25519", got.findings[0].path)
	require.Empty(t, legacyHistorySecrets(f.repo, 10), "the old pass lost the name behind a missing blob")
}

func benchmarkHistorySecrets(b *testing.B, legacy bool) {
	repo := buildSecretHistory(b, 60, 100, 200) // 6,000 files, 200 commits
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if legacy {
			legacyHistorySecrets(repo, defaultHistorySecretCommits)
		} else {
			scanHistorySecrets(repo, historySecretOptions{}, reporter{})
		}
	}
}

func BenchmarkHistorySecretsLegacy(b *testing.B) { benchmarkHistorySecrets(b, true) }
func BenchmarkHistorySecrets(b *testing.B)       { benchmarkHistorySecrets(b, false) }
