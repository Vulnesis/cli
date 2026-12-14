package analyze

// Secrets in history: the two passes nothing else does.
//
// Content scanning of the working tree already exists (`vulnesis secrets`), and history-blob
// scanning exists in internal/secretscan. What nobody does — and what repolinter, alone among
// the surveyed tools, got right — is the other two places a secret hides:
//
//   - **Commit messages.** `git commit -m "temp fix, password is hunter2"`. No content scanner
//     will ever see this, because it is not in a file. It is in the object database forever,
//     and it is readable by anyone who can clone.
//   - **Filenames.** A committed-then-deleted `id_rsa`, `.env.production`, `credentials.json`.
//     The file is gone from HEAD, so a tree scan finds nothing; the blob is still reachable,
//     and so is the name, which is often all an attacker needs to know what to go looking for.
//
// The question this answers is not "is there a secret in the code" — it is "does a credential
// need rotating", and those have different answers. A secret removed in the next commit is
// still a secret that was published.

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/vulnesis/cli/internal/ignore"
	"github.com/vulnesis/cli/internal/sast"
)

// secretishNames are filenames that should never be committed. Matching is on the name alone,
// because that is the point: the file's contents are not needed to know it was a mistake.
var secretishNames = []*regexp.Regexp{
	regexp.MustCompile(`(?i)^id_(rsa|dsa|ecdsa|ed25519)$`),
	regexp.MustCompile(`(?i)^\.env(\..+)?$`),
	regexp.MustCompile(`(?i)^.*\.pem$`),
	regexp.MustCompile(`(?i)^.*\.p12$`),
	regexp.MustCompile(`(?i)^.*\.pfx$`),
	regexp.MustCompile(`(?i)^.*\.keystore$`),
	regexp.MustCompile(`(?i)^.*\.jks$`),
	regexp.MustCompile(`(?i)^credentials(\.json|\.yml|\.yaml)?$`),
	regexp.MustCompile(`(?i)^service-account.*\.json$`),
	regexp.MustCompile(`(?i)^\.npmrc$`),
	regexp.MustCompile(`(?i)^\.pypirc$`),
	regexp.MustCompile(`(?i)^\.netrc$`),
	regexp.MustCompile(`(?i)^secrets?\.(json|yml|yaml|env|txt)$`),
	regexp.MustCompile(`(?i)^.*\.key$`),
}

// messageSecrets look for a credential written into a commit message. Deliberately narrow:
// the word "password" in a message is usually someone describing a password field, not
// leaking one. What we want is an assignment — a word, a separator, and a value.
var messageSecrets = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\b\s*[:=]\s*\S{6,}`),
	regexp.MustCompile(`(?i)\bAKIA[0-9A-Z]{16}\b`),                                       // AWS access key id
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`),                                 // GitHub token
	regexp.MustCompile(`(?i)\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),                           // Slack
	regexp.MustCompile(`\b(sk|pk)_(live|test)_[0-9a-zA-Z]{16,}\b`),                       // Stripe
	regexp.MustCompile(`(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----`),                         // a key, pasted into a message
	regexp.MustCompile(`(?i)\b(mongodb|postgres(?:ql)?|mysql|redis)://[^\s:]+:[^\s@]+@`), // a DSN with a password in it
}

// defaultHistorySecretCommits bounds the walk when the run sets no MaxCommits.
const defaultHistorySecretCommits = 5000

// DefaultHistorySecretsBudget is how long the history secret pass may run before it stops and
// reports how far it got. A CI step has a hard limit; a pass that runs into it loses the whole
// report, where one that stops itself loses only the oldest commits, and says so.
const DefaultHistorySecretsBudget = 10 * time.Minute

type secretFinding struct {
	rule    string
	message string
	sha     string
	path    string
}

// historySecretOptions bounds and narrows the history pass.
type historySecretOptions struct {
	ctx        context.Context
	maxCommits int
	budget     time.Duration
	exclude    *ignore.Matcher
	now        func() time.Time
}

func historySecretOptionsFrom(opts Options) historySecretOptions {
	h := historySecretOptions{
		ctx:        opts.ctx(),
		maxCommits: opts.MaxCommits,
		budget:     opts.HistorySecretsBudget,
	}
	if len(opts.HistoryExclude) > 0 {
		h.exclude = ignore.Globs(opts.HistoryExclude)
	}

	return h
}

type historySecretResult struct {
	findings  []secretFinding
	walked    int
	truncated string // why the walk stopped early; empty when it read all of history
}

// historyNameWalker lists the paths in a commit's tree without reading a single blob: the
// filename check needs only names. It remembers every (path, tree hash) whose subtree it has
// already listed in full. Every path under such a subtree was offered to the check then, so a
// second listing yields nothing new and is skipped. Successive commits share almost every
// subtree, so a commit costs the directories it changed, not the size of the repository.
type historyNameWalker struct {
	repo    *git.Repository
	exclude *ignore.Matcher
	done    map[string]struct{}
}

// walk calls visit for every file path under t that is not inside an already-listed subtree,
// in the order object.FileIter yields them. It reports whether it listed the whole of t.
func (w *historyNameWalker) walk(t *object.Tree, base string, visit func(path string)) bool {
	complete := true
	for _, e := range t.Entries {
		p := e.Name
		if base != "" {
			p = base + "/" + e.Name
		}
		switch e.Mode {
		case filemode.Submodule:
			continue
		case filemode.Dir:
			if w.exclude != nil && w.exclude.Ignored(p, true) {
				continue
			}
			key := p + "\x00" + string(e.Hash[:])
			if _, ok := w.done[key]; ok {
				continue
			}
			sub, err := w.repo.TreeObject(e.Hash)
			if err != nil {
				complete = false

				continue
			}
			if w.walk(sub, p, visit) {
				w.done[key] = struct{}{}
			} else {
				complete = false
			}
		default:
			if w.exclude != nil && w.exclude.Ignored(p, false) {
				continue
			}
			visit(p)
		}
	}

	return complete
}

// scanHistorySecrets walks history from HEAD and returns the commit-message and filename
// findings in walk order.
func scanHistorySecrets(repo *git.Repository, o historySecretOptions, pr reporter) historySecretResult {
	var res historySecretResult

	head, err := repo.Head()
	if err != nil {
		return res
	}
	iter, err := repo.Log(&git.LogOptions{From: head.Hash()})
	if err != nil {
		return res
	}
	defer iter.Close()

	maxCommits := o.maxCommits
	if maxCommits <= 0 {
		maxCommits = defaultHistorySecretCommits
	}
	now := o.now
	if now == nil {
		now = time.Now
	}
	ctx := o.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	start := now()

	w := &historyNameWalker{repo: repo, exclude: o.exclude, done: map[string]struct{}{}}
	seenPath := map[string]bool{}
	// By base name: a tree lists the same names commit after commit, and fourteen regexps per
	// name per commit is most of the cost once blobs are no longer read.
	nameIsSecret := map[string]bool{}

	_ = iter.ForEach(func(c *object.Commit) error {
		if res.walked >= maxCommits {
			res.truncated = fmt.Sprintf(
				"history scan stopped at the --max-commits limit of %d; older commits were not searched for secrets", maxCommits)

			return errStopWalk
		}
		if o.budget > 0 && now().Sub(start) >= o.budget {
			res.truncated = fmt.Sprintf(
				"history scan stopped at its %s time budget after %s; older commits were not searched for secrets",
				o.budget, plural(res.walked, "commit", "commits"))

			return errStopWalk
		}
		if ctx.Err() != nil {
			res.truncated = fmt.Sprintf(
				"history scan was cancelled after %s; older commits were not searched for secrets",
				plural(res.walked, "commit", "commits"))

			return errStopWalk
		}
		res.walked++
		if res.walked%100 == 0 {
			pr.Stage("Searching history for secrets (" + plural(res.walked, "commit", "commits") + ")")
		}

		// Pass 1 — the commit message. Nothing else looks here.
		for _, re := range messageSecrets {
			if m := re.FindString(c.Message); m != "" {
				res.findings = append(res.findings, secretFinding{
					rule:    "secret-in-commit-message",
					message: fmt.Sprintf("A credential appears in the message of commit %s. It is in the object database permanently and is readable by anyone who can clone the repository — removing it from the file it was in does not remove it from here. Rotate the credential.", c.Hash.String()[:12]),
					sha:     c.Hash.String(),
				})

				break
			}
		}

		// Pass 2 — the names of the files in this commit. A file deleted in the next commit is
		// gone from HEAD and invisible to a tree scan; the name is still here, and the blob is
		// still reachable. Only names are read, and subtrees an earlier commit already listed
		// are skipped by hash.
		tree, terr := c.Tree()
		if terr != nil {
			return nil
		}
		rootKey := "\x00" + string(tree.Hash[:])
		if _, ok := w.done[rootKey]; ok {
			return nil
		}
		complete := w.walk(tree, "", func(name string) {
			base := name
			if i := strings.LastIndex(base, "/"); i >= 0 {
				base = base[i+1:]
			}
			secret, known := nameIsSecret[base]
			if !known {
				for _, re := range secretishNames {
					if re.MatchString(base) {
						secret = true

						break
					}
				}
				nameIsSecret[base] = secret
			}
			if !secret || seenPath[name] {
				return
			}
			seenPath[name] = true

			res.findings = append(res.findings, secretFinding{
				rule:    "secret-file-in-history",
				message: fmt.Sprintf("%s was committed. Even if it has since been deleted, the blob remains reachable in the object database and the credential it held must be treated as disclosed. Rotate it, and rewrite history if the repository is public.", name),
				sha:     c.Hash.String(),
				path:    name,
			})
		})
		if complete {
			w.done[rootKey] = struct{}{}
		}

		return nil
	})

	return res
}

// collectSecrets scans commit messages and the names of every file ever committed, and
// appends its findings to the SARIF the trust collector started.
func collectSecrets(b *Builder, repo *git.Repository, opts Options, existing []sast.Finding, rules []sast.RuleMetadata, pr reporter) ([]sast.Finding, []sast.RuleMetadata) {
	if repo == nil {
		b.Unmeasured(Metric{
			ID: "security.secrets.history", Family: "security", Name: "Secrets in git history",
			Definition: "Credentials found in commit messages or in the names of files that were ever committed.",
			Unit:       "count",
		}, "Not a git repository, so there is no history to scan.")

		return existing, rules
	}
	if _, err := repo.Head(); err != nil {
		return existing, rules
	}

	res := scanHistorySecrets(repo, historySecretOptionsFrom(opts), pr)
	findings := res.findings

	// Findings become SARIF results, alongside the policy breaches — one findings surface, not
	// two, so `analyze` shows up in Scanner Results like every other scan.
	base := len(existing)

	rules = append(rules,
		sast.RuleMetadata{
			ID: "secret-in-commit-message", Name: "Secret in a commit message",
			Description: "A credential written into a commit message. No content scanner looks here, and the message cannot be edited without rewriting history.",
			Severity:    "critical", Level: "error", Kind: "analyze",
			Tags: []string{"secret", "history"},
		},
		sast.RuleMetadata{
			ID: "secret-file-in-history", Name: "Secret file committed to history",
			Description: "A file whose name marks it as a credential was committed at some point. Deleting it does not unpublish it.",
			Severity:    "critical", Level: "error", Kind: "analyze",
			Tags: []string{"secret", "history"},
		},
	)

	refsByRule := map[string][]EvidenceRef{}
	for i, f := range findings {
		uri := f.path
		if uri == "" {
			uri = ".git"
		}
		existing = append(existing, sast.Finding{
			RuleID:      f.rule,
			Message:     f.message,
			Severity:    "critical",
			Level:       "error",
			ArtifactURI: uri,
			StartLine:   1,
		})
		refsByRule[f.rule] = append(refsByRule[f.rule], SARIFRef(base+i))
	}

	all := append(append([]EvidenceRef{}, refsByRule["secret-in-commit-message"]...),
		refsByRule["secret-file-in-history"]...)

	m := Metric{
		ID: "security.secrets.history", Family: "security", Name: "Secrets in git history",
		Definition: "Credentials found in commit messages, and files whose names mark them as credentials that were ever committed. This is not the same question as 'is there a secret in the code' — a secret removed in the next commit is still a secret that was published, and the answer determines whether something needs rotating.",
		Classification: &Classification{
			Label:      secretClass(len(all)),
			Thresholds: "0 = clean, any = rotate the credential",
		},
		References: []Reference{{
			Title: "repolinter git-grep-log / git-list-tree",
			URL:   "https://github.com/todogroup/repolinter",
		}},
	}

	if res.truncated != "" {
		b.CountTruncated(m, all, 1, res.truncated)
	} else {
		b.Count(m, all)
	}

	b.Count(Metric{
		ID: "security.secrets.commit_messages", Family: "security", Name: "Secrets in commit messages",
		Definition: "Credentials written into a commit message. No content scanner looks here, because the message is not a file.",
	}, refsByRule["secret-in-commit-message"])

	b.Count(Metric{
		ID: "security.secrets.committed_files", Family: "security", Name: "Secret files ever committed",
		Definition: "Files whose names mark them as credentials (private keys, .env, service-account JSON, keystores) that appear anywhere in history, whether or not they still exist at HEAD.",
	}, refsByRule["secret-file-in-history"])

	return existing, rules
}

func secretClass(n int) string {
	if n == 0 {
		return "clean"
	}

	return "rotate"
}
