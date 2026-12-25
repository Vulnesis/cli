# VEX in scans and in config

A scan applies VEX before any gate is evaluated, so a finding a statement closes
(`not_affected`, `fixed`) cannot fail a build. The finding stays in the SBOM,
annotated, and in the total / suppressed / effective counts.

## Where a scan reads VEX from

| Source | How |
|---|---|
| `--vex-file <path>` | A file or a directory (one level of `.json` files). Repeatable. |
| `--vex <path\|dir\|https URL>` | The same, and an `https://` URL is downloaded for the run (8 MiB cap, 30 s). Plain `http://` is refused. A `--vex` URL that cannot be fetched fails the scan: it was asked for, and a quiet gap would widen the gate. |
| `VexSource` documents in `.vulnesis/config` | A `path` source is read from disk (relative to the repository root, then `.vulnesis/config`) and a `urls` source is fetched. A source that cannot be read is a warning. |
| Vulnesis console | When the scan is authenticated, the statements the console holds for the repository as rules (see below). Community mode asks for nothing. |
| `--no-vex` | Turns all of it off, the console's statements included. |

`tea`, `s3` and `git` sources are fetched by the console, not by the CLI, so a scan
reads what the console made of them (next section). An unauthenticated scan cannot, and prints
a note naming each such source; to have it honour their documents, pass the same documents with
`--vex`.

A declared source keeps the limits it was declared with: `scope.repos` applies it
only to the listed repositories (matched against the scanned repository's
`owner/name`), and `trust.allowedAuthors` drops a document whose author is not on
the list. The CLI never applies a source more widely than declared.

Matching is by package URL and vulnerability id, the same as `--vex-file`
(`internal/vex`). OpenVEX, CycloneDX VEX and CSAF VEX are read.

## `config apply` and a `path` source

The console cannot read a path, so for a `VexSource` with `spec.path`,
`config apply` uploads a snapshot of the documents after the apply
(`POST /config/vex-sources/{name}/snapshot`): each document base64 encoded with the
hex sha256 of its bytes, at most 10 documents of at most 8 MiB. The snapshot
replaces the source's last one, so a statement that left the files leaves the
console too. It is uploaded even when the plan has nothing to apply, since the
files can change when the document does not, and a failed upload makes `apply`
exit non-zero.

## Which packages a statement reaches

A statement that names packages reaches those and no others. A package is its ecosystem, its whole name
(scope or group included) and its version. `pkg:npm/%40x/core` says nothing about `core`, and
`pkg:npm/jquery` nothing about the NuGet package `jQuery`.

| The statement names | It reaches |
|---|---|
| A purl with a version | That version, and those in its version list or range if it has one. |
| A purl without a version | Every version of the package. |
| A container image with packages as `subcomponents` | Those packages. |
| Only a container image | No finding. The output says that the package must be named as a subcomponent. |
| CycloneDX `affects[].versions` | The versions listed by `version`, except one whose own `status` contradicts the statement. A `range` is not read: the statement is not applied to it, and the output names the vulnerability. |
| No product at all | Every package with that vulnerability. |

The slashes of a name may be written as `%2F`. A qualifier or subpath in the statement's purl
(`repository_url`, `epoch`, `arch`, `#cmd/app`) has to be in the finding's purl as well.

Versions are compared the way their ecosystem writes them, so `1.2.3` is `v1.2.3` for a Go module.
What follows a `+` counts: `2.0.0+cpu` is not `2.0.0+cu118`. In doubt a finding stays open:

- Its version is not one release: `1.x`, `^1.0.0`, `latest`, and `1` or `1.2` for npm and Cargo.
- The statement has a range, and the package is not from npm, Cargo, Go, NuGet, Hex, Pub, Swift,
  PyPI, Maven, Composer or RubyGems. A system package, a container image and an action are not. Name
  the versions one by one, as the scan shows them. They are compared as text.
- The statement has a range, and the version is a Python post, dev or epoch version, a Maven version
  with a word or a dash, or a Composer patch release (`1.0.0-p1`). Name those one by one as well.
- The statement has a range, and the version comes before a release that is outside it. `<2.0.0` does
  not reach `2.0.0-beta.1`, nor the Go pseudo version of a commit before 2.0.0.

For a container image, keep `repository_url` and name the digest. Without the repository, a statement
is about every image of that name.

An SBOM entry can affect several packages. When a statement is about some of them, the entry is
split: the parts share the vulnerability id, and each further part has the entry's `bom-ref` with
`#vex-2`, `#vex-3` and so on. A finding that cannot be placed, because it or the document's
component does not say which ecosystem it is from, stays open and is named in the output.

## Statements the console holds

A `VexSource` of type `tea`, `s3` or `git` is fetched by the console on its refresh. Each
statement that is a decision (not affected, or a decision not to fix) becomes a `Suppression`
rule keyed by the vulnerability and the product. `cli.suppressions-get` returns those rules with
the statement behind them (`vulnerabilityId`, `productPurl`, `justification`, `status`, `source`,
`sourceType`, `sourceRef`, `sourceDocumentId`, `statementTimestamp`; see vdb-api
`docs/cli-suppressions-vex.md`), and an authenticated scan applies them in the same VEX pass as
`--vex` documents: the same matching, the same annotation (`vulnetix:vex/source` reads
`Vulnesis VexSource/<name>`), the same total / suppressed / effective counts.

| | |
|---|---|
| What is applied | Every active rule with `sourceKind` `vex` for the scanned repository and branch, or for none. That is the statements of every `VexSource` type, and VEX documents ingested from earlier scans and uploads. A rule scoped to another repository or branch is not applied, and a scan that does not know its repository applies only unscoped rules. |
| Statuses | `not_affected` closes a finding. A decision not to fix is `affected`: the finding is annotated and stays open, exactly as for a `--vex` document. A fixed statement is triage evidence on the console, not a rule, so it is not returned. |
| Product | The narrowest the console recorded: the purl with its version when the statement had one. A statement about one version does not reach another. |
| When it applies | Authenticated, VEX on (no `--no-vex`), SCA run. It is the request the scan already makes for ignore rules, so it adds none. |
| Unmatched | Console statements are not counted in the "matched no finding" note: most of an organisation's statements are about other products. |

### De-duplication

A console statement is dropped when a `--vex` document, a `path` or `urls` `VexSource`, or
another console rule already says the same: the same vulnerability (or an alias of it), the same
status, and the same product, or the same package with no version, which speaks about every
version. A local statement about one version does not cover a console statement about all of them.
Documents sent to Vulnesis (`cli.vex-ingest`) are the local ones only; the console's statements are
never sent back.

### Ownership

A rule a `VexSource` made belongs to that source: its refresh writes and removes it. So
`vulnesis ignore remove --uuid <rule>` refuses it and names the source, `ignore remove` by
vulnerability id never reaches it, `ignore sync` leaves it out of `.vulnesis/memory.yaml`, and
`ignore list` shows it as `VexSource/<name>` against its vulnerability and product. The server
refuses a deactivation of such a rule as well (409). Change or remove the statement at the source,
or the `VexSource`.

Reply sizes: ordinary rules are bounded at 1000 and VexSource rules at 5000 per request. A scan
that hit the second bound says so and applies what it was given.

## Ignore rules for malware

A rule for a malware finding has to name it: the rule id with the matched value
(`--rule` and `--value`), or the finding's fingerprint. A rule that names only a
file, a line or a rule id hides nothing. Each ignored finding is printed with the
rule's origin (repository or organisation) and reason, and listed in the JSON and
SARIF output. In the SARIF they are suppressed results. GitHub code scanning does
not read `suppressions`, so it shows them as open alerts. `--sarif-omit-ignored` (on
`malscan`, `scan` and `sca`) leaves them out; GitHub then closes their alerts as fixed.

### Which rules clear the malware gate

An organisation rule hides the finding and clears the malware verdict (the exit code of
`malscan`, and `--block-malware` on `scan` and `sca`). A rule from the scanned repository
(`.vulnesis/memory.yaml`) arrives with the code, so it hides and names the finding and the
verdict still counts it. The same applies to a rule that a scan uploaded from a repository (the console lists it as
`nosec` or `cli`) or that a platform configuration file applied (`config`), and to organisation rules and review entries read with the credentials in
the tree's `.vulnesis/credentials.json`. An organisation rule is one made with `ignore add`
or in the console, one by one or in bulk.

To let what comes with the tree clear the verdict, give `--allow-repository-malware-rules`, or set
`VULNESIS_ALLOW_REPOSITORY_MALWARE_RULES=true`, where the scan is run. It is off by default,
and no file in the scanned tree can turn it on. When it is on, what cleared the verdict is named
on stderr. In CI, set it where a pull request cannot change it.

#### Advisory-flagged packages and VEX

`--block-malware` on `scan` and `sca` also reads the packages that an advisory flags as malicious.
An `sca` ignore rule or a VEX statement hides such a finding from the report. The gate stops
counting it only for:

- an organisation ignore rule;
- a document given with `--vex` on the command line. Each package it clears is printed with the
  document. If that file is inside the scanned repository, protect it from pull requests (for
  example with required review by code owners), or give a file from outside the checkout:
  whoever can edit it can clear the gate.
- a rule of a `VexSource` set up in the console, of type `git`, `urls`, `tea` or `s3`. Each package
  it clears is printed with the source's name. If the source reads the scanned repository (`git`, or
  `urls` that point at it), protect the file and the ref the same way, and run `config apply` only
  after the merge. A `ref` that names a branch a contributor can push to, or `config apply` on pull
  requests with a managing key, lets a pull request clear the gate.

These do not clear it: a repository ignore rule, a document that a `VexSource` in the tree names,
a console `VexSource` of type `path` (its file is in the repository) or of a type this version does not know (the setting above lets it
clear, and names it),
a console rule made from a document that a scan or an upload ingested, and the organisation's VEX
statements about a finding, which include what scans uploaded. When an ignore rule in the
repository hides a finding, a `--vex` document or a console `VexSource` does not clear it either:
remove the rule or use an organisation rule. A package that the server's package verdict flags
fails the gate whatever a rule or a statement says.

## Malware VEX statements

`.vulnesis/vex-malscan.openvex.json` names the file of each statement as its product. It says
`affected` and `fixed` are left out where no file or package can be named. It says `not_affected` only for a `false_positive` rule, and only when no other finding of the same
rule in that file is left. An indicator that a review left out is `under_investigation`, and so
is a finding that a repository rule hid while that rule may not clear the malware verdict.

The engine reports only the first matching line of a rule in a file. When that
line is ignored, a later line that matches the same rule stays unseen. Read the
whole file before you ignore a finding.
