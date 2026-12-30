<p align="center">
  <img src="strix.svg" alt="Strix, the Vulnesis AI coding assistant" width="140">
</p>

# Vulnesis CLI and GitHub Action

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/Vulnesis/cli)

Vulnesis scans a repository for vulnerable dependencies (software composition analysis, SCA), code flaws, secrets, IaC and container
misconfigurations, licence conflicts and malware, then tells you which findings affect the
version you run and the lowest version that fixes them. It is for developers who want that
answer on their own machine, and for teams who run the same scan in CI and track the results in
the Resolve Platform.

Vulnesis was formerly called Vulnetix.

## Contents

- [Install](#install)
- [First scan](#first-scan)
- [GitHub Action](#github-action)
- [Other CI/CD platforms](#other-cicd-platforms)
- [Strix for coding agents](#strix-for-coding-agents)
- [Configuration](#configuration)
- [Development](#development)
- [Contributing](#contributing)
- [Documentation](#documentation)
- [License](#license)

## Install

| Method | Platforms | Command |
|--------|-----------|---------|
| [Install script](./docs/curl.md) | Linux, macOS | `curl -fsSL https://cli.vulnes.is/install.sh \| sh` |
| [Homebrew](./docs/homebrew.md) | Linux, macOS | `brew install vulnesis/tap/vulnesis` |
| [Scoop](./docs/scoop.md) | Windows | `scoop bucket add vulnesis https://github.com/Vulnesis/scoop-bucket; scoop install vulnesis/vulnesis` |
| [Nix](./docs/nix.md) | Linux, macOS | `nix profile install github:Vulnesis/cli#vulnesis` |
| [Go install](./docs/go-install.md) | All | `go install github.com/vulnesis/cli@latest` |
| [Binary download](./docs/curl.md) | All | [GitHub Releases](https://github.com/Vulnesis/cli/releases/latest) |
| [From source](./docs/from-source.md) | All | `go build -o vulnesis .` |

Architectures: AMD64, ARM64, ARM and 386.

The install script installs the binary only when its SHA-256 matches the release's
`checksums.txt`, and stops when it cannot check. With `cosign` on `PATH` it also verifies the
release's signed SLSA provenance; `--require-provenance` makes that mandatory. See
[docs/curl.md](./docs/curl.md) for the flags and for verifying a manual download.

**Analytics.** After a successful install, the install script sends one anonymous event to
Google Analytics with the OS, architecture, CLI version and a random id made for that install.
The CLI sends anonymous usage events too. Set `VULNESIS_NO_ANALYTICS=1` or `DO_NOT_TRACK=1` to
turn both off, or pass `--no-analytics` to a single command.

## First scan

```bash
vulnesis auth login && vulnesis scan
```

`vulnesis auth login` opens a browser to sign in. It is optional: without it, scans run in
community mode on a shared quota. `vulnesis scan` scans the current directory. On a project
whose `requirements.txt` pins `requests==2.25.0` and `jinja2==2.11.2`:

```text
Querying VDB via /v2/cli.sca: 2 unique package(s) in 1 batch(es)...
vulnesis scan: FINDINGS  9 advisories, 2 packages, 2 need action

NEEDS ACTION
  CRITICAL  jinja2 2.11.2 -> 3.1.6      CVE-2024-34064 +4   PoC-exploit   ./requirements.txt
  CRITICAL  requests 2.25.0 -> 2.33.0   CVE-2026-25645 +3   PoC-exploit   ./requirements.txt

vulnesis scan: CLEAN  no sast findings
  [OK] wrote     .vulnesis/sbom.cdx.json  SBOM
  [OK] wrote     .vulnesis/memory.yaml  memory
```

Each row is one package: the version to move to clears every advisory on it. `vulnesis fix`
applies those upgrades and rescans. It runs the project's package manager, which can run code of the
project: use `vulnesis fix --dry-run` for projects you do not trust. `vulnesis --help` lists every
command by group.

## GitHub Action

```yaml
name: Security scan
on: [pull_request]
permissions:
  contents: read

jobs:
  vulnesis:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: Vulnesis/cli@v0.0.1
        with:
          task: sca
          org-id: ${{ secrets.VULNESIS_ORG_ID }}
          api-key: ${{ secrets.VULNESIS_API_KEY }}
```

`@v0.0.1` installs that release; `@v0` follows the newest v0 release. The action checks the binary's SHA-256 and, by default,
installs cosign and verifies the release's signed provenance (`verify-provenance: true`).

To upload a report you already have:

```yaml
- uses: Vulnesis/cli@v0.0.1
  with:
    org-id: ${{ secrets.VULNESIS_ORG_ID }}
    api-key: ${{ secrets.VULNESIS_API_KEY }}
    task: upload
    upload-file: ./reports/results.sarif
```

The `task` input takes:

| Task | What it runs |
|------|--------------|
| `info` | Authentication healthcheck (the default) |
| `sca` | Scan dependencies for known vulnerabilities |
| `sast` | Scan source code with the SAST rules |
| `secrets` | Scan for committed secrets |
| `iac` | Scan infrastructure as code |
| `containers` | Scan container files and images |
| `license` | Evaluate dependency licences against the licence policy |
| `malscan` | Scan installed dependencies for malicious code; `malscan submit <file>` checks one file |
| `analyze` | Report the repository's tech stack, ownership and risk |
| `sbom` | Write a CycloneDX SBOM |
| `cbom` | Write a cryptography bill of materials |
| `aibom` | Write an AI bill of materials |
| `jail` | Assess the repository against the organisation's jail policy |
| `upload` | Upload one artifact file to Vulnesis |
| `gha` | Upload every artifact of this workflow run to Vulnesis |
| `tea-release` | Publish a release and its artifacts to the Transparency Exchange API |
| `config-plan` | Plan Platform IaC documents and comment the plan on the pull request |
| `config-apply` | Apply Platform IaC documents |

Most tasks also have their own action, such as `Vulnesis/cli/sca@v0.0.1`, with artifact, attestation and
release steps. See [docs/github-actions.md](./docs/github-actions.md) for every input and
[docs/GHA_COMMAND.md](./docs/GHA_COMMAND.md) for uploading workflow artifacts.

## Other CI/CD platforms

| Platform | Guide |
|----------|-------|
| GitLab CI | [docs/gitlab-ci.md](./docs/gitlab-ci.md) |
| Azure DevOps | [docs/azure-devops.md](./docs/azure-devops.md) |
| Bitbucket | [docs/bitbucket.md](./docs/bitbucket.md) |

## Strix for coding agents

Strix wires Vulnesis into the coding agents on your machine (Claude Code, Codex and others): hooks
that check a dependency before it lands and a commit before it records a credential, and skills
for work that needs your working tree, such as fixing a finding and checking the fix landed.

```bash
vulnesis agent install
```

It detects the agents, writes each one's hook config and skills, and configures the Vulnesis MCP
server where the agent speaks MCP. In Claude Code you can install the plugin instead:

```
/plugin marketplace add Vulnesis/strix-ai-coding-assistant
/plugin install vulnetix@vulnetix-plugins
```

See the [Strix documentation](https://docs.vulnes.is/strix/) and the
[Strix repository](https://github.com/Vulnesis/strix-ai-coding-assistant).

## Configuration

The CLI reads only `~/.vulnesis` and a project's `.vulnesis`. The `.vulnetix` directories from before the rename are moved on the first run, once per host and without overwriting anything newer, and are never read again ([docs/state-directories.md](./docs/state-directories.md)).

| Where | What |
|-------|------|
| `~/.vulnesis/credentials.json` | Credentials from `vulnesis auth login` (the default `--store home`) |
| `.vulnesis/credentials.json` | Project credentials, with `vulnesis auth login --store project` |
| `.vulnesis/config/` | Platform IaC documents for `vulnesis config plan` and `apply`, VEX sources and licence exceptions ([docs/platform-iac.md](./docs/platform-iac.md)) |
| `.vulnesis/memory.yaml`, `.vulnesis/sbom.cdx.json` | What the last scan found; `vulnesis report` reads them without rescanning |
| `~/.vulnesis/config.json` | Global config. `migrations` records the one-time move of `~/.vulnetix` and `.vulnetix` to their Vulnesis names ([docs/state-directories.md](./docs/state-directories.md)) |
| `VULNESIS_ORG_ID`, `VULNESIS_API_KEY`, `VULNESIS_API_TOKEN` | Credentials from the environment, read before any file |
| `VULNESIS_NO_ANALYTICS`, `DO_NOT_TRACK` | Turn off anonymous usage analytics |
| `VULNESIS_NO_SETTINGS_WARNING` | Turn off the daily warning about settings that still name an earlier address |
| `VULNESIS_BRAND` | Which hosts the CLI talks to and links: `vulnesis` (default) or the retired `vulnetix`. See [Brand selection](#brand-selection) |
| `VULNESIS_API_URL` | VDB API base for every request, e.g. a self-hosted deployment. See [API host](#api-host) |

The CLI reads only `VULNESIS_*` variables. The `VULNETIX_*` names from before v0.2.0 are not read.
Each one that is set gets one line on stderr that names it (never its value), from `vulnesis`,
`vulnesis-sensor` and the install scripts. A job that still sets only them runs in community mode
and saves nothing: run `vulnesis auth verify` to check that the new names work. The exceptions:

- `VULNETIX_NO_ANALYTICS` still turns analytics off.
- Some old names say more when the new one is not set. `VULNETIX_API_URL` and `VULNETIX_WEB_URL` give a
  warning, because requests go to the built-in address (`--api-url`, `--base-url` or `api_url` in the config also count
  as set), and `VULNETIX_REQUIRE_PROVENANCE=1` stops the installer. `VULNETIX_NO_TOKEN_CACHE` and
  `VULNETIX_CREDENTIALS_DIR` give a warning. The Lambda extension logs `VULNETIX_SENSOR_MODE`, and with
  `VULNETIX_ENDPOINT` it loads its rules and reports nothing.

### Brand selection

The CLI talks to Vulnesis (`vulnes.is`), and every default endpoint and printed link is a
`vulnes.is` host. `VULNESIS_BRAND` selects a display name only and never changes a host.

The Package Firewall netrc machine is `packages.vulnes.is`. Explicit overrides
(`--base-url`, `--proxy-url`, `--gateway-url`, `--server`, `VULNESIS_API_URL`, `VULNESIS_WEB_URL`,
`VULNESIS_SIEM_URL`, `VULNESIS_ENDPOINT`) win over the defaults. In one of them,
an earlier `vulnetix.com` address is replaced by its `vulnes.is` address, with a note to update it.
An earlier `vulnetix.app` address is refused. Identifiers are not
rebranded: config `apiVersion: vulnetix.com/v1`, TEI identifiers, schema `$id`s, SPDX namespaces,
SARIF tool names stay as they are. The command is `vulnesis`.

### API host

Every VDB API request goes to one base URL, chosen in this order:

1. `--api-url <url>` (global flag, any command)
2. `VULNESIS_API_URL`
3. `api_url` in `~/.vulnesis/config.json` (or `$VULNESIS_CREDENTIALS_DIR/config.json`)
4. The public API, `https://api-vdb.vulnes.is`

A trailing `/v1` or `/v2` is ignored, and a value that is not an `http(s)` URL is skipped with a
warning. `vulnesis auth login --api-url <url>` signs in against that deployment and, on success,
saves it as `api_url`; `--api-url ""` on a login removes it. `vulnesis auth status` prints the host
in use and where it came from. A command's own `--base-url` still overrides all of these for that
command. Tokens and cached responses are keyed by host, so switching never mixes them.

`VULNESIS_WEB_URL` (device login, console links, config engine) is separate and is not changed by
any of the above.

## Development

```bash
go build -o vulnesis .
just test
```

`just test` runs `go test ./...`. Go 1.25 or newer is required (see `go.mod`). The `justfile`
lists the other recipes, including the generators for docs and actions.

`just mutation` runs mutation testing with gremlins (pinned at v0.6.0): it changes the code of a
package (negated conditions, moved boundaries, swapped operators) and reruns that package's tests,
and fails when fewer than 80% of the mutants are caught. CI runs the default, `./internal/purl`, in
the "Mutation testing" job. Pass another package and threshold to survey it, for example
`just mutation ./internal/versions 0`.

## Contributing

Open an issue or a pull request at [github.com/Vulnesis/cli](https://github.com/Vulnesis/cli).
Run `just test` before you send a change, and regenerate any generated file you touch (the
`justfile` and [AGENTS.md](./AGENTS.md) say which).

## Documentation

- [CLI documentation](https://docs.vulnes.is/cli/)
- [Strix documentation](https://docs.vulnes.is/strix/)
- [VDB API](https://docs.vulnes.is/vdb-api/)
- [Installation guides](./docs/README.md)
- [Distribution](./docs/PUBLISHING.md)
- [GitHub App](https://github.com/marketplace/vulnetix)

## License

[AGPL-3.0](./LICENSE.md)
<!-- ci-touch: 2026-08-24T13:13:32Z -->
