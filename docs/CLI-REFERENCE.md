# CLI Reference

This documentation has moved to **[docs.vulnes.is/cli](https://docs.vulnes.is/cli/)**.

## Commands

| Command | Description |
|---------|-------------|
| `vulnesis` | Authentication healthcheck (default) |
| `vulnesis auth login` | Authenticate with Vulnesis |
| `vulnesis auth status` | Show authentication state (`-o json`: no network call, never a secret) |
| `vulnesis auth verify` | Verify stored credentials |
| `vulnesis auth logout` | Remove stored credentials |
| `vulnesis upload --file <path>` | Upload a security artifact (SBOM, SARIF, VEX, CSAF) |
| `vulnesis gha upload` | Upload GitHub Actions workflow artifacts |
| `vulnesis gha status` | Check artifact processing status |
| `vulnesis scan` | Auto-discover and scan manifests for vulnerabilities |
| `vulnesis package-firewall go` | Configure Go to use Package Firewall |
| `vulnesis package-firewall npm` | Configure npm to use Package Firewall |
| `vulnesis package-firewall pypi` | Configure PyPI/pip to use Package Firewall |
| `vulnesis package-firewall <ecosystem>` | Configure another package manager for Package Firewall |
| `vulnesis package-firewall status` | Show which package managers use Package Firewall, and the add-on entitlement (`-o json`, `--offline`) |
| `vulnesis package-firewall policy show` | Show every firewall setting, the mirrors, and what a policy file sets |
| `vulnesis package-firewall policy set <name>=<value>...` | Change settings: `mode`, `thresholds.cvss`, `block.kev`, `cooldownDays`, `ecosystems.npm=warn` |
| `vulnesis package-firewall policy mirror add\|remove <ecosystem> <url>` | Add, change or remove an upstream mirror |
| `vulnesis package-firewall policy list [allow\|deny]` | List the allow and deny entries (`--ecosystem`, `--package`, `--limit`, `--offset`) |
| `vulnesis package-firewall policy allow\|deny <package>` | Put a purl or `ecosystem/name[@version]` on a list (`--reason`, `--when`) |
| `vulnesis package-firewall policy remove allow\|deny <package>` | Take a package off a list |
| `vulnesis package-firewall policy logs` | Show what the firewall decided (`--action`, `--since`, `--ecosystem`, `--package`) |
| `vulnesis package-firewall policy stats` | Count the decisions (`--since`, 7 days by default) |
| `vulnesis package-firewall policy … --permission-set <uuid>` | Do the same (`show`, `set`, `mirror`, `list`, `allow`, `deny`, `remove`) for one permission set; `<name>=inherit` gives a setting back to the organization |
| `vulnesis package-firewall request <package>` | Ask the support person of your permission set to allow a package (`--reason`) |
| `vulnesis config get permission-sets` | List the permission sets with their UUIDs |
| `vulnesis ai-firewall policy show` | Self-hosted gateway: show the whole policy, and what a policy file sets |
| `vulnesis ai-firewall policy set <name>=<value>...` | Self-hosted gateway: change `logsEnabled`, `holdUnknown`, `holdTimeoutMinutes`, `holdTimeoutAction` |
| `vulnesis ai-firewall policy custom-provider add <name> <url>` | Self-hosted gateway: add a model server of your own (`--model`, `--kind`, `--protocol`, `--auth`) |
| `vulnesis ai-firewall policy custom-provider remove <name>` | Self-hosted gateway: remove it, with its key and models |
| `vulnesis ai-firewall policy holds` | Self-hosted gateway: list what was held for review (`--state`) |
| `vulnesis ai-firewall policy review allow\|deny <kind> <name>` | Self-hosted gateway: decide about a `tool`, `mcp_server`, `skill` or `client` |
| `vulnesis ai-firewall policy logs` | Self-hosted gateway: show the requests (`--decision`, `--provider`, `--model`, `--since`) |
| `vulnesis ai-firewall policy stats` | Self-hosted gateway: count the requests (`--since`, 7 days by default) |
| `vulnesis vdb <subcommand>` | Vulnerability Database queries |
| `vulnesis version` | Print version and check for updates |
| `vulnesis update` | Update CLI to latest release |
| `vulnesis completion` | Generate shell autocompletion scripts |

See the [full CLI reference](https://docs.vulnes.is/cli/) for all flags, options, and usage patterns.
