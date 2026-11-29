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
| `vulnesis vdb <subcommand>` | Vulnerability Database queries |
| `vulnesis version` | Print version and check for updates |
| `vulnesis update` | Update CLI to latest release |
| `vulnesis completion` | Generate shell autocompletion scripts |

See the [full CLI reference](https://docs.vulnes.is/cli/) for all flags, options, and usage patterns.
