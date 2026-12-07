# Homebrew Installation

This documentation has moved to **[docs.vulnes.is/cli/get-started/install](https://docs.vulnes.is/cli/get-started/install/)**.

## Quick Start

```bash
brew tap vulnesis/tap
brew install vulnesis
vulnesis auth login
```

## Upgrading

```bash
brew upgrade vulnesis
```

## Moving from `vulnetix/tap`

The tap was renamed from `vulnetix/tap` to `vulnesis/tap`, and the formula and its command from
`vulnetix` to `vulnesis`. With both taps present, Homebrew stops with
`Formulae found in multiple taps`. Remove the old tap, then install from the new one:

```bash
brew untap vulnetix/tap
brew install vulnesis/tap/vulnesis
```

If `brew untap` refuses because formulae from the old tap are still installed, run
`brew uninstall` on each one it names, then run both commands again. Reinstall any other tools
you removed from `vulnesis/tap`.
