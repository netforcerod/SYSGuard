# Welcome to SYSGuard

[Italiano](../it/Home.md) · **English**

**Modular Linux Security Audit Orchestrator**

SYSGuard coordinates native Linux security tools and organizes their results,
configuration, scope and reports. It gives system administrators a common
point of control without replacing the audit engines or making security
decisions on their behalf.

Version 2.4.7 is the stable release, available on GitHub and from the official APT repository.

From v2.4.7 onward, the CLI uses consistent command names and retains
the legacy aliases. Dedicated AIDE auditing checks one profile without
running other engines or modifying trust baselines.

## Getting started

| Page | For whom |
|---|---|
| [Installation](Installation.md) | Configure the APT repository and install SYSGuard |
| [Usage](Usage.md) | Run diagnostics and audits |
| [AIDE multi-profile](AIDE-multiprofile.md) | Manage independent scopes and trust baselines |
| [Reports and diagnostics](Reports-and-diagnostics.md) | Interpret results, evidence and limitations |
| [Architecture](Architecture.md) | Understand the core and native backends |
| [Community and development](Community-and-development.md) | Contribute to or follow the project |

## Reference documentation

This Wiki is a structured guide to the versioned documentation. The
[Git repository](https://github.com/netforcerod/SYSGuard) is the authoritative
versioned source. For the version actually installed, consult
`sysguard-v2 --version`, `--help`, the man pages and the
[official releases](https://github.com/netforcerod/SYSGuard/releases).
Links to guides on the `main` branch may describe changes newer than an
installed release.

- [Official website](https://www.sysguard.dev/)
- [APT installation guide (English)](https://github.com/netforcerod/SYSGuard/blob/main/docs/INSTALLATION-APT.md)
- [User guide (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md)

SYSGuard does not certify the absence of compromises or vulnerabilities.
