# Using SYSGuard

[Italiano](../it/Utilizzo.md) · **English**

Before starting an audit, select its scope and check the available tools and
applicable configuration. Diagnostics are not a scan.

## Operational paths

| Goal | Reference |
|---|---|
| Identify version and platform | [Information, diagnostics and inventory (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#informazioni-diagnostica-e-inventario) |
| General or local audit | [System audit (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#audit-di-sistema) |
| Dedicated AIDE integrity check | [Dedicated AIDE audit (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#audit-aide-esclusivo) |
| Hardening and rootkit checks | [Dedicated audit (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#audit-dedicato-hardening-e-ricerca-rootkit) |
| Analyze package vulnerabilities | [Vulnerability audit (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#audit-vulnerabilità) |
| Select configuration files | [Configuration selection (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#selezione-delle-configurazioni) |
| Manage a baseline | [AIDE multi-profile](AIDE-multiprofile.md) |
| Interpret results | [Reports and diagnostics](Reports-and-diagnostics.md) |

## Quick reference

From v2.4.7, choose one command at a time. These examples are alternatives,
not a script to execute sequentially.

```bash
sysguard-v2 --version
sysguard-v2 --help
sysguard-v2 --check-system-info
sudo sysguard-v2 --check-doctor --plan
sudo sysguard-v2 --check-config
sudo sysguard-v2 --check
sudo sysguard-v2 --check-offline
sudo sysguard-v2 --check-aide --report --report-format=json
sudo sysguard-v2 --check-hardening --report
sudo sysguard-v2 --check-lynis
sudo sysguard-v2 --check-rkhunter
sudo sysguard-v2 --check-vulnerability auto
sudo sysguard-v2 --check-vulnerability all
sudo sysguard-v2 --check-vulnerability debsecan
sudo sysguard-v2 --check-vulnerability oval
```

The legacy aliases remain accepted: see the [CLI compatibility table (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#compatibilità-cli).
A vulnerability selector is required: `auto` chooses the applicable
backend automatically; `all` uses the applicable engines (both on Debian
with correlation of valid results, OVAL only on Ubuntu). `debsecan` is
for Debian, `oval` for Debian and Ubuntu. There is no fallback after a
backend error. Trivy and container scanning are not included.

The `--check-aide` mode checks only the selected AIDE profile, requires a
verifiable baseline and does not modify databases. JSON: schema 5.

The `--check-hardening` mode runs only rkhunter and Lynis, excluding AIDE
and online vulnerability checks. It supports backend-specific configuration
and TXT/JSON reports (schema 3 for JSON). General and offline audit modes
retain their existing scope.

During longer native operations, an animated activity indicator is shown
on compatible terminals. It does not represent a completion percentage
and does not appear in logs or reports.

The online vulnerability modes use the backends applicable to the platform
and requested mode. Consult the guide before selecting optional modules,
configuration files or maintenance operations.

- [User guide and all CLI examples (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#riferimento-rapido-cli-ed-esempi-operativi)
- [sysguard-v2(1) man page source (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/usr/local/share/man/man1/sysguard-v2.1)
- [sysguard.conf(5) man page source (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/usr/local/share/man/man5/sysguard.conf.5)

On an installed system, `man 1 sysguard-v2` and `man 5 sysguard.conf`
provide local reference documentation when the man pages are available.

Offline mode excludes the online vulnerability backend but does not impose
network isolation on native engines. Check individual module states: a missing
or skipped module is not a successful check.
