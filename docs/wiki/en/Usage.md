# Using SYSGuard

[Italiano](../it/Utilizzo.md) · **English**

Before starting an audit, select its scope and check the available tools and
applicable configuration. Diagnostics are not a scan.

## Operational paths

| Goal | Reference |
|---|---|
| Identify version and platform | [Information, diagnostics and inventory (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#informazioni-diagnostica-e-inventario) |
| General or local audit | [System audit (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#audit-di-sistema) |
| Hardening and rootkit checks | [Dedicated audit (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#audit-dedicato-hardening-e-ricerca-rootkit) |
| Analyze package vulnerabilities | [Vulnerability audit (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#audit-vulnerabilità) |
| Select configuration files | [Configuration selection (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#selezione-delle-configurazioni) |
| Manage a baseline | [AIDE multi-profile](AIDE-multiprofile.md) |
| Interpret results | [Reports and diagnostics](Reports-and-diagnostics.md) |

## Quick reference

```bash
sysguard-v2 --version
sysguard-v2 --help
sudo sysguard-v2 --doctor --plan
sudo sysguard-v2 --offline
sudo sysguard-v2 --check-hardening --report
sudo sysguard-v2 --vulnerabilities
sudo sysguard-v2 --vulnerabilities-all
```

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
