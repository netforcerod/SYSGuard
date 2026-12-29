# AIDE multi-profile

[Italiano](../it/AIDE-multiprofilo.md) · **English**

Integrity monitoring does not have to rely on a single scope.
SYSGuard supports independent configurations and trust baselines, for
example for the operating system, a website or database configuration.
Each execution selects one profile; it does not audit all profiles simultaneously.

## Dedicated integrity check (v2.4.7)

```bash
sudo sysguard-v2 --check-aide --conf-aide=legacy --report
sudo sysguard-v2 --check-aide --conf-aide=/etc/sysguard/aide-website.conf --report --report-format=json
```

These are alternative examples and require a profile with a verifiable baseline.
They do not start other scanners; initialization, updating or promotion are
never implicit. The AIDE audit JSON uses schema 5. For maintenance, use
`--aide-list-profiles`, `--aide-init`, `--aide-update`, `--aide-compare` and
`--aide-promote` according to the profile's state and only after the relevant
checks. The previous names remain aliases.

## Example scopes

| Profile | Example scope |
|---|---|
| System | Selected operating system files and configuration |
| Website | Web content and application configuration |
| Database | Database configuration and administrative scripts |

- [Multi-profile AIDE guide with visual diagram (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/AIDE-MULTIPROFILO.md)
- [Example configuration files](https://github.com/netforcerod/SYSGuard/tree/main/docs/examples/aide)
- [sysguard-aide(7) man page source (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/usr/local/share/man/man7/sysguard-aide.7)
- [First AIDE installation and operational lifecycle (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#prima-installazione-aide-pacchetto-debian)

## Operational principles

Review each scope before initialization, keep candidate databases and baselines
separate, and inspect differences before explicit promotion. The legacy profile
remains available; an alternative profile does not overwrite the databases of
other profiles.

The database examples concern configuration and administrative scripts, not
the consistency of live database contents. Excluded scopes are not checked;
multiple profiles do not imply complete coverage.
