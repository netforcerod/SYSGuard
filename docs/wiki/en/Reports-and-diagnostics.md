# Reports and diagnostics

[Italiano](../it/Report-e-diagnostica.md) · **English**

The SYSGuard summary distinguishes operational results from native backend
evidence. Reports do not constitute a security certification.

## Choosing what to examine

- [Operator reports: TXT and JSON, destinations and privileges (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/REPORT-OPERATORE.md)
- [Main log and detailed backend archives (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/LOG-DETTAGLI.md)
- [Exit codes and interpreting results (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#interpretare-il-risultato-e-consultare-le-evidenze)
- [sysguard-report(7) man page source (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/usr/local/share/man/man7/sysguard-report.7)
- [JSON schema 1](https://github.com/netforcerod/SYSGuard/blob/main/REPORT-SCHEMA-v1.json) · [JSON schema 2](https://github.com/netforcerod/SYSGuard/blob/main/REPORT-SCHEMA-v2.json) · [JSON schema 3](https://github.com/netforcerod/SYSGuard/blob/main/REPORT-SCHEMA-v3.json) · [JSON schema 5](https://github.com/netforcerod/SYSGuard/blob/main/REPORT-SCHEMA-v5.json)

The JSON report for `--check-hardening` uses schema 3, with rkhunter
and Lynis requested and the remaining four modules explicitly outside
the scope (NOT_REQUESTED). From v2.4.7, `--check-aide` uses schema 5
(`mode: aide`, `scope: host`): only AIDE is requested and the five other
modules are `NOT_REQUESTED`, without invented metrics. A global preflight
block leaves AIDE `NOT_RUN`; a missing mandatory dependency is an error.
Other modes retain schemas 1 and 2: select the schema according to
`schema_version`. Schema 4 is not part of v2.4.7.

A warning is not automatically a compromise, but it should not be dismissed
without investigation. An operational error or incomplete coverage is not a
positive result. Debian TEMP identifiers are not CVEs; correlation is
informational and does not compare individual packages and versions.

The summary is a starting point for investigating findings. Consult native
evidence and detailed archives while respecting their access permissions.
