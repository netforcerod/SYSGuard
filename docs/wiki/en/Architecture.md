# Architecture

[Italiano](../it/Architettura.md) · **English**

SYSGuard is a modular orchestrator. The core resolves the platform,
configuration, dependencies and scope. Native backends perform applicable
checks. The report model gathers outcomes and documents limitations in
coverage or confidence.

The dedicated hardening mode reuses rkhunter and Lynis without
introducing a new scanner. The activity indicator is separate from
the evidence model and does not change results.

The v2.4.7 `--check-aide` mode requires a single AIDE profile and leaves
other scanners outside its scope. CLI normalization maps canonical commands
and legacy aliases to the same dispatcher without introducing new engines.

## Technical references

- [Official architecture with diagram (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/ARCHITETTURA.md)
- [Architecture diagram (SVG)](https://github.com/netforcerod/SYSGuard/blob/main/docs/assets/sysguard-architecture.svg)
- [AIDE multi-profile](AIDE-multiprofile.md)
- [Testing and scope of verification (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/COLLAUDO.md)
- [Roadmap (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/ROADMAP.md)

Always consult platform status and the modules actually present. A container
test is not equivalent to a full host audit. The architecture is designed
to disclose coverage, not to conceal unavailable checks.
