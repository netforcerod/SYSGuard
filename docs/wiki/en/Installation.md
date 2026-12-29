# Installation and updates

[Italiano](../it/Installazione.md) · **English**

SYSGuard uses an official signed APT repository and a Repository Installer
with its own release cycle.

## New installations

1. Check that the distribution and architecture are among the tested targets.
2. Download and verify the installer according to the guide before running it.
3. Choose a minimal installation or APT repository configuration only.
4. Verify the version and run Doctor to identify the available modules.

- [APT installation guide (English)](https://github.com/netforcerod/SYSGuard/blob/main/docs/INSTALLATION-APT.md)
- [APT installation guide (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/INSTALLATION-APT.it.md)
- [Repository Installer, signature and checksum](https://github.com/netforcerod/SYSGuard/blob/main/docs/INSTALLATION-APT.md#repository-installer-v010)

Do not run code obtained from the network with root privileges before
verifying its integrity and signature against a key of known identity.
Scanners remain optional; no AIDE baseline is created automatically.

For v2.4.7, use `sysguard-v2 --check-doctor --plan` and
`sysguard-v2 --check-config` for diagnostics. On v2.4.6, use the legacy
names `--doctor --plan` and `--config-check`, which remain accepted in
v2.4.7. Always check `sysguard-v2 --version`; Doctor does not automatically
install or repair dependencies.

## Terminal download and verification

1. [Download the script, SHA256 checksum, signature and public key with curl](https://github.com/netforcerod/SYSGuard/blob/main/docs/INSTALLATION-APT.md#2a-download-from-the-terminal).
2. [Verify SHA256, the fingerprint and signature](https://github.com/netforcerod/SYSGuard/blob/main/docs/INSTALLATION-APT.md#2b-verify-sha256-and-signature) in the same private directory, without sudo.
3. Optionally inspect the source with `less` before running it.
4. Check the installer version and choose the operation.

The full commands are in the APT guide. Downloading alone does not
authorize execution; a checksum downloaded alongside the file does
not authenticate its origin.

## Existing installations

The bootstrap does not automatically upgrade or reinstall an existing
SYSGuard installation. Use APT for routine updates as documented. Do not
overwrite a previous manual installation without an explicit migration.

- [Packaging and alternative installation](https://github.com/netforcerod/SYSGuard/blob/main/packaging/README.md)
- [Upgrade and rollback (Italian)](https://github.com/netforcerod/SYSGuard/blob/main/docs/AGGIORNAMENTO-ROLLBACK.md)
- [Official releases](https://github.com/netforcerod/SYSGuard/releases)

For removal, distinguish repository-only removal, package-only removal and
controlled uninstallation. The guide documents the consequences and limitations
of each operation for configuration and operational data.
