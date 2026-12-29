# Installing SYSGuard via APT

[Italiano](INSTALLATION-APT.it.md)

Official signed APT repository: `https://deb.sysguard.dev`.

## Supported platforms

The repository currently publishes packages for amd64 (x86_64).

| Distribution | Version | APT suite |
|---|---|---|
| Debian | 12 | `bookworm` |
| Debian | 13 | `trixie` |
| Ubuntu LTS | 22.04 | `jammy` |
| Ubuntu LTS | 24.04 | `noble` |
| Ubuntu LTS | 26.04 | `resolute` |

The package uses `Architecture: all`; this does not imply validated support
for other hardware architectures. Minimal APT installation was tested
in clean containers for all five platforms. These tests do not represent
a complete host security audit.

## Prerequisites

- A supported platform.
- Administrative privileges through sudo, or equivalent root access
  (run the privileged commands directly if already root).
- Working DNS, HTTPS connectivity and a trusted system CA store.
- No conflicting manual SYSGuard installation under /usr/local.

Before migrating a previous manual installation, consult the
[upgrade and rollback guide](AGGIORNAMENTO-ROLLBACK.md).

## Repository Installer v0.1.0

The official installer is versioned independently of the SYSGuard package.
Version 0.1.0 was tested in containers on the five amd64 targets above and
verified over HTTPS from an external Debian 12 client. It does not initialize
AIDE baselines, run scanners or delete operational data.

- [Installer (stable URL)](https://deb.sysguard.dev/install-sysguard-repo.sh)
- [Installer v0.1.0](https://deb.sysguard.dev/bootstrap/0.1.0/install-sysguard-repo.sh)
- [SHA256 v0.1.0](https://deb.sysguard.dev/bootstrap/0.1.0/install-sysguard-repo.sh.sha256)
- [GPG signature v0.1.0](https://deb.sysguard.dev/bootstrap/0.1.0/install-sysguard-repo.sh.asc)

### 1. Bootstrap prerequisites

Bash, APT/dpkg, curl, GnuPG (gpg and gpgv), CA certificates, gzip and
standard Linux utilities. If download or verification tools are missing,
install them using your distribution's repositories:

```bash
sudo apt update
sudo apt install --no-install-recommends ca-certificates curl gnupg gpgv gzip
```

### 2. Download and verify before executing

Run as an ordinary user in a new private directory. The block uses
versioned URLs, a reference hash and the official public key. Compare the
fingerprint against a project source you already trust:

`BA38 C01A 5FC2 B108 04DE 21D1 2B42 A281 7E65 4784`

A checksum downloaded alongside a file does not authenticate its origin
on its own. Verify the signature using a key whose identity is known.
Do not use `curl | sudo bash` or disable TLS or signature verification.
If the directory already exists, use a new private directory or review
the previous one; this procedure does not overwrite it.

#### 2a. Download from the terminal

Download the script, checksum, detached signature and public key without
sudo. Use artifacts from the same version; the stable URL is useful for
viewing the script, but must not be mixed with versioned signatures or
checksums. These commands download files without executing them.

```bash
(
    set -euo pipefail
    umask 077
    DIR="$HOME/sysguard-installer-0.1.0"
    mkdir -m 700 -- "$DIR"
    cd -- "$DIR"

    curl -q -fsS --proto '=https' --connect-timeout 10 --max-time 120 \
        https://deb.sysguard.dev/bootstrap/0.1.0/install-sysguard-repo.sh \
        -o install-sysguard-repo.sh
    curl -q -fsS --proto '=https' --connect-timeout 10 --max-time 120 \
        https://deb.sysguard.dev/bootstrap/0.1.0/install-sysguard-repo.sh.sha256 \
        -o install-sysguard-repo.sh.sha256
    curl -q -fsS --proto '=https' --connect-timeout 10 --max-time 120 \
        https://deb.sysguard.dev/bootstrap/0.1.0/install-sysguard-repo.sh.asc \
        -o install-sysguard-repo.sh.asc
    curl -q -fsS --proto '=https' --connect-timeout 10 --max-time 120 \
        https://deb.sysguard.dev/sysguard-archive-keyring.gpg \
        -o repository-key.gpg

    printf '[OK] Download: %s\n' "$PWD"
)
```

#### 2b. Verify SHA256 and signature

If you already completed the download from the README, continue here.
Proceed only after a successful download. The block verifies the reference
hash, downloaded checksum, fingerprint and digital signature.

```bash
(
    set -euo pipefail
    umask 077
    DIR="$HOME/sysguard-installer-0.1.0"
    NAME="install-sysguard-repo.sh"
    FPR="BA38C01A5FC2B10804DE21D12B42A2817E654784"
    HASH="2413be886ddfed8842cbe6b74aeaa47dd073e9c0ec49f2796fb7a2532f483965"

    [[ -d "$DIR" && ! -L "$DIR" ]]
    [[ "$(stat -c '%u:%a' -- "$DIR")" == "$(id -u):700" ]]
    cd -- "$DIR"
    for artifact in "$NAME" "$NAME.sha256" "$NAME.asc" repository-key.gpg; do
        [[ -f "$artifact" && ! -L "$artifact" ]]
        [[ "$(stat -c '%u:%a:%h' -- "$artifact")" == "$(id -u):600:1" ]]
    done
    mkdir -m 700 gnupg

    printf '%s  %s\n' "$HASH" "$NAME" | cmp - "$NAME.sha256"
    sha256sum -c "$NAME.sha256"

    gpg --no-options --batch --homedir "$PWD/gnupg" \
        --with-colons --show-keys repository-key.gpg > key-info.txt
    awk -F: -v expected="$FPR" '
        $1=="pub" { pubs++; primary=1; if ($2 ~ /[redi]/) bad=1; next }
        $1=="sec" || $1=="ssb" { bad=1 }
        $1=="sub" { primary=0 }
        $1=="fpr" && primary { fprs++; if ($10!=expected) bad=1; primary=0 }
        END { exit !(pubs==1 && fprs==1 && !bad) }
    ' key-info.txt

    gpgv --homedir "$PWD/gnupg" --keyring "$PWD/repository-key.gpg" \
        --status-fd 1 "$NAME.asc" "$NAME" > signature-status.log
    awk -v expected="$FPR" '
        $1=="[GNUPG:]" && $2=="VALIDSIG" && $3==expected { valid=1 }
        END { exit !valid }
    ' signature-status.log

    bash -n "$NAME"
    printf '[OK] Verified installer: %s/%s\n' "$PWD" "$NAME"
)
```

Proceed **only** if the verification block succeeds and displays `[OK]`.
The script has not yet been executed. To optionally inspect the source:

```bash
cd "$HOME/sysguard-installer-0.1.0"
less ./install-sysguard-repo.sh
```

When you decide to run the installer, also check its declared version.
Run without sudo from the same verified directory:

```bash
(
    set -e
    cd "$HOME/sysguard-installer-0.1.0"
    test "$(bash ./install-sysguard-repo.sh --version)" = 'SYSGuard Repository Installer v0.1.0'
    echo '[OK] Installer version verified.'
)
```

Proceed only if this check also succeeds:

```bash
cd "$HOME/sysguard-installer-0.1.0"
bash ./install-sysguard-repo.sh --help
bash ./install-sysguard-repo.sh --check
bash ./install-sysguard-repo.sh --verify-repo
```

`--check` inventories conventional local APT configuration without network
access. On a fresh machine, a missing repository (exit 10) is expected.
`--verify-repo` checks the key, signed InRelease, index and package using
temporary files; it does not refresh APT or attest freshness, dependency
resolution or installability. Do not proceed on error.

### 3. Select an operation

**Minimal installation (new installation):**

```bash
sudo bash ./install-sysguard-repo.sh
sysguard-v2 --version
```

The installer checks the candidate, displays a simulation and asks for
approval before installation. It does not upgrade or reinstall an existing
SYSGuard package: use APT for upgrades. Residual configurations or previous
manual installations require explicit review.

**Repository only (no SYSGuard installation):**

```bash
sudo bash ./install-sysguard-repo.sh --repo-only
apt-cache policy sysguard
```

This configures the dedicated DEB822 source and keyring, and checks the
repository's APT indexes. An already matching configuration is not rewritten;
use `--verify-repo` for a fresh remote check. Review the candidate and its
origin before manually installing:

```bash
sudo apt install --no-install-recommends sysguard
sysguard-v2 --version
```

The package installs essential dependencies; scanners remain optional.

### Installer quick reference

| Option | Effect |
|---|---|
| None | Configure APT and install minimal SYSGuard if absent |
| `--repo-only` | Configure only the dedicated repository |
| `--check` | Local inventory, no changes or network |
| `--verify-repo` | Remote verification, no persistent changes |
| `--remove-repo` | Remove matching dedicated APT configuration; preserve package and data |
| `--uninstall` | Remove SYSGuard without purge, then dedicated repository; preserve data and managed configurations |
| `--dry-run` | Local plan for install, repo-only or removal; does not attest feasibility |
| `--yes` | Explicitly approve mutation, including noninteractive use; does not bypass safeguards |
| `--color=auto`, `--color=always`, `--color=never` | Presentation colors (choose one value) |
| `--version`, `--help`, `-h` | Version and help, used separately |

Primary modes are mutually exclusive. `--yes` cannot be combined with
`--dry-run`; neither modifier applies to `--check` or `--verify-repo`
(color control is available for those modes). Mutating modes require root
and approval; omit `sudo` if already root.

```bash
bash ./install-sysguard-repo.sh --repo-only --dry-run
bash ./install-sysguard-repo.sh --check --color=never
```

Installer exit codes (distinct from SYSGuard audit outcomes):

| Code | Meaning |
|---|---|
| `0` | Success within the stated scope |
| `10` | Missing, incomplete or unverified configuration; review required |
| `1` | Error or conflict |
| `75` | Lock busy |

Do not blindly repeat failed operations. In particular, a dpkg failure may
require manual intervention and does not trigger automatic package rollback.
The repository may already have been configured.

## Optional modules

| Module | Purpose | Platform |
|---|---|---|
| AIDE | Filesystem integrity | Debian / Ubuntu |
| rkhunter | Rootkit-related checks | Debian / Ubuntu |
| Lynis | System security audit | Debian / Ubuntu |
| debsecan | Package vulnerability analysis | Debian |
| OpenSCAP OVAL | Vulnerability analysis | Debian / Ubuntu |

The following SYSGuard examples use the v2.4.7 canonical commands.
On v2.4.6 or earlier, use `--doctor` and `--config-check`; these remain
supported aliases in v2.4.7. Always check `--version`.

Review available capabilities and package suggestions:

```bash
sudo sysguard-v2 --check-doctor --plan
apt-cache show sysguard
```

Doctor is advisory; it does not install or repair dependencies.
Missing modules must not be interpreted as successful checks.

## First execution

```bash
sudo sysguard-v2 --check-doctor
sudo sysguard-v2 --check-config
sysguard-v2 --help
```

Installation does not create an AIDE baseline. Review the packaged legacy
configuration at `/etc/sysguard/aide-sysguard-v2.conf`, or select a
managed profile as documented. Establish a baseline only after assessing
the system's integrity. See the [user guide](GUIDA-UTENTE.md).

```bash
man 1 sysguard-v2
man 5 sysguard.conf
man 7 sysguard-aide
man 7 sysguard-report
```

The current manuals and CLI messages are in Italian. Minimal systems
may exclude manual pages or lack a manual viewer. Consult the online
documentation in that case.

## Updating

```bash
sudo apt update
apt-cache policy sysguard
sudo apt install --only-upgrade sysguard
```

Review release notes, configuration changes and candidate origin.
Back up operational data and configurations before migration or rollback.

## Removing SYSGuard

From the already verified installer directory:

```bash
# Dedicated APT configuration only (SYSGuard remains installed):
sudo bash ./install-sysguard-repo.sh --remove-repo

# Alternatively: remove SYSGuard and the dedicated repository:
sudo bash ./install-sysguard-repo.sh --uninstall
```

Choose one operation. Always review configurations, baselines and backups
before removing software. The installer does not purge or autoremove,
does not delete operational data and refuses unrecognized configurations
or conflicts. To remove only the package while retaining the APT repository
for future use, choose `sudo apt remove sysguard` instead.

## Alternative installation

See the [packaging guide](../packaging/README.md) and
[GitHub releases](https://github.com/netforcerod/SYSGuard/releases).

SYSGuard coordinates native security tools. It does not certify system
security.
