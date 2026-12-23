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

## Repository configuration

Run the following Bash block on a new installation. It verifies the
platform, downloads the public signing key, checks the fingerprint
and restricts trust to a dedicated APT keyring.

Expected repository key fingerprint:

`BA38 C01A 5FC2 B108 04DE 21D1 2B42 A281 7E65 4784`

Compare it against the official project documentation via a trusted
channel. An existing keyring, source file or manual CLI stops the setup.
Review any existing or partially created files before retrying.
Never bypass TLS or APT signature verification.

```bash
(
    set -euo pipefail

    . /etc/os-release
    case "${ID:-}:${VERSION_ID:-}:${VERSION_CODENAME:-}" in
        debian:12:bookworm|debian:13:trixie|\
        ubuntu:22.04:jammy|ubuntu:24.04:noble|\
        ubuntu:26.04:resolute) ;;
        *) echo "Unsupported platform."; exit 1 ;;
    esac
    test "$(dpkg --print-architecture)" = "amd64"

    KEY="/etc/apt/keyrings/sysguard-archive-keyring.gpg"
    SOURCE="/etc/apt/sources.list.d/sysguard.sources"

    sudo -v
    for TARGET in "$KEY" "$SOURCE" /usr/local/bin/sysguard-v2; do
        if sudo test -e "$TARGET" || sudo test -L "$TARGET"; then
            echo "Existing file: $TARGET"
            exit 1
        fi
    done

    sudo apt-get -o APT::Update::Error-Mode=any update
    sudo apt-get install --no-install-recommends ca-certificates curl gnupg

    TMP="$(mktemp -d)"
    trap 'rm -rf -- "$TMP"' EXIT
    mkdir -m 700 "$TMP/gnupg"

    curl --fail --silent --show-error \
        --proto '=https' --connect-timeout 10 --max-time 60 \
        https://deb.sysguard.dev/sysguard-archive-keyring.gpg \
        -o "$TMP/keyring.gpg"

    gpg --no-options --batch --homedir "$TMP/gnupg" \
        --with-colons --show-keys "$TMP/keyring.gpg" \
        > "$TMP/key-metadata.txt"

    test "$(grep -c '^pub:' "$TMP/key-metadata.txt")" -eq 1
    FPR="$(awk -F: '$1=="fpr" {print $10; exit}' "$TMP/key-metadata.txt")"
    test "$FPR" = "BA38C01A5FC2B10804DE21D12B42A2817E654784"

    sudo install -d -m 0755 /etc/apt/keyrings
    sudo install -o root -g root -m 0644 "$TMP/keyring.gpg" "$KEY"

    cat > "$TMP/sysguard.sources" <<EOF
Types: deb
URIs: https://deb.sysguard.dev
Suites: ${VERSION_CODENAME}
Components: main
Architectures: amd64
Signed-By: /etc/apt/keyrings/sysguard-archive-keyring.gpg
EOF

    sudo install -o root -g root -m 0644 "$TMP/sysguard.sources" "$SOURCE"
    sudo apt-get -o APT::Update::Error-Mode=any update
    apt-cache policy sysguard
)
```

Review the APT candidate and confirm its origin is
`https://deb.sysguard.dev` before installing.

## Minimal installation

```bash
sudo apt install --no-install-recommends sysguard
sysguard-v2 --version
```

The package installs essential dependencies. Security scanners are optional.

## Optional modules

| Module | Purpose | Platform |
|---|---|---|
| AIDE | Filesystem integrity | Debian / Ubuntu |
| rkhunter | Rootkit-related checks | Debian / Ubuntu |
| Lynis | System security audit | Debian / Ubuntu |
| debsecan | Package vulnerability analysis | Debian |
| OpenSCAP OVAL | Vulnerability analysis | Debian / Ubuntu |

Review available capabilities and package suggestions:

```bash
sudo sysguard-v2 --doctor --plan
apt-cache show sysguard
```

Doctor is advisory; it does not install or repair dependencies.
Missing modules must not be interpreted as successful checks.

## First execution

```bash
sudo sysguard-v2 --doctor
sudo sysguard-v2 --config-check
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

```bash
sudo apt remove sysguard
```

Before removing or purging the package, back up configurations, AIDE
baselines and other operational data. Package removal and operational
data retention are separate concerns.

To disable this repository, remove or disable its dedicated source file.
Only remove the dedicated keyring when no source references it.

## Alternative installation

See the [packaging guide](../packaging/README.md) and
[GitHub releases](https://github.com/netforcerod/SYSGuard/releases).

SYSGuard coordinates native security tools. It does not certify system
security.
