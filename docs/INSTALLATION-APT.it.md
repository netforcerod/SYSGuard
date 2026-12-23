# Installazione di SYSGuard tramite APT

[English](INSTALLATION-APT.md)

Repository APT ufficiale firmato: `https://deb.sysguard.dev`.

## Piattaforme supportate

Il repository pubblica attualmente pacchetti per amd64 (x86_64).

| Distribuzione | Versione | Suite APT |
|---|---|---|
| Debian | 12 | `bookworm` |
| Debian | 13 | `trixie` |
| Ubuntu LTS | 22.04 | `jammy` |
| Ubuntu LTS | 24.04 | `noble` |
| Ubuntu LTS | 26.04 | `resolute` |

Il pacchetto utilizza `Architecture: all`; questo non implica supporto
collaudato per altre architetture hardware. L'installazione APT minimale
è stata collaudata in container puliti sulle cinque piattaforme.
I container non replicano un audit di un host completo.

## Prerequisiti

- Una piattaforma supportata.
- Privilegi amministrativi mediante sudo o accesso root equivalente
  (se già root, eseguire direttamente i comandi privilegiati).
- DNS e connettività HTTPS funzionanti, certificati CA attendibili.
- Assenza di installazioni manuali SYSGuard incompatibili in /usr/local.

Per migrare da una precedente installazione manuale consultare prima
la [guida aggiornamento e rollback](AGGIORNAMENTO-ROLLBACK.md).

## Configurazione repository

Eseguire il seguente blocco Bash per una nuova installazione. Verifica
la piattaforma, scarica la chiave pubblica, ne controlla il fingerprint
e limita la fiducia a un portachiavi APT dedicato.

Fingerprint atteso:

`BA38 C01A 5FC2 B108 04DE 21D1 2B42 A281 7E65 4784`

Confrontarlo con la documentazione ufficiale del progetto tramite un
canale fidato. La presenza di un portachiavi, sorgente o CLI manuale
interrompe la procedura. Verificare eventuali file esistenti o creati
parzialmente prima di riprovare. Non disabilitare le verifiche TLS
o delle firme APT.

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

Verificare il candidato APT e la sua provenienza da
`https://deb.sysguard.dev` prima dell'installazione.

## Installazione minimale

```bash
sudo apt install --no-install-recommends sysguard
sysguard-v2 --version
```

Il pacchetto installa le dipendenze essenziali.
Gli scanner di sicurezza rimangono opzionali.

## Moduli opzionali

| Modulo | Funzione | Piattaforma |
|---|---|---|
| AIDE | Integrità filesystem | Debian / Ubuntu |
| rkhunter | Controlli relativi ai rootkit | Debian / Ubuntu |
| Lynis | Audit di sicurezza | Debian / Ubuntu |
| debsecan | Analisi vulnerabilità pacchetti | Debian |
| OpenSCAP OVAL | Analisi vulnerabilità | Debian / Ubuntu |

Verificare le capacità disponibili e i suggerimenti del pacchetto:

```bash
sudo sysguard-v2 --doctor --plan
apt-cache show sysguard
```

Doctor è consultivo e non installa o ripara dipendenze automaticamente.
Un modulo mancante non equivale a un controllo superato.

## Prima esecuzione

```bash
sudo sysguard-v2 --doctor
sudo sysguard-v2 --config-check
sysguard-v2 --help
```

L'installazione non crea alcuna baseline AIDE. Verificare la
configurazione legacy fornita in `/etc/sysguard/aide-sysguard-v2.conf`
o selezionare un profilo gestito come documentato. Creare la baseline
soltanto dopo avere valutato l'integrità del sistema.
Consultare la [guida utente](GUIDA-UTENTE.md).

```bash
man 1 sysguard-v2
man 5 sysguard.conf
man 7 sysguard-aide
man 7 sysguard-report
```

I manuali e i messaggi CLI attuali sono in italiano. I sistemi
minimali possono escludere i manuali o non avere il relativo
visualizzatore; in tal caso consultare la documentazione online.

## Aggiornamento

```bash
sudo apt update
apt-cache policy sysguard
sudo apt install --only-upgrade sysguard
```

Consultare note di rilascio, modifiche alle configurazioni e provenienza
del candidato. Salvare dati operativi e configurazioni prima di migrazioni
o rollback.

## Disinstallazione

```bash
sudo apt remove sysguard
```

Prima di rimuovere o effettuare il purge del pacchetto, salvare
configurazioni, baseline AIDE e altri dati operativi.
La rimozione del pacchetto e la conservazione dei dati operativi
sono aspetti distinti.

Per disabilitare il repository, rimuovere o disabilitare il relativo
file sorgente APT. Rimuovere il portachiavi dedicato soltanto quando
nessuna sorgente lo referenzia.

## Installazione alternativa

Consultare la [guida packaging](../packaging/README.md) e le
[release GitHub](https://github.com/netforcerod/SYSGuard/releases).

SYSGuard coordina strumenti di sicurezza nativi e non certifica
la sicurezza del sistema.
