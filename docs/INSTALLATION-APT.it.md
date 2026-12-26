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

## Repository Installer v0.1.0

L'installer ufficiale è versionato separatamente dal pacchetto SYSGuard.
La versione 0.1.0 è stata collaudata in container sulle cinque piattaforme
amd64 elencate sopra e verificata tramite HTTPS da un client esterno Debian 12.
Non inizializza baseline AIDE, non esegue scanner e non cancella dati operativi.

- [Installer (URL permanente)](https://deb.sysguard.dev/install-sysguard-repo.sh)
- [Installer v0.1.0](https://deb.sysguard.dev/bootstrap/0.1.0/install-sysguard-repo.sh)
- [SHA256 v0.1.0](https://deb.sysguard.dev/bootstrap/0.1.0/install-sysguard-repo.sh.sha256)
- [Firma GPG v0.1.0](https://deb.sysguard.dev/bootstrap/0.1.0/install-sysguard-repo.sh.asc)

### 1. Prerequisiti del bootstrap

Bash, APT/dpkg, curl, GnuPG (gpg e gpgv), certificati CA, gzip e utility
Linux standard. Se mancano gli strumenti di download/verifica, installarli
tramite i repository della propria distribuzione:

```bash
sudo apt update
sudo apt install --no-install-recommends ca-certificates curl gnupg gpgv gzip
```

### 2. Scaricare e verificare prima di eseguire

Eseguire come utente ordinario, in una directory privata nuova. Il blocco
usa URL versionati, un hash di riferimento e la chiave pubblica ufficiale.
Confrontare il fingerprint con una fonte del progetto già fidata:

`BA38 C01A 5FC2 B108 04DE 21D1 2B42 A281 7E65 4784`

Un checksum scaricato insieme al file non autentica da solo la provenienza.
La firma digitale deve essere verificata con una chiave di identità nota.
Non usare `curl | sudo bash`, né disabilitare TLS o le verifiche di firma.
Se la directory esiste già, scegliere una nuova directory privata o riesaminare
quella precedente; la procedura non la sovrascrive.

```bash
(
    set -euo pipefail
    umask 077
    DIR="$HOME/sysguard-installer-0.1.0"
    BASE="https://deb.sysguard.dev"
    NAME="install-sysguard-repo.sh"
    FPR="BA38C01A5FC2B10804DE21D12B42A2817E654784"
    HASH="2413be886ddfed8842cbe6b74aeaa47dd073e9c0ec49f2796fb7a2532f483965"

    mkdir -m 700 -- "$DIR"
    cd -- "$DIR"
    mkdir -m 700 gnupg

    CURL=(curl -q --fail --silent --show-error
          --proto '=https' --connect-timeout 10 --max-time 120)

    for suffix in "" .sha256 .asc; do
        "${CURL[@]}" "$BASE/bootstrap/0.1.0/$NAME$suffix" \
            -o "$NAME$suffix"
    done
    "${CURL[@]}" "$BASE/sysguard-archive-keyring.gpg" \
        -o repository-key.gpg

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
    test "$(bash "$NAME" --version)" = 'SYSGuard Repository Installer v0.1.0'
    printf '[OK] Verified installer: %s/%s\n' "$PWD" "$NAME"
)
```

Proseguire **solo** se il blocco termina con successo e mostra `[OK]`.
È possibile ispezionare il codice con `less` prima dell'esecuzione.
Restare nella stessa directory verificata per gli esempi seguenti:

```bash
cd "$HOME/sysguard-installer-0.1.0"
bash ./install-sysguard-repo.sh --help
bash ./install-sysguard-repo.sh --check
bash ./install-sysguard-repo.sh --verify-repo
```

`--check` inventaria la configurazione APT locale convenzionale, senza rete.
Su una nuova macchina l'assenza del repository (codice 10) è attesa.
`--verify-repo` verifica chiave, InRelease firmato, indice e pacchetto in
file temporanei; non aggiorna APT e non attesta freschezza, risoluzione delle
dipendenze o installabilità. Non proseguire in caso di errore.

### 3. Scegliere l'operazione

**Installazione minimale (nuova installazione):**

```bash
sudo bash ./install-sysguard-repo.sh
sysguard-v2 --version
```

L'installer verifica il candidato, presenta la simulazione e richiede
conferma prima dell'installazione. Non aggiorna o reinstalla un pacchetto
SYSGuard già presente: per gli upgrade usare APT. Configurazioni residue o
installazioni manuali preesistenti richiedono revisione esplicita.

**Solo repository (nessuna installazione di SYSGuard):**

```bash
sudo bash ./install-sysguard-repo.sh --repo-only
apt-cache policy sysguard
```

Configura la sorgente DEB822 e il portachiavi dedicato, controlla gli indici
APT del repository. Se la configurazione è già conforme, non la riscrive;
per un nuovo controllo remoto usare `--verify-repo`. Controllare il candidato
e la sua provenienza prima di installare manualmente:

```bash
sudo apt install --no-install-recommends sysguard
sysguard-v2 --version
```

Il pacchetto installa le dipendenze essenziali, mentre gli scanner sono opzionali.

### Riferimento rapido dell'installer

| Opzione | Effetto |
|---|---|
| Nessuna | Configura APT e installa SYSGuard minimale se assente |
| `--repo-only` | Configura solo il repository dedicato |
| `--check` | Inventario locale senza modifiche o rete |
| `--verify-repo` | Verifica remota senza modifiche persistenti |
| `--remove-repo` | Rimuove la configurazione APT dedicata conforme; conserva pacchetto e dati |
| `--uninstall` | Rimuove SYSGuard senza purge e poi il repository dedicato; conserva dati e configurazioni gestite |
| `--dry-run` | Piano locale per installazione, repo-only o rimozione; non attesta fattibilità |
| `--yes` | Approva esplicitamente l'operazione modificativa, anche non interattiva; non aggira i controlli |
| `--color=auto`, `--color=always`, `--color=never` | Colori di presentazione (scegliere un valore) |
| `--version`, `--help`, `-h` | Versione e aiuto, da usare separatamente |

Le modalità principali sono mutuamente esclusive. `--yes` non si combina
con `--dry-run`; i due modificatori non si applicano a `--check` o
`--verify-repo` (per questi è disponibile il controllo colori). Per agire
servono root e approvazione; se già root, omettere `sudo`.

```bash
bash ./install-sysguard-repo.sh --repo-only --dry-run
bash ./install-sysguard-repo.sh --check --color=never
```

Codici di uscita dell'installer (distinti dagli esiti di audit SYSGuard):

| Codice | Significato |
|---|---|
| `0` | Operazione riuscita nel perimetro dichiarato |
| `10` | Configurazione assente, incompleta o non verificata; revisione necessaria |
| `1` | Errore o conflitto |
| `75` | Lock occupato |

Non ripetere automaticamente un'operazione fallita. In particolare, un
fallimento dpkg può richiedere intervento manuale e non comporta rollback
automatico del pacchetto. Il repository può essere già stato configurato.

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

Dalla directory dell'installer già verificato:

```bash
# Solo configurazione APT dedicata (SYSGuard rimane installato):
sudo bash ./install-sysguard-repo.sh --remove-repo

# In alternativa: rimozione SYSGuard e repository dedicato:
sudo bash ./install-sysguard-repo.sh --uninstall
```

Scegliere una delle due operazioni. Verificare sempre configurazioni,
baseline e backup prima di rimuovere software. L'installer non esegue purge
né autoremove, non elimina i dati operativi e rifiuta configurazioni
non riconosciute o conflitti. Per rimuovere soltanto il pacchetto, mantenendo
il repository APT per usi futuri, scegliere invece `sudo apt remove sysguard`.

## Installazione alternativa

Consultare la [guida packaging](../packaging/README.md) e le
[release GitHub](https://github.com/netforcerod/SYSGuard/releases).

SYSGuard coordina strumenti di sicurezza nativi e non certifica
la sicurezza del sistema.
