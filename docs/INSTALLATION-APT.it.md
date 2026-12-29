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

#### 2a. Download da terminale

Scaricare lo script, il checksum, la firma distaccata e la chiave pubblica,
senza sudo. Usare tutti gli artefatti della stessa versione; l'URL permanente
è utile per consultare lo script, ma non va mescolato con firme o checksum
versionati. Questi comandi scaricano i file, senza eseguirli.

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

#### 2b. Verifica SHA256 e firma

Se si è già completato il download dal README, passare direttamente qui.
Proseguire solo dopo il successo del download. Il blocco verifica l'hash
di riferimento, il checksum scaricato, il fingerprint e la firma digitale.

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

Proseguire **solo** se il blocco di verifica termina con successo e mostra
`[OK]`. A questo punto non è ancora stato eseguito lo script.
Per ispezionare facoltativamente il codice:

```bash
cd "$HOME/sysguard-installer-0.1.0"
less ./install-sysguard-repo.sh
```

Quando si decide di eseguire l'installer, verificare anche la versione
dichiarata. Eseguire senza sudo dalla stessa directory verificata:

```bash
(
    set -e
    cd "$HOME/sysguard-installer-0.1.0"
    test "$(bash ./install-sysguard-repo.sh --version)" = 'SYSGuard Repository Installer v0.1.0'
    echo '[OK] Versione installer verificata.'
)
```

Proseguire solo se anche questo controllo riesce:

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

Gli esempi SYSGuard seguenti usano i nomi canonici della v2.4.7.
Su v2.4.6 o precedenti usare `--doctor` e `--config-check`; gli alias
restano accettati dalla v2.4.7. Verificare sempre `--version`.

Verificare le capacità disponibili e i suggerimenti del pacchetto:

```bash
sudo sysguard-v2 --check-doctor --plan
apt-cache show sysguard
```

Doctor è consultivo e non installa o ripara dipendenze automaticamente.
Un modulo mancante non equivale a un controllo superato.

## Prima esecuzione

```bash
sudo sysguard-v2 --check-doctor
sudo sysguard-v2 --check-config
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
