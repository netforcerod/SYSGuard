# SYSGuard

**Modular Linux Security Audit Orchestrator**

SYSGuard coordina strumenti di audit Linux già esistenti, centralizzando selezione,
diagnostica, esiti, attendibilità e report. Non sostituisce gli scanner nativi e
non certifica la sicurezza del sistema.

Release stabile **v2.4.7**. Il pacchetto nativo Debian `sysguard_2.4.7-1_all.deb`
separa il software dalle configurazioni e dai dati operativi.
Per nuove installazioni consultare la [sezione Installazione](#installazione).
Per migrare da una precedente installazione manuale in /usr/local,
seguire una procedura esplicita di backup, migrazione e rollback:
il pacchetto rifiuta la presenza della precedente CLI.

**Transizione CLI v2.4.7:** i comandi canonici uniformi e l'audit AIDE
esclusivo sono disponibili nella release; gli alias storici restano accettati.
Consultare la guida per aggiornare script e schedulazioni ai nomi
canonici in previsione della dismissione degli alias nella v2.5.

## Architettura

![SYSGuard architecture — core, native scanners, evidence and reporting](docs/assets/sysguard-architecture.svg)

[Approfondimento architetturale](docs/ARCHITETTURA.md).

## Funzionalità

- Integrità filesystem AIDE con profili e database indipendenti, con audit esclusivo `--check-aide`: sistemi, siti web, configurazioni di database e altri perimetri scelti dall'operatore.
- rkhunter e Lynis con configurazioni native o esplicite; audit dedicato `--check-hardening`.
- debsecan e OpenSCAP OVAL, correlazione informativa CVE su Debian.
- Identificativi TEMP Debian distinti dalle CVE, sempre da revisionare.
- Verifiche temporali dei feed, modalità Debian con riserva esplicita.
- Diagnostica piattaforma, preflight configurazioni, lock e pulizia.
- Report console, TXT e JSON schema 1/2/3/5 (v2 con metriche TEMP, v3 per hardening, v5 per AIDE esclusivo); preflight destinazione e pubblicazione opzionale come operatore sudo.
- Log principale sintetico e archivi di dettaglio dei backend nativi, ad accesso riservato e organizzati per audit.
- Doctor consultivo (`--check-doctor --plan`), preflight delle dipendenze e moduli opzionali.
- Indicatore di avanzamento durante le scansioni nei terminali interattivi e presentazione cromatica rinnovata.
- Pacchetto Debian con dipendenze essenziali, suggerimenti opzionali e conffile.
- Quattro pagine di manuale in italiano.

Piattaforme obiettivo x86_64: Debian 12/13; Ubuntu 22.04/24.04/26.04 LTS.
Collaudi v2.4.4: RC2 con audit offline e online reali nei container delle
cinque piattaforme; migrazione e rollback RC1 in laboratorio Debian 12.
Collaudi v2.4.5: gate offline 37 gruppi, 1989 casi cumulativi
e 15 verifiche schema JSON, replay di un output debsecan storico,
audit reale in staging e collaudo dopo aggiornamento su NetForce (Debian 12).
Le prove sulle cinque piattaforme della v2.4.4 sono storiche.
Collaudi v2.4.6: gate offline 41 gruppi, 2049 casi cumulativi
e 26 verifiche schema JSON; audit offline e online in staging su NetForce,
preflight negativo e audit hardening reale.
Matrice amd64 superata sulle cinque piattaforme obiettivo, con regressione
offline tramite fixture e verifica del pacchetto Debian installato.
Aggiornamento operativo da v2.4.5 a v2.4.6 su NetForce verificato,
seguito da audit hardening e completo reali, con preservazione delle
configurazioni e della baseline AIDE.
Collaudi v2.4.7: gate offline con 48 gruppi e 2193 casi cumulativi
(gruppi sovrapposti), oltre a 26 verifiche dello schema JSON storico;
matrice amd64 sulle cinque piattaforme, con dieci profili sorgente/pacchetto.
Aggiornamento operativo da v2.4.6 e audit AIDE esclusivo su NetForce
verificati; gli esiti di integrità sono stati sottoposti a revisione
dell'operatore. Release pubblicata su GitHub e nel repository APT ufficiale.
I container non replicano un audit di un host completo.

## Installazione

Repository APT ufficiale firmato: `https://deb.sysguard.dev`.

**Nuova installazione?** Utilizzare il **SYSGuard Repository Installer v0.1.0**,
versionato separatamente da SYSGuard. Scaricare e verificare lo script
seguendo una delle due guide ufficiali prima di eseguirlo:

- [Guida installazione APT (Italiano)](docs/INSTALLATION-APT.it.md)
- [APT installation guide (English)](docs/INSTALLATION-APT.md)
- [Installer, firma e checksum](docs/INSTALLATION-APT.it.md#repository-installer-v010)
- [Installazione alternativa e packaging](packaging/README.md)
- [Release ufficiali GitHub](https://github.com/netforcerod/SYSGuard/releases)

### Download da terminale

Per scaricare la versione 0.1.0, il relativo checksum SHA256, la firma
distaccata e la chiave pubblica, usare una nuova directory privata.
Sono necessari curl e gli strumenti di verifica indicati nelle guide.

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

**Il download non autorizza l'esecuzione.** Completare la verifica SHA256,
del fingerprint e della firma nella stessa directory, seguendo la guida
[italiana](docs/INSTALLATION-APT.it.md#2b-verifica-sha256-e-firma)
o [inglese](docs/INSTALLATION-APT.md#2b-verify-sha256-and-signature).
Le guide includono anche la revisione facoltativa del codice e il controllo
della versione prima dell'uso.

Dalla directory privata contenente l'installer **già verificato**,
scegliere una delle seguenti modalità:

| Obiettivo | Comando |
|---|---|
| Installazione minimale | `sudo bash ./install-sysguard-repo.sh` |
| Solo configurazione APT | `sudo bash ./install-sysguard-repo.sh --repo-only` |
| Verifica locale | `bash ./install-sysguard-repo.sh --check` |
| Verifica remota del repository | `bash ./install-sysguard-repo.sh --verify-repo` |

Non eseguire direttamente lo script ricevuto dalla rete con privilegi root:
verificare prima SHA256 e firma digitale tramite una chiave di identità nota.
L'installer non aggiorna o reinstalla automaticamente SYSGuard già presente;
per gli aggiornamenti ordinari usare APT.

L'installer e l'installazione APT minimale sono stati collaudati sulle cinque
piattaforme obiettivo amd64. Il pacchetto è `Architecture: all`, ma il
supporto ad altre architetture non è ancora collaudato. Gli scanner sono
opzionali; nessuna baseline AIDE viene creata automaticamente.

## Utilizzo (dopo installazione verificata)

Primi passi, senza avviare scanner:

```bash
sysguard-v2 --version
sysguard-v2 --help
sudo sysguard-v2 --check-doctor --plan
sudo sysguard-v2 --check-config
```

Dopo aver valutato la diagnostica e predisposto le configurazioni, scegliere
il controllo adatto al proprio perimetro:

| Esempi | Funzione |
|---|---|
| `sudo sysguard-v2 --check-offline --report` | Audit locale con report TXT |
| `sudo sysguard-v2 --check-aide --report --report-format=json` | Controllo esclusivo AIDE, senza manutenzione database |
| `sudo sysguard-v2 --check-hardening --report` | Audit dedicato a rkhunter e Lynis |
| `sudo sysguard-v2 --check --report --report-format=json` | Audit generale (backend vulnerabilità automatico) con report JSON |
| `sudo sysguard-v2 --check-vulnerability all --report --report-format=json` | Audit vulnerabilità con tutti i backend applicabili |
| `sudo sysguard-v2 --check-offline --report-as=operator --report=./audit.txt` | Report in una propria directory privata, con nome nuovo e privilegi sudo verificabili |

Il selettore di `--check-vulnerability` è obbligatorio: `auto`, `all`,
`debsecan` oppure `oval`. Non sono disponibili Trivy o scansioni container
in questa versione.

La modalità offline esclude i backend vulnerabilità online, ma non impone
isolamento di rete agli strumenti nativi. Non promuovere baseline AIDE o
aggiornare proprietà rkhunter senza revisione delle differenze.

- [Riferimento CLI ed esempi operativi](docs/GUIDA-UTENTE.md#riferimento-rapido-cli-ed-esempi-operativi)
- [AIDE multiprofilo: casi d'uso e schema visivo](docs/AIDE-MULTIPROFILO.md)
- [Report operatore: formati, destinazioni e privilegi](docs/REPORT-OPERATORE.md)

Manuali installati (se disponibili sul sistema):

```bash
man 1 sysguard-v2
man 5 sysguard.conf
man 7 sysguard-aide
man 7 sysguard-report
```

## Sviluppo e documentazione

- [Wiki ufficiale](https://github.com/netforcerod/SYSGuard/wiki) · [Sorgenti IT / EN](docs/wiki/README.md)
- [Guida utente](docs/GUIDA-UTENTE.md)
- [AIDE multiprofilo: casi d'uso ed esempi](docs/AIDE-MULTIPROFILO.md)
- [Report operatore](docs/REPORT-OPERATORE.md)
- [Archivi dettagli vulnerabilità](docs/LOG-DETTAGLI.md)
- [Architettura](docs/ARCHITETTURA.md)
- [Collaudo](docs/COLLAUDO.md)
- [Struttura delle suite di test](tests/README.md)
- [Aggiornamento e rollback](docs/AGGIORNAMENTO-ROLLBACK.md)
- [Roadmap](docs/ROADMAP.md)
- [Changelog](CHANGELOG.md)
- [Contribuire](CONTRIBUTING.md)
- [Codice di condotta](CODE_OF_CONDUCT.md)
- [Segnalazioni di sicurezza](SECURITY.md)

```bash
python3 -I tests/meta/test-repository-layout.py
python3 -I tests/run-all.py
python3 -I tests/documentation/test-manuals.py --require-render
```

Eseguire i test offline senza sudo; servono Bash, Python 3 e utility di
sistema. Per il rendering e lo schema JSON: man-db, groff-base, python3-jsonschema.
Nessun audit operativo o installazione viene eseguito da questi runner.

## Sviluppo assistito dall'intelligenza artificiale

SYSGuard è progettato, sviluppato e mantenuto da Rodolfo Greco (NetForce),
con il contributo di OpenAI ChatGPT quale strumento di collaborazione
tecnica.

Tale contributo riguarda la progettazione architetturale, lo sviluppo
software, la revisione del codice, la diagnostica, la documentazione
e la definizione delle procedure di collaudo e rilascio.

Le decisioni progettuali, la validazione dei risultati e la responsabilità
delle pubblicazioni rimangono sotto supervisione umana.

Il codice sviluppato con il contributo dell'intelligenza artificiale
è sottoposto alle procedure di revisione, regressione e validazione
previste dal progetto.

Per i principi applicati allo sviluppo assistito dall'AI, consultare
[CONTRIBUTING.md](CONTRIBUTING.md).

## Licenza e autore

Autore e fondatore: Rodolfo Greco (NetForce).

[Sito ufficiale](https://www.sysguard.dev/)

Copyright (C) 2026 Rodolfo Greco (NetForce).

Il codice originale e la documentazione di SYSGuard sono distribuiti con
licenza GNU General Public License, versione 3 soltanto
(SPDX: `GPL-3.0-only`). Il testo integrale è in [LICENSE](LICENSE).
Consultare [COPYRIGHT.md](COPYRIGHT.md) per attribuzione e perimetro.
Gli scanner esterni mantengono le proprie licenze.
