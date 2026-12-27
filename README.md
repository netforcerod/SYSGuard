# SYSGuard

**Modular Linux Security Audit Orchestrator**

[Sito ufficiale](https://www.sysguard.dev/)

SYSGuard coordina strumenti di audit Linux già esistenti, centralizzando selezione,
diagnostica, esiti, attendibilità e report. Non sostituisce gli scanner nativi e
non certifica la sicurezza del sistema.

Versione **v2.4.5**. Il pacchetto nativo Debian `sysguard_2.4.5-1_all.deb`
separa il software dalle configurazioni e dai dati operativi.
Per nuove installazioni consultare la [sezione Installazione](#installazione).
Per migrare da una precedente installazione manuale in /usr/local,
seguire una procedura esplicita di backup, migrazione e rollback:
il pacchetto rifiuta la presenza della precedente CLI.

## Architettura

![SYSGuard architecture — core, native scanners, evidence and reporting](docs/assets/sysguard-architecture.svg)

[Approfondimento architetturale](docs/ARCHITETTURA.md).

## Funzionalità

- Integrità filesystem AIDE con profili e database indipendenti: sistemi, siti web, configurazioni di database e altri perimetri scelti dall'operatore.
- rkhunter e Lynis con configurazioni native o esplicite.
- debsecan e OpenSCAP OVAL, correlazione informativa CVE su Debian.
- Identificativi TEMP Debian distinti dalle CVE, sempre da revisionare.
- Verifiche temporali dei feed, modalità Debian con riserva esplicita.
- Diagnostica piattaforma, preflight configurazioni, lock e pulizia.
- Report console, TXT e JSON schema 1/2 (v2 con metriche TEMP); preflight destinazione e pubblicazione opzionale come operatore sudo.
- Log principale sintetico e archivi di dettaglio dei backend nativi, ad accesso riservato e organizzati per audit.
- Doctor consultivo (`--doctor --plan`), preflight delle dipendenze e moduli opzionali.
- Pacchetto Debian con dipendenze essenziali, suggerimenti opzionali e conffile.
- Quattro pagine di manuale in italiano.

Piattaforme obiettivo x86_64: Debian 12/13; Ubuntu 22.04/24.04/26.04 LTS.
Collaudi v2.4.4: RC2 con audit offline e online reali nei container delle
cinque piattaforme; migrazione e rollback RC1 in laboratorio Debian 12.
Collaudi v2.4.5: gate offline 37 gruppi, 1989 casi cumulativi
e 15 verifiche schema JSON, replay di un output debsecan storico,
audit reale in staging e collaudo dopo aggiornamento su NetForce (Debian 12).
Le prove sulle cinque piattaforme della v2.4.4 sono storiche.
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
sudo sysguard-v2 --doctor --plan
sudo sysguard-v2 --config-check
```

Dopo aver valutato la diagnostica e predisposto le configurazioni, scegliere
il controllo adatto al proprio perimetro:

| Esempi | Funzione |
|---|---|
| `sudo sysguard-v2 --offline --report` | Audit locale con report TXT |
| `sudo sysguard-v2 --check --report --report-format=json` | Audit generale con report JSON |
| `sudo sysguard-v2 --vulnerabilities-all --report --report-format=json` | Audit vulnerabilità con tutti i backend applicabili |
| `sudo sysguard-v2 --offline --report-as=operator --report=./audit.txt` | Report in una propria directory privata, con nome nuovo e privilegi sudo verificabili |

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

## Licenza e autore

Autore e fondatore: Rodolfo Greco (NetForce).

Copyright (C) 2026 Rodolfo Greco (NetForce).

Il codice originale e la documentazione di SYSGuard sono distribuiti con
licenza GNU General Public License, versione 3 soltanto
(SPDX: `GPL-3.0-only`). Il testo integrale è in [LICENSE](LICENSE).
Consultare [COPYRIGHT.md](COPYRIGHT.md) per attribuzione e perimetro.
Gli scanner esterni mantengono le proprie licenze.
