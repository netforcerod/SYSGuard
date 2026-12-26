# SYSGuard

**Modular Linux Security Audit Orchestrator**

SYSGuard coordina strumenti di audit Linux già esistenti, centralizzando selezione,
diagnostica, esiti, attendibilità e report. Non sostituisce gli scanner nativi e
non certifica la sicurezza del sistema.

Versione **v2.4.5**. Il pacchetto nativo Debian `sysguard_2.4.5-1_all.deb`
separa il software dalle configurazioni e dai dati operativi.
Per le nuove installazioni è disponibile il repository APT ufficiale
`https://deb.sysguard.dev`.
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

Repository APT ufficiale: `https://deb.sysguard.dev`.

- [Guida installazione APT (Italiano)](docs/INSTALLATION-APT.it.md)
- [APT installation guide (English)](docs/INSTALLATION-APT.md)
- [Installazione alternativa e packaging](packaging/README.md)
- [Release ufficiali GitHub](https://github.com/netforcerod/SYSGuard/releases)

Dopo aver configurato e verificato il repository seguendo la guida:

```bash
sudo apt update
sudo apt install --no-install-recommends sysguard
sysguard-v2 --version
sudo sysguard-v2 --doctor --plan
```

L'installazione APT minimale della v2.4.4 è stata collaudata sulle cinque piattaforme
obiettivo amd64. Gli scanner restano opzionali e nessuna baseline AIDE
attendibile viene creata automaticamente.

## Utilizzo (dopo installazione verificata)

```bash
sysguard-v2 --version
sysguard-v2 --help
sudo sysguard-v2 --doctor --plan
sudo sysguard-v2 --offline --report
sudo sysguard-v2 --vulnerabilities-all --report --report-format=json
# Usare un nome nuovo nella propria directory privata:
sudo sysguard-v2 --offline --report-as=operator --report=./audit.txt
man 1 sysguard-v2
man 5 sysguard.conf
man 7 sysguard-aide
man 7 sysguard-report
```

La modalità offline esclude i backend vulnerabilità online; consultare la guida
per perimetro, privilegi e opzioni native. Non promuovere baseline AIDE o
aggiornare proprietà rkhunter senza revisione delle differenze.

## Sviluppo e documentazione

- [Guida utente](docs/GUIDA-UTENTE.md)
- [AIDE multiprofilo: casi d'uso ed esempi](docs/AIDE-MULTIPROFILO.md)
- [Report operatore](docs/REPORT-OPERATORE.md)
- [Archivi dettagli vulnerabilità](docs/LOG-DETTAGLI.md)
- [Architettura](docs/ARCHITETTURA.md)
- [Collaudo](docs/COLLAUDO.md)
- [Aggiornamento e rollback](docs/AGGIORNAMENTO-ROLLBACK.md)
- [Roadmap](docs/ROADMAP.md)
- [Changelog](CHANGELOG.md)
- [Contribuire](CONTRIBUTING.md)
- [Codice di condotta](CODE_OF_CONDUCT.md)
- [Segnalazioni di sicurezza](SECURITY.md)

```bash
python3 -I sysguard-run-consolidation.py
python3 -I test-manuals.py --require-render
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
