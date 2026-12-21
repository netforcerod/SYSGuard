# SYSGuard

**Modular Linux Security Audit Orchestrator**

SYSGuard coordina strumenti di audit Linux già esistenti, centralizzando selezione,
diagnostica, esiti, attendibilità e report. Non sostituisce gli scanner nativi e
non certifica la sicurezza del sistema.

Versione stabile **v2.4.1**, con procedura di aggiornamento dalla v2.4
verificata. Non è un installer generico per sistemi nuovi.

## Funzionalità

- Integrità filesystem AIDE con profili e database indipendenti.
- rkhunter e Lynis con configurazioni native o esplicite.
- debsecan e OpenSCAP OVAL, correlazione informativa CVE su Debian.
- Verifiche temporali dei feed, modalità Debian con riserva esplicita.
- Diagnostica piattaforma, preflight configurazioni, lock e pulizia.
- Report console, TXT e JSON schema 1; log di approfondimento.
- Quattro pagine di manuale in italiano.

Piattaforme obiettivo x86_64: Debian 12/13; Ubuntu 22.04/24.04/26.04 LTS.
Collaudi v2.4: Debian 12 su host e laboratori container per le altre
piattaforme. I container non replicano un audit di un host completo.

## Utilizzo (dopo installazione verificata)

```bash
sysguard-v2 --version
sysguard-v2 --help
sudo sysguard-v2 --doctor
sudo sysguard-v2 --offline --report
sudo sysguard-v2 --vulnerabilities-all --report --report-format=json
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
- [Architettura](docs/ARCHITETTURA.md)
- [Collaudo](docs/COLLAUDO.md)
- [Aggiornamento e rollback](docs/AGGIORNAMENTO-ROLLBACK.md)
- [Roadmap](docs/ROADMAP.md)
- [Changelog](CHANGELOG.md)
- [Contribuire](CONTRIBUTING.md)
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
