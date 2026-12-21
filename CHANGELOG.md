# Changelog

## v2.4.2 — 21 dicembre 2026

- Comando autonomo `--version` con help, completamento Bash e manuale.
  Nessun accesso a configurazioni, log, lock o scanner; test dedicati.
- Percorsi nelle configurazioni: dettaglio indentato e allineato alla colonna origine.
- Aggiornamento incrementale e rollback dalla v2.4.1.

## v2.4.1 — 21 dicembre 2026

- Manuali sysguard-v2(1), sysguard.conf(5), sysguard-aide(7), sysguard-report(7).
- Cornici e titoli console magenta; titolo sezione senza prefisso INFO
  in console, mantenendo log persistente non colorato.
- Allineamento diagnostica e riepiloghi; etichetta diagnostica piattaforma.
- Predisposizione albero sorgente, documentazione e CI per repository.

## v2.4 — stabile

- Configurazioni personalizzabili e preflight, AIDE multiprofilo con database
  indipendenti e inventario, report console/TXT/JSON, colore semantico.
- Conservazione dati, regressione storica e aggiornamento/rollback verificati.
- Piattaforme obiettivo Debian 12/13 e Ubuntu 22.04/24.04/26.04.

## v2.3

- Identificazione piattaforma, moduli opzionali, OpenSCAP OVAL,
  aggregazione debsecan e correlazione informativa CVE.
- Validazione temporale feed e compatibilità Debian esplicita con riserva.

### Preparazione RC1

- Normalizzati i permessi della fixture AWK di test; immutato il suo contenuto.
- Documentate le particolarità delle dipendenze di collaudo su Ubuntu 22.04
  e delle immagini minimizzate.
- Identificativi versione aggiornati a 2.4.1-rc1; nessuna modifica logica.
