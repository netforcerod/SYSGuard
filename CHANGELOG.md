# Changelog

## v2.4.3 — 22 dicembre 2026

- Preflight di sola lettura della destinazione report prima del lock e degli
  scanner; collisioni e percorsi non affidabili rifiutati anticipatamente.
  Nessuna prenotazione del nome; pubblicazione finale atomica no-replace.
- Nuova modalità esplicita `--report-as=operator`: identità sudo verificata,
  riduzione irreversibile dei privilegi prima dell'accesso alla destinazione,
  percorsi assoluti o relativi alla directory fisica, file 0600 di proprietà
  dell'operatore. Modalità root invariata come default.
- Dettagli debsecan, OVAL e correlazione completa separati in archivi privati
  per audit. Log generale compatto, riferimenti ai file e metriche. Nessuna
  CVE esclusa per effetto della presentazione. Errori di archiviazione
  espliciti; nessuna cancellazione automatica.
- Schema JSON v1, configurazioni e database AIDE invariati.
- Manuali, guida, completamento e regressioni aggiornati.
- Collaudi operativi A2e e B3 completati su NetForce Debian 12;
  matrice offline C2 completata sulle cinque piattaforme obiettivo.
- Helper incrementale v2.4.2 -> v2.4.3: 18 scenari sintetici superati;
  aggiornamento, rollback, reinstallazione e collaudo operativo finale
  reali su NetForce completati con esito positivo.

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
