# Changelog

## v2.4.7 — candidato (29 dicembre 2026)

- CLI uniforme con alias storici mantenuti: diagnostica, audit, manutenzione
  AIDE e selettori espliciti dei backend vulnerabilità.
- Audit esclusivo `--check-aide` per il profilo selezionato, senza
  inizializzare, aggiornare o promuovere i database.
- Report JSON schema v5 per AIDE esclusivo; schemi v1, v2 e v3 preservati.
- Sette suite permanenti aggiunte (144 casi), registrate nel runner
  aggregato: 48 gruppi, 2193 casi cumulativi, più 26 verifiche schema storico.
- Help, completion, quattro manuali, guide e Wiki bilingue aggiornati.
- Pacchetto Debian 2.4.7-1: layout e conffile invariati; schema v5 incluso.
- Migrazione agli identificatori canonici raccomandata per script e
  schedulazioni in vista della dismissione degli alias nella v2.5.
- Trivy e scansione container rimangono fuori dal perimetro di questa release.

## v2.4.6 — 28 dicembre 2026

- Nuova modalità `--check-hardening`: orchestrazione di rkhunter e Lynis
  come perimetro dedicato, senza AIDE o controlli vulnerabilità online.
- Report JSON schema v3 per hardening, anche in caso di blocco globale
  di preflight; contratti v1 e v2 preservati per gli altri audit.
- Indicatore animato di attività per operazioni native più lunghe,
  con fallback ASCII, rispetto dei terminali e della politica di
  presentazione, pulizia e conservazione dei codici nativi.
- Ciano e verde brillanti in grassetto, senza alterare log, report,
  classificazione dei risultati o evidenze native.
- Test permanenti per progress, segnali, piano e dispatch hardening,
  modello report e schema JSON; gate 41 gruppi, 2049 casi cumulativi
  e 26 verifiche schema JSON in ambiente di sviluppo.
- Collaudi operativi su NetForce in staging: audit offline e online,
  preflight negativo hardening e audit reale rkhunter/Lynis.
- Manuali, guida utente, completamento Bash e Wiki bilingue aggiornati.
  Download e verifica dell'installer APT documentati e collaudati
  senza installazione; installer versionato separatamente.
- Matrice amd64 superata su Debian 12/13 e Ubuntu 22.04/24.04/26.04
  LTS, con profili source e package.
- Aggiornamento operativo verificato su NetForce, seguito da audit
  hardening e completo reali.
- Layout Debian invariato; configurazioni e baseline AIDE preservate
  durante l'aggiornamento. Pubblicazione GitHub e distribuzione APT
  costituiscono gate separati.

## v2.4.5 — 25 dicembre 2026

- Corretto il rifiuto degli identificativi TEMP prodotti da debsecan.
- Identificativi provvisori separati dalle CVE, sempre REVIEW senza whitelist CVE; righe non riconosciute ancora rifiutate.
- Correlazione per CVE invariata nel perimetro; contatori TEMP separati, anche per le evidenze senza CVE.
- Report console, TXT e JSON con metriche TEMP; schema JSON v2 esplicito quando presenti, v1 conservato.
- Archivi analitici originali preservati, riepilogo compatto senza identificativi individuali.
- Gate pre-freeze 37 gruppi, 1989 casi cumulativi e 15 verifiche schema; replay storico e audit reale in staging su NetForce.
- Pacchetto Debian 2.4.5-1, layout, percorsi conffile e dati operativi invariati.
- Modello debsecan.whitelist documentato con esempi commentati e nessuna regola attiva; chiarito il comportamento di IGNORE.

## v2.4.4 — 22 dicembre 2026

- Inventario delle dipendenze essenziali e opzionali, con evidenze
  distinte da risultati di audit; preflight per il perimetro richiesto.
- Doctor consultivo con `--plan`: usa evidenze e metadati APT/dpkg locali,
  senza installazioni, aggiornamenti, riparazioni o modifiche automatiche.
- Verifica locale delle CA TLS, inclusi store indicizzati con caricamento
  differito. Nessuna connessione o riduzione delle verifiche TLS.
- Pacchetto Debian nativo: percorsi standard, conffile, scanner suggeriti
  e protezione dalla sovrapposizione con la CLI manuale in /usr/local.
  Dati operativi, lock, log e profili AIDE restano nei percorsi esistenti.
- Ciano per i titoli diagnostici e di audit; colori semantici invariati.
- RC2: audit reali offline/online in tutte le cinque piattaforme obiettivo.
  RC1: ciclo di vita pacchetto, migrazione e rollback in laboratorio;
  queste prove non attestano un audit completo su host o VM.
- Manuali, guida, contratto packaging e manifest allineati; motori di
  scansione invariati rispetto alla RC2.
- Migrazione reale NetForce completata; audit offline e online con avvisi,
  nessun errore operativo, report validati, baseline preservate.
- Revisione Debian -2: chiarisce prima installazione AIDE e configurazioni
  predefinite, senza modifiche applicative; diagramma architetturale SVG.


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
