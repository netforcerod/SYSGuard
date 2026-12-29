# Roadmap

- v2.4.7 (candidato): uniformità CLI con alias retrocompatibili, audit AIDE
  esclusivo e schema JSON v5; consolidamento prima del rilascio.
- v2.4.6: audit hardening dedicato, schema JSON v3, indicatore di attività
  interattivo, palette rinnovata; consolidamento documentazione e collaudi.
- v2.4.5: gestione identificativi TEMP Debian, metriche separate e schema JSON v2.

- v2.4.3: preflight report, pubblicazione come operatore, log analitici separati.
- v2.4.4: packaging Debian, requisiti e moduli opzionali, Doctor con
  piano consultivo sotto controllo dell’amministratore (nessuna riparazione automatica).
- Infrastruttura (separata): sito, posta e repository APT firmato; consolidamento e manutenzione.
- v2.4.2: opzione --version, allineamento dettagli configurazioni, manutenzione.
- v2.4.1: manuali, rifiniture console, predisposizione repository, regressione,
  release candidate e aggiornamento/rollback verificati.
- Evoluzioni successive: localizzazione inglese; report HTML con dettagli
  strutturati e navigabili, senza esporre log o dati sensibili automaticamente.
- Infrastruttura di sviluppo: centralizzazione dei test in `tests/`,
  GitHub Publisher v0.1.0 con ciclo di rilascio indipendente, controlli
  CI e approvazione esplicita del merge; Release Publisher APT separato.
- v2.5: dismissione pianificata degli alias storici CLI; documentare la
  migrazione ai comandi canonici introdotti in v2.4.7, anche per gli script.
  Progettazione e integrazione Trivy, inizialmente per immagini
  container locali, con perimetro e report distinti dall'audit host.
  Obiettivi successivi all'integrazione container: scansione di tutte le
  immagini locali con deduplicazione per Image ID, acquisizione esplicita
  del database, scansione dei pacchetti host e correlazione con i backend
  applicabili, integrazione nei perimetri vulnerabilità e audit generale.
  Definire copertura, dipendenze e provenienza delle evidenze prima del rilascio.
  Valutare il collaudo i386 su host x86_64 dove supportato, senza dichiarare
  l'architettura verificata prima dei test.
- v3: valutazione del supporto alle distribuzioni RPM e scelta architetturale.

Le fasi successive sono obiettivi da progettare e collaudare, non
funzionalità già implementate.
