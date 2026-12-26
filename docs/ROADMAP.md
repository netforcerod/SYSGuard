# Roadmap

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
- Infrastruttura di sviluppo: centralizzazione dei test e valutazione di un
  GitHub Publisher a ciclo di rilascio indipendente, con controlli CI e
  approvazione del merge.
- v2.5: indicatore di attività per terminali interattivi, valutazione e
  integrazione Trivy, inizialmente immagini container
  locali con perimetro distinto dall'host; correlazione e reporting.
  Valutare il collaudo i386 su host x86_64 dove supportato, senza dichiarare
  l'architettura verificata prima dei test.
- v3: valutazione del supporto alle distribuzioni RPM e scelta architetturale.

Le fasi successive sono obiettivi da progettare e collaudare, non
funzionalità già implementate.
