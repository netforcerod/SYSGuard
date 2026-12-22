# Collaudo

Eseguire dalla radice sorgenti, come utente non privilegiato:

```bash
python3 -I sysguard-run-consolidation.py
python3 -I test-manuals.py --require-render
```

Il gate di regressione verifica 23 gruppi, 1638 casi cumulativi (gruppi sovrapposti,
non test unici), più 10 casi opzionali dello schema JSON se jsonschema è
disponibile. Il secondo verifica quattro manuali, copertura CLI e rendering
nativo. I test usano fixture sintetiche e directory temporanee private;
non eseguono scanner reali né installazioni. I test manifest verificano
copertura, modi dichiarati e hash dei payload, coerenza versione e
base v2.4.2; non sostituiscono il collaudo del deploy. Il workflow CI rende
obbligatorie anche le dipendenze di sviluppo e il rendering.

Prima di un rilascio rimangono separati: regressione integrale, matrice
Debian/Ubuntu, audit reale, V01 Lynis, preservazione dei dati, lock e
aggiornamento/rollback. I risultati container non equivalgono a quelli
di un host completo. Non allegare al repository log reali o report privati.

## Compatibilità degli ambienti di sviluppo

- Il validatore Lynis di riferimento (fixture) deve essere leggibile
  dall'utente non privilegiato: modo 0644. Non modificare la copia operativa.
- Ubuntu 22.04 dispone di jsonschema 3.2.0 nel laboratorio verificato.
  Per i test Draft 2020-12 è stata utilizzata la versione 4.23.0,
  installata soltanto nell'immagine Docker di sviluppo.
- Nelle immagini Ubuntu minimizzate, verificare che man sia il programma
  reale e non uno stub; la diversione dpkg può rendere disponibile il
  binario reale. Verificare versione, ricerca e output, non soltanto rc.
- Nessuna delle dipendenze di test è un nuovo requisito operativo.


## C2/C3 — v2.4.3

C1 e C2: gate offline completato su Debian 12 NetForce e container
Debian 13, Ubuntu 22.04, 24.04 e 26.04 (23 gruppi, 1638 casi cumulativi,
schema JSON e manuali; codici di uscita riportati dall'operatore: 0).
C2 non comporta audit reali né installazione degli scanner.

C3a: test sintetici separati del helper v243, con sorgenti stabili
v2.4.2 esplicitamente forniti e verificati. Non richiedono sudo.
Il gate C1/C2 resta invariato; il deploy effettivo non è incluso.

## C3/C4 — collaudi operativi v2.4.3 su NetForce

| Fase | Perimetro | Esito |
|---|---|---|
| C3a | 18 scenari sintetici di aggiornamento e rollback | PASS |
| C3b | Integrità base v2.4.2 e backup | PASS |
| C3c | Aggiornamento reale, verifica e doctor | PASS |
| C3d | Audit offline/online, report operatore, collisione anticipata, archivi dettagli, V01, lock e dati | PASS |
| C3e | Rollback reale, hash e modi base, rimozione nuovi helper, conservazione archivi | PASS |
| C4a | Nuova transazione e installazione definitiva | PASS |
| C4b | Audit reali finali, report root e operatore, rifiuto collisione, finalizzazione, dati e lock | PASS |

Esiti complessivi riportati dall'operatore: codice 0. Un audit con
warning (codice 10) è ammesso dal collaudo, non equivale a nessuna
vulnerabilità. Nessun log operativo privato è incluso nel repository.
Il perimetro di audit reale e deploy della v2.4.3 è NetForce Debian 12;
i container delle altre piattaforme hanno verificato il gate offline.
La verifica schema JSON è di sviluppo, non una dipendenza runtime.
