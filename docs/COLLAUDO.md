# Collaudo

Eseguire dalla radice sorgenti, come utente non privilegiato:

```bash
python3 -I tests/meta/test-repository-layout.py
python3 -I tests/run-all.py
python3 -I tests/documentation/test-manuals.py --require-render
```

Il controllo strutturale verifica separatamente organizzazione, runner,
metadati delle licenze e perimetro del payload. Non incide sui conteggi
del gate storico. Vedere [tests/README.md](../tests/README.md).

Il gate di regressione del candidato v2.4.7 comprende 48 gruppi, 2193 casi
cumulativi (gruppi sovrapposti, non test unici), più 26 casi dello
schema JSON storico se jsonschema è disponibile. La suite permanente
del report AIDE esclusivo verifica anche lo schema v5; jsonschema
è necessario per eseguirla. Il conteggio registrato non è un esito. Il runner dei manuali verifica quattro manuali, copertura CLI e rendering
nativo. I test usano fixture sintetiche e directory temporanee private;
non eseguono scanner reali né installazioni. I test manifest verificano
copertura, modi dichiarati e hash dei payload, coerenza versione e
base v2.4.3; non sostituiscono il collaudo del deploy. Il workflow CI rende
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

## v2.4.4 — matrice candidati e gate F1

| Perimetro | Evidenza | Esito |
|---|---|---|
| RC1 Debian 12 | Installazione minimale e completa, offline/online, upgrade, remove, purge, guardia preinst | PASS |
| RC1 migrazione Debian 12 | Configurazioni, inventario, AIDE legacy e multiprofilo, rollback | PASS |
| RC1 interruzioni controllate | Due checkpoint, prima di installazione e prima del ripristino configurazioni | PASS |
| RC2 Debian 12/13 | Preflight completo, audit container offline e online | PASS |
| RC2 Ubuntu 22.04/24.04/26.04 | Preflight completo, audit container offline e online | PASS |
| RC2 F1 offline | Gate locale 34/34, 1933/1933 cumulativi, schema PASS; operatore NetForce rc0 | PASS |

Esiti operativi comunicati dall'operatore. I collaudi RC1 di migrazione
non simulano una transazione dpkg interrotta da perdita di alimentazione.
Le verifiche minimali RC2 Debian vanno registrate separatamente; non
dedotte dagli audit completi. I collaudi del pacchetto definitivo e
la migrazione reale NetForce sono passaggi distinti dal gate RC2.

Nel laboratorio rkhunter su alcune immagini Debian/Ubuntu ha rifiutato
WEB_CMD="/bin/false"; dopo verifica esplicita è stato rimosso soltanto
il quoting della direttiva (WEB_CMD=/bin/false), esclusivamente nella
configurazione di laboratorio. Su Debian 13 è stata necessaria anche
la disponibilità del percorso adduser previsto dalla configurazione.
SYSGuard non corregge automaticamente configurazioni native.
Su Ubuntu 22.04 RC2 riconosce le CA indicizzate locali senza accesso
alla rete; il test TLS operativo resta distinto dal preflight.

### Fasi F — pacchetto definitivo e NetForce

| Perimetro | Evidenza | Esito |
|---|---|---|
| Code freeze | Gate e manuali su NetForce, rc0 | PASS |
| Pacchetto 2.4.4-1 | Build, upgrade da RC2, preflight, audit offline/online container Debian 12 | PASS |
| Migrazione reale Debian 12 | Backup verificato, installazione dpkg, configurazioni e dati AIDE preservati | PASS |
| Audit finale NetForce | Offline 10, online 10, validatore Lynis V01, JSON, lock, temporanei | PASS |
| Rollback NetForce | Procedura preparata e preflight post-migrazione; non eseguito | PASS (preflight) |

Risultati comunicati dall'operatore, codice finale 0. Le verifiche
minimali RC2 Debian e del definitivo -1 non sono state confermate
esplicitamente nei risultati condivisi. Il pacchetto -2, distinto
dal precedente, contiene aggiornamenti documentali, senza variazioni
delle funzionalità. Il suo collaudo è separato.


## v2.4.5 — verifica pre-freeze

| Fase | Perimetro | Esito |
|---|---|---|
| A1-A4 | Riproduzione, classificazione, correlazione e report CVE/TEMP | PASS |
| A5a | Gate 37/37, 1989/1989 cumulativi, schema 15/15 in ambiente sviluppo; gate NetForce rc0 | PASS |
| A5b | Replay output storico debsecan su NetForce, contatori indipendenti, integrità produzione | PASS |
| A5c | Audit vulnerabilità reale in mount namespace privato, payload Debian, JSON v2, integrità produzione, cleanup e lock | PASS |

Esiti operativi comunicati dall'operatore (codice collaudo 0).
Il replay usa i metadati APT e la whitelist attuali, non ricostruisce
lo stato storico del sistema. Il collaudo A5c non installa il .deb.
La matrice v2.4.4 è storica: non costituisce un nuovo audit della v2.4.5
sulle cinque piattaforme. Nessuna evidenza privata viene pubblicata.
Code freeze, upgrade del pacchetto e pubblicazione sono gate separati.

## v2.4.6 — validazione di rilascio

| Fase | Perimetro | Esito |
|---|---|---|
| C1–C3 | Palette, progress, gestione processi; 27 test permanenti dedicati | PASS |
| C2e | Audit offline e online reali in staging su NetForce Debian 12, prove controllate finali | PASS |
| C4 | Piano, dispatcher e report hardening; schema v3, v1/v2 invariati | PASS |
| C4e.2 | Gate 41/41, 2049/2049 cumulativi, schema 26/26 | PASS |
| C4f.3 | Preflight negativo reale: nessuno scanner avviato, JSON v3, integrità e cleanup | PASS |
| C4f.4 | Hardening reale in staging: due scanner avviati, quattro moduli non richiesti, JSON v3, metriche native, integrità e cleanup | PASS |
| C5b.2 | Quattro manuali, copertura CLI 30/30 e rendering nativo | PASS |
| C5c.2 | Comandi delle guide: download, checksum, firma, identità chiave e versione installer; nessuna installazione | PASS |
| C5d | Sorgenti e rendering Wiki: sette pagine per lingua e due condivise | PASS |
| C5g | Code freeze e build pacchetto Debian 2.4.6-1 | PASS |
| C6 | Matrice amd64 Debian 12/13 e Ubuntu 22.04/24.04/26.04, profili source e package | PASS 5/5 |
| C6d.4c | Verifica integrita delle evidenze della matrice automatizzata | PASS |
| C7b.2 | Backup operativo e disponibilita del pacchetto di rollback | PASS |
| C7c-bis | Aggiornamento operativo da 2.4.5-1 a 2.4.6-1 | PASS |
| C7d.1 | Diagnostica post-aggiornamento | PASS |
| C7d.2 | Audit hardening reale e report JSON v3 | PASS |
| C7d.3 | Audit completo reale | PASS |
| C7d.4 | Gate finale operativo su NetForce | PASS |

Esiti comunicati dall'operatore con codice di collaudo 0. I codici audit
non sono attestazioni della sicurezza dell'host; gli avvisi nativi devono
essere esaminati. Il gate offline utilizza fixture, non scanner reali.

Nelle prime prove C2e sono emersi problemi di allestimento dello staging:
Lynis ha scritto nei log nativi e un audit online ha aggiunto un archivio
nella directory analitica operativa. Una variazione del log nativo
rkhunter non è stata attribuita con certezza. Le prove sono state
ripetute con isolamento corretto e confronti di integrità nel perimetro
dichiarato. Non si presume che tutte le prove iniziali abbiano lasciato
invariati i dati operativi. Gli audit in staging non installano il .deb
e non promuovono baseline AIDE.

Code freeze, matrice specifica v2.4.6 e aggiornamento operativo sono
stati completati con esito positivo.

La matrice amd64 utilizza fixture offline e verifiche del pacchetto
installato nei container. Non equivale a cinque audit reali di host completi.

Pacchetto congelato: `sysguard_2.4.6-1_all.deb`.

SHA256: `77d929d2668aaecc8c59c99b1af4b6863d553239216b8c39917202a045f4a5f1`.

Pubblicazione GitHub e distribuzione APT restano gate separati.
Le prove storiche sulle altre release non sostituiscono i collaudi
specifici della v2.4.6.
Non vengono pubblicate evidenze operative private.
