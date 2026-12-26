# SYSGuard v2.4.4 – A1: contratto delle dipendenze

Base: v2.4.3 stabile. Prototipo di sviluppo non installabile.
La CLI, il Doctor, i manifest operativi e i report schema v1 restano invariati.

## Modello

- Core: Bash, Python 3.10+, coreutils e flock. Il catalogo delle singole
  utility è preliminare: in A2/B si verificheranno tutte le invocazioni
  effettive e i percorsi fidati.
- Gestione piattaforma: dpkg/dpkg-query e APT. Non sono automaticamente
  requisiti di tutti gli audit; verificare i metadati separatamente.
- Moduli: AIDE, rkhunter, Lynis, debsecan, OVAL e relative capability
  ausiliarie (AWK, grep, sed, import effettivo di apt).
- Rete: trust store CA per i feed HTTPS; la presenza del pacchetto non
  dimostra connettività, attendibilità temporale o validità del feed.
- Documentazione e sviluppo: man-db e jsonschema Draft 2020-12 non
  costituiscono requisiti operativi.
- I candidati pacchetto riflettono le piattaforme già collaudate. Non
  provano che il pacchetto sia installato, disponibile nei repository
  configurati o proprietario del binario effettivo. Il catalogo non va
  utilizzato come lista di installazione automatica.

## Politica di selezione

Il modello riutilizza TARGETS dalla piattaforma v2.4.3.
Le modalità aggregate check/offline trattano i moduli offline come
opzionali, salvo profili alternativi espliciti (anche da configurazione
centrale risolta). Le singole operazioni richieste sono obbligatorie.
Su Debian l'auto-selezione usa debsecan se il percorso esiste, anche
se non eseguibile; OVAL è alternativo solo quando debsecan è assente.
Nessun fallback se il motore è invalido o un ausiliario manca.
Con vulnerabilities-all entrambi sono richiesti su Debian, solo OVAL
su Ubuntu. Nessun backend dedotto da una piattaforma non verificata.
La sequenza restituita è un inventario di selezione, non un ordine di
esecuzione. Nessuna modifica alle procedure AIDE o alla correlazione CVE.

## Distinguere le evidenze

| Stato capability | Significato per il contratto |
|---|---|
| AVAILABLE | Presenza/capability accertata; eleggibile, non audit OK |
| MISSING | Assenza accertata |
| INVALID | Presente ma invalido (es. non eseguibile) |
| VERSION_UNKNOWN | Presenza rilevata, versione non accertata |
| UNVERIFIED | Verifica insufficiente |
| NOT_APPLICABLE | Non pertinente al profilo |

Modulo opzionale assente: SKIPPED; modulo richiesto assente: ERROR.
Presenza invalida: ERROR. Versione ignota o evidenza insufficiente:
REVIEW (non ancora decisione di esecuzione). NOT_APPLICABLE di un
modulo richiesto produce ERROR; di un modulo opzionale SKIPPED.
Questa funzione descrive la decisione per il modulo selezionato, non
i singoli ausiliari. La politica per un modulo presente ma ausiliario
mancante andrà definita in B, preservando la segnalazione esplicita
della copertura incompleta. Nessun risultato scanner viene generato.

A2 dovrà implementare i probe reali con timeout, percorsi fidati,
distinzione tra presenza, versione, stato pacchetto e import effettivo.
Non eseguire scanner durante Doctor. Le nuove regole di esito CLI
richiedono collaudi dedicati prima di sostituire la diagnostica stabile.

## Collaudo A1

```bash
/usr/bin/python3 -I tests/dependencies/test-dependencies.py
```

31 test unitari, con matrice piattaforme e scenari sintetici.
La suite di non regressione v2.4.3 rimane separata e invariata.

## A2a – Raccolta evidenze (laboratorio)

```bash
/usr/bin/python3 -I -B tests/dependencies/test-dependency-probe.py
/usr/bin/python3 -I -B usr/local/lib/sysguard/sysguard-dependency-probe.py
```

30 nuovi test unitari (incluso il caso esplicito di accesso negato a un file con modo 0700). Il secondo comando usa il sistema reale senza
privilegi elevati: nessuno scanner, connessione di rete, installazione,
audit, lock operativo o modifica di configurazione. Il laboratorio legge
os-release, controlla percorsi espliciti, invoca dpkg-query in sola lettura
e usa il Python di sistema in modalità isolata, senza scrittura di pycache,
per import verificati e trust store SSL predefinito. Gli import eseguono
il codice dei moduli Python già installati; non lanciarli su un sistema
non fidato. I risultati si riferiscono all'ambiente del probe, non a
eventuali override TLS/proxy dell'audit. Non vengono interrogati i candidati
APT disponibili nei repository.

La presenza di un eseguibile non implica che sia avviabile (es. librerie
mancanti), integro o fidato. Il controllo dei percorsi non costituisce
verifica di sicurezza dei binari. Proprietario/versione pacchetto sono
ricavati dal target risolto e dai suoi alias merged-/usr equivalenti,
senza usare l'installazione di un pacchetto candidato come prova di
proprietà. OWNER_VERSION = metadati associati all'eseguibile;
CANDIDATE_INSTALLED = metadati separati del pacchetto candidato
(modulo Python o trust store), senza attestazione di origine.
UNVERIFIED nei metadati non annulla la presenza effettivamente rilevata.
NOT_APPLICABLE e UNVERIFIED per i backend non selezionabili sono
distinti. L'inventario rileva anche capability condivise una sola volta.

Limite: il laboratorio stesso richiede Python >= 3.10; il rilevamento
del bootstrap Python mancante o troppo vecchio richiede una guardia
Bash esterna in A2b. L'esito JSON del laboratorio registra le evidenze;
il suo codice 0 indica raccolta conclusa, non esito Doctor positivo.
Il Doctor operativo, la CLI e tutti i manifest installabili rimangono
quelli della v2.4.3.


### A2a-bis – Compatibilità dei test con mount noexec

Su NetForce, /tmp è noexec: un file regolare con modo 0700 non è
necessariamente eseguibile. Il probe lo ha correttamente classificato
INVALID. Il test reale verifica ora l'esito rispetto all'accesso X_OK
effettivo; il nuovo test indipendente forza entrambi gli esiti di
accesso, anche su filesystem noexec. Eseguire la suite in /tmp e in
una directory con esecuzione consentita per convalidare entrambi i
contesti. Nessuna modifica al probe, al mount o alla CLI.

## A2b – Doctor candidato (laboratorio)

```bash
/usr/bin/python3 -I -B tests/dependencies/test-doctor-lab.py
/bin/bash --noprofile --norc tests/dependencies/doctor-lab.sh --color=never
```

33 test unitari aggiuntivi. Il launcher Bash verifica Python 3.10+
prima di caricare il candidato. Il Doctor combina il preflight
configurazioni v2.4.3, il profilo piattaforma e i probe A2a.
Il colore riprende il renderer esistente e supporta auto/always/never.

Esito dipendenze: 1 per profilo non supportato o requisito core
assente, invalido o non verificato; 10 per metadati ignoti, profilo non
verificato o limitazioni di moduli, rete o gestione pacchetti; 0 se
non risultano tali limitazioni. Documentazione e sviluppo sono
informativi e non incidono sull'esito. In Doctor, un modulo opzionale
invalido produce riserva 10, non un esito di audit: durante un audit
il relativo errore operativo dovrà essere trattato secondo il
contratto B. Preflight configurazioni: semantica e precedenza
dei codici 0/1/10/2 conservate. L'assenza di privilegi puo impedire
la verifica di configurazioni private, con esito 10 come in v2.4.3.

La copertura potenziale mostra ELIGIBLE se tutte le capability
catalogate per quel modulo risultano AVAILABLE, REVIEW in caso
di riserve, NOT_APPLICABLE per backend escluso. Non e' un giudizio
sul funzionamento dello scanner, sull'intero core o sul sistema.
Il catalogo rimane preliminare fino al completamento della fase B.
Non vengono eseguiti scanner o avviati lock, privilegi elevati,
installazioni, modifiche o interrogazioni di rete.

Il candidato viene eseguito senza sudo dalla copia di lavoro.
I manifest e i file operativi v2.4.3 sono invariati: la prossima fase
integrera' il nuovo Doctor dopo l'approvazione dell'output e
preparera' i test runtime e i manifest di sviluppo.


## A2c – Integrazione e standard cromatico

Da questa fase i tre helper sono in usr/local/lib/sysguard; il CLI
di sviluppo v2.4.4-dev seleziona sysguard-doctor.py per --doctor.
Il preflight configurazioni e la composizione dei codici rimangono
nel CLI. Il bootstrap anticipa il controllo Python rispetto al
preflight; --version resta indipendente. Il laboratorio A2b rimane
disponibile come launcher non privilegiato.
Titoli e cornici: ciano ANSI 36; preflight: colore sul solo stato.
I log e i report non cambiano formato.

DEV-DEPLOY-MANIFEST.tsv e DEV-PAYLOAD.sha256 descrivono esclusivamente
il payload di sviluppo (32 file): **non sono un installer**.
I manifest PAYLOAD, BASE-PAYLOAD, MAN-PAYLOAD e DEPLOY-MANIFEST della
v2.4.3 restano storici, senza rigenerazione dei checksum o modifiche
agli helper deploy v242/v243. I manuali restano quelli della release
stabile fino al consolidamento documentale. Non usare il deploy v243
sul payload di sviluppo. L'installazione su NetForce resta v2.4.3.

Verifica non privilegiata nel repository:
```bash
sha256sum -c DEV-PAYLOAD.sha256
/bin/bash usr/local/bin/sysguard-v2 --doctor --color=always
/bin/bash usr/local/bin/sysguard-v2 --config-check --color=always
```
Il codice 10 senza privilegi e' possibile se il preflight non riesce
a leggere metadati/configurazioni private. Non usare sudo su una
copia di lavoro modificabile dall'operatore.

## B1 – Contratto preflight dipendenze per audit

Modello puro: riceve evidenze, non esegue probe, scanner, installazioni
o operazioni sulle configurazioni. Nessuna modifica al payload operativo.

- Core mancante, invalido o non verificato: blocco globale.
- Scanner opzionale realmente assente: SKIPPED; scanner richiesto assente:
  ERROR. Scanner presente ma invalido, oppure evidenza insufficiente:
  ERROR. Gli altri moduli indipendenti possono restare ELIGIBLE.
- Scanner presente con ausiliario indispensabile assente/invalido/non
  verificato: ERROR anche se opzionale. I due helper interni
  debsecan-classifier e lynis-validator hanno evidenze dedicate (non
  sono pacchetti APT). B2 dovrà raccoglierle con i contratti effettivi
  di eseguibilità/leggibilità e verificare il catalogo sul runtime.
- Profilo esplicito o centrale alternativo con dipendenze non soddisfatte:
  blocco globale, coerente con il preflight configurazioni esistente.
- Metadati/versione pacchetto ignoti con runtime PRESENT: advisory,
  senza bloccare l'audit. Evidenza contraddittoria o assente: UNVERIFIED.
- Il probe CA predefinito è informativo: non decide la fiducia TLS
  del motore effettivo, non cambia alcuna verifica dei certificati.
- sed richiesto per compare legacy, non per il profilo multiplo;
  propupd rkhunter non richiede i parser grep/AWK della scansione.
- Nessun fallback Debian se debsecan è invalido, non verificato o
  privo di ausiliari. OVAL alternativo solo se debsecan è assente.
- Correlazione su Debian con --vulnerabilities-all solo se entrambi
  i motori sono eleggibili e, in esecuzione, restituiscono risultati validi.
- APT di gestione, documentazione e dipendenze di sviluppo non sono
  requisiti generali di audit. Nessun suggerimento di riparazione automatico.

dependency_rc rappresenta solo il preflight (0 eleggibile, 10 skip,
1 errore/blocco). ELIGIBLE non significa OK. NOT_RUN non è un esito
positivo. Il caso di tutti i moduli saltati conserva la regola di
copertura finale dell'audit esistente (nessun controllo eseguito: errore).
Non sono ancora implementate raccolta mirata, integrazione report
o dispatch; B2 deve preservare i controlli semantici, il lock e le
garanzie di copertura, nonché verificare i requisiti comuni effettivi.

Collaudo:
```bash
/usr/bin/python3 -I -B tests/dependencies/test-dependency-plan.py
```
36 test, inclusi nel gate cumulativo. DEV-PAYLOAD.sha256 invariato.

## B2a – Raccolta mirata di evidenze operative

Il contratto B1 viene trasferito nella libreria di sviluppo; il nuovo
helper sysguard-audit-dependencies.py lo alimenta con le sole capability
pertinenti alla modalità selezionata. Le capability condivise sono
verificate una volta per piano. Il ramo Debian automatico verifica
prima la presenza di debsecan; solo l'assenza accertata permette OVAL.
Per un modulo assente non vengono controllati i suoi ausiliari.
Offline e operazioni singole offline non leggono os-release e non
verificano backend, TLS, python3-apt, APT, manuali o jsonschema.

La modalità runtime-only del probe riporta AVAILABLE/PRESENT con
metadata=NOT_CHECKED; non effettua interrogazioni dpkg-query e non
dichiara una versione verificata. I probe Python necessari rimangono
attivi (versione, import apt, trust store SSL predefinito) con timeout.
Nessuno scanner, connessione di rete, acquisizione lock o modifica.
Gli helper interni sono controllati separatamente: classificatore
regolare/eseguibile, validatore Lynis regolare/leggibile, con percorsi
espliciti. La verifica di accesso non attesta integrità, provenienza,
correttezza semantica o avviabilità completa.

La diagnostica autonoma usa i percorsi installati per i due helper
interni; la funzione Python accetta i percorsi noti dello staging.
Eseguire senza sudo dalla copia di lavoro:
```bash
/usr/bin/python3 -I -B tests/dependencies/test-audit-dependencies.py
/usr/bin/python3 -I -B usr/local/lib/sysguard/sysguard-audit-dependencies.py -- --offline
/usr/bin/python3 -I -B usr/local/lib/sysguard/sysguard-audit-dependencies.py -- --vulnerabilities-all
```
Per i profili alternativi si può anteporre
--alternate-profile aide (o rkhunter/lynis) al separatore --: simula
la selezione già risolta, non legge o valida un profilo effettivo.
Il JSON restituisce decisioni, evidenze ed esito del solo preflight.
Senza root eventuali limitazioni di accesso non sono giudizi
sull'esecuzione privilegiata.

26 test aggiuntivi. DEV-PAYLOAD/DEV-DEPLOY aggiornati a 34 file.
CLI operativa e Doctor restano invariati; B2b collegherà il modello al
dispatch, ai report e al preflight semantico, includendo i controlli
bootstrap precedenti al lock e la coerenza dei percorsi effettivamente
utilizzati. Il ramo di sviluppo non è ancora installabile.

### B2a-bis – Validatore Lynis privato

NetForce: il validatore installato e' un file regolare root:root 0600,
leggibile da root ma non dall'operatore. Il probe di leggibilita' deve
classificare un file regolare non accessibile come UNVERIFIED, non
INVALID. INVALID rimane riservato al tipo non regolare, al symlink
rotto o al ciclo di symlink. Non si modificano proprietario o permessi.
Due nuovi test (28 totali) simulano entrambi i contesti senza sudo e
verificano che UNVERIFIED non diventi ELIGIBLE. L'esito del piano
non privilegiato puo' restare 1, con motivo UNVERIFIED: non prova
un guasto del validatore e non rappresenta l'esito di un audit root.
In B2b il controllo effettivo avverra' nel contesto operativo
privilegiato. Nessuna modifica al probe X_OK degli eseguibili.

## B2b – Integrazione operativa del preflight

Il CLI operativo verifica bootstrap (Bash, Python 3.10+, coreutils,
flock) prima del lock. I comandi diagnostici non cambiano percorso;
--version resta indipendente. Dopo la verifica root, PATH operativo
e' fissato alle directory di sistema (coerenza con i probe). Il
preflight destinazione report rimane prima del lock. Sotto lock:
risoluzione configurazioni e metadati/stato dei profili, raccolta
dipendenze pertinenti nel contesto root, blocco globale se richiesto,
validazioni semantiche dei profili alternativi, trasporto NUL del piano
e dispatch. Nessun audit viene avviato prima del completamento di
questi passaggi. I percorsi del classificatore e del validatore
passati al probe sono gli stessi usati dal CLI (anche nello staging).

Il trasporto operativo ha 30 campi: 14 configurazione, 1 backend,
5 triplette stato/motivo/advisory. Non viene eseguito come codice.
Il trasporto storico stand-alone a 14 campi resta invariato; il CLI
operativo richiede il nuovo formato. I moduli bloccati sono registrati
nel normale percorso report con started=false, senza esiti nativi
o metriche inventate. Gli eseguibili sono comunque riverificati dal
dispatch. Le decisioni di eleggibilita' non attestano integrita' o
immutabilita' del filesystem. L'auto-backend usa la selezione del
piano e non passa a OVAL in caso di errore di debsecan dopo il probe.
Una piattaforma non leggibile produce errore della parte online,
preservando gli audit offline indipendenti in --check.

Le decisioni non incrementano contatori al momento della lettura
del piano: i contatori sono aggiornati una volta nel dispatch.
Tutti i moduli saltati mantengono l'errore di copertura; la correlazione
resta subordinata ai risultati effettivi. I log delle cause globali
sono registrati prima del report di preflight fallito. Nessuna
modifica a schema JSON, regole TLS, promozione AIDE o installazione.

14 nuovi test con scanner fittizi, incluso trasporto malformato,
ausiliario mancante/non verificato, moduli saltati, fallback,
correlazione non avviata, report e ordine prima della semantica.
Fixture storica dispatcher aggiornata al trasporto operativo (nessun
accesso ai log di produzione). DEV-PAYLOAD aggiornato, 34 file;
manifest storico stabile invariato. Collaudi operativi reali ancora
da eseguire in staging prima del packaging.

## B2c – Evidenze operative NetForce (Debian 12)

Colloquio del 22 dicembre 2026: il collaudo di staging
/var/lib/sysguard/phase244-b2c.KOem38 ha riportato:
- Test negativo validatore Lynis: 1 come atteso, nessuna scansione.
- Offline reale: 10, tre scansioni, 0 errori; AIDE differenze,
  rkhunter OK, Lynis OK (96/100).
- Primo audit online: 1, timeout durante acquisizione feed OVAL;
  correlazione NOT_RUN, report JSON pubblicato.
- Ripetizione online: 10, 0 errori, 2 scansioni, feed DEBIAN_COMPAT
  (opzione esplicita), correlazione completata.
- CLI stabile, validatore, configurazione e baseline AIDE invariati;
  temporanei vuoti e lock disponibile in entrambi i collaudi online.

Il timeout non ha una causa accertata; non viene attribuito al server,
alla rete locale o al software. Queste sono evidenze riferite
dall'operatore, non riproduzioni locali del laboratorio.
I test cumulativi B2b su NetForce sono passati (1810/1810).

## C1 – Contratto del piano di risoluzione (sola lettura)

Proposta di interfaccia successiva: --doctor --plan, distinta da
un comando di riparazione. Questa fase e' un modello puro in
laboratorio, non modifica la CLI e non interroga il package manager.
L'obiettivo e' guidare l'amministratore, non sostituirlo.

- AVAILABLE: nessuna azione.
- MISSING con evidenza coerente su TARGET: CHECK_PACKAGE; nomi
  candidati dal catalogo fidato, da verificare nei metadati locali.
  Non significa che il pacchetto sia disinstallato: puo' essere
  installato ma con file mancanti. Non e' un comando di installazione.
- INVALID: INSPECT_RUNTIME, nessuna proposta di reinstallazione cieca.
- UNVERIFIED o evidenza mancante/incoerente: VERIFY_CAPABILITY.
- VERSION_UNKNOWN con runtime presente: VERIFY_METADATA.
- NOT_APPLICABLE: nessun candidato per backend escluso; se la
  capability e' invece prevista dal catalogo, evidenza UNVERIFIED.
- Trust store TLS: REVIEW_TLS_TRUST, nessuna modifica a CA, proxy o
  verifica certificati; problema di trust non prova assenza pacchetto.
- Helper SYSGuard interni (se forniti): VERIFY_SYSGUARD_PAYLOAD,
  mai trattati come pacchetti APT.
- Piattaforma non TARGET: VERIFY_PLATFORM, nessuna proposta pacchetti.
- Documentazione/sviluppo esclusi dal piano predefinito; opt-in nel
  modello, non ancora CLI. AWK ha candidati alternativi mawk/gawk:
  non vanno entrambi installati. La lista package_checks riguarda
  soltanto verifiche di metadati e deduplica i nomi.
- Non si interpretano candidati forniti dalle evidenze come nomi
  autorizzati; il catalogo locale e' l'unica fonte dei candidati.

C2 raccogliera' evidenze locali APT/dpkg senza rete, distinguendo
pacchetto non installato, presente, non verificato e candidato
disponibile/non disponibile; nessuna installazione o modifica.
C3 integrera' l'interfaccia e la presentazione nel Doctor.
Nessun apt update, apt install, propupd, init/promote AIDE, cambi
di configurazione o rimozione. Il modello non emette comandi shell.

26 nuovi test:
```bash
/usr/bin/python3 -I -B tests/dependencies/test-repair-plan.py
```
DEV-PAYLOAD immutato.

## C2 – Evidenze locali APT/dpkg

Laboratorio in sola lettura: l'arricchimento del piano C1 verifica
soltanto i nomi nel catalogo TARGET (non argomenti shell o nomi
forniti dalle evidenze). Nessun controllo pacchetti per piattaforme
non supportate; se non ci sono candidati non viene invocato nulla.
Usa dpkg-query -W con formato fisso e apt-cache policy in una sola
interrogazione aggregata, con cache persistenti disabilitate
(Dir::Cache::pkgcache e Dir::Cache::srcpkgcache vuoti). Ambiente
ridotto e timeout di 15 s per processo. Nessun aggiornamento degli
indici, download, installazione, rimozione o modifica configurazioni.

dpkg: INSTALLED (incluso pacchetto held), NOT_INSTALLED (assenza
nella banca dati o stato not-installed), RESIDUAL_CONFIG, PARTIAL
(incluso reinst-required), UNVERIFIED per diagnosi non determinabili.
NOT_INSTALLED non significa assenza del binario dal filesystem.
APT: AVAILABLE per una versione candidata locale esplicita,
NO_CANDIDATE per Candidate: (none), NOT_LISTED per assenza di
una voce da una interrogazione senza warning, UNVERIFIED in caso
di diagnostica, timeout, parsing ambiguo o evidenza insufficiente.
NOT_LISTED non prova assenza dai repository remoti. Le versioni
installate APT e dpkg discordanti richiedono VERIFY_METADATA.
Un pacchetto gia' installato ma con capability mancante induce
INSPECT_INSTALLED_PACKAGE; uno parziale REVIEW_PACKAGE_STATE.
REVIEW_LOCAL_CANDIDATE richiede sia assenza accertata del pacchetto
(o soli residui di configurazione) sia candidato locale coerente.
Non e' un comando di installazione, e non prova attualita', origine,
scaricabilita', sicurezza o risolvibilita' delle dipendenze.
AWK resta un insieme di alternative, non lista di installazione.

36 nuovi test di parsing, guardie, casi inconcludenti e invocazioni.
Diagnostica reale non privilegiata, per esempio su Debian 12:
```bash
/usr/bin/python3 -I -B tests/dependencies/test-package-metadata.py
/usr/bin/python3 -I -B tests/dependencies/sysguard-package-metadata.py \
    --inspect bash --inspect aide --inspect openscap-scanner
```
Il codice 0 indica raccolta conclusa, non conferma di disponibilita'
dei pacchetti. action_if_capability_missing e' una proposta
condizionale, non una diagnosi di guasto del pacchetto appena
interrogato. C3 integrera' queste informazioni nel piano Doctor
senza cambiare l'esito della diagnostica esistente.
Nessuna modifica alla CLI, ai manifest operativi o alle installazioni.

### C3 — Doctor con piano consultivo

`sysguard-v2 --doctor --plan` conserva il preflight configurazioni e
l'inventario Doctor, riutilizzando le evidenze senza una seconda raccolta.
Il piano aggiunge verifiche suggerite per le capability operative non
disponibili. Per i soli candidati di capability MISSING consulta dpkg e
la cache locale APT (nessun aggiornamento o installazione). Per i moduli
Lynis e debsecan presenti controlla separatamente l'accesso ai rispettivi
helper installati, non la loro integrita. Un helper privato non accessibile
all'operatore resta UNVERIFIED: non suggerire cambi di permessi.

Il codice resta quello di Doctor (0/10/1, 2 per sintassi), salvo un
errore di costruzione del piano (1). Le verifiche consultive aggiuntive
non trasformano una diagnosi di disponibilita in un audit operativo.
I metadati locali APT non attestano freschezza, installabilita o
risoluzione delle dipendenze; alternative come mawk/gawk non sono una
lista di installazione. Documentazione e sviluppo restano informativi.
Nessun `--repair` automatico. Help e completion aggiornati; manuali
stabili e manifest di release aggiornabili nella fase packaging.

Collaudo sorgente non privilegiato:
```sh
/usr/bin/python3 -I -B tests/dependencies/test-doctor-plan.py
/bin/bash usr/local/bin/sysguard-v2 --doctor --plan --color=never
```
