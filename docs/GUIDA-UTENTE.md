# SYSGuard — Guida utente

Documentazione del candidato v2.4.7. I comandi storici restano alias;
le operazioni nuove richiedono la versione che le implementa.

## Audit e diagnostica
Piattaforme obiettivo x86_64: Debian 12/13; Ubuntu 22.04/24.04/26.04 LTS.
Il nome del comando rimane sysguard-v2. Con --help si vede la sintassi.
--version stampa la versione su una sola riga, senza root, log, lock
o accesso alle configurazioni; non ammette altre opzioni.
--check-system-info identifica piattaforma/backend; --check-doctor verifica disponibilita
dei moduli; --check-config risolve configurazioni e metadati senza audit.
--check-doctor --plan propone verifiche o interventi consultivi usando soltanto
evidenze e metadati locali di APT/dpkg: non installa, aggiorna o ripara.
I moduli mancanti possono essere SKIPPED, mai OK; un perimetro senza
scansioni eseguibili non puo concludersi positivamente.
--check esegue audit generale con backend vulnerabilita automatico,
--check-offline esclude vulnerabilita online;
--check-aide esegue solo AIDE sul profilo selezionato;
--check-hardening esegue esclusivamente rkhunter e Lynis;
--check-rkhunter e --check-lynis eseguono i singoli scanner.
--check-vulnerability auto usa debsecan su Debian e OVAL su Ubuntu (OVAL su Debian
se debsecan manca); --check-vulnerability all usa entrambi quando applicabili
e correla su Debian; --check-vulnerability oval e --check-vulnerability debsecan selezionano direttamente il motore.
Il selettore auto|all|debsecan|oval e' obbligatorio, prima delle opzioni.
Trivy e le scansioni container non fanno parte della v2.4.7.
Nessun fallback automatico in caso di errore del motore.
L'eccezione --allow-debian-feed-time-anomaly vale solo su Debian con --check-vulnerability oval
o --check-vulnerability all; l'esito con riserva resta esplicito, non certificato.
La correlazione per CVE non implica equivalenza tra pacchetti o snapshot.
Gli identificativi TEMP del Debian Security Tracker sono provvisori:
non sono CVE, non vengono correlati come tali e restano sempre REVIEW,
anche se marcati fixed nell'output debsecan. Questo indica la disponibilità
di una correzione secondo il backend, non lo stato di sicurezza dell'host.
I contatori TEMP sono separati nei report e i dettagli nativi preservati.

## Riferimento rapido CLI ed esempi operativi

Per iniziare da una nuova installazione, seguire la
[guida APT](INSTALLATION-APT.it.md). Gli esempi qui sotto utilizzano il
layout del pacchetto Debian: scegliere **una modalità per esecuzione**,
seguita dalle opzioni pertinenti. Le righe nelle tabelle sono alternative,
non uno script da eseguire in sequenza.

Gli audit e le operazioni di manutenzione richiedono root; usare `sudo`
da un account amministrativo non privilegiato oppure ometterlo se si è già
root. Le verifiche diagnostiche possono funzionare senza root, ma i dati
riservati possono risultare non verificabili. Il lock comune impedisce audit
od operazioni SYSGuard concorrenti; non cancellare il file di lock.

### Compatibilità CLI

I nomi precedenti rimangono alias con la stessa semantica. Usare preferibilmente
i nuovi nomi.

| Alias storico | Comando canonico |
|---|---|
| `--offline` | `--check-offline` |
| `--lynis` | `--check-lynis` |
| `--rkhunter` | `--check-rkhunter` |
| `--init` | `--aide-init` |
| `--update` | `--aide-update` |
| `--compare` | `--aide-compare` |
| `--promote` | `--aide-promote` |
| `--list-aide-profiles` | `--aide-list-profiles` |
| `--system-info` | `--check-system-info` |
| `--config-check` | `--check-config` |
| `--doctor` | `--check-doctor` |
| `--vulnerabilities` | `--check-vulnerability auto` |
| `--vulnerabilities-all` | `--check-vulnerability all` |
| `--debsecan` | `--check-vulnerability debsecan` |
| `--oval` | `--check-vulnerability oval` |

### Informazioni, diagnostica e inventario

| Esempio | Quando utilizzarlo |
|---|---|
| `sysguard-v2 --version` | Versione applicativa, senza leggere configurazioni o avviare audit |
| `sysguard-v2 --help` | Sintassi e opzioni disponibili nella versione installata |
| `sysguard-v2 -h` | Alias di help; anche senza argomenti viene mostrato l'aiuto |
| `sysguard-v2 --check-system-info` | Sistema, architettura e backend previsto; non è una certificazione |
| `sysguard-v2 --check-doctor` | Inventario delle dipendenze e preflight configurazioni; nessuna scansione |
| `sudo sysguard-v2 --check-doctor --plan` | Piano consultivo con metadati APT/dpkg locali; nessuna riparazione automatica |
| `sudo sysguard-v2 --check-config` | Verifica risoluzione e metadati delle configurazioni selezionate |
| `sudo sysguard-v2 --aide-list-profiles` | Inventario sintetico AIDE, legacy e profili gestiti |
| `sudo sysguard-v2 --aide-list-profiles --verbose` | Inventario dettagliato, inclusi database, candidato e backup se accessibili |

`--version` deve essere usato da solo. Il codice 0 di Doctor o del preflight
non è un esito di scansione; `AVAILABLE` e `ELIGIBLE` non significano
che l'host sia integro. `--plan` non è un'opzione di riparazione.
L'inventario senza accesso sufficiente restituisce 10 e suggerisce di
rieseguire come root; consultare sempre il motivo riportato.

### Audit di sistema

| Esempio | Perimetro richiesto |
|---|---|
| `sudo sysguard-v2 --check` | Audit generale: controlli locali e backend vulnerabilità online applicabile |
| `sudo sysguard-v2 --check-offline` | AIDE, rkhunter e Lynis applicabili, senza il backend vulnerabilità online |
| `sudo sysguard-v2 --check-aide` | Solo controllo di integrità AIDE; baseline esistente obbligatoria |
| `sudo sysguard-v2 --check-hardening` | Hardening e ricerca rootkit: solo rkhunter e Lynis |
| `sudo sysguard-v2 --check-rkhunter` | Solo controllo rkhunter |
| `sudo sysguard-v2 --check-lynis` | Solo audit Lynis |

`--check-offline` non impone un isolamento di rete agli strumenti nativi.
I moduli opzionali mancanti sono segnalati come saltati, non positivi;
un modulo richiesto esplicitamente e non disponibile è un errore.
Se si invoca SYSGuard con un profilo alternativo esplicito, il relativo
modulo è richiesto anche nell'audit combinato. Un audit senza scansioni
eseguibili non può risultare positivo.

### Audit AIDE esclusivo

Il comando `--check-aide` confronta il filesystem con la baseline del singolo
profilo selezionato (legacy o alternativo). Non chiama rkhunter, Lynis,
debsecan, OVAL o correlazione CVE; non crea candidati, non aggiorna e non
promuove database. AIDE è obbligatorio: un motore o una baseline richiesta
non disponibile non costituisce un esito positivo. Nessun fallback a una
baseline alternativa.

```bash
sudo sysguard-v2 --check-aide --conf-aide=legacy --report
sudo sysguard-v2 --check-aide --conf-aide=/etc/sysguard/aide-website.conf --report --report-format=json
```

Sono esempi alternativi: il profilo website deve essere già predisposto. Il
report JSON usa lo schema 5 (`mode: aide`, `scope: host`), anche in caso di
blocco globale di preflight; gli altri moduli sono `NOT_REQUESTED`.

### Audit dedicato hardening e ricerca rootkit

La modalità `--check-hardening` coordina rkhunter e Lynis senza
avviare AIDE, debsecan, OpenSCAP OVAL o correlazione CVE.
Non modifica le baseline AIDE né aggiorna le proprietà rkhunter.

```bash
sudo sysguard-v2 --check-hardening
sudo sysguard-v2 --check-hardening --report
sudo sysguard-v2 --check-hardening --report --report-format=json
```

I due backend con configurazione predefinita sono opzionali.
Se uno è assente, la copertura parziale rimane esplicita;
se nessuno è eseguibile, l'audit termina con errore.

Sono ammesse configurazioni alternative di rkhunter e Lynis.
Un backend selezionato con configurazione alternativa diventa
obbligatorio e il relativo preflight deve essere soddisfatto.

Esempio con file alternativi già predisposti e verificati:

```bash
sudo sysguard-v2 --check-hardening \
    --conf-rkhunter=/etc/sysguard/rkhunter-audit.conf \
    --conf-lynis=/etc/sysguard/lynis-audit.prf \
    --report --report-format=json
```

Il report distingue il perimetro richiesto dai quattro moduli
non richiesti. Il formato JSON usa lo schema 3.
L'hardening index resta una metrica nativa Lynis,
non un punteggio complessivo SYSGuard.

### Audit vulnerabilità

| Esempio | Piattaforma e comportamento |
|---|---|
| `sudo sysguard-v2 --check-vulnerability auto` | Automatico: Debian usa debsecan, oppure OVAL se debsecan è assente; Ubuntu usa OVAL |
| `sudo sysguard-v2 --check-vulnerability all` | Debian usa entrambi i motori applicabili e correla le CVE se entrambi producono risultati validi; Ubuntu usa solo OVAL |
| `sudo sysguard-v2 --check-vulnerability debsecan` | Seleziona debsecan su Debian 12/13; non applicabile a Ubuntu |
| `sudo sysguard-v2 --check-vulnerability oval` | Seleziona esplicitamente OpenSCAP OVAL e il feed della distribuzione |

Questi comandi richiedono connettività ai feed pertinenti. La selezione
automatica non passa a un altro motore dopo un errore del backend.
La correlazione è informativa, per identificativo CVE: non confronta
automaticamente la stessa coppia pacchetto/versione e non include TEMP come CVE.
I risultati dipendono dalla copertura e dall'attendibilità dei feed.

In caso di specifica anomalia temporale del feed Debian (offset `-04:00`),
solo dopo revisione della diagnostica, l'operatore può autorizzare la
compatibilità circoscritta con uno dei seguenti comandi **su Debian**:

| Esempio | Effetto |
|---|---|
| `sudo sysguard-v2 --check-vulnerability oval --allow-debian-feed-time-anomaly` | OVAL con eccezione temporale esplicita |
| `sudo sysguard-v2 --check-vulnerability all --allow-debian-feed-time-anomaly` | Verifica di entrambi i motori applicabili con la stessa eccezione OVAL |

L'eccezione non disabilita altre verifiche e non trasforma l'ipotesi in
un timestamp confermato. L'esito con riserva resta dichiarato; non usarla
come opzione abituale né per correggere problemi di rete.

### Selezione delle configurazioni

Nei seguenti esempi i file alternativi sono illustrativi e devono essere
predisposti e revisionati prima dell'uso. Non vengono creati automaticamente.
I percorsi devono essere assoluti, canonici e affidabili. La scelta CLI
prevale su `sysguard.conf`, che a sua volta prevale sui default.

| Esempio | Selezione |
|---|---|
| `sudo sysguard-v2 --check-offline --conf-aide=legacy` | Usa esplicitamente la configurazione AIDE storica di SYSGuard |
| `sudo sysguard-v2 --check-config --conf-aide=/etc/sysguard/aide-website.conf` | Preflight metadati del profilo website (non convalida semantica completa) |
| `sudo sysguard-v2 --check-offline --conf-aide=/etc/sysguard/aide-website.conf` | Audit locale con un solo profilo AIDE alternativo già inizializzato |
| `sudo sysguard-v2 --check-rkhunter --conf-rkhunter=default` | Delega al motore la selezione nativa |
| `sudo sysguard-v2 --check-rkhunter --conf-rkhunter=/etc/sysguard/rkhunter-audit.conf` | File rkhunter alternativo predisposto dall'operatore |
| `sudo sysguard-v2 --check-lynis --conf-lynis=default` | Delega al motore la selezione nativa |
| `sudo sysguard-v2 --check-lynis --conf-lynis=/etc/sysguard/lynis-audit.prf` | Profilo Lynis alternativo predisposto dall'operatore |
| `sudo sysguard-v2 --check-doctor --plan --conf-aide=/etc/sysguard/aide-website.conf` | Diagnostica consultiva della selezione |

Più selezioni pertinenti sono combinabili, ad esempio:

```bash
sudo sysguard-v2 --check-config --conf-aide=legacy --conf-rkhunter=default --conf-lynis=default
sudo sysguard-v2 --check-offline --conf-aide=legacy --conf-rkhunter=default --conf-lynis=default
```

Il primo comando è diagnostico, il secondo avvia audit effettivi: eseguirlo
solo dopo aver valutato la diagnostica e lo stato delle configurazioni.
`--conf-aide` è ammesso anche per `--aide-init`, `--aide-update`, `--aide-compare`,
`--aide-promote`; `--conf-rkhunter` anche per `--rkhunter-propupd`. Tutte le
opzioni di configurazione sono ammesse con `--check`, `--check-offline`,
`--check-doctor` e `--check-config`. Con `--check-hardening` sono ammesse
`--conf-rkhunter` e `--conf-lynis`, ma non `--conf-aide`.
Con `--check-aide` è ammesso solo `--conf-aide` fra le selezioni dei motori.
Le opzioni di configurazione non sono pertinenti ai soli audit vulnerabilità.
Per il percorso AIDE alternativo, il preflight diagnostico può riportare
`AIDE_CONTRACT_PENDING` (codice 10): il contratto operativo va ancora verificato.

### Manutenzione AIDE e proprietà rkhunter

Questi comandi non sono normali audit e possono creare o modificare dati
operativi. Predisporre la configurazione, i percorsi e i backup, poi
scegliere l'operazione coerente con lo stato effettivo del profilo.
Consultare [AIDE multiprofilo](AIDE-MULTIPROFILO.md) per i modelli e i requisiti.

| Esempio | Operazione |
|---|---|
| `sudo sysguard-v2 --aide-init` | Prima generazione di un candidato legacy, se non esistono database operativi |
| `sudo sysguard-v2 --aide-update` | Genera un candidato da una baseline esistente senza sostituirla |
| `sudo sysguard-v2 --aide-compare` | Confronta baseline e candidato esistenti |
| `sudo sysguard-v2 --aide-promote` | Promozione del candidato dopo revisione e conferma esplicita |
| `sudo sysguard-v2 --aide-init --conf-aide=/etc/sysguard/aide-website.conf` | Primo candidato del profilo website, solo se predisposto e vuoto |
| `sudo sysguard-v2 --aide-update --conf-aide=/etc/sysguard/aide-website.conf` | Candidato di aggiornamento website, se baseline disponibile e nessun candidato pendente |
| `sudo sysguard-v2 --aide-compare --conf-aide=/etc/sysguard/aide-website.conf` | Confronto indipendente del profilo website |
| `sudo sysguard-v2 --aide-promote --conf-aide=/etc/sysguard/aide-website.conf` | Promozione del solo profilo website, dopo revisione e conferma |
| `sudo sysguard-v2 --rkhunter-propupd` | Aggiorna interattivamente le proprietà rkhunter, solo dopo indagine e autorizzazione |
| `sudo sysguard-v2 --rkhunter-propupd --conf-rkhunter=/etc/sysguard/rkhunter-audit.conf` | Aggiorna le proprietà riferite alla configurazione alternativa verificata |

Per i primi quattro esempi si assume la selezione AIDE legacy predefinita;
se il file centrale seleziona un altro profilo, aggiungere `--conf-aide=legacy`
per tornare esplicitamente a quella storica. Mantenere lo stesso profilo per
l'intero ciclo. Il candidato non costituisce una nuova base di fiducia fino
alla promozione. Non ripetere `--aide-init` su database esistenti, non promuovere
automaticamente e non usare `--rkhunter-propupd` per silenziare avvisi.
Un file rkhunter alternativo non implica automaticamente un database
proprietà indipendente come i profili AIDE: verificarne la configurazione nativa.

### Report e presentazione

Solo i comandi di audit ammettono `--report` e le relative opzioni.
Scegliere una destinazione nuova per ogni esempio esplicito. Vedere
[report operatore](REPORT-OPERATORE.md) per privilegi, permessi, percorsi e
comportamento in caso di collisione.

| Esempio | Risultato |
|---|---|
| `sudo sysguard-v2 --check-offline --report` | Report TXT nella destinazione gestita |
| `sudo sysguard-v2 --check --report --report-format=json` | Report JSON nella destinazione gestita |
| `sudo sysguard-v2 --check-vulnerability all --report=/var/log/audit-vulnerabilita.txt --report-format=txt --report-as=root` | Report TXT con destinazione amministrativa assoluta nuova e modalità root esplicita |
| `sudo sysguard-v2 --check-offline --report-as=operator --report=./audit-locale.json --report-format=json` | Report JSON nella directory privata di un operatore sudo verificabile; richiede file system compatibile |
| `sudo sysguard-v2 --check-lynis --color=auto` | Colori automatici (default) |
| `sysguard-v2 --check-doctor --color=always` | Forza colori, anche se l'output è rediretto |
| `sudo sysguard-v2 --check-rkhunter --color=never --report` | Console senza colori e report TXT |

`--report-format=txt` è il default e `--report-as=root` è la modalità
default; entrambe richiedono `--report` (anche con percorso esplicito).
`--report-as=operator` richiede precisamente `--report=FILE` e un account
sudo non privilegiato verificabile. Nessun report richiesto autorizza una
sovrascrittura. Log e report non sono colorati: `--color` cambia la
presentazione SYSGuard, non gli esiti né gli archivi nativi grezzi.

### Interpretare il risultato e consultare le evidenze

Acquisire il codice del processo immediatamente dopo il comando, ad esempio:

```bash
rc=0
sudo sysguard-v2 --check-offline --report --report-format=json || rc=$?
printf 'Codice uscita SYSGuard: %s\n' "$rc"
```

| Codice | Interpretazione |
|---|---|
| `0` | Esito senza rilievi nel perimetro dichiarato; per diagnostica e manutenzione leggere il risultato specifico |
| `10` | Avvisi, copertura parziale, riserva oppure dati diagnostici non verificabili; richiede valutazione |
| `1` | Errore operativo, inclusi possibili errori di preflight, lock o pubblicazione |
| `2` | Uso CLI non valido |

Un report può essere pubblicato anche dopo un audit con avvisi o errori
se il flusso raggiunge la fase prevista. Non è garantito in caso di uso
errato, lock occupato o interruzione fatale. Un errore del pubblicatore
non cancella i risultati dei backend: consultare il log.

Per approfondire, leggere il log principale `/var/log/sysguard-v2.log`,
i percorsi analitici indicati per il singolo audit e la guida agli
[archivi dettagli vulnerabilità](LOG-DETTAGLI.md). Non confondere la
correlazione informativa con una certificazione di sicurezza.

## Configurazione
Gli esempi si riferiscono al pacchetto Debian: /etc/sysguard,
/usr/lib/sysguard e /usr/bin/sysguard-v2. Nel layout manuale precedente
i percorsi equivalenti sono /usr/local/etc/sysguard,
/usr/local/lib/sysguard e /usr/local/bin/sysguard-v2. Non esiste
fallback automatico al layout precedente; i dati in /var/lib/sysguard
mantengono i percorsi originali. Per installazioni nuove o migrazioni
consultare la documentazione packaging.
CLI > /etc/sysguard/sysguard.conf (facoltativo) > default compatibile.
File INI di esempio (da predisporre o revisionare consapevolmente come root):

```ini
[aide]
config=legacy
[rkhunter]
config=default
[lynis]
profile=default
```

AIDE legacy usa /etc/sysguard/aide-sysguard-v2.conf e il database
storico. rkhunter e Lynis usano le proprie configurazioni native, senza
riscriverle. Le opzioni esplicite dopo il comando sono --conf-aide=legacy|PATH,
--conf-rkhunter=default|PATH, --conf-lynis=default|PATH. PATH assoluto e
canonico, configurazione affidabile, non scrivibile da utenti non autorizzati;
preflight richiesto per i profili espliciti. Non tutte le opzioni sono
applicabili a tutti i comandi: consultare --help. --check-config non equivale
alla convalida nativa completa e non avvia scanner.

## Whitelist debsecan (Debian)

Il conffile `/etc/sysguard/debsecan.whitelist` viene distribuito con
soli commenti ed esempi inattivi. Le eventuali regole locali devono
essere revisionate dall'amministratore. Il formato è:

`PACKAGE | SOURCE | REPOSITORY | VERSION | ARCH | CVE | ACTION`

Il carattere `*` rappresenta un intero campo, non una wildcard parziale.
REPORT e REVIEW mantengono le segnalazioni e contribuiscono agli avvisi.
IGNORE è riservata: se una regola IGNORE viene applicata, il classificatore
restituisce errore, non un audit positivo con esclusioni.
La provenienza sconosciuta o ambigua e gli identificativi TEMP restano
sempre REVIEW; Backports e repository terzi riconosciuti usano REVIEW
in assenza di regole esplicite. Gli archivi analitici conservano le evidenze.
Durante un upgrade, confrontare eventuali nuove versioni del conffile e
preservare le regole locali salvo decisione esplicita.

## Prima installazione AIDE (pacchetto Debian)

Il pacchetto installa tre conffile: `sysguard.conf`, `aide-sysguard-v2.conf`
e `debsecan.whitelist` in /etc/sysguard. Il primo puo contenere solo
commenti. In assenza di una selezione centrale o CLI AIDE usa sempre
il default interno `legacy`: non cerca automaticamente un file
alternativo e non effettua fallback a /etc/aide/aide.conf.
Il file AIDE legacy fornito dal pacchetto e un modello da revisionare:
controlla /etc/, /usr/bin/ e /usr/sbin/ con R+sha256, non tutto l'host.
Una configurazione personalizzata esistente va conservata e valutata.

Su una prima installazione senza baseline, verificare proprietà, tipo,
permessi e assenza di symlink dei percorsi preesistenti; solo dopo
predisporre le eventuali directory mancanti /var/lib/sysguard e
/var/lib/sysguard/aide con proprietà root:root e modo 0700.
Non cambiare in massa permessi o database preesistenti.

Dopo revisione del perimetro e dello stato iniziale del sistema:

```bash
sudo sysguard-v2 --check-config
sudo aide --config=/etc/sysguard/aide-sysguard-v2.conf --config-check
sudo sysguard-v2 --aide-init
# Esaminare e verificare il candidato e lo stato del filesystem.
sudo sysguard-v2 --aide-promote
sudo sysguard-v2 --check-aide
```

La prima promozione richiede conferma esplicita, non dimostra l'integrità
iniziale dell'host. Con una baseline esistente usare il ciclo update,
compare e promote soltanto dopo revisione delle differenze.
Non usare init/promote per nascondere segnalazioni o aggiornare una
baseline senza indagine.

## AIDE multiprofilo

Per esempi di utilizzo separato su sistema, sito web e configurazioni di database,
vedere la [guida AIDE multiprofilo](AIDE-MULTIPROFILO.md).
Ogni profilo alternativo ha database indipendente:
 /var/lib/sysguard/aide-profiles/<id>/aide.db
 e candidato aide.db.out nella stessa directory. ID minuscolo alfanumerico
con trattini/underscore ammessi, massimo 63 caratteri.
Esempio puramente illustrativo di configurazione ASCII (regole da adattare):

```conf
database_in=file:/var/lib/sysguard/aide-profiles/esempio/aide.db
database_out=file:/var/lib/sysguard/aide-profiles/esempio/aide.db.out
database_new=file:/var/lib/sysguard/aide-profiles/esempio/aide.db.out
gzip_dbout=no
report_url=stdout
/etc/ R
```

Salvare in un file .conf affidabile, ad esempio in /etc/sysguard/,
root-owned con permessi restrittivi. Il sottoinsieme non ammette macro,
include o URI remoti. Verificare sempre il preflight e la configurazione.
--aide-init crea un candidato, --aide-update crea un candidato aggiornato,
--aide-compare confronta baseline e candidato; --aide-promote richiede conferma
esplicita. Per ogni comando specificare lo stesso --conf-aide=PATH.
Esaminare le differenze prima della promozione. Non promuovere in automatico
e non usare propupd rkhunter per sopprimere avvisi non investigati.
--aide-list-profiles [--verbose] e' in sola lettura; senza accesso sufficiente
dichiara dati non verificabili, rc10 e suggerisce di ripetere come root.

## Presentazione e report
--color=auto|always|never; auto considera TTY, TERM e NO_COLOR.
Verde brillante in grassetto per OK, ciano brillante in grassetto
per titoli e separatori, giallo brillante per warning, rosso per errori,
arancione per riserva/salto dove supportato (fallback giallo).
Lo stato rimane sempre identificabile dal testo.

Durante le operazioni native più lunghe, SYSGuard mostra un indicatore
di attività animato quando terminale e modalità di presentazione lo
consentono. Utilizza caratteri Unicode oppure un'alternativa ASCII
compatibile. Non rappresenta una percentuale di completamento.

L'animazione non viene emessa su output rediretto, terminali non adatti
o quando la politica di presentazione la disabilita.
Non compare nei log e nei report e non modifica gli esiti degli scanner.
Esempi di utilizzo:
```bash
sudo sysguard-v2 --check-offline --report
sudo sysguard-v2 --check --report-format=json --report
sudo sysguard-v2 --check-vulnerability all --report=/var/log/audit-sysguard.txt --color=never
```
TXT default. Per JSON, schema_version=3 con --check-hardening,
schema_version=5 con --check-aide;
per le altre modalità, schema_version=2 se sono disponibili metriche TEMP,
altrimenti schema_version=1. Destinazione predefinita
/var/log/sysguard/reports/ (0700); file root:root 0600, nessuna sovrascrittura;
destinazioni esplicite assolute, genitori esistenti e affidabili, niente symlink.
Prima di acquisire il lock o avviare scanner viene verificata la destinazione:
un nome esplicito già esistente o una directory non affidabile interrompono
l'audit (codice 1) senza creare report. Per la destinazione gestita, eventuali
directory mancanti sono create solo al momento della pubblicazione.
Il preflight è di sola lettura: non riserva il nome e non garantisce la
scrittura futura (es. filesystem pieno o collisione sopravvenuta).
La pubblicazione finale ripete i controlli e non sovrascrive mai.
Modalità root predefinita (anche esplicita con --report-as=root).
Per salvare un report nella propria directory come operatore:
```bash
sudo sysguard-v2 --check-offline --report-as=operator --report=./audit.txt
sudo sysguard-v2 --check --report-as=operator --report="$HOME/audit.json" --report-format=json
```
Richiede account sudo non privilegiato verificabile e nome esplicito.
Il percorso è assoluto o relativo alla cwd fisica; non vengono create
directory. Nessun symlink, gruppo/altri non possono scrivere nelle
directory antenate; proprietario root o operatore. Il processo dedicato
rinuncia ai privilegi prima di accedere alla destinazione. File 0600
dell'operatore. Richiede O_TMPFILE e procfs compatibili; nessun fallback.
Per altri dettagli vedere REPORT-OPERATORE.md.
Console, TXT e JSON derivano dallo stesso snapshot; dettaglio nel log
/var/log/sysguard-v2.log. Per debsecan, OVAL e correlazione, il log
principale riporta i riepiloghi e i percorsi degli archivi privati in
/var/log/sysguard/details/<UUID>/ (directory 0700, file 0600).
Consultare tali file come amministratore: non sono copiati nella home
dell'operatore. La correlazione archivia anche le CVE solo debsecan.
Log principale e report senza escape ANSI; gli output nativi archiviati
sono evidenze grezze. Nessuna cancellazione automatica dei dettagli.
Le metriche ignote
non diventano zero. Stati distinguono OK, WARNING, ERROR, SKIPPED,
NOT_APPLICABLE, NOT_REQUESTED, NOT_RUN e attendibilita con riserva.
Il conteggio procedure avviate e distinto da controlli OK.
Report non applicabili a manutenzione, diagnostica e inventario.
Errori uso CLI, lock, privilegi o interruzioni fatali prima del riepilogo
non garantiscono un file. Errore pubblicazione report richiesto: processo 1,
senza alterare i risultati scanner. Finale audit e finale pubblicazione
sono informazioni distinte nel modello.

## Codici
0: completato senza rilievi; 10: avvisi, copertura parziale o riserva;
1: errore operativo; 2: uso CLI non valido (consultare messaggio).
Un codice 0 non certifica assenza di compromissione o vulnerabilita.
