# SYSGuard v2.4.3 — Guida utente

## Audit e diagnostica
Piattaforme obiettivo x86_64: Debian 12/13; Ubuntu 22.04/24.04/26.04 LTS.
Il nome del comando rimane sysguard-v2. Con --help si vede la sintassi.
--version stampa la versione su una sola riga, senza root, log, lock
o accesso alle configurazioni; non ammette altre opzioni.
--system-info identifica piattaforma/backend; --doctor verifica disponibilita
dei moduli; --config-check risolve configurazioni e metadati senza audit.
--check esegue audit generale, --offline esclude vulnerabilita online;
--rkhunter e --lynis eseguono i singoli scanner.
--vulnerabilities usa debsecan su Debian e OVAL su Ubuntu (OVAL su Debian
se debsecan manca); --vulnerabilities-all usa entrambi quando applicabili
e correla su Debian; --oval e --debsecan selezionano direttamente il motore.
Nessun fallback automatico in caso di errore del motore.
L'eccezione --allow-debian-feed-time-anomaly vale solo su Debian con --oval
o --vulnerabilities-all; l'esito con riserva resta esplicito, non certificato.
La correlazione per CVE non implica equivalenza tra pacchetti o snapshot.

## Configurazione
CLI > /usr/local/etc/sysguard/sysguard.conf (facoltativo) > default compatibile.
File INI di esempio (da predisporre consapevolmente come root, non creato
dall'upgrade):

```ini
[aide]
config=legacy
[rkhunter]
config=default
[lynis]
profile=default
```

AIDE legacy usa /usr/local/etc/sysguard/aide-sysguard-v2.conf e il database
storico. rkhunter e Lynis usano le proprie configurazioni native, senza
riscriverle. Le opzioni esplicite dopo il comando sono --conf-aide=legacy|PATH,
--conf-rkhunter=default|PATH, --conf-lynis=default|PATH. PATH assoluto e
canonico, configurazione affidabile, non scrivibile da utenti non autorizzati;
preflight richiesto per i profili espliciti. Non tutte le opzioni sono
applicabili a tutti i comandi: consultare --help. --config-check non equivale
alla convalida nativa completa e non avvia scanner.

## AIDE multiprofilo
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

Salvare in un file .conf affidabile, ad esempio in /usr/local/etc/sysguard/,
root-owned con permessi restrittivi. Il sottoinsieme non ammette macro,
include o URI remoti. Verificare sempre il preflight e la configurazione.
--init crea un candidato, --update crea un candidato aggiornato,
--compare confronta baseline e candidato; --promote richiede conferma
esplicita. Per ogni comando specificare lo stesso --conf-aide=PATH.
Esaminare le differenze prima della promozione. Non promuovere in automatico
e non usare propupd rkhunter per sopprimere avvisi non investigati.
--list-aide-profiles [--verbose] e' in sola lettura; senza accesso sufficiente
dichiara dati non verificabili, rc10 e suggerisce di ripetere come root.

## Presentazione e report
--color=auto|always|never; auto considera TTY, TERM e NO_COLOR.
Verde OK, giallo brillante warning, rosso errore, magenta titoli, arancione
riserva/salto dove supportato (fallback giallo). Stato sempre testuale.
Esempi di utilizzo:
```bash
sudo sysguard-v2 --offline --report
sudo sysguard-v2 --check --report-format=json --report
sudo sysguard-v2 --vulnerabilities-all --report=/var/log/audit-sysguard.txt --color=never
```
TXT default, JSON schema_version=1. Destinazione predefinita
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
sudo sysguard-v2 --offline --report-as=operator --report=./audit.txt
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
