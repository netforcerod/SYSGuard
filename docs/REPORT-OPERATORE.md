# Report operatore — contratto v2.4.3

Modalità amministrativa predefinita invariata: scrittura root, 0600,
percorso esplicito assoluto, catena di directory affidabili,
nessuna sovrascrittura. Nuova modalità esplicita
--report-as=operator, con destinazione specificata da --report=FILE.

## A2a — identità

Un processo root:root valida SUDO_USER, SUDO_UID e SUDO_GID.
UID e GID devono essere numerici non nulli, canonici e non riservati.
Nome e UID devono corrispondere in NSS; GID deve appartenere
all'account secondo NSS. Nessun fallback a root o al proprietario
della home. Nessuna delega a identità sconosciute. Non si presume
che variabili ambiente attestino l'autorizzazione contro root:
l'amministratore deve già essere autorizzato a eseguire SYSGuard.

La verifica identità precede la riduzione dei privilegi. Le fixture
verificano il contratto senza usare sudo; il percorso effettivo è
integrato nella CLI v2.4.3.

## A2b — percorsi e preflight

La destinazione esplicita può essere assoluta o relativa alla cwd
fisica del processo (os.getcwd), anche con un singolo prefisso "./".
Non si espandono PWD, HOME, tilde o variabili nel modulo. Rifiutati
componenti vuoti, "." interni, "..", caratteri di controllo, nomi troppo
lunghi. I percorsi sono verificati tramite directory fd, O_NOFOLLOW.
Directory antenate appartenenti a root o all'operatore, mai scrivibili
da gruppo/altri; nessuna directory esplicita viene creata. L'esistenza
di qualsiasi voce finale, incluso un link pendente, causa rifiuto.
Si verificano accesso effettivo e flag filesystem in sola lettura.
Controllo consultivo: il nome non è riservato. La pubblicazione dovrà
ripetere le verifiche e mantenere il no-replace atomico.

## A2c — confine privilegi e pubblicazione

Prima di qualsiasi accesso alla destinazione, il processo dedicato
monothread verifica l'identita sudo e rinuncia a tutti gli UID/GID
privilegiati (real/effective/saved e verifica fsuid/fsgid), gruppi
supplementari, capacità permitted/effective/inheritable/ambient.
Imposta no_new_privs irreversibilmente; il bounding set non viene
modificato, ma non attribuisce da solo capacità utilizzabili.
Ogni verifica fallita impone l'uscita del processo. Il chiamante
dovrà chiudere ogni descrittore privilegiato non necessario, acquisire
e serializzare il report attendibile prima del drop, e non riusare
il processo per altri compiti. Non è un confine contro root ostile.

Preflight senza scritture e pubblicazione ripetono le verifiche di
identità e capacità. Il preflight non riserva il nome e non garantisce
spazio disco o supporto a O_TMPFILE. La pubblicazione richiede Linux,
procfs e filesystem compatibile con O_TMPFILE e linkat via procfd:
nessun fallback a file temporaneo nominato in directory mutabile.
File creato direttamente come operatore, mode 0600, UID/GID verificati.
Scrittura completa e fsync prima del link atomico no-replace.
Fsync directory e verifica inode/metadati dopo link. Se una verifica
post-link fallisce si segnala stato incerto, senza cancellare la voce
finale (potrebbe essere stata sostituita dal titolare della directory).
Nessuna garanzia di immutabilità dopo pubblicazione: l'operatore
è legittimo titolare del file.

Fixture: transizione privilegi simulata; scrittura atomica effettiva
in directory sintetiche private. Il test esige O_TMPFILE nel filesystem
temporaneo e non viene saltato. Il test sudo reale resta necessario.
Il payload v2.4.3 include il modulo operatore.

## A2d — CLI e documentazione

`--report-as=root|operator` richiede un audit con `--report`; root è
il default. Operator richiede `--report=FILE` non vuoto.
Il parser verifica la sintassi senza accesso alla destinazione; il
preflight dopo require_root e prima del lock avviene nel processo
ridotto e restituisce il percorso assoluto, conservato dalla CLI.
La pubblicazione dopo cleanup e rilascio del lock valida e serializza
lo snapshot prima del drop, rimuove i descrittori oltre 0/1/2 e
ripete la validazione dell'identità sudo, la riduzione e le verifiche.
Nessuna scrittura privilegiata verso il destinatario.
Errori uso: 2; preflight fallito o pubblicazione non confermata: 1.
Lo schema JSON e il comportamento root rimangono invariati.
I manifest C1 identificano il candidato v2.4.3.

## Collaudo
A2c e A2e: test nativi sudo su NetForce superati, inclusi isolamento,
report TXT/JSON e non modifica dell’installazione operativa.
Matrice finale e rilascio restano gate separati.

Report amministrativo e schema JSON v1 invariati per la fase v2.4.3.

### Identificativi TEMP Debian (v2.4.5)

Le segnalazioni TEMP sono evidenze provvisorie da revisionare, non CVE.
Il report distingue `unique_temp_ids` (identificativi univoci) e
`temp_findings` (righe grezze). Le TEMP non entrano nella correlazione CVE.
L'assenza dei campi indica che le metriche TEMP non sono disponibili, non zero.
Quando questi campi sono presenti, anche se zero, il JSON usa
`schema_version: 2` e si valida con `REPORT-SCHEMA-v2.json`.
Nella v2.4.5, gli altri report mantengono lo schema 1 originale. I lettori devono
selezionare lo schema in base a `schema_version`: i validatori v1
non accettano i report v2. La correlazione ripete i contatori TEMP
a scopo informativo, senza sommarli ai totali CVE.

### Audit hardening dedicato (v2.4.6)

La modalità `--check-hardening` usa `schema_version: 3` e il file
`REPORT-SCHEMA-v3.json`, anche quando il report documenta un blocco
globale di preflight.

Rkhunter e Lynis appartengono al perimetro richiesto. AIDE, debsecan,
OpenSCAP OVAL e correlazione CVE sono rappresentati con lo stato
`NOT_REQUESTED`, non come controlli positivi o moduli mancanti.

In caso di blocco globale, i due backend richiesti risultano `NOT_RUN`.
Il numero delle procedure avviate non può superare due.
La mancata copertura resta esplicita e nessuna metrica indisponibile
viene convertita artificialmente in zero.

Gli schemi v1 e v2 mantengono il proprio contratto per le altre
modalità. I consumatori JSON devono interpretare `schema_version`
prima di validare e leggere un report.

Esempio:

```bash
sudo sysguard-v2 --check-hardening --report --report-format=json
```

Lo spinner appartiene esclusivamente alla presentazione interattiva:
non modifica lo snapshot né viene serializzato nei report.

### Audit AIDE esclusivo (v2.4.7)

Il comando `--check-aide` produce JSON con `schema_version: 5`,
`mode: aide`, `scope: host`, validabile con `REPORT-SCHEMA-v5.json`,
anche in caso di blocco globale del preflight. Il solo modulo richiesto
è AIDE, sul profilo selezionato. Rkhunter, Lynis, debsecan, OVAL e
correlazione CVE risultano `NOT_REQUESTED`, con `started: false` e
metriche vuote. Il modulo AIDE bloccato dal preflight risulta `NOT_RUN`;
può essere avviata al massimo una procedura. Una dipendenza obbligatoria
mancante è un errore operativo, non un controllo superato.

```bash
sudo sysguard-v2 --check-aide --report --report-format=json
```

I contratti degli schemi 1, 2 e 3 rimangono invariati. Il numero 4 è
riservato al lavoro container della futura v2.5, non a questa release.
La pubblicazione mantiene i vincoli di identità, destinazione e permessi
descritti sopra; nessuna attestazione di sicurezza deriva dal report.
