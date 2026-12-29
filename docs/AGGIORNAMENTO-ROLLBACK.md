# Aggiornamento e rollback

I manifest PAYLOAD e MAN-PAYLOAD documentano il candidato v2.4.7 nel layout manuale;
i manifest BASE documentano v2.4.3. Per il pacchetto Debian si applica
la proiezione verificata descritta in packaging/README.md.
Le procedure v242 e v243 seguenti sono storiche, non applicabili
alla migrazione al pacchetto Debian.
I manifest BASE della vecchia release v2.4.3 sono conservati nel relativo tag. L’helper v242 rimane esclusivamente storico;
non usarlo per installare la v2.4.3. La procedura specifica v243 è stata
verificata su NetForce Debian 12; non usarla fuori dal perimetro previsto.
Non copiare ricorsivamente l’albero usr/ nel sistema operativo.

Per un rilascio verificato: controllare hash e manifest, acquisire un lock
comune, inventariare e salvare i file installati con metadati e hash, preparare
staging privato, verificare ogni sostituzione. Conservare journal e backup.
In caso di errore o interruzione, verificare lo stato prima di ripetere.

Preservare configurazioni sotto /usr/local/etc/sysguard, database AIDE
legacy e multiprofilo, validatore Lynis esistente, dati nativi degli scanner,
log, report, archivi dettagli e schedulazioni. Non cancellare l'inode del lock in uso.
Mai aggiornare baseline o proprietà rkhunter automaticamente.
Il rollback del codice non annulla modifiche ai dati dell'operatore.

Le impronte PAYLOAD.sha256 e MAN-PAYLOAD.sha256 documentano questa revisione;
BASE-PAYLOAD.sha256 e BASE-MAN-PAYLOAD.sha256 documentano la v2.4.3.

## Migrazione al pacchetto Debian v2.4.4

La migrazione da v2.4.3 manuale al layout Debian è stata collaudata su
NetForce (Debian 12); non è automatizzata dal pacchetto. Il preinst
rifiuta una CLI manuale ancora presente in /usr/local.
Non aggirare questa verifica.

Prima di qualsiasi intervento sospendere audit concorrenti e schedulazioni,
inventariare e verificare il payload precedente, creare un backup protetto
di software, configurazioni e dati operativi e predisporre un rollback
specifico. Verificare anche la provenienza del pacchetto e le destinazioni
del nuovo layout. Trasferire le configurazioni necessarie da
/usr/local/etc/sysguard a /etc/sysguard conservando contenuto e permessi;
non sovrascrivere configurazioni esistenti senza confronto.
Rimuovere dal layout manuale soltanto i file riconosciuti e già salvati,
quindi installare il pacchetto. Verificare risoluzione della CLI, versione,
integrità, Doctor, profili AIDE esistenti e audit offline/online.
Conservare il backup e non aggiornare automaticamente alcuna baseline.
In caso di errore verificare lo stato di dpkg e il journal prima di agire.

La revisione Debian 2.4.4-2 modifica solo la documentazione distribuita:
la versione applicativa resta 2.4.4. L'upgrade da -1 non richiede una
nuova migrazione da /usr/local. Conservare il pacchetto -1 verificato;
un eventuale rollback vincolato a -1 richiede prima il ritorno esplicito
a quella revisione e le relative verifiche di integrità. Non riutilizzare
un helper di rollback su una versione diversa da quella prevista.

## Aggiornamento Debian 2.4.4-2 -> 2.4.5-1

Stesso layout, percorsi conffile e dati operativi; non occorre ripetere la
migrazione da /usr/local. Il modello debsecan.whitelist cambia nei commenti
(senza regole attive). Se dpkg chiede di sostituire una whitelist locale,
esaminare le differenze e conservare le regole personalizzate salvo scelta
esplicita. Non forzare la sostituzione di configurazioni locali. Sospendere audit concorrenti e schedulazioni,
salvare il .deb precedente da fonte verificata e fare backup di
configurazioni e dati. Verificare provenienza, hash e versione del
nuovo .deb. Usare APT/dpkg, senza sovrascrivere a mano file posseduti
dal pacchetto. Verificare versione, integrità, Doctor e audit; in caso
di necessità il downgrade va autorizzato esplicitamente con un pacchetto
precedente verificato. Non promuovere baseline AIDE automaticamente.
Il downgrade non cancella i report già pubblicati: i JSON v2 restano
validi con il rispettivo schema, che va conservato separatamente se necessario.
Non riutilizzare i vecchi helper di deploy manuale.

## Aggiornamento Debian 2.4.5-1 -> 2.4.6-1

Il nuovo perimetro hardening non richiede una migrazione dei dati:
layout, percorsi conffile e gestione della baseline restano invariati.
Prima dell'upgrade sospendere audit concorrenti e schedulazioni,
acquisire backup verificati dei dati e delle configurazioni e conservare
il pacchetto precedente da fonte già verificata. Verificare il candidato
APT, la provenienza e la simulazione dell'upgrade. Non forzare la
sostituzione delle configurazioni locali.

Dopo l'upgrade verificare versione, integrità, Doctor e perimetro
hardening. Se necessario, autorizzare espressamente il downgrade APT
al pacchetto precedente verificato, senza riutilizzare i vecchi helper
di deploy manuale. Un downgrade non annulla modifiche ai dati operativi.
Conservare separatamente lo schema v3 per eventuali report hardening già
prodotti: tali report non diventano compatibili con lo schema v1 o v2.

Il collaudo dell'upgrade e del downgrade del nuovo pacchetto deve essere
documentato separatamente; le procedure storiche non lo attestano.

## Aggiornamento Debian 2.4.6-1 -> 2.4.7-1 (pianificato)

L'uniformità CLI preserva i comandi storici come alias, e il controllo
AIDE esclusivo riutilizza le baseline e le configurazioni esistenti: non
richiede reinizializzazione o promozione dei database. Applicare la normale
procedura APT dopo backup verificati e disponibilità del pacchetto di
release; il collaudo di upgrade e rollback resta un gate separato.
Conservare lo schema JSON v5 per i report AIDE prodotti: il downgrade
non converte i report né ripristina automaticamente dati operativi.

## Procedura v2.4.2 -> v2.4.3

`deploy/deploy-v243.py` è un aggiornamento incrementale, non un installer.
Richiede installazione v2.4.2 compatibile con tutti i 30 hash e modi
dichiarati (26 runtime e 4 man), validatore Lynis storico, configurazione
AIDE legacy, whitelist e baseline esistenti. Non installa dipendenze.
I 12 percorsi modificati sono fissati nel helper: cinque runtime da
sostituire, tre runtime nuovi e quattro man da sostituire. I nuovi
percorsi devono essere assenti; la CLI viene sostituita per ultima.
Gli altri 21 percorsi del payload sono verificati e non sostituiti.

Staging root:root 0700 /var/lib/sysguard/phase243-final.XXXXXX; soli
payload necessari in new/, lungo directory root-owned non scrivibili
da gruppo/altri. Verificare anche la provenienza del helper prima di
eseguirlo come root. Sospendere schedulazioni e audit concorrenti.
Il lock comune viene acquisito per ogni azione ed eventualmente creato
in /run/sysguard in modo conservativo, senza sostituire inode esistenti.

Azioni separate: prepare, upgrade, verify, rollback. La preparazione
verifica tutti i percorsi di partenza e crea il backup dei nove file
preesistenti (hash, modi, proprietari, mtime e xattr) con inventario dei
tre percorsi assenti. Il journal documenta sostituzioni atomiche
individuali, non un aggiornamento atomico dell'intero albero.
Il rollback verifica lo stato prima di ripristinare i file esistenti
e rimuove soltanto i tre nuovi file installati e riconosciuti.
Non ripetere una transazione con journal inatteso; un rollback
interrotto richiede ispezione manuale. Conservare staging e backup.
Inode e ctime non sono ripristinabili: AIDE può segnalare tali differenze.

Configurazioni, baseline, report e archivi operativi vengono confrontati
prima/dopo le azioni; i log correnti possono cambiare durante audit
successivi e non sono ripristinati dal rollback. La verifica non
garantisce protezione da un altro processo root non cooperativo.
Non promuovere automaticamente baseline AIDE dopo il deploy.

### Sequenza amministrativa

Prima di assumere privilegi root, verificare la provenienza dell'archivio
di release e la sua impronta SHA256 pubblicata, estrarlo in una directory
privata e verificare `sha256sum -c PAYLOAD.sha256` e
`sha256sum -c MAN-PAYLOAD.sha256` nella radice dei sorgenti. Gli hash
rilevano alterazioni rispetto alle impronte attese; non sono una firma.

Creare uno staging con `sudo mktemp -d /var/lib/sysguard/phase243-final.XXXXXX`.
Copiarvi l'helper, i quattro manifest SHA256 e il payload
indicato dai manifest PAYLOAD in new/, conservando i percorsi relativi
usr/local/. Usare directory protette root:root; i file in staging
possono essere 0600. Verificare nuovamente le impronte del payload
nella directory new/ e l'integrità dei manifest e del helper rispetto
alla sorgente di release verificata. Non copiare file direttamente
in /usr/local durante la preparazione.

Impostare STAGE al percorso reale creato (non al modello con XXXXXX).
Eseguire ogni azione separatamente e proseguire solo con codice 0:

```bash
sudo /usr/bin/python3 -I "$STAGE/deploy-v243.py" prepare "$STAGE"
# Esaminare backup e inventario; poi, solo dopo conferma:
sudo /usr/bin/python3 -I "$STAGE/deploy-v243.py" upgrade "$STAGE"
sudo /usr/bin/python3 -I "$STAGE/deploy-v243.py" verify "$STAGE"
sysguard-v2 --version
sudo sysguard-v2 --doctor
```

Per l'eventuale ripristino usare lo staging della stessa transazione:

```bash
sudo /usr/bin/python3 -I "$STAGE/deploy-v243.py" rollback "$STAGE"
sysguard-v2 --version
```

Verificare il journal concluso e i manifest BASE rispetto ai percorsi
installati dalla radice /. Conservare il backup; un nuovo aggiornamento
richiede un nuovo staging, non un journal riutilizzato.

Collaudo sintetico (utente non root, sorgenti v2.4.2 verificati):

```bash
python3 -I tests/deploy/test-deploy-v243.py /percorso/sorgenti-v2.4.2
```

Diciotto scenari verificano aggiornamento, ripristino, nuovi percorsi,
integrità, rifiuto di stato inatteso, interruzioni e dati operativi
sintetici. Il collaudo reale su NetForce ha verificato separatamente
backup, installazione, audit, rollback e nuova installazione definitiva.

## Procedura storica v2.4.1 -> v2.4.2 (non usare sulla v2.4.3)

Il helper deploy/deploy-v242.py è vincolato a staging root:root 0700
/var/lib/sysguard/phase242-final.XXXXXX con sorgente verificato in new/.
Prevede esclusivamente quattro sostituzioni runtime e quattro manuali
già presenti. Verifica tutti i 26 hash runtime sotto il lock comune.
Azioni separate: prepare, upgrade, verify, rollback. Non ripetere una
transazione con journal inatteso. Conservare staging e backup.
Il test sintetico del helper usa la release v2.4.1 sorgente estratta accanto
all'albero v2.4.2 (directory sysguard-v2.4.1-release), senza deploy reale.
