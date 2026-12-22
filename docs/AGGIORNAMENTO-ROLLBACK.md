# Aggiornamento e rollback

La release v2.4.3 contiene i manifest runtime e man. I manifest BASE
documentano la v2.4.2. L’helper v242 rimane esclusivamente storico;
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
BASE-PAYLOAD.sha256 e BASE-MAN-PAYLOAD.sha256 documentano la v2.4.2.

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
python3 -I deploy/test-deploy-v243.py /percorso/sorgenti-v2.4.2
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
