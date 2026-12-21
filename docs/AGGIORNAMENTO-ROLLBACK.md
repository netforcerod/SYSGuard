# Aggiornamento e rollback

La release stabile include un aggiornamento vincolato alla v2.4.1 verificata, non un installer generico.
Non copiare ricorsivamente l'albero usr/ nel sistema operativo.

Per un rilascio verificato: controllare hash e manifest, acquisire un lock
comune, inventariare e salvare i file installati con metadati e hash, preparare
staging privato, verificare ogni sostituzione. Conservare journal e backup.
In caso di errore o interruzione, verificare lo stato prima di ripetere.

Preservare configurazioni sotto /usr/local/etc/sysguard, database AIDE
legacy e multiprofilo, validatore Lynis esistente, dati nativi degli scanner,
log, report e schedulazioni. Non cancellare l'inode del lock in uso.
Mai aggiornare baseline o proprietà rkhunter automaticamente.
Il rollback del codice non annulla modifiche ai dati dell'operatore.

Le impronte PAYLOAD.sha256 e MAN-PAYLOAD.sha256 documentano questa revisione;
BASE-PAYLOAD.sha256 e BASE-MAN-PAYLOAD.sha256 documentano la v2.4.1.

## Procedura v2.4.1 -> v2.4.2

Il helper deploy/deploy-v242.py è vincolato a staging root:root 0700
/var/lib/sysguard/phase242-final.XXXXXX con sorgente verificato in new/.
Prevede esclusivamente quattro sostituzioni runtime e quattro manuali
già presenti. Verifica tutti i 26 hash runtime sotto il lock comune.
Azioni separate: prepare, upgrade, verify, rollback. Non ripetere una
transazione con journal inatteso. Conservare staging e backup.
Il test sintetico del helper usa la release v2.4.1 sorgente estratta accanto
all'albero v2.4.2 (directory sysguard-v2.4.1-release), senza deploy reale.
