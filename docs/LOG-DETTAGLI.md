# Archivio dettagli vulnerabilità — v2.4.3

Obiettivo: log principale leggibile, evidenza completa separata.
La separazione non riduce il perimetro di scansione, non sopprime CVE,
non modifica whitelist, classificazione, correlazione o codici motore.
Nessuna variazione dello schema report JSON v1 in B1.

## Layout

/var/log/sysguard/details/<identificativo UUID indipendente>/

Directory details e singolo audit: root:root 0700.
File individuali: root:root 0600. Nomi ammessi:
- debsecan-raw.log: output grezzo, inclusi errori nativi.
- debsecan-analysis.log: classificazione completa, aggregazione.
- debsecan-ignore.log: dettaglio whitelist IGNORE, anche vuoto.
- oval-scan.log: output diagnostico e riepilogo dello scanner.
- oval-details.jsonl: dettaglio strutturato positivo e stati anomali
  prodotti dal motore, non un dump XML integrale.
- correlation.log: risultato della correlazione con --show-all, inclusi CVE
  esclusivi debsecan, sempre solo nell'archivio.

Identificativo archivio separato dall'ID report; il log principale
registra i riferimenti espliciti all'archivio e ai file prodotti.
Non condividere automaticamente questi file con il destinatario
di un report operatore: possono contenere dati operativi sensibili.

## Contratto B1

Helper interno root:root; directory traversal tramite fd e O_NOFOLLOW.
Solo i suffissi sysguard/details possono essere creati. Genitori
root-owned, non scrivibili da gruppo o altri. Nessun symlink seguito.
UUID nuovo per esecuzione. La sorgente è uno snapshot temporaneo
privato, file regolare 0600 con un solo hardlink; verificati identità
e dimensione prima/dopo copia. Copia a blocchi senza limite arbitrario
di CVE e senza troncamento; anche output vuoto può essere valido.
File completo sincronizzato prima del link atomico no-replace.
Errore dopo il link: evidenza conservata, persistenza non confermata.
Nessuna cancellazione automatica delle evidenze pubblicate.
I byte nativi vengono conservati; non sono da intendere come output
terminal-safe. Il riepilogo è indipendente e sanificato.

## B2a — Riepilogo compatto, solo presentazione

Filtro separato per output grezzo debsecan, analisi debsecan, OVAL
e correlazione. Selezione esplicita di contatori canonici, metadati
temporali e pochi messaggi diagnostici. Nessun identificativo CVE o
OVAL di dettaglio, nessuna sequenza di controllo; massimo 96 righe
selezionate (di cui al massimo 8 diagnostiche), massimo 512 caratteri
a riga. Lettura a blocchi per righe e scarto integrale di righe
oltre 4096 byte. Numero di righe non riportate esplicitato (escluse
le righe vuote ordinarie). I limiti riguardano il riepilogo, non
l'archiviazione completa B1. Un messaggio diagnostico troppo lungo,
non UTF-8 o contenente un identificativo di dettaglio resta
nell'archivio; il riepilogo non è una prova di completezza.
Le metriche e la correlazione continuano a usare gli input originali.
Le fixture verificano parità dei contatori su output sintetici,
assenza di CVE individuali anche con 12000 righe, errori DNS,
validazione temporale STRICT/DEBIAN_COMPAT e limiti di visualizzazione.
Il filtro è collegato alla CLI nella fase B2b.

## B2b — Integrazione operativa

L'archivio è creato solo quando il primo motore vulnerabilità sta
per essere avviato; condivide lo stesso ID per gli altri motori e
la correlazione di quell'esecuzione. Il log principale registra ID,
percorsi effettivi dei file prodotti e riepilogo. La correlazione
usa --show-all per conservare anche le CVE esclusivamente debsecan.
Gli input originali dei correlatori e dei parser metriche sono invariati.
I dettagli IGNORE, anche se non validati, sono archiviati come evidenza
grezza: l'audit non li considera automaticamente esclusioni legittime.
L'output OVAL e della correlazione viene riepilogato dopo la scansione,
non trasmesso in streaming durante l'esecuzione.
Se la creazione archivio fallisce, lo scanner interessato non parte.
Se la copia o il riepilogo falliscono, si registra un errore operativo,
con il codice motore originale se disponibile; non si consegna
l'input alla correlazione per il modulo non completato. Non è previsto
un fallback di migliaia di righe sul log principale. In presenza
di errori di archiviazione eventuali evidenze non persistite possono
andare perse al cleanup; l'errore è esplicito, non un audit OK.
Il codice OVAL 11/12 rimane nei risultati motore se l'archiviazione
fallisce; lo stato operativo è ERROR, non riserva con esito positivo.
Lo schema JSON v1 resta invariato; il riferimento è il log principale.

Le fixture storiche debsecan conservano i 20 scenari originali;
gli assert sui dettagli IGNORE e raw vengono spostati nell'archivio
comparando i byte originali e verificando l'assenza dal log principale.
Quattro scenari di integrazione aggiuntivi coprono fallimenti store.
Nessuna scrittura in /var/log nei test, grazie a un adapter per
le directory fd sintetiche.

## Conservazione e spazio disco

B3: collaudo operativo su NetForce superato. I dettagli possono crescere
proporzionalmente al numero di segnalazioni e alle esecuzioni. Non è
prevista rotazione, compressione o cancellazione automatica nella v2.4.3.
Verificare periodicamente spazio disponibile e occupazione, per esempio:

```bash
df -h /var/log
sudo du -sh /var/log/sysguard/details
```

L'amministratore decide retention, backup e rimozione manuale di soli
archivi conclusi, in assenza di audit concorrenti. Non pubblicare i
dettagli in issue o repository. La cancellazione rimuove evidenze e
può invalidare i riferimenti presenti nel log principale.


## v2.4.5 — identificativi TEMP

Il log grezzo conserva gli identificativi TEMP originali. Nel riepilogo
compatto compaiono solo i contatori TEMP distinti e grezzi, senza
identificativi individuali, come per le CVE. Gli identificativi temporanei
sono sempre REVIEW e non fanno parte degli insiemi della correlazione CVE.
I dettagli storici restano immutati; nessuna rotazione automatica.
