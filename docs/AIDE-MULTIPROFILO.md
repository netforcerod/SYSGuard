# AIDE multiprofilo: integrità per perimetri indipendenti

SYSGuard permette di separare i controlli di integrità AIDE per responsabilità,
frequenza di manutenzione e perimetro. Una modifica autorizzata al sito non
richiede di aggiornare la baseline del sistema operativo.

Il profilo storico (legacy) rimane disponibile; nel pacchetto Debian usa
`/etc/sysguard/aide-sysguard-v2.conf` e il proprio database.
Un profilo esplicito non sostituisce né modifica gli altri. SYSGuard non
scopre automaticamente i file alternativi e non ripiega su
`/etc/aide/aide.conf`. La selezione CLI prevale sulla configurazione centrale
e sul default. Vedere anche [guida utente](GUIDA-UTENTE.md).

## Tre casi d'uso

![AIDE multiprofilo: selezione di un profilo per esecuzione, tre perimetri distinti e database indipendenti](assets/aide-multiprofile.svg)

Lo schema rappresenta tre profili gestiti alternativi, non un audit
simultaneo. Ogni profilo conserva configurazione, baseline, candidato,
metadati e backup propri; il percorso illustrato da candidato a baseline
richiede sempre una revisione e una promozione esplicita.

| Profilo | Perimetro illustrativo | Cosa verificare prima di adottarlo |
| --- | --- | --- |
| `system` | `/etc/`, `/usr/bin/`, `/usr/sbin/` | Modifiche dovute a pacchetti, aggiornamenti e configurazioni |
| `website` | Configurazione Apache e file pubblicati di un sito di esempio | Percorsi reali, deploy autorizzati, esclusioni per upload/cache |
| `database` | Configurazione PostgreSQL e script amministrativi | Percorsi reali, file di configurazione e procedure di gestione |

I relativi modelli sono [system.conf](examples/aide/system.conf),
[website.conf](examples/aide/website.conf) e
[database.conf](examples/aide/database.conf). Sono esempi didattici,
non configurazioni universali né file installati dal pacchetto.
Il profilo database non verifica la consistenza di un database: i dati attivi,
WAL, file temporanei e cache richiedono strumenti specifici per backup e
integrità applicativa. Non includerli indiscriminatamente in AIDE.
Adattare i percorsi e le esclusioni al sistema reale; se un percorso non esiste
o non si intende controllarlo, correggere il modello prima di inizializzarlo.

## Preparare un profilo

Contratto del profilo gestito, ad esempio `website`:

- Configurazione scelta dall'operatore:
  `/etc/sysguard/aide-website.conf`.
- Directory dati: `/var/lib/sysguard/aide-profiles/website/`.
- Baseline: `aide.db`; candidato: `aide.db.out`; metadati e backup
  sono gestiti da SYSGuard.
- Directory dei profili e directory del singolo profilo: root:root, 0700;
  configurazione e database privati: root:root, 0600.
- Identificativo univoco minuscolo, alfanumerico con trattino o underscore,
  massimo 63 caratteri e primo carattere alfanumerico.

Partire dal modello scaricato da una sorgente verificata, **revisionarlo**
prima di installarlo e usare nomi nuovi. Non sovrascrivere una configurazione
o un database esistente. Su un'installazione nuova verificare i metadati
dei percorsi esistenti (proprietà, permessi, tipo, assenza di symlink e
componenti scrivibili da altri) prima di creare solo quelli mancanti.

Esempio per il solo profilo website, dopo tali verifiche, dalla radice
del repository; eseguire le operazioni solo se le destinazioni sono nuove:

```bash
# Verificare che i percorsi reali siano corretti nel modello.
# Creare solo directory mancanti, non rieseguire su profili esistenti.
# Eseguire il blocco da Bash, solo dopo la verifica manuale dei genitori.
(
set -e
if ! sudo test -e /var/lib/sysguard/aide-profiles; then
    sudo mkdir -m 0700 /var/lib/sysguard/aide-profiles
fi
sudo test ! -e /etc/sysguard/aide-website.conf
sudo test ! -L /etc/sysguard/aide-website.conf
sudo mkdir -m 0700 /var/lib/sysguard/aide-profiles/website
sudo install -o root -g root -m 0600 -T \
    docs/examples/aide/website.conf /etc/sysguard/aide-website.conf
sudo sysguard-v2 --check-config --conf-aide=/etc/sysguard/aide-website.conf
sudo aide --config=/etc/sysguard/aide-website.conf --config-check
)
```

La directory genitore `/var/lib/sysguard` deve essere già predisposta e
affidabile (crearla root:root 0700 se manca). Se la directory
`aide-profiles` esiste già, verificarne i metadati prima di procedere.
Non eseguire il blocco in presenza di altri processi che modificano tali percorsi. Il preflight SYSGuard verifica il contratto
e i metadati, non sostituisce la convalida semantica del backend nativo.
Il sottoinsieme gestito usa ASCII, senza macro, include o URI remoti.

## Ciclo operativo

Usare sempre lo stesso percorso di configurazione per lo stesso profilo;
qui si usa una variabile per evitare errori di selezione.

```bash
CONF=/etc/sysguard/aide-website.conf
sudo sysguard-v2 --aide-init --conf-aide="$CONF"
```

Il primo init genera un candidato. Valutare indipendentemente lo stato
iniziale dell'host e il perimetro effettivo prima di confermare la prima
promozione; nessuno dei due costituisce prova che il sistema sia integro.

```bash
sudo sysguard-v2 --aide-promote --conf-aide="$CONF"
sudo sysguard-v2 --check-aide --conf-aide="$CONF" --report
```

Dalla v2.4.7, `--check-aide` controlla esclusivamente AIDE sul profilo
selezionato, senza altri scanner né manutenzione della baseline. Il report
JSON (aggiungere `--report-format=json`) usa lo schema 5. Per l'audit locale
combinato scegliere invece `--check-offline`, che richiama anche rkhunter e
Lynis se disponibili. Nessuna modalità verifica simultaneamente tutti i profili.
I comandi storici di manutenzione restano alias.

Quando un cambiamento è stato investigato e ritenuto autorizzato:

```bash
sudo sysguard-v2 --aide-update --conf-aide="$CONF"
sudo sysguard-v2 --aide-compare --conf-aide="$CONF"
# Solo dopo revisione delle differenze, con conferma interattiva:
sudo sysguard-v2 --aide-promote --conf-aide="$CONF"
```

Non automatizzare la promozione. Un candidato non è una baseline e un esito
con differenze non va interpretato automaticamente come errore tecnico o
come cambiamento legittimo. Consultare riepilogo, log e
[guida report](REPORT-OPERATORE.md).

## Inventario e gestione nel tempo

```bash
sudo sysguard-v2 --aide-list-profiles --verbose
```

Verificare separatamente identità, baseline, candidato e backup di ciascun
profilo. L'identità gestita include il percorso e l'hash della configurazione:
spostare il file o alterarne il contenuto può invalidare la corrispondenza
con i metadati esistenti. Non ritoccare a mano i metadati; per un cambiamento
di perimetro progettare un nuovo profilo e riesaminare la baseline.

Tenere le configurazioni e le baseline private, con backup protetti e
verificati. Pianificare audit distinti (ad esempio sistema dopo manutenzione,
sito dopo deploy e configurazioni DB dopo cambi amministrativi) senza
condividere candidati o basi di fiducia. Un perimetro escluso non viene
controllato: più profili non equivalgono a copertura completa.
