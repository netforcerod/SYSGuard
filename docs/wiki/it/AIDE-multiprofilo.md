# AIDE multiprofilo

**Italiano** · [English](../en/AIDE-multiprofile.md)

L'integrità non deve essere necessariamente un unico perimetro di controllo.
SYSGuard permette di mantenere configurazioni e basi di fiducia indipendenti,
ad esempio per il sistema operativo, il sito web o le configurazioni di un
database. La selezione riguarda un profilo per esecuzione, non un audit
simultaneo di tutti i profili.

## Controllo esclusivo (v2.4.7)

```bash
sudo sysguard-v2 --check-aide --conf-aide=legacy --report
sudo sysguard-v2 --check-aide --conf-aide=/etc/sysguard/aide-website.conf --report --report-format=json
```

Gli esempi sono alternativi e richiedono un profilo con baseline verificabile.
Non avviano altri scanner; nessuna inizializzazione, aggiornamento o promozione
è implicita. Il JSON dell'audit AIDE usa lo schema 5. Per la manutenzione usare
`--aide-list-profiles`, `--aide-init`, `--aide-update`, `--aide-compare` e
`--aide-promote` secondo lo stato del profilo e solo dopo le verifiche pertinenti.
I nomi precedenti rimangono alias.

## Esempi di perimetro

| Profilo | Esempio di perimetro |
|---|---|
| System | File e configurazioni selezionati del sistema operativo |
| Website | Contenuti web e configurazioni applicative |
| Database | Configurazioni database e script amministrativi |

## Approfondimenti

- [Guida AIDE multiprofilo con schema visivo](https://github.com/netforcerod/SYSGuard/blob/main/docs/AIDE-MULTIPROFILO.md)
- [Esempi dei file di configurazione](https://github.com/netforcerod/SYSGuard/tree/main/docs/examples/aide)
- [Manuale sysguard-aide(7), sorgente](https://github.com/netforcerod/SYSGuard/blob/main/usr/local/share/man/man7/sysguard-aide.7)
- [Prima installazione AIDE e ciclo operativo](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#prima-installazione-aide-pacchetto-debian)

## Principi operativi

Revisionare ogni perimetro prima della prima inizializzazione, mantenere
separati candidati e baseline e verificare le differenze prima della
promozione esplicita. Il profilo legacy rimane disponibile; un profilo
alternativo non sovrascrive i database degli altri profili.

Gli esempi relativi ai database riguardano configurazioni e script
amministrativi, non la consistenza dei dati attivi. Perimetri esclusi non
sono controllati; più profili non implicano copertura completa.
