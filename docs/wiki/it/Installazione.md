# Installazione e aggiornamento

**Italiano** · [English](../en/Installation.md)

SYSGuard utilizza un repository APT ufficiale firmato e un Repository
Installer con un proprio ciclo di versionamento.

## Nuova installazione

1. Verificare che distribuzione e architettura siano tra i target collaudati.
2. Scaricare e verificare l'installer secondo la guida, prima di eseguirlo.
3. Scegliere l'installazione minimale oppure la sola configurazione APT.
4. Verificare la versione e usare Doctor per individuare i moduli disponibili.

- [Guida APT in italiano — procedura verificata](https://github.com/netforcerod/SYSGuard/blob/main/docs/INSTALLATION-APT.it.md)
- [English APT installation guide](https://github.com/netforcerod/SYSGuard/blob/main/docs/INSTALLATION-APT.md)
- [Installer, firma e checksum](https://github.com/netforcerod/SYSGuard/blob/main/docs/INSTALLATION-APT.it.md#repository-installer-v010)

Non eseguire codice ricevuto dalla rete con privilegi root prima di verificarne
integrità e firma con una chiave di identità nota. Gli scanner restano opzionali;
nessuna baseline AIDE viene creata automaticamente.

Per la v2.4.7, usare `sysguard-v2 --check-doctor --plan` e
`sysguard-v2 --check-config` per la diagnostica. Su v2.4.6 usare i nomi
storici `--doctor --plan` e `--config-check`, ancora accettati dalla v2.4.7.
Consultare sempre `sysguard-v2 --version`; Doctor non installa o ripara
automaticamente le dipendenze.

## Download e verifica da terminale

1. [Scaricare script, SHA256, firma e chiave pubblica con curl](https://github.com/netforcerod/SYSGuard/blob/main/docs/INSTALLATION-APT.it.md#2a-download-da-terminale).
2. [Verificare SHA256, fingerprint e firma](https://github.com/netforcerod/SYSGuard/blob/main/docs/INSTALLATION-APT.it.md#2b-verifica-sha256-e-firma) nella stessa directory privata, senza sudo.
3. Ispezionare facoltativamente il codice con `less` prima di eseguirlo.
4. Verificare la versione dell'installer e scegliere l'operazione.

I comandi completi sono nella guida APT. Il download non autorizza da
solo l'esecuzione; un checksum ricevuto insieme al file non ne autentica
la provenienza.

## Installazioni già esistenti

Il bootstrap non aggiorna o reinstalla automaticamente SYSGuard già presente.
Per gli aggiornamenti ordinari usare APT come documentato. Non sovrascrivere una
installazione manuale precedente senza una migrazione esplicita.

- [Packaging e installazione alternativa](https://github.com/netforcerod/SYSGuard/blob/main/packaging/README.md)
- [Aggiornamento e rollback](https://github.com/netforcerod/SYSGuard/blob/main/docs/AGGIORNAMENTO-ROLLBACK.md)
- [Release ufficiali](https://github.com/netforcerod/SYSGuard/releases)

Per la rimozione scegliere consapevolmente tra repository-only removal,
rimozione del solo pacchetto e disinstallazione controllata; la guida documenta
le rispettive conseguenze e i limiti relativi a configurazioni e dati.
