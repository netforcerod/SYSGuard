# SYSGuard v2.4.7 — Packaging Debian

La procedura seguente riguarda il candidato 2.4.7-1. Installazione e
pubblicazione operative sono subordinate ai gate dedicati; la release
stabile rimane 2.4.6-1 fino alla pubblicazione. Il candidato aggiunge
`--check-aide`, i comandi canonici CLI e lo schema JSON v5.
I comandi storici restano alias.

## Build e installazione nuova

Da sorgenti verificati, senza sudo:

```sh
stage=$(mktemp -d)
python3 -I -B packaging/build-deb.py --output "$stage/sysguard_2.4.7-1_all.deb"
dpkg-deb --info "$stage/sysguard_2.4.7-1_all.deb"
sha256sum "$stage/sysguard_2.4.7-1_all.deb"
```

Per una installazione nuova, dopo aver verificato provenienza e checksum
del pacchetto pubblicato e l'assenza di una precedente installazione manuale:

```sh
sudo apt install "$stage/sysguard_2.4.7-1_all.deb"
sysguard-v2 --version
sudo sysguard-v2 --check-doctor --plan
```

APT installa i requisiti essenziali; i singoli scanner sono suggeriti,
da scegliere in base al perimetro e alla piattaforma. Nessuna modifica
automatica alle loro configurazioni. Verificare anche la configurazione
nativa, in particolare prima di generare baseline o aggiornare proprietà.
Per un sistema già dotato di una installazione manuale non usare questa
procedura senza backup, migrazione e rollback espliciti. Il preinst
rifiuta la precedente CLI, non effettua migrazioni automatiche.

La proiezione finale usa i manifest v2.4.7 e le versioni già presenti
nei sorgenti e manuali; non riscrive a build time la versione applicativa.
Il contatto maintainer è maintainer@sysguard.dev. Il pacchetto 2.4.7-1
include gli schemi JSON v1, v2, v3 e v5.
Il layout, i tre conffile e il preinst restano invariati rispetto alla
2.4.6-1. Se dpkg propone la sostituzione di una configurazione personalizzata,
esaminare le differenze e conservare la configurazione locale salvo
decisione esplicita.
Per aggiornare da 2.4.6-1, verificare backup e pacchetto precedente,
poi usare APT come per un normale upgrade (non una nuova migrazione).
Consultare [aggiornamento e rollback](../docs/AGGIORNAMENTO-ROLLBACK.md).
I paragrafi D1–E2 seguenti documentano lo sviluppo dei candidati storici.


## D1 — layout e ciclo di vita

- Nome previsto `sysguard`, versione `2.4.4-1`, architettura `all`
  (script indipendenti dall'architettura, collaudo operativo x86_64).
- CLI /usr/bin/sysguard-v2, helper /usr/lib/sysguard, configurazioni
  /etc/sysguard, manuali /usr/share/man, completion /usr/share/bash-completion,
  documentazione /usr/share/doc/sysguard.
- Dati /var/lib/sysguard, log /var/log, lock /run/sysguard invariati.
- Dipendenze essenziali distinte dai moduli opzionali; la matrice finale
  del control e il comportamento su Debian/Ubuntu saranno testati in D3/E.
- Non installare o spostare file in /usr/local attraverso dpkg o i suoi
  script. Migrazione manuale, esplicita e reversibile dell'installazione
  esistente. Rilevare lo shadowing della CLI nel PATH; non cancellare o
  sovrascrivere l'installazione manuale nell'installer.
- Nessun audit, inizializzazione, promozione, aggiornamento database scanner,
  schedulazione automatica o modifica di configurazioni native durante
  installazione, upgrade, rimozione o purge.
- Preservare database AIDE (anche multiprofilo), backup, log e report.
  Definire nel packaging il trattamento dei conffile e della configurazione
  iniziale AIDE: modello esplicito, non una baseline preconfezionata.
  Una migrazione deve verificare il contenuto, non soltanto copiare nomi.

## D2 — proiezione verificata

I sorgenti manuali restano identici a quelli approvati in C3.
Una proiezione deterministica a build time mappa i percorsi, senza fallback
da /etc/sysguard a /usr/local/etc/sysguard e senza variabili d'ambiente
che selezionino configurazioni o helper operativi. Vengono controllate
le occorrenze esatte ammesse di ogni riferimento a /usr/local; ogni
riferimento inatteso blocca il build. Nessuna copia ricorsiva alla cieca.

Il validatore Lynis storico viene incluso con hash verificato, modo 0644:
codice AWK pubblico, non dati operativi. I permessi del validatore
dell'installazione attuale non vengono alterati. La proiezione contiene
36 file runtime elencati nel manifest di sviluppo, 4 manuali, 1 validatore.
I modi dei file sono espliciti. La directory di staging è privata;
la normalizzazione dei metadati directory e ownership dell'archivio
deb avverrà in D3. I manifest stabili v243 non vengono modificati.

Eseguire da sorgenti verificati, senza sudo:

```sh
python3 -I -B tests/packaging/test-layout.py
stage=$(mktemp -d)
python3 -I -B packaging/sysguard-layout.py --output "$stage/payload"
(cd "$stage/payload" && sha256sum -c PAYLOAD-DEB.sha256)
```

PAYLOAD-DEB.sha256 è un manifest di laboratorio, non un file da
installare alla radice del sistema. Il payload prodotto non contiene
configurazioni, database, log, lock, control, documentazione finale o
script maintainer. I manuali proiettati hanno ancora la versione stabile
precedente; versione e contenuto saranno allineati in D3, prima del build.
Non eseguire audit dal payload proiettato sul sistema reale.

## D3 — primo pacchetto RC1

Build binario locale e riproducibile a parita di strumenti e sorgenti.
Il pacchetto laboratorio ha versione Debian 2.4.4~rc1-1 (precede 2.4.4-1);
la CLI e le pagine man proiettate riportano 2.4.4-rc1. Il runtime
manuale e il manifest stabile non vengono modificati. La pagina man
1 documenta anche --plan. I quattro manuali sono compressi nel .deb.

Il pacchetto contiene 48 file dati; proprietari numerici root:root,
directory 0755, file 0644 salvo CLI e classificatore 0755. Tre conffile
di esempio in /etc/sysguard; nessuna whitelist attiva. Il modello AIDE
richiede revisione dell'amministratore, directory dati predisposte e
inizializzazione esplicita, senza auto-promozione. Da verificare con AIDE
nativo sulle piattaforme obiettivo. Nessun dato operativo e posseduto dal
pacchetto. Il solo preinst rifiuta una CLI manuale esistente (anche link
pendente), senza modificarla. Non installare questo RC su NetForce.

Il contatto Maintainer e un segnaposto di laboratorio: non pubblicare
questo artefatto. Concordare il contatto pubblico prima della release.
Licenza GPLv3-only, con riferimento alla copia di GPL-3 in common-licenses
e attribuzione in copyright. Gli scanner non sono inclusi.

Collaudo rootless:
```sh
python3 -I -B tests/packaging/test-deb.py
stage=$(mktemp -d)
python3 -I -B packaging/build-deb.py --output "$stage/sysguard_2.4.4~rc2-1_all.deb"
TMPDIR="$stage" dpkg-deb --info "$stage/sysguard_2.4.4~rc2-1_all.deb"
dpkg-deb --contents "$stage/sysguard_2.4.4~rc2-1_all.deb"
sha256sum "$stage/sysguard_2.4.4~rc2-1_all.deb"
```

D3 ispeziona gli archivi dati/control, permessi, conffile, metadati,
versioni, copertura man, riproducibilita a parita di toolchain e
preinst in fixture. D4 verifichera installazione pulita e comportamento
nativo; D5 rimozione/upgrade/purge; D6 migrazione su installazione manuale.

## E2 — RC2
Il probe TLS riconosce le CA indicizzate in capath con caricamento differito.
L'evidenza locale non attesta la catena di un server remoto. Il probe non
modifica lo store o il contesto di audit e non effettua connessioni.
Se la verifica dell'indice non e conclusiva, restituisce UNVERIFIED.
Il candidato storico E2 era 2.4.4~rc2-1 (CLI 2.4.4-rc2).
