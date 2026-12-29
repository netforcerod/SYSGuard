# Architettura

![SYSGuard architecture](assets/sysguard-architecture.svg)

Il diagramma rappresenta l’architettura introdotta fino alla v2.4.5.
La modalità hardening dedicata della v2.4.6 riutilizza questi stessi componenti.
Il candidato v2.4.7 aggiunge l'audit esclusivo AIDE riusando lo stesso ciclo
operativo, senza nuove dipendenze scanner. `--check-doctor --plan`
è un percorso diagnostico separato, non uno scanner. La correlazione
CVE è interna e richiede entrambi i risultati validi su Debian. I dati
AIDE sono persistenti: solo operazioni esplicite gestiscono i candidati
e ne confermano la promozione. Per esempi di separazione dei perimetri,
vedere la [guida AIDE multiprofilo](AIDE-MULTIPROFILO.md).

- CLI Bash: orchestrazione, stato del ciclo di audit, gestione lock, log e indicatore di attività.
- Hardening dedicato: `--check-hardening` seleziona rkhunter e Lynis
  riusando i motori e i contratti esistenti, senza introdurre nuovi scanner.
- Integrità dedicata: `--check-aide` richiede un solo profilo AIDE verificabile;
  tutti gli altri scanner sono fuori perimetro. Il report JSON usa lo schema 5.
- Normalizzazione CLI: i comandi canonici e gli alias storici convergono sul
  medesimo dispatcher; il selettore vulnerabilità è esplicito.
- Helper Python: piattaforma, configurazioni, profili AIDE, classificazione
  debsecan, motore OVAL e correlazione, modello e pubblicazione dei report.
- Scanner esterni: dipendenze native della piattaforma; debsecan su Debian,
  OVAL su Debian/Ubuntu, AIDE, rkhunter, Lynis secondo disponibilità.
- Modello report: uno snapshot condiviso da console, TXT e JSON. Campi non
  disponibili non equivalgono a zero. Le evidenze TEMP sono separate dalle
  CVE e non entrano negli insiemi della correlazione. La correlazione non
  esclude segnalazioni dagli archivi.
- Dati operativi: separati dal codice. Profili, configurazioni, log, report,
  database AIDE e lock non appartengono al repository.
- Pubblicazione operatore: processi dedicati non privilegiati per preflight
  e scrittura; archivio dettagli scanner privato e distinto dal report.

`DEPLOY-MANIFEST.tsv` elenca i 36 file runtime e i modi di destinazione;
`MAN-DEPLOY.tsv` elenca le quattro pagine man. Gli altri file sono sorgenti
di test, fixture o documentazione, non payload di installazione.
Il validatore Lynis AWK storico è un riferimento separato da preservare se
già installato; la sua compatibilità deve essere verificata.

Il pacchetto Debian proietta il payload verificato sui percorsi standard
a build time e include il validatore AWK di riferimento; non legge una
configurazione privata del manutentore. Doctor e preflight utilizzano
un catalogo di requisiti, probe locali, policy di eligibility e un piano
consultivo. Non eseguono il package manager per installare o riparare.
