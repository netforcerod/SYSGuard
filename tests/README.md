# Suite di collaudo SYSGuard

Eseguire dalla radice del repository, come utente non privilegiato.
I test sono separati dal payload applicativo e dal packaging.

```bash
python3 -I tests/meta/test-repository-layout.py
python3 -I tests/run-all.py
python3 -I tests/documentation/test-manuals.py --require-render
```

| Directory | Responsabilità |
|---|---|
| `aide/` | Contratto dei profili, database, ciclo e inventario |
| `cli/` | Codici di uscita, versione, colori, progress, segnali e dispatch CLI |
| `configuration/` | Preflight, configurazioni, piano audit e dispatcher |
| `dependencies/` | Requisiti, probe, Doctor e helper di laboratorio |
| `deploy/` | Collaudi sintetici dei deploy storici |
| `documentation/` | Struttura, copertura e rendering dei manuali |
| `historical/` | Fixture storiche e relativo runner |
| `lynis/` | Configurazione, comportamento e normalizzazione log |
| `meta/` | Verifiche del gate e struttura del repository |
| `packaging/` | Proiezione e verifica del pacchetto, manifest |
| `platform/` | Rilevamento piattaforma, moduli e runner piattaforma |
| `reporting/` | Report, pubblicazione, archivi analitici e laboratorio |
| `rkhunter/` | Configurazione, warning e codici di uscita |
| `vulnerability/` | Classificatore, OVAL, correlazione e integrazione |

Per il candidato v2.4.7 sono state integrate sette nuove suite permanenti
(144 test distinti all'interno delle rispettive suite): normalizzazione CLI,
piano, report e dispatch AIDE esclusivo, selettori vulnerabilità, alias
diagnostici e presentazione CLI. Le sette suite sono registrate nel
runner aggregato della v2.4.7: 48 gruppi e 2193 casi cumulativi,
più 26 casi schema JSON storico (dipendenza sviluppo). Lo schema v5
è verificato nella suite permanente del report AIDE esclusivo.
La regressione integrale resta un gate di rilascio.

Il runner integrale della v2.4.6 verificava 41 gruppi e 2049 casi
cumulativi, più 26 casi schema JSON (dipendenza sviluppo).
Il gate della v2.4.5 comprendeva 37 gruppi e 1989 casi cumulativi,
più 15 casi schema JSON.
I gruppi possono sovrapporsi: questi non sono conteggi di test unici.
Il controllo strutturale e il rendering dei manuali sono verifiche
separate. In CI anche schema JSON e rendering sono obbligatori.

Non spostare nell'albero dei test i componenti operativi, i manuali
installabili o gli strumenti di build e deploy. I test di deploy
storico possono richiedere sorgenti verificati di release precedenti;
non fanno parte del gate integrale. Consultare
[Collaudo](../docs/COLLAUDO.md) e
[Aggiornamento e rollback](../docs/AGGIORNAMENTO-ROLLBACK.md).

Aggiungere nuovi test nell'area pertinente, aggiornando i runner e
`REUSE.toml` quando necessario. Usare fixture sintetiche e non introdurre
log o configurazioni reali, dati operativi o credenziali.
