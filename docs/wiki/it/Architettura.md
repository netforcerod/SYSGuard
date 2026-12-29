# Architettura

**Italiano** · [English](../en/Architecture.md)

SYSGuard è un orchestratore modulare. Il core risolve piattaforma,
configurazioni, dipendenze e perimetro; i backend nativi eseguono i controlli
applicabili; il modello dei report raccoglie gli esiti e documenta eventuali
limiti di copertura o attendibilità.

La modalità hardening dedicata riutilizza rkhunter e Lynis senza
introdurre un nuovo scanner. L'indicatore di attività è separato
dal modello delle evidenze e non modifica i risultati.

La modalità `--check-aide` della v2.4.7 richiede un solo profilo AIDE
e lascia gli altri scanner fuori perimetro. Il normalizzatore CLI
riconduce comandi canonici e alias storici allo stesso dispatcher;
non introduce nuovi motori.

## Approfondimenti tecnici

- [Architettura ufficiale con diagramma](https://github.com/netforcerod/SYSGuard/blob/main/docs/ARCHITETTURA.md)
- [Schema architetturale SVG](https://github.com/netforcerod/SYSGuard/blob/main/docs/assets/sysguard-architecture.svg)
- [AIDE multiprofilo con diagramma](AIDE-multiprofilo.md)
- [Collaudo e perimetro delle verifiche](https://github.com/netforcerod/SYSGuard/blob/main/docs/COLLAUDO.md)
- [Roadmap](https://github.com/netforcerod/SYSGuard/blob/main/docs/ROADMAP.md)

Consultare sempre lo stato della piattaforma e dei moduli effettivamente
presenti. Il collaudo di un container non è equivalente a quello di un host
completo. L'architettura è progettata per esplicitare la copertura, non
per mascherare moduli non eseguibili.
