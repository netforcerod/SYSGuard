# Report e diagnostica

**Italiano** · [English](../en/Reports-and-diagnostics.md)

Il riepilogo SYSGuard permette di distinguere gli esiti operativi dalle
evidenze dei backend; i report non costituiscono una certificazione di sicurezza.

## Scegliere cosa consultare

- [Report operatore: formati TXT e JSON, destinazioni e privilegi](https://github.com/netforcerod/SYSGuard/blob/main/docs/REPORT-OPERATORE.md)
- [Log principale e archivi analitici](https://github.com/netforcerod/SYSGuard/blob/main/docs/LOG-DETTAGLI.md)
- [Codici e interpretazione degli esiti](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#interpretare-il-risultato-e-consultare-le-evidenze)
- [Manuale sysguard-report(7), sorgente](https://github.com/netforcerod/SYSGuard/blob/main/usr/local/share/man/man7/sysguard-report.7)
- [Schema JSON 1](https://github.com/netforcerod/SYSGuard/blob/main/REPORT-SCHEMA-v1.json) · [Schema JSON 2](https://github.com/netforcerod/SYSGuard/blob/main/REPORT-SCHEMA-v2.json) · [Schema JSON 3](https://github.com/netforcerod/SYSGuard/blob/main/REPORT-SCHEMA-v3.json)

Il report JSON di `--check-hardening` usa lo schema 3, con rkhunter
e Lynis richiesti e i quattro moduli rimanenti esplicitamente fuori
perimetro (NOT_REQUESTED). Per le altre modalità rimangono gli
schemi 1 e 2: scegliere lo schema in base a `schema_version`.

Un avviso non è automaticamente una compromissione, ma non va considerato
legittimo senza indagine. Un errore operativo o una copertura incompleta non
sono risultati positivi. Gli identificativi TEMP Debian non sono CVE;
la correlazione è informativa e non equivale al confronto tra pacchetti e versioni.

Il riepilogo è un punto di partenza: per indagare i rilievi consultare le
evidenze native e gli archivi di dettaglio, rispettando i loro permessi.
