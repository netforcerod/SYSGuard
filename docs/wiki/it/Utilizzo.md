# Utilizzo di SYSGuard

**Italiano** · [English](../en/Usage.md)

Prima di avviare un audit, scegliere il perimetro, verificare gli strumenti
presenti e le configurazioni applicabili. La diagnostica non è una scansione.

## Percorsi operativi

| Obiettivo | Riferimento |
|---|---|
| Identificare versione e piattaforma | [Informazioni, diagnostica e inventario](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#informazioni-diagnostica-e-inventario) |
| Audit generale o locale | [Audit di sistema](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#audit-di-sistema) |
| Hardening e ricerca rootkit | [Audit dedicato](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#audit-dedicato-hardening-e-ricerca-rootkit) |
| Analizzare le vulnerabilità dei pacchetti | [Audit vulnerabilità](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#audit-vulnerabilità) |
| Scegliere file di configurazione | [Selezione delle configurazioni](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#selezione-delle-configurazioni) |
| Gestire una baseline | [AIDE multiprofilo](AIDE-multiprofilo.md) |
| Interpretare i risultati | [Report e diagnostica](Report-e-diagnostica.md) |

## Riferimento rapido

```bash
sysguard-v2 --version
sysguard-v2 --help
sudo sysguard-v2 --doctor --plan
sudo sysguard-v2 --offline
sudo sysguard-v2 --check-hardening --report
sudo sysguard-v2 --vulnerabilities
sudo sysguard-v2 --vulnerabilities-all
```

La modalità `--check-hardening` esegue soltanto rkhunter e Lynis,
senza AIDE o controlli vulnerabilità online. Supporta configurazioni
specifiche dei due backend e report TXT/JSON (schema 3 per JSON).
Le modalità generale e offline mantengono il proprio perimetro.

Durante le operazioni native più lunghe, un indicatore animato segnala
l'attività nei terminali compatibili; non è una percentuale di avanzamento
e non compare nei log o nei report.

Le modalità online per le vulnerabilità usano i backend applicabili alla
piattaforma e al perimetro richiesto. Consultare la guida prima di scegliere
moduli opzionali, configurazioni o operazioni di manutenzione.

### Riferimenti completi

- [Guida utente e tutti gli esempi CLI](https://github.com/netforcerod/SYSGuard/blob/main/docs/GUIDA-UTENTE.md#riferimento-rapido-cli-ed-esempi-operativi)
- [Manuale sysguard-v2(1), sorgente](https://github.com/netforcerod/SYSGuard/blob/main/usr/local/share/man/man1/sysguard-v2.1)
- [Manuale sysguard.conf(5), sorgente](https://github.com/netforcerod/SYSGuard/blob/main/usr/local/share/man/man5/sysguard.conf.5)

Su un sistema installato, `man 1 sysguard-v2` e `man 5 sysguard.conf` consentono
la consultazione locale quando sono disponibili le pagine man.

La modalità offline esclude il backend vulnerabilità online, ma non impone
isolamento di rete ai motori nativi. Consultare gli stati dei singoli moduli:
un modulo assente o saltato non equivale a un controllo superato.
