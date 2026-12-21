# Matrice di collaudo Fase D (pre-RC1)

Evidenza: esiti riportati dall'operatore, 21 dicembre 2026.
Payload sorgente fase C:
a03e5b61c8a3c0da442e0902ce8324a25c44ab4a5f3b811a5097f20842bedff6

| Piattaforma | Ambiente | Regressione offline | Schema JSON | Manuali |
|---|---|---|---|---|
| Debian 12 | host | PASS | gate superato | PASS |
| Debian 13 | container | PASS | PASS | PASS |
| Ubuntu 22.04 | container | PASS | PASS | PASS |
| Ubuntu 24.04 | container | PASS | PASS | PASS |
| Ubuntu 26.04 | container | PASS | PASS | PASS |

Gate obbligatorio: 16 gruppi, 1484 casi cumulativi, non unici.
Schema JSON: 10 casi separati. Test manuali: quattro pagine, 26 opzioni CLI.
Ubuntu 22.04: regressione e schema superati insieme, manuali verificati
separatamente nell'immagine derivata. I primi fallimenti sono stati
diagnosticati (fixture AWK non leggibile, jsonschema 3.2.0, stub man).
Il contenuto dei file applicativi non è stato modificato nella fase D.

Questi sono collaudi offline con fixture, non audit operativi su host.
La RC1 richiede un nuovo gate offline e audit operativo in staging.

RC1: l'operatore ha riportato codice 0 per il gate offline sull'host Debian 12
e codice 0 per il successivo collaudo operativo in staging (audit offline,
online, report JSON, validatore Lynis, integrità, temporanei e lock).

Release stabile v2.4.1: aggiornamento e collaudo operativo finale
completati con codice 0, manuali installati verificati dall'operatore.
