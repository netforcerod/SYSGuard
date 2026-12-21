# Collaudo

Eseguire dalla radice sorgenti, come utente non privilegiato:

```bash
python3 -I sysguard-run-consolidation.py
python3 -I test-manuals.py --require-render
```

Il primo gate del ramo di sviluppo verifica 17 gruppi, 1494 casi cumulativi (gruppi sovrapposti,
non test unici), più 10 casi opzionali dello schema JSON se jsonschema è
disponibile. Il secondo verifica quattro manuali, copertura CLI e rendering
nativo. I test usano fixture sintetiche e directory temporanee private;
non eseguono scanner reali né installazioni. Il workflow CI proposto rende
obbligatorie anche le dipendenze di sviluppo e il rendering.

Prima di un rilascio rimangono separati: regressione integrale, matrice
Debian/Ubuntu, audit reale, V01 Lynis, preservazione dei dati, lock e
aggiornamento/rollback. I risultati container non equivalgono a quelli
di un host completo. Non allegare al repository log reali o report privati.

## Compatibilità degli ambienti di sviluppo

- Il validatore Lynis di riferimento (fixture) deve essere leggibile
  dall'utente non privilegiato: modo 0644. Non modificare la copia operativa.
- Ubuntu 22.04 dispone di jsonschema 3.2.0 nel laboratorio verificato.
  Per i test Draft 2020-12 è stata utilizzata la versione 4.23.0,
  installata soltanto nell'immagine Docker di sviluppo.
- Nelle immagini Ubuntu minimizzate, verificare che man sia il programma
  reale e non uno stub; la diversione dpkg può rendere disponibile il
  binario reale. Verificare versione, ricerca e output, non soltanto rc.
- Nessuna delle dipendenze di test è un nuovo requisito operativo.
