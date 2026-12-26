# Contribuire

La partecipazione segue il [Codice di condotta](CODE_OF_CONDUCT.md).
Proporre modifiche circoscritte e testabili, con descrizione del perimetro
e degli eventuali cambiamenti di comportamento. Preservare i codici di
uscita, il significato delle metriche e la compatibilità documentata.
Usare solo fixture sintetiche; non allegare log, database, configurazioni
operative, segreti o dati di host reali. Eseguire i gate indicati in
docs/COLLAUDO.md. Aggiornare documentazione e test insieme al codice.

Collocare i nuovi test in `tests/`, nella suite pertinente, e aggiornare
il relativo runner quando necessario. La [guida alle suite](tests/README.md)
descrive il perimetro del gate e i collaudi separati.
