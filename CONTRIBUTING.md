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

## Utilizzo dell'intelligenza artificiale

Il progetto ammette l'utilizzo di strumenti di intelligenza artificiale
a supporto della progettazione, dello sviluppo, della revisione del codice,
della documentazione e dei collaudi.

I contributi realizzati con il supporto dell'AI devono rispettare gli
stessi requisiti qualitativi, tecnici e di sicurezza applicati agli altri
contributi.

In particolare:

- Comprendere e revisionare il codice proposto prima della sua integrazione.
- Verificare le informazioni tecniche e la compatibilità con i contratti applicativi.
- Eseguire i test pertinenti e documentarne il perimetro.
- Rispettare le licenze e le attribuzioni del codice.
- Non trasmettere agli strumenti AI credenziali, segreti o dati operativi riservati.
- Dichiarare il contributo significativo dell'AI quando rilevante per la revisione.

L'utilizzo dell'intelligenza artificiale non sostituisce la responsabilità
del contributore, la revisione tecnica o le procedure di validazione
del progetto.
