# Blocklist

Decide quali domini bloccare per tutta la rete. Ha due schede: Liste, con gli elenchi già pronti, e Regole personali, con quello che aggiungi tu. Le modifiche sono attive entro 30 secondi.

## Questo dominio è bloccato?
Scrivi un dominio, per esempio `www.youtube.com`. nodusDNS dice se passa o no, e quale lista, servizio o regola lo blocca. È il primo posto dove guardare quando un sito non va.

## Liste
Accendi e spegni le liste con l'interruttore. Di base sono attive **HaGeZi Pro** (pubblicità e tracker) e **HaGeZi TIF** (malware, phishing e truffe).

| Se vuoi | Accendi |
|---|---|
| meno siti che danno problemi | HaGeZi Light o Normal, al posto di Pro |
| bloccare di più | HaGeZi Pro++, al posto di Pro |
| bloccare le scommesse | HaGeZi Gambling |
| bloccare i contenuti per adulti | HaGeZi NSFW oppure OISD NSFW |

Tieni accesa una sola lista per la pubblicità: due insieme usano più memoria e bloccano quasi gli stessi domini.

### Aggiungere una lista
Incolla l'indirizzo e premi "Aggiungi lista". Il formato automatico riconosce file hosts, elenchi di domini e sintassi AdBlock. Scegli "espressioni regolari" solo per le liste regex di Pi-hole.

"Righe ignorate" conta le righe che non riguardano il DNS. Se sono quasi tutte, il formato è sbagliato.

### Aggiornamento e limite
- **Riscarica le liste**: ogni quante ore. "Riscarica ora" lo fa subito.
- **Limite di domini**: protegge la memoria. Una lista che lo fa superare resta spenta. Lascialo vuoto per il valore automatico, calcolato sulla RAM.

## Blocchi personali ed eccezioni
Nella scheda [Regole personali](/blocklist/rules).

- **Blocchi personali**: domini da bloccare sempre, sottodomini compresi.
- **Eccezioni**: domini da lasciar passare sempre. Vincono su tutto il resto.

Per sbloccare un sito, cerca il suo nome in "Questo dominio è bloccato?" e aggiungilo alle eccezioni.

## Regole AdBlock
Per i casi che un semplice dominio non copre. Una regola per riga:

- `||esempio.it^` blocca il dominio e i sottodomini.
- `@@||shop.esempio.it^` lo permette, anche se è in una lista.
- `||ads*.esempio.com^` usa `*` al posto di qualsiasi testo.
- `/^ads?[0-9]+\./` è un'espressione regolare sul nome.

Le regole con `*` e le espressioni regolari possono essere al massimo 2000, liste comprese.

## Chi vince
Quando più regole riguardano lo stesso dominio, vince la prima di questo elenco:

1. le tue eccezioni;
2. i tuoi blocchi e i servizi bloccati;
3. le eccezioni (`@@`) dentro le liste;
4. le liste.

## Dove sono le altre protezioni
- Cosa ricevono i dispositivi quando un dominio è bloccato: [Impostazioni › Generale](/manual/settings#general).
- Protezione anti-aggiramento: [Impostazioni › Sicurezza](/manual/settings#security).
