# Cruscotto

La pagina iniziale: quante richieste arrivano, quante vengono bloccate e se tutto funziona. Si aggiorna da sola ogni 10 secondi.

## Numeri in alto
- **Richieste**: arrivate da tutti i dispositivi da quando nodusDNS è partito.
- **Bloccate** e **Quota bloccata**: quante hanno ricevuto il blocco. La quota cambia molto da casa a casa, non c'è un valore giusto.
- **Domini in blocklist**: domini diversi nelle liste accese. Ognuno blocca anche i suoi sottodomini.
- **Client nelle 24 ore**: dispositivi distinti, e quanti non sono nell'elenco [Dispositivi](/devices).

## Pausa del blocco
"Sospendi il blocco per" 5 minuti, 30 minuti o 1 ora serve quando un sito non funziona e vuoi capire se dipende dai filtri. Riparte da solo, oppure con "Riattiva ora".

Vale per tutta la rete e ferma liste, servizi, blocchi personali e plugin. Le regole proprie dei profili, per esempio gli orari dei bambini, restano attive: si sospendono dalla pagina del profilo.

## Grafici e classifiche
- **Ultime 24 ore**: una barra ogni 30 minuti. Resta anche dopo un riavvio.
- **Ultimi 30 giorni**: solo i totali del giorno.
- **Domini più richiesti** e **Domini bloccati**: le classifiche dall'avvio.
- **Client più attivi**: si accende o si spegne in [Impostazioni › Sicurezza](/settings/security#client).
- **Per tipo di richiesta**: A è un indirizzo IPv4, AAAA un IPv6, HTTPS i parametri di collegamento di un sito.

## Cosa resta registrato
Di serie nodusDNS non tiene un registro di chi ha visitato cosa. Un amministratore può accendere un [registro temporaneo](/manual/resolution#temporary-log), che sta solo in memoria e si spegne da solo. Classifiche e client stanno solo in memoria e spariscono al riavvio. Su disco nodusDNS salva i totali di ogni giorno e, per 8 giorni, quelli di ogni mezz'ora: solo numeri. Dei [dispositivi seguiti](/settings/watched) salva anche l'ora dell'ultima richiesta, mai i domini.

## Stato del servizio
Ogni minuto nodusDNS controlla DNS, Recursor, Internet, liste, certificato, spazio su disco e copie di backup. Un problema compare qui in rosso e, se hai attivato un canale, arriva anche come [avviso](/manual/settings#alerts).

Nei primi 3 minuti dopo l'avvio vedi "in avvio": è normale.
