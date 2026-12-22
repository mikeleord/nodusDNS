# Risoluzione

Come nodusDNS trova gli indirizzi: a chi chiede, quali domini manda altrove e quali nomi conosce già. Per la maggior parte delle case i valori predefiniti vanno bene. La pagina è riservata agli amministratori.

## Modalità
- **Forwarder**: chiede ai resolver pubblici che scegli, con collegamento cifrato. È la scelta più semplice.
- **Ricorsione completa**: parte dai server radice e non dipende da nessuno. Serve la porta 53 in uscita libera: prima premi "Verifica la ricorsione completa".

## Forwarder
Accendi quelli che vuoi usare: con più di uno attivo, nodusDNS sceglie il più veloce. Per ognuno scegli il protocollo tra quelli che offre:

| Protocollo | Porta in uscita | Quando |
|---|---|---|
| DoT | 853 TCP | la scelta normale |
| DoH | 443 TCP | se la tua rete blocca la porta 853 |
| DoQ | 853 UDP | veloce; lo offrono pochi forwarder |
| DNS classico | 53 | senza cifratura, solo se serve |

Prima di accendere un forwarder o di cambiare protocollo, nodusDNS lo prova. Se non risponde, o se il certificato non è il suo, resta tutto come prima.

Accanto a ognuno vedi come è protetto il collegamento:

- **verificato**: cifrato, e nodusDNS controlla il certificato. Nessuno può fingersi il forwarder.
- **non verificato**: cifrato, ma senza sapere con chi parli. Succede con i DoT aggiunti senza il nome del server.
- **non cifrato**: DNS classico.

### Aggiungere un forwarder
Scrivi il nome del server, per esempio `dns.quad9.net`, oppure l'indirizzo completo, per esempio `https://dns.quad9.net/dns-query`. Gli IP li cerca nodusDNS, oppure li scrivi tu. Poi premi "Prova e aggiungi".

Il DNSSEC lo controlla sempre nodusDNS, con qualunque protocollo.

## Inoltro condizionale
Manda un dominio a un server preciso. Serve soprattutto per i nomi di casa che conosce il router:

| Dominio | Server | Cosa ottieni |
|---|---|---|
| `lan` | `192.168.1.1` | `nas.lan` torna a funzionare |
| `1.168.192.in-addr.arpa` | `192.168.1.1` | i nomi a partire dagli indirizzi 192.168.1.x |

Spunta "dominio privato" se il dominio esiste solo in casa tua.

## DNSSEC e cache
- **DNSSEC**: rifiuta le risposte falsificate.
- **Risposte scadute**: se i server non rispondono, usa per un po' l'ultima risposta valida.
- **DNS64**: solo per reti senza IPv4 con un gateway NAT64. Se non sai cos'è, lascialo spento.
- **Cache**: dopo un cambio di DNS di un sito, togli solo quel dominio. "Svuota tutta" rallenta le risposte per qualche minuto.

## Avanzate
Tempi di attesa, query in uscita e profondità di ricorsione del Recursor. Cambiali solo se sai cosa cerchi. "Valori predefiniti" rimette tutto a posto.

**QNAME minimization** manda ai server esterni solo la parte del nome che serve: tienila attiva.

## Zone locali
Un dominio di casa gestito da nodusDNS, per esempio `casa.lan`.

1. In [Zone locali](/resolution/local-zones) scrivi il nome e premi "Crea zona".
2. Apri "Gestisci record" e aggiungi, per esempio, nome `nas`, tipo A, valore `192.168.1.20`.
3. Dopo pochi secondi `nas.casa.lan` risponde.

I record sono quelli di un normale pannello DNS: A, AAAA, CNAME, MX, TXT, SRV, CAA e altri. Sotto il modulo c'è l'aiuto per il tipo scelto.

> nodusDNS risponde per tutta la zona: i nomi che non scrivi non esistono. Non creare una zona con un dominio pubblico che usi su Internet, usa piuttosto un sottodominio come `casa.example.com`.

### Fuori casa
Per ogni record scegli cosa vede chi ha un'etichetta "valori esterni" o arriva da Internet: niente, lo stesso valore o un altro IP. Così `nas.casa.example.com` può dare l'IP interno in casa e quello pubblico fuori.

### Importare ed esportare
In [Zone locali](/resolution/local-zones) scegli un file e premi "Importa". Il formato si riconosce da solo:

| Formato | Da dove arriva | Note |
|---|---|---|
| BIND | file di zona di un altro server DNS o di un registrar | SOA e NS della zona li scrive nodusDNS; le righe DNSSEC si saltano |
| hosts | righe `IP nome`, come `/etc/hosts` o Pi-hole | i nomi fuori dalle tue zone diventano nomi singoli |
| CSV | un foglio di calcolo | nella prima riga servono almeno `name`, `type` e `value` |

- Se il nome della zona non è nel file, scrivilo accanto. La zona viene creata se manca.
- Di solito i record si aggiungono. Con "Sostituisci i record delle zone nel file" prendono il posto di quelli attuali, solo in quelle zone.
- I record non validi vengono saltati, e il messaggio dice quali e perché. Il limite è 5000 record per file.

Per esportare una zona aprila e scegli BIND, hosts o CSV. "Esporta tutto in CSV" comprende tutte le zone e i nomi singoli. Il CSV è il formato più completo: conserva anche ALIAS, record spenti e la scelta "Fuori casa".

## Nomi singoli
Cambiano un solo nome, anche pubblico, lasciando intatto il resto del dominio. Hanno la precedenza sui filtri e sulle zone locali. L'alias risponde con gli indirizzi di un altro nome.

## Interroga
[Interroga](/resolution/query) fa una richiesta DNS come un dispositivo e mostra la risposta: esito, DNSSEC, record e TTL. Con "Chiedi a" scegli il server, utile per confrontare la risposta filtrata con le altre. "Importa" copia un record in una tua zona locale.

## Registro temporaneo
Il [registro](/resolution/query-log) mostra le singole richieste mentre arrivano: ora, dispositivo, dominio, tipo, protocollo ed esito. Serve a capire perché un sito o un'app non funziona. È spento di serie e lo vedono solo gli amministratori.

1. Scegli quanto deve durare: 5, 15, 30 o 60 minuti. Poi si spegne da solo.
2. Apri il sito o l'app che non funziona.
3. Scegli "solo bloccate" e cerca il dispositivo. Un clic sul dominio ti dice quale lista lo blocca.
4. Aggiungi l'eccezione e premi "Spegni e cancella".

Con "Spegni e tieni" le righe restano ancora un'ora, poi si cancellano. Un riavvio di nodusDNS le cancella subito.

Le righe stanno solo in memoria: mai su disco, nei backup o nell'API. Sono al massimo 5.000, e le nuove prendono il posto delle più vecchie. Finché il registro è acceso, un avviso in alto lo dice a chiunque entri nel pannello. I messaggi del servizio segnano chi lo ha acceso.

> Mostra chi ha visitato cosa. Avvisa chi usa la rete prima di accenderlo e tienilo acceso solo il tempo che serve.

## Registro delle richieste
Il registro temporaneo dura al massimo un'ora. Il Registro delle richieste tiene le richieste per giorni e le mostra dal vivo. È un modulo ufficiale, spento di serie: accendilo in [Plugin](/settings/plugins), poi aprilo da [Risoluzione › Registro](/resolution/query-log).

Per capire perché un'app non funziona:

1. Premi "Guarda dal vivo" e scegli il dispositivo.
2. Apri l'app che non funziona.
3. Scegli "bloccate ed errori". Accanto a ogni richiesta bloccata vedi il motivo: lista di blocco, regola personale o servizio, profilo, plugin, anti-aggiramento, alias, indirizzo privato.
4. Premi "Sblocca": vedi quale lista blocca il dominio e scegli se sbloccarlo per il profilo del dispositivo o per tutta la rete.

"Pausa" ferma l'elenco mentre leggi; le richieste nuove aspettano. "Unisci le ripetute" tiene le richieste uguali in una riga sola, con quante sono e la prima e l'ultima ora.

Lo storico ha gli stessi filtri, più date, tipo, classe, protocollo e codice di risposta. In "Dominio" scrivi una parte del nome, oppure `*.example.com` per un dominio con i suoi sottodomini. CSV e JSON esportano tutte le righe del filtro.

- **Codice di risposta**: `NOERROR` tutto bene, `NXDOMAIN` il nome non esiste, `SERVFAIL` la risposta non si è potuta trovare o verificare.
- **Tempo**: 0 o 1 ms vuol dire quasi sempre che la risposta era in cache.
- **Risposta locale**: data direttamente da nodusDNS, per esempio per una zona locale.

### Cosa salva
Nelle impostazioni in fondo alla pagina scegli:

- quanti giorni tenere: 1, 7, 15 o 30, oltre a oggi;
- lo spazio massimo, all'inizio 500 MB. Quando è pieno si cancella il giorno più vecchio. Se oggi da solo lo riempie, le nuove richieste non vengono salvate e la pagina lo dice;
- solo le richieste bloccate e gli errori, per risparmiare spazio. La vista dal vivo le mostra comunque tutte;
- i dispositivi da registrare, oppure quelli da non registrare mai;
- l'indirizzo IP, che non viene salvato se non lo chiedi. Senza, i dispositivi non riconosciuti compaiono come "sconosciuto".

C'è un file al giorno nella cartella `querylog` dei dati, scritto una volta al minuto: se al server manca la corrente si perde l'ultimo minuto. I file non sono nei backup né nell'API.

Se il disco del server ha meno di 500 MB liberi, il registro smette di salvare e riparte da solo sopra 700 MB. Nessun giorno viene cancellato per questo. Intanto lo storico e la vista dal vivo funzionano, e la pagina conta le richieste non salvate.

Quando il registro è acceso ma non salva, per il disco o per lo spazio massimo, lo vedi anche in [Stato del servizio](/manual/dashboard#service-status) e ricevi un [avviso](/manual/settings#alerts), se hai attivato un canale.

Quando lo spegni, scegli se cancellare tutto o tenere le richieste fino alla scadenza. Da spento non registra niente.

> Mostra chi ha visitato cosa. Avvisa chi usa la rete prima di accenderlo. Finché è acceso, un avviso lo dice a chiunque entri nel pannello.
