# Dispositivi

Chi usa nodusDNS e con quali regole. Se ti basta filtrare tutta la casa allo stesso modo, collega il router e puoi saltare questa sezione.

## Elenco e ID
Ogni dispositivo che aggiungi riceve un **ID**, cioè indirizzi DNS cifrati tutti suoi:

```
DoH   https://dns.tuodominio.it/dns-query/<id>
DoT   <id>.dns.tuodominio.it
DoQ   quic://<id>.dns.tuodominio.it
```

nodusDNS lo riconosce anche se cambia IP e, se lo permetti, anche fuori casa.

1. In [Dispositivi](/devices) scrivi un nome, scegli etichetta e profilo, e premi "Aggiungi".
2. Apri "Indirizzi e regole" e copia l'indirizzo adatto: DoH per router, browser, Windows e iPhone; DoT per Android.
3. Incollalo nel dispositivo. Trovi anche i comandi pronti per MikroTik e il profilo per iPhone, iPad e Mac.

Per DoT e DoQ con ID serve un certificato con il jolly (`*.dns.tuodominio.it`). DoH funziona senza.

> Con DoT e DoQ l'ID viaggia **in chiaro**, dentro il nome del server (SNI): chi vede il traffico, per esempio il Wi-Fi di un albergo o l'operatore, può leggerlo e usarlo come se fosse il tuo dispositivo. Con DoH l'ID sta nel percorso dell'indirizzo, che viaggia cifrato. Per i dispositivi importanti e per quelli che usi fuori casa scegli DoH. Su Android il "DNS privato" usa solo DoT: se ti serve DoH usa un'app o il browser con DoH. Se pensi che un ID sia stato letto, premi "Nuovo ID".

> L'ID vale come una password. Se finisce in mani sbagliate premi "Nuovo ID": il vecchio smette di funzionare. L'interruttore "Attivo" invece lo sospende.

### MAC o IP
Servono solo per i dispositivi che usano il DNS classico dato dal router. Il MAC è meglio, perché non cambia, ma funziona solo se nodusDNS è nella stessa rete locale. Con l'IP, prenotalo nel router.

## Etichette
L'etichetta dice a quale zona appartiene un dispositivo, come Casa o Ospiti. Decide se vede gli indirizzi interni delle [zone locali](/manual/resolution#local-zones) o quelli esterni. "Secondo la rete" la sceglie dall'indirizzo. Si creano in [Impostazioni › Sicurezza](/settings/security).

## Dispositivi rilevati
Chi ha usato il DNS nelle ultime 24 ore e non è ancora in elenco. "Aggiungi" compila il modulo per te. Se non sai qual è, apri un sito dal dispositivo e aggiorna la pagina: sale in cima.

- **altra rete**: è dietro un router o su Internet, quindi il MAC non si vede.
- **privato**: MAC inventato dal telefono. Nelle impostazioni Wi-Fi del telefono tienilo fisso per la rete di casa.

## Profili e orari
Un [profilo](/devices/profiles) aggiunge regole a un gruppo di dispositivi, per esempio Bambini.

- **Servizi**: ognuno può seguire la rete, essere bloccato o essere permesso. Vedi [sotto](#inherited-blocked-allowed).
- **Domini bloccati** e **Domini sempre permessi**: valgono solo per il profilo.
- **Ricerca sicura**: solo per il profilo.
- **Usa anche i blocchi di tutta la rete**: di solito tienilo acceso.
- **Orari**: giorni, ora di inizio e di fine, e cosa bloccare. Una fascia può finire il giorno dopo, per esempio 21:30–07:00.

Esempio "Bambini": blocca tutto dalle 21:30 alle 07:00, e i social "negli orari" dalle 14:00 alle 17:00.

Quando un profilo blocca tutto, le zone locali e i domini sempre permessi funzionano lo stesso. Le pagine già aperte possono andare avanti qualche minuto. La pausa nella pagina del profilo vale solo per i suoi dispositivi.

> Controlla il fuso orario in fondo alla pagina Profili: i server in affitto di solito usano UTC, una o due ore indietro.

### Ereditato, Bloccato, Permesso
Nel profilo ogni servizio ha una scelta:

| Scelta | Cosa succede ai dispositivi del profilo |
|---|---|
| Ereditato | vale la pagina [Servizi](/services), cioè tutta la rete. Accanto leggi lo stato di adesso: bloccato o permesso |
| Bloccato | sempre bloccato, anche se sulla rete è permesso |
| Bloccato negli orari | bloccato solo nelle fasce di questo profilo; fuori da quelle segue la rete |
| Permesso | funziona, anche se sulla rete è bloccato |

Esempio: blocchi TikTok in Servizi, quindi per tutta la casa. Nel profilo "Ragazzi" lo metti su Permesso: i loro dispositivi lo aprono, gli altri no.

"Permesso" vince sui blocchi della rete: servizi, liste, regole personali, plugin e anti-aggiramento. Non vince su ciò che decide il profilo stesso: un dominio bloccato nel profilo resta bloccato, una fascia che blocca tutto blocca anche i servizi permessi, e la ricerca sicura resta accesa. Se due servizi usano lo stesso dominio, uno Bloccato e uno Permesso, vince Bloccato.

Per provare: salva, aspetta 30 secondi, poi apri il servizio dal dispositivo in una finestra anonima, o chiudi e riapri l'app.

## Dispositivi seguiti
[Avvisa](/settings/watched) se il dispositivo di un bambino o di un ragazzo non fa richieste da troppe ore: può essere spento, fuori casa, oppure qualcuno gli ha cambiato il DNS. nodusDNS ricorda solo l'ora dell'ultima richiesta.

Sceglilo dall'[elenco](/devices): viene riconosciuto da ID, MAC o IP, come per i profili. Con l'ID è seguito anche sulla rete mobile; con il solo MAC o IP, le sue richieste sulla rete mobile non si vedono. Se lo spegni nell'elenco non viene seguito, e se lo elimini lì sparisce anche da qui.

Un dispositivo che non è nell'elenco si può seguire solo con l'indirizzo IP: allora deve essere fisso, quindi prenotalo nel router.

La soglia predefinita è 24 ore. Per ricevere l'avviso sul telefono attiva un canale in [Impostazioni › Avvisi](/settings/alerts).

## Come collegarli
[Questa pagina](/settings/devices) mostra gli indirizzi validi per tutta la rete e le guide per router, Windows, Android, iPhone, Linux, Firefox, Chrome e app AdGuard.

| Sigla | Porta | Per cosa |
|---|---|---|
| DNS classico | 53 | router e dispositivi di casa |
| DoT | 853 TCP | "DNS privato" di Android, Linux |
| DoQ | 853 UDP | app AdGuard |
| DoH | 443 | browser, Windows 11, iPhone, MikroTik |
| DNSCrypt | 5443 | dnscrypt-proxy, OpenWrt; solo dalle tue reti e senza ID |

La pagina mostra solo i protocolli accesi in [Impostazioni › Protocolli](/settings/protocols), con le porte giuste. Se apri l'indirizzo DoH nel browser trovi una pagina che spiega come usarlo: è un buon modo per controllare che il server sia raggiungibile.

### Firefox
In Impostazioni › Privacy e sicurezza › DNS su HTTPS scegli Personalizzato e scrivi l'indirizzo DoH. Poi decidi se lasciare la spunta su "Avvisa sempre se il DNS sicuro non è disponibile":

| Spunta | Nomi di casa | Siti bloccati | Se nodusDNS non risponde |
|---|---|---|---|
| Tolta | si aprono, se li conosce il DNS del computer | restano bloccati | Firefox usa il DNS del computer, senza i filtri di nodusDNS |
| Messa | non si aprono, se non li aggiungi in "Gestisci eccezioni" | restano bloccati | Firefox si ferma e avvisa |

Di serie Firefox non accetta indirizzi di casa, come `192.168.1.10`, da un DNS cifrato. Senza la spunta li chiede al DNS del computer.

Se vuoi che i filtri valgano sempre, lascia la spunta e aggiungi la tua zona, per esempio `casa.lan`, in "Gestisci eccezioni".

> Se su un sito bloccato premi "Continua sempre per questo sito", Firefox lo aggiunge alle eccezioni e da quel momento salta nodusDNS. Per bloccarlo di nuovo toglilo da "Gestisci eccezioni".

### Firefox con un nome di casa
Se il nome del server esiste solo nella tua rete, o il certificato è della tua autorità, controlla due cose:

1. Il computer deve saper trovare quel nome: usa nodusDNS come DNS di sistema e crea il nome in una [zona locale](/manual/resolution#local-zones). In alternativa apri `about:config` e scrivi l'IP di nodusDNS in `network.trr.bootstrapAddr` (nelle versioni vecchie si chiamava `network.trr.bootstrapAddress`).
2. Firefox deve fidarsi del certificato: in Impostazioni › Privacy e sicurezza › Certificati importa la tua autorità (CA).

### Firefox con policies.json
Per utenti esperti, o per chi segue più computer. `policies.json` è un file che Firefox legge all'avvio: imposta da solo l'indirizzo DoH e le eccezioni, e l'utente non può cambiarli. Vale per Firefox su Windows, Mac e Linux, non su telefoni e tablet.

In [Come collegarli](/settings/devices#firefox) scegli:

- **Regole di**: un dispositivo mette il suo ID nell'indirizzo, così valgono il suo profilo e i suoi orari. "Tutta la rete" usa l'indirizzo senza ID.
- **Se nodusDNS non risponde**: Firefox si ferma, e i filtri valgono sempre, oppure usa il DNS del computer. Per un portatile che esce di casa scegli la prima solo se nodusDNS è raggiungibile anche da fuori.
- **Chi usa Firefox**: può cambiare l'impostazione o no.

Il file scaricato è fatto così:

```
{
  "policies": {
    "DNSOverHTTPS": {
      "Enabled": true,
      "ProviderURL": "https://dns.tuodominio.it/dns-query/<id>",
      "Locked": true,
      "ExcludedDomains": ["casa.lan"],
      "Fallback": false
    }
  }
}
```

Le eccezioni sono i nomi di casa: zone locali, inoltri condizionali e nomi singoli, sottodomini compresi. Firefox li chiede al DNS del computer, che deve conoscerli: di solito è nodusDNS, dato dal router.

Mettilo qui, con i permessi di amministratore. Se la cartella non c'è, creala:

| Sistema | Dove va il file |
|---|---|
| Windows | `C:\Program Files\Mozilla Firefox\distribution\policies.json` |
| Linux | `/etc/firefox/policies/policies.json` |
| Mac | `/Applications/Firefox.app/Contents/Resources/distribution/policies.json` |

1. Se un `policies.json` c'è già, non sostituirlo: copia dentro solo la parte `DNSOverHTTPS`.
2. Chiudi Firefox del tutto e riaprilo.
3. Apri `about:policies`: in "Attive" deve comparire `DNSOverHTTPS`. Se c'è un errore lo trovi nella stessa pagina.

Su Windows le policy di gruppo (GPO) vincono sul file. Sul Mac un aggiornamento di Firefox può togliere il file: controlla dopo ogni aggiornamento.

### Prove per Firefox
Usa una finestra anonima e siti che non hai mai aperto, altrimenti vedi risposte già in memoria.

1. Un sito normale si apre.
2. Un sito bloccato non si apre.
3. Un nome di casa, per esempio `nas.casa.lan`, si apre.
4. In `about:networking#dns` il sito normale ha "true" nella colonna TRR, cioè DNS cifrato. Il nome di casa ha "false".
5. Se hai scelto un dispositivo, accendi il [registro temporaneo](/manual/resolution#temporary-log): le richieste hanno il suo nome e il protocollo DoH.

> L'ID nel file vale come una password, e chi usa quel computer può leggerlo. Se esce da casa tua premi "Nuovo ID" e scarica di nuovo il file. Scaricalo di nuovo anche quando aggiungi una zona locale.

Per tornare indietro cancella il file e riavvia Firefox.
