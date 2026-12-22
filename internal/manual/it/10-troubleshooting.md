# Problemi comuni

Le difficoltà più frequenti e cosa fare, partendo dal controllo più semplice.

## Un sito o un'app non funziona
1. Nel [Cruscotto](/) sospendi il blocco per 5 minuti e riprova. Se non cambia nulla, il problema non sono i filtri.
2. Se ora funziona, cerca il dominio in [Blocklist](/blocklist) con "Questo dominio è bloccato?".
3. Aggiungilo alle eccezioni in [Regole personali](/blocklist/rules). Le app usano spesso più domini: guarda anche "Domini bloccati" nel Cruscotto, o accendi il [registro temporaneo](/manual/resolution#temporary-log) per 5 minuti.

Il browser e il telefono ricordano le risposte per qualche minuto: chiudi e riapri l'app.

## La pubblicità si vede ancora
- Il browser usa un suo DNS: spegni "DNS sicuro", oppure inserisci l'indirizzo DoH di nodusDNS. Tieni attiva la protezione anti-aggiramento.
- Il router annuncia un secondo DNS o un DNS IPv6: toglili.
- Il telefono ha una VPN o un "DNS privato" diverso.
- La pubblicità viene dallo stesso dominio dei contenuti, come su YouTube: nessun filtro DNS può toglierla.

## Il browser segnala il certificato
- **Aprendo il pannello**: il certificato è ancora quello provvisorio, oppure stai usando l'IP invece del nome. Vedi [Certificati](/manual/settings#certificates).
- **Aprendo un sito bloccato**: è l'effetto della pagina di blocco su HTTPS, e non si può evitare. Scegli `0.0.0.0` in [Impostazioni › Generale](/settings).

## Il telefono non si collega fuori casa
1. In [Impostazioni › Sicurezza](/settings/security), "DNS cifrato da Internet" deve essere "solo i dispositivi con un ID".
2. Il telefono deve usare il suo indirizzo con ID, non quello della rete.
3. DoT (Android) e DoH devono essere accesi in [Impostazioni › Protocolli](/settings/protocols), e le porte 443 e 853 devono arrivare a nodusDNS dal router o dal firewall.
4. Per Android il certificato deve avere il jolly.

## Un dispositivo fuori casa smette di funzionare
In [Impostazioni › Sicurezza](/settings/security#abuse) guarda "Bloccati adesso". Se c'è il suo indirizzo premi "Sblocca", poi alza la soglia o dagli un [ID](/manual/devices#list-and-ids): chi ha un ID ha soglie proprie, più alte.

Se usi CrowdSec e il telefono ha un indirizzo finito in elenco: con un ID passa solo se in Blocco automatico è tolta "Applica anche a chi usa un dispositivo con un ID". Altrimenti cambia indirizzo (stacca e riattacca i dati 4G, o spegni e riaccendi il modem), oppure collegati alla VPN di casa e premi "Sblocca" nella sezione [CrowdSec](/settings/security#crowdsec). Un ban di CrowdSec dura poche ore (predefinito 4).

## Un nome DDNS non viene ammesso
- Accanto al nome non c'è un indirizzo: il nome è sbagliato, oppure il router non lo aggiorna.
- L'indirizzo c'è ma non è quello di casa: confrontalo con quello che il router mostra come indirizzo Internet. Se sono diversi, il provider usa CGNAT e il DDNS non può funzionare: usa i dispositivi con un ID.

## Tutti i dispositivi hanno lo stesso indirizzo
C'è un proxy davanti a nodusDNS: scrivi il suo indirizzo in [Impostazioni › Protocolli](/manual/settings#protocols). Se invece è il router a fare da DNS per tutti, dai ai dispositivi l'indirizzo di nodusDNS.

## Un forwarder non si accende
nodusDNS lo prova e lo lascia spento se non risponde. Con "non risponde" la tua rete blocca forse la porta 853: scegli DoH. Con un errore sul certificato controlla il nome del server.

## I nomi della rete di casa non funzionano
Nomi come `nas.lan` li conosceva il router. Aggiungi un [inoltro condizionale](/manual/resolution#conditional-forwarding) verso il router, oppure una [zona locale](/manual/resolution#local-zones).

## La porta 53 è occupata
Guarda chi la usa, ferma quel programma (per esempio dnsmasq, Pi-hole o AdGuard Home) e rilancia l'installazione:

```
sudo ss -lntup 'sport = :53'
```

## Alcune liste restano spente
Superano il limite di domini o la memoria libera. Spegni le liste che non servono, oppure aggiungi RAM o [swap](/manual/getting-started#memory-and-swap).

## Dopo un riavvio il DNS è lento
Il Recursor aspetta che la rete sia pronta, fino a un minuto. Se dopo 3 minuti non risolve ancora, nodusDNS lo riavvia da solo.

## Non riesco a entrare
- Troppi tentativi: aspetta qualche minuto, il blocco scade da solo.
- Password persa: usa il [comando dal server](/manual/terminal#forgotten-password).
- Il codice di 6 cifre non viene accettato: controlla l'ora del telefono e del server.
- Telefono perso: usa un codice di recupero, oppure il [comando dal server](/manual/terminal#lost-phone).
- Dopo il ripristino su un altro server di un backup senza "Anche account e certificati", nessun codice di 6 cifre viene accettato: la chiave delle credenziali è diversa. Togli la verifica con il [comando dal server](/manual/terminal#lost-phone) e riattivala.
- nodusDNS non parte e nel log c'è "credentials key": il file `/var/lib/nodusdns/keys/db.key` è rovinato. Rimettilo da un backup con "Anche account e certificati". Se non ce l'hai, cancellalo: al riavvio ne nasce uno nuovo, poi scrivi di nuovo le credenziali di CrowdSec e togli e riattiva la verifica in due passaggi.
- Il pannello non si apre dopo un cambio di porte: aspetta 3 minuti, torna a quelle di prima.
