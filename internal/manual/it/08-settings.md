# Impostazioni

Protocolli, sicurezza, certificati, copie, avvisi, utenti e plugin. Chi ha la sola lettura vede solo Generale; le altre schede sono per gli amministratori.

## Generale

### Risposta per i domini bloccati

| Scelta | Cosa succede | Quando |
|---|---|---|
| `0.0.0.0` | l'app smette subito di riprovare | consigliata |
| NXDOMAIN | risponde che il dominio non esiste | se un'app si comporta male con 0.0.0.0 |
| Pagina di blocco | mostra una pagina con il motivo | se vuoi spiegare il blocco a chi naviga |

> Nel DNS su HTTPS, al posto di `0.0.0.0` la risposta è vuota e porta l'avviso "filtrato". Altrimenti Firefox può chiedere al DNS del computer e aprire il sito lo stesso. Vedi [Firefox](/manual/devices#firefox).

> Con la pagina di blocco, sui siti HTTPS il browser mostra prima un errore di certificato. È inevitabile: nessuno può avere il certificato di un sito altrui. Per questo `0.0.0.0` resta la scelta migliore.

Della pagina puoi cambiare titolo, messaggio e contatto, e mostrare il motivo del blocco. Serve il pannello HTTP sulla porta 80.

## Protocolli
In quali modi si può usare il DNS e su quali porte. Il DNS classico e il pannello sono sempre attivi; DoT, DoH, DoH3, DoQ e DNSCrypt si accendono e si spengono.

Prima di spegnere un protocollo controlla che nessuno lo usi: quei dispositivi restano senza DNS finché non li cambi. Per esempio, il "DNS privato" di Android usa DoT, e vuole la porta 853.

Dopo il cambio hai 3 minuti per confermare. Se non confermi, per esempio perché il pannello non si apre più, nodusDNS torna da solo a quello che c'era prima.

### DNSCrypt
All'inizio è spento. Serve a programmi come dnscrypt-proxy e ai router con OpenWrt, e non ha bisogno del certificato. Dopo averlo acceso, copia lo stamp `sdns://` da [Come collegarli](/settings/devices). Funziona solo dalle tue reti e non riconosce gli ID.

### Reverse proxy per pannello e DoH
Se il pannello sta dietro nginx, Caddy o Traefik, scrivi l'indirizzo del proxy nel primo campo. Senza, tutti i dispositivi sembrano avere l'indirizzo del proxy. Il proxy deve passare il nome chiesto, l'indirizzo di chi chiede e il protocollo. Con nginx:

```
location / {
    proxy_pass http://192.168.1.10:80;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Caddy e Traefik lo fanno già da soli.

Con un proxy in questo elenco gli indirizzi DoH e il profilo iPhone usano la porta 443, quella del proxy, invece di quella del pannello. Se il tuo proxy, o il router, ne usa un'altra, scrivila in "Porta HTTPS pubblica". DoT, DoQ e DoH3 non passano dal proxy e tengono la loro porta.

> Quando la porta cambia, gli indirizzi già messi nei dispositivi non cambiano da soli: copiali di nuovo, o scarica di nuovo il profilo.

> Scrivi solo l'indirizzo del proxy, mai una rete intera: chi è in questo elenco può dichiarare qualunque indirizzo.

### PROXY protocol
Serve con HAProxy o con un bilanciatore davanti a DNS, DoT, DNSCrypt o pannello. Scrivi il suo indirizzo nel secondo campo e attiva il PROXY protocol anche da lui. Con HAProxy, per DoT:

```
frontend dot
    bind :853
    mode tcp
    default_backend nodusdns_dot

backend nodusdns_dot
    mode tcp
    server nodusdns 192.168.1.10:853 send-proxy-v2
```

Da quell'indirizzo il DNS accetta **solo** richieste con il PROXY protocol: se il proxy non lo manda, non riceve risposta. Per questo non puoi scrivere l'indirizzo di nodusDNS stesso.

### Proxy in uscita
Solo per le reti che escono su Internet da un proxy, HTTP o SOCKS5. Vale per scaricare le liste e per i certificati. Le richieste DNS e gli avvisi non ci passano. nodusDNS lo prova prima di salvarlo, e non mostra più la password.

## Sicurezza

### Reti che possono usare il DNS
Chi non è in queste reti riceve un rifiuto. In casa quelle già scritte vanno bene. Su un VPS lascia solo `127.0.0.1`.

Le **etichette** dividono reti e dispositivi in zone. Di solito il campo Reti resta vuoto e l'etichetta si assegna ai dispositivi. Scrivi una rete solo se ha indirizzi tutti suoi, per esempio un Wi-Fi ospiti `192.168.50.0/24`.

La porta 53 non si può aprire a tutta Internet, perché verrebbe usata per attacchi.

### Nomi DDNS
Servono quando nodusDNS è su un server remoto e il provider di casa ti cambia spesso l'indirizzo. Con nodusDNS in casa non ti servono.

1. Attiva un nome DDNS nel router, per esempio `casa.dyndns.org`.
2. Scrivilo qui, scegli l'etichetta e premi "Aggiungi".
3. Controlla che compaia l'indirizzo attuale. Da quel momento la tua rete può usare il DNS, anche sulla porta 53 se il firewall del server la lascia passare.

nodusDNS ricontrolla il nome ogni 2 minuti; puoi scegliere da 1 a 30. Se il nome smette di rispondere, l'ultimo indirizzo resta valido per 24 ore.

> Usa solo nomi che controlli tu: chi può cambiare il nome decide chi entra. Se il provider ti fa dividere l'indirizzo con altri clienti (CGNAT), entrano anche loro: usa invece i dispositivi con un ID.

### DNS cifrato da Internet
- **nessuno**: funziona solo dalle tue reti.
- **solo i dispositivi con un ID**: la scelta giusta per i telefoni fuori casa e per un VPS. Usa gli indirizzi DoH: con DoT e DoQ l'ID si legge in chiaro (vedi [Elenco e ID](/manual/devices#list-and-ids)).
- **tutti**: chiunque conosca l'indirizzo. Solo per un servizio pubblico.

Con **solo i dispositivi con un ID** e con **tutti** valgono due limiti di richieste al secondo, solo per chi arriva da fuori delle tue reti. Oltre il limite le richieste vengono rifiutate.

- **per ogni indirizzo esterno senza ID**: predefinito 50. Tutti i dispositivi dietro lo stesso router contano come uno solo.
- **per ogni dispositivo con un ID**: predefinito 200, 0 = spento. Serve se l'indirizzo personale di un dispositivo finisce ad altri.

### Blocco automatico di chi abusa
All'inizio è spento. Accendilo se il DNS cifrato è aperto a Internet; in casa di solito non serve. Ferma per un po' gli indirizzi che superano una di queste soglie, contate al secondo e in media su 10 secondi:

| Soglia | All'inizio | Cosa indica di solito |
|---|---|---|
| Richieste | 100 | un programma impazzito o un sovraccarico voluto |
| Nomi inesistenti | 20 | un virus che prova nomi inventati |
| Richieste non riuscite | 20 | un attacco a un dominio altrui |

Il blocco dura 10 minuti. Puoi cambiare tutti i valori; con 0 quella soglia non si controlla. In "Bloccati adesso" vedi chi è fermo, e "Sblocca" lo libera subito. Nello stesso elenco compaiono anche i blocchi dell'[accesso al pannello](#panel-login), con il tipo "login".

- **rallentato**: in UDP il mittente si può falsificare, quindi nodusDNS non lo blocca ma gli chiede di ripetere in TCP. Un dispositivo vero lo fa da solo.
- **respinto**: le richieste arrivano in TCP o cifrate, dove l'indirizzo è vero. Riceve un rifiuto.

Le tue reti non si controllano, a meno che tu non lo chieda: è utile per scoprire un dispositivo infetto in casa. Questo server non viene mai respinto. In "Reti mai bloccate" puoi aggiungerne altre.

Chi usa un dispositivo con un ID da fuori ha soglie proprie, più alte: 300 richieste, 50 nomi inesistenti e 50 richieste non riuscite al secondo. Se le supera viene respinto l'indirizzo da cui arriva, non il dispositivo: se l'ID è finito ad altri, il tuo telefono continua a funzionare da un'altra rete. Con la casella "Applica anche a chi usa un dispositivo con un ID" tolta, chi usa un ID non viene mai fermato (resta il limite per ID).

Ogni blocco lascia una riga nel log di dnsdist, per esempio `nodusdns: dns blocked ip=203.0.113.5 network=203.0.113.5/32 reason=queries duration=600 action=rejected count=1 repeat=0 crowdsec=0`. Per vederle: `journalctl -u dnsdist | grep 'dns blocked'`. In queste righe non ci sono mai i domini richiesti.

**Chi torna.** Se lo stesso indirizzo viene respinto più volte in 24 ore (predefinito: al 2° blocco), con [CrowdSec](#crowdsec) acceso lo banna CrowdSec su tutte le porte; senza, nodusDNS lo blocca da solo più a lungo (predefinito 24 ore). Conta solo chi è respinto, non chi è rallentato in UDP, e mai le tue reti. Soglia e durata si cambiano sotto le soglie (0 = mai). Il conteggio sta solo in memoria.

### CrowdSec
È facoltativo e spento. CrowdSec è un programma a parte, gratuito, che legge i log del server e banna chi attacca, e riceve anche un elenco di indirizzi segnalati da molti server nel mondo. nodusDNS funziona bene anche senza.

In casa non serve, perché da Internet non arriva nessuno. Su un VPS con il DNS cifrato o il pannello raggiungibili da Internet è utile. Con il collegamento acceso:

- nodusDNS non risponde agli indirizzi nell'elenco di CrowdSec;
- chi è respinto dal DNS o bloccato al login più volte in 24 ore (vedi [Blocco automatico](#automatic-blocking-of-abusers) e [Accesso al pannello](#panel-login)) viene bannato da CrowdSec su **tutte le porte**: DNS, pannello e SSH, se c'è il firewall bouncer;
- se in Blocco automatico è accesa "Applica anche a chi usa un dispositivo con un ID", il ban vale anche per chi usa un ID; tolta, chi usa un ID passa;
- le tue reti (ACL, etichette, nomi DDNS), questo server e i proxy fidati non vengono mai bannati: nodusDNS le scrive in un'allowlist che CrowdSec legge.

> ⚠️ **Se viene bannato il tuo indirizzo.** Un ban di CrowdSec è breve: dura le ore del suo profilo (predefinito 4 ore, si cambia in `/etc/crowdsec/profiles.yaml`), non mesi. Un indirizzo 4G o di casa può essere condiviso con altri o riassegnato, e capita di trovarlo già bannato. Per rientrare:
> - **cambia indirizzo**: spegni e riaccendi il modem, oppure stacca e riattacca i dati 4G del telefono (o la modalità aereo);
> - oppure collegati alla **VPN di casa**, entra nel pannello e premi **Sblocca** accanto all'indirizzo;
> - oppure aspetta la fine del ban.
>
> Per questo la rete della VPN va messa tra le tue: per esempio, se la VPN del router dà indirizzi `10.8.0.0/24`, aggiungi quella rete in "Reti che possono usare il DNS" o tra le reti di un'etichetta. Un indirizzo 4G invece non va mai nell'allowlist, perché è diviso con tanti sconosciuti.

> **Privacy.** Di serie nodusDNS non registra le query. Un amministratore può accendere il [registro temporaneo](/manual/resolution#temporary-log), solo in memoria, o il [Registro delle richieste](/manual/resolution#query-log), salvato su questo server per giorni: CrowdSec non legge né l'uno né l'altro. Le righe che usa, sugli accessi falliti e sui blocchi, sono nel journal e contengono solo indirizzo, motivo, durata, contatori e ora: mai domini, dispositivi, nomi utente o password. I contatori di chi ripete stanno solo in memoria e spariscono al riavvio.

**Procedura.** Copia e incolla i comandi sul server, un blocco alla volta e in quest'ordine. Tieni aperta una seconda sessione SSH mentre lavori. Gli stessi passi, con più dettagli, sono in `/usr/local/lib/nodusdns/crowdsec/README.md`.

1. Metti le tue reti in nodusDNS: rete di casa, nomi DDNS, rete della VPN.
2. Installa CrowdSec dal suo archivio ufficiale. I primi due comandi lo aggiungono e vanno dati **prima** di qualsiasi `apt install`: senza, Ubuntu e Debian installano una loro versione vecchia e il firewall bouncer del passo 6 non si trova.

```
curl -fsSL https://install.crowdsec.net -o /tmp/crowdsec-repo.sh
sudo sh /tmp/crowdsec-repo.sh
sudo apt install -y crowdsec
cscli version
```

La versione deve essere 1.6.8 o successiva. Se è 1.4.6 hai quella di Ubuntu: toglila con `sudo apt purge crowdsec`, che cancella anche le sue impostazioni e i suoi ban, poi ripeti il passo 2. Se resta vecchia, guarda la [documentazione di CrowdSec](https://docs.crowdsec.net/u/getting_started/installation/linux/).

3. Vai nella cartella con i file, messa lì da `install.sh`: i comandi dei passi 4 e 5 funzionano solo da lì. Deve rispondere `nodusdns-allowlist.sh`; se dice "No such file or directory", prima aggiorna nodusDNS.

```
cd /usr/local/lib/nodusdns/crowdsec
ls nodusdns-allowlist.sh
```

4. L'allowlist, così non banni te stesso. L'ultimo comando deve elencare le tue reti:

```
sudo install -m 0755 nodusdns-allowlist.sh /usr/local/lib/nodusdns/
sudo install -m 0644 nodusdns-crowdsec-allowlist.path nodusdns-crowdsec-allowlist.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now nodusdns-crowdsec-allowlist.path
sudo systemctl start nodusdns-crowdsec-allowlist.service
sudo cscli allowlists inspect nodusdns
```

5. Protezione di SSH e le righe di nodusDNS e dnsdist. Gli ultimi due comandi devono mostrare `nodusdns/nodusdns-logs`, `nodusdns/login-repeat` e `nodusdns/dns-repeat`:

```
sudo cscli collections install crowdsecurity/linux crowdsecurity/sshd
sudo install -m 0644 acquis-nodusdns.yaml /etc/crowdsec/acquis.d/nodusdns.yaml
sudo install -m 0644 nodusdns-logs.yaml /etc/crowdsec/parsers/s01-parse/
sudo install -m 0644 nodusdns-login-repeat.yaml nodusdns-dns-repeat.yaml /etc/crowdsec/scenarios/
sudo systemctl reload crowdsec
sudo cscli parsers list | grep nodusdns
sudo cscli scenarios list | grep nodusdns
```

6. Il firewall bouncer, che chiude tutte le porte a chi è bannato. Senza, il ban vale solo sul DNS e il pannello lo segnala. Deve rispondere `active`; la sua chiave se la crea da solo:

```
sudo apt install -y crowdsec-firewall-bouncer-nftables
systemctl is-active crowdsec-firewall-bouncer
```

7. La chiave per nodusDNS, che legge l'elenco dei ban. Si vede una volta sola: copiala. Se c'è già perché CrowdSec era collegato prima, tieni quella:

```
sudo cscli bouncers add nodusdns
```

8. La credenziale della macchina, che serve solo a Sblocca. La password la sceglie CrowdSec e la mostra: copiala. `-f -` la mostra a schermo invece di sovrascrivere la credenziale di CrowdSec stesso:

```
sudo cscli machines add nodusdns --auto -f -
```

9. Nel pannello entra con **il tuo utente di sempre**. `nodusdns` e la password del passo 8 non sono un utente del pannello: nella pagina di accesso non funzionano, vanno solo nei campi del passo 10. Per usare Sblocca attiva la [verifica in due passaggi](/account#two-step) sul tuo account: senza, il pulsante resta grigio.
10. Sempre nel pannello, in Impostazioni › Sicurezza › CrowdSec: accendi l'interruttore; Indirizzo `http://127.0.0.1:8080`, Chiave quella del passo 7, "Prova e salva". Poi sotto "Sblocca dal pannello": Nome della macchina `nodusdns`, Password quella del passo 8, "Prova e salva".

**Bannati adesso.** Nella sezione CrowdSec vedi i ban decisi su questo server, con il motivo (lo scenario) e il tempo che manca; quelli della community si contano soltanto. "Sblocca" toglie da CrowdSec tutti i ban su quell'indirizzo, e il firewall lo libera entro pochi secondi. Funziona solo per gli amministratori con la verifica in due passaggi attiva, e ogni sblocco lascia una riga `nodusdns: crowdsec unblocked ip=203.0.113.5 from the panel`. La password della macchina non torna mai nella pagina: è salvata cifrata nel database, ma chi entrasse nel pannello come amministratore potrebbe togliere i ban.

L'elenco si aggiorna ogni minuto e sta solo in memoria. Se CrowdSec si ferma, ogni indirizzo resta bloccato fino alla sua scadenza e nodusDNS ti avvisa.

> nodusDNS non manda niente a CrowdSec. CrowdSec invece, come programma, condivide di suo gli indirizzi che attaccano il tuo server: se non vuoi, guarda la sua documentazione.

### Protezioni
- **Anti-aggiramento**: blocca DNS cifrati pubblici, VPN, Tor e proxy usati per saltare i filtri, e il DNS automatico di Firefox. Consigliata con bambini e ragazzi. Se una VPN di lavoro smette di funzionare, aggiungi il suo dominio alle [eccezioni](/blocklist/rules).
- **Tracker nascosti dietro un alias**: blocca i nomi che sembrano del sito ma portano a un tracker. Tienila attiva.
- **DNS rebinding**: scarta i siti pubblici che puntano a indirizzi di casa. Se un tuo servizio lo fa apposta, per esempio un DNS dinamico, `nip.io` o `sslip.io`, aggiungilo all'elenco dei domini permessi. Conta il nome chiesto: se è un alias verso un dominio permesso, va aggiunto anche lui.

### Client sconosciuti
Avvisa se in 24 ore troppi dispositivi non sono in elenco (0 = mai). Qui si accendono anche i dispositivi rilevati e la classifica dei client.

Qui scegli anche dopo quanti indirizzi diversi in 24 ore avvisare se lo stesso dispositivo arriva da molte reti (predefinito 5, 0 = mai). Di solito vuol dire che il suo indirizzo personale (ID) è finito ad altri: in [Dispositivi](/devices) creane uno nuovo. Un telefono che passa spesso da casa al 4G cambia indirizzo: se l'avviso arriva per niente, alza la soglia. Si tengono solo impronte degli indirizzi, in memoria.

### Classifiche del Cruscotto
Spento di serie: le classifiche dei domini stanno solo in memoria. Da acceso, nodusDNS salva su questo server quante volte al giorno ogni dominio è stato richiesto o bloccato in tutta la rete, così restano dopo un riavvio. Tiene al massimo i primi 1.000 di ogni giorno, per 30 giorni, mai da chi. I nomi finiscono anche nei [backup](#backup). Spegnendolo si cancellano subito quelli salvati, ma non quelli nei backup già fatti.

### Accesso al pannello
Dopo alcune password sbagliate l'accesso si blocca per 1 minuto, e il tempo raddoppia a ogni errore. Predefiniti: 5 tentativi, al massimo 30 minuti.

Ogni accesso fallito lascia una riga nel log con l'indirizzo, per esempio `nodusdns: login failed ip=203.0.113.5 reason=password` (altri motivi: `unknown-user`, `2fa-code`, `api-token`, `setup-code`). Per vederle: `journalctl -u nodusdns | grep 'login failed'`. Dietro un reverse proxy l'indirizzo è giusto solo se il proxy è tra quelli fidati in Protocolli.

**Chi torna.** Se lo stesso indirizzo viene bloccato più volte in 24 ore (predefinito: al 3° blocco), con [CrowdSec](#crowdsec) acceso lo banna CrowdSec su tutte le porte; senza, nodusDNS blocca il login a quell'indirizzo più a lungo (predefinito 24 ore). Le tue reti non contano mai. Ogni blocco lascia una riga come `nodusdns: login blocked ip=203.0.113.5 duration=1800 count=3 repeat=1 crowdsec=1`.

**Bloccati adesso.** I blocchi del login compaiono in [Blocco automatico di chi abusa](#automatic-blocking-of-abusers) › "Bloccati adesso", insieme a quelli del DNS, con il tipo "login". L'elenco si vede anche con il blocco automatico spento, quando c'è almeno un login bloccato. Per ogni riga vedi:

- l'**indirizzo** bloccato, oppure il **nome utente**: dopo troppe password sbagliate per lo stesso nome, quel nome resta bloccato da tutti gli indirizzi. Così capisci perché un utente non riesce a entrare, anche quando qualcuno prova password a caso sul nome "admin";
- il **motivo**: password sbagliate, codici di verifica sbagliati, oppure "bloccato più volte in 24 ore" (il blocco lungo di chi torna);
- quanti **minuti** mancano.

"Sblocca" libera subito la riga. Per un indirizzo vale sia per il pannello sia per i token API, e azzera anche il conteggio dei blocchi nelle 24 ore. Ogni sblocco lascia nel log una riga senza nomi: `nodusdns: login unblocked ip=203.0.113.5 from the panel` oppure `nodusdns: login unblocked user from the panel`. I ban di CrowdSec si tolgono a parte, nella sezione [CrowdSec](#crowdsec). Se la riga dice "bannato anche da CrowdSec", togli anche quel ban: fino ad allora l'indirizzo resta fuori. L'elenco sta solo in memoria e si svuota al riavvio.

Qui scegli anche chi deve usare la [verifica in due passaggi](#two-step-verification):

- **la sceglie ogni utente**: è facoltativa. All'inizio è così.
- **obbligatoria per gli amministratori** o **obbligatoria per tutti**: chi non l'ha ancora la deve attivare appena entra. Prima di scegliere un obbligo devi averla attiva tu.

Consigliata se il pannello si raggiunge da Internet. I token API non la usano.

### Token API
Servono ai programmi che leggono o comandano nodusDNS. Danne uno diverso a ogni programma, in sola lettura se basta, e revoca quelli che non usi. Vedi [API REST](/manual/api).

## Certificati
Serve per il DNS cifrato (DoT, DoQ, DoH) e toglie l'avviso del browser sul pannello. Il DNS classico funziona anche senza.

1. Scrivi il **nome del server**, per esempio `dns.tuodominio.it`, e salva. È lo stesso nome che useranno i dispositivi. L'indirizzo da Internet serve solo se nodusDNS si raggiunge da fuori.
2. Scegli come dimostrare che il dominio è tuo.
3. La prima volta spunta "Prova" e premi "Salva e richiedi". Se va bene, togli "Prova" e ripeti.

| Verifica | Serve | Rinnovo | Jolly |
|---|---|---|---|
| Cloudflare, OVH, Hetzner | un token del provider | automatico | sì |
| Manuale | creare un record TXT | a mano | sì |
| HTTP | porta 80 raggiungibile da Internet | automatico | no |

Con Cloudflare, OVH e Hetzner il server può restare chiuso a Internet. Spunta il **jolly** (`*.nome`) se vuoi dare un ID ai dispositivi Android.

Il certificato dura 90 giorni e si rinnova 30 giorni prima, senza fermare il DNS. Se ne hai già uno, caricalo da "Ho già un certificato": in quel caso non si rinnova da solo.

## Backup
- **Scarica un backup**: tutte le impostazioni. Con "Anche account e certificati" contiene password e chiavi: tienilo al sicuro.
- **Ripristina**: sostituisce le impostazioni attuali e riavvia nodusDNS. Prima salva da solo una copia.
- **Esporta e importa i filtri**: solo liste, blocchi, eccezioni, regole, servizi, ricerca sicura e pagina di blocco. Comodo per copiarli su un altro nodusDNS.
- **Copie sul server**: una al giorno, le ultime 7. Ce n'è anche una prima di ogni aggiornamento, con scritto "prima dell'aggiornamento": per tornare a una versione di prima, reinstallala e ripristina quella copia.

Le copie sul server non proteggono da un disco rotto: scaricane una ogni tanto.

**Credenziali cifrate.** Nel database la chiave e la password di CrowdSec e il segreto della verifica in due passaggi di ogni utente sono cifrati (AES-256-GCM). Con la stessa chiave sono cifrati anche i token e le password degli [avvisi](#alerts) (ntfy, Telegram, webhook, email, compresi gli indirizzi di ntfy e del webhook, che contengono già un segreto) e i token del provider DNS dei [certificati](#certificates). Password, codici di recupero, token API e sessioni non si possono leggere nemmeno senza cifratura: sono salvati come impronte. La chiave che apre le credenziali è un file casuale, `/var/lib/nodusdns/keys/db.key`, leggibile solo da nodusDNS e creato al primo avvio.

- Un backup **senza** "Anche account e certificati" ha le credenziali cifrate ma non la chiave. Ripristinato sullo stesso server funziona tutto. Su un altro server, invece, le credenziali di CrowdSec, degli avvisi e del provider DNS vanno scritte di nuovo e chi aveva la verifica in due passaggi non riesce più a entrare: toglila con il [comando dal server](/manual/terminal#lost-phone) e riattivala.
- Un backup **con** "Anche account e certificati" contiene anche la chiave e funziona ovunque.
- La cifratura protegge i backup, le copie del database e chi apre il file per sbaglio. Non protegge da chi è già amministratore del server: la chiave sta sullo stesso disco.

Le credenziali salvate da una versione di prima vengono cifrate da sole al primo avvio. Prima nodusDNS salva una copia sul server con "before-encryption" nel nome. Serve per tornare a una versione di prima, che non sa leggere le credenziali cifrate: reinstalla quella versione e ripristina la copia. Tienila da parte, perché dopo 7 giorni le copie sul server vengono sostituite.

## Avvisi
In "Cosa mandare" scegli, per ogni tipo di avviso, se riceverlo via email e se riceverlo sugli altri canali. Negli avvisi non ci sono siti visitati né indirizzi.

| Avviso | Quando |
|---|---|
| Guasti | subito, poi ogni 24 ore finché restano |
| Da controllare | subito, poi ogni 7 giorni: liste ferme, disco, copie, certificato in scadenza |
| Problema risolto | appena torna a posto |
| Dispositivo seguito in silenzio o tornato | una volta, dopo le ore scelte in [Dispositivi seguiti](/settings/watched) |
| Client sconosciuti | oltre la soglia, al massimo uno al giorno |
| ID usato da molti indirizzi | oltre la soglia di Sicurezza, al massimo uno al giorno per dispositivo |
| Anomalie | richieste o blocchi oltre 4 volte la media di quell'ora negli ultimi 7 giorni, al massimo uno al giorno; oppure quasi nessuna richiesta da 3 ore |
| Report | ogni giorno, ogni lunedì, il primo del mese o mai, all'ora che vuoi |

Il report dice quante richieste e quanti blocchi ci sono stati, il confronto col periodo prima, i dispositivi seguiti in silenzio e cosa c'è da sistemare. Le anomalie cominciano dopo 3 giorni di dati. Se un canale non risponde, nodusDNS riprova per 24 ore.

"Lingua degli avvisi" sceglie la lingua di quello che viene mandato: all'inizio inglese, oppure italiano o rumeno. Vale per tutti i canali e non dipende dalla lingua del pannello. Gli avvisi mandati dai plugin restano nella lingua del plugin.

### Canali

- **ntfy**: il più semplice. Installa l'app, scegli un nome di topic lungo e difficile, e iscriviti.
- **Telegram**: crea un bot con @BotFather, scrivigli un messaggio e inserisci token e chat id.
- **Webhook**: per Home Assistant, Gotify, n8n. Riceve un JSON con `title`, `text` e `time`.
- **Email**: con un server SMTP. Per Gmail e Outlook serve una password per le app.

Premi sempre "Salva e manda una prova". "Salva e manda il report adesso" ti fa vedere subito com'è il report.

## Utenti
Chi può entrare nel pannello. I dispositivi non hanno bisogno di un utente per usare il DNS.

- **Amministratore**: può cambiare tutto.
- **Sola lettura**: guarda cruscotto, filtri e manuale, senza modificare.

Cambiare la password di un utente chiude le sue sessioni.

Accanto al nome vedi "2 passaggi" se usa la [verifica in due passaggi](#two-step-verification). Se un utente perde il telefono e i codici di recupero, "Togli 2 passaggi" lo fa entrare di nuovo con la sola password.

## Plugin
Aggiungono funzioni, per esempio un messaggio nel cruscotto o un riepilogo giornaliero. Si caricano come file .zip e restano spenti finché non li accendi e approvi i permessi richiesti.

Girano in un ambiente chiuso, senza accesso a file e rete, e non vedono le singole richieste DNS. Carica solo plugin di cui ti fidi.

**I plugin WASM sono fortemente in beta e limitati.** Sono in sviluppo: il modo in cui si scrivono può cambiare nelle prossime versioni. I moduli ufficiali, già compresi in nodusDNS, non cambiano.

Oggi un plugin **può**:

- bloccare domini e servizi, e sbloccare domini, per tutta la rete, anche solo in certe ore;
- leggere i totali di richieste e bloccate e le classifiche dei domini più richiesti e più bloccati;
- mandare avvisi sui canali già configurati, al massimo 5 all'ora;
- mostrare un breve messaggio nel cruscotto e nella pagina di accesso.

Oggi un plugin **non può**:

- vedere o cambiare le singole richieste e risposte DNS, né rispondere al posto di nodusDNS;
- vedere dispositivi, indirizzi o il registro temporaneo;
- valere solo per un profilo o un dispositivo: vale sempre per tutta la rete;
- scaricare liste o dati da Internet, leggere file o usare la rete;
- avere una pagina sua nel pannello: si configura con un testo JSON.

nodusDNS chiama ogni plugin acceso una volta al minuto, con al massimo 64 MiB di memoria e 2 secondi per chiamata. Se un plugin sbaglia o si blocca, il DNS continua a funzionare.

## Il tuo account
In fondo al menu, o nella barra in alto sul telefono: [password e lingua](/account). La lingua vale solo per te.

### Verifica in due passaggi
È facoltativa. Oltre alla password, il pannello chiede un codice di 6 cifre che cambia ogni 30 secondi. Così una password rubata non basta per entrare.

1. Installa sul telefono un'app di autenticazione, per esempio Aegis, 2FAS o Google Authenticator. Va bene anche un gestore di password.
2. In [Il tuo account](/account) scrivi la password attuale e premi "Attiva".
3. Inquadra il codice QR con l'app e scrivi il codice che mostra.
4. Salva gli 8 codici di recupero in un posto diverso dal telefono. Si vedono una volta sola.

Se non hai il telefono, al posto del codice scrivi un codice di recupero: ognuno vale una volta. Quando ne restano pochi, creane di nuovi dalla stessa pagina. Se hai perso anche quelli c'è il [comando dal server](/manual/terminal#lost-phone).

> Il codice dipende dall'ora. Se non viene accettato, controlla che telefono e server abbiano l'ora giusta.
