# nodusDNS Community

_English: [README.md](README.md)_

nodusDNS è un filtro DNS per la casa e le piccole reti, con un pannello web.
Blocca pubblicità, tracker e siti per adulti su tutti i dispositivi di casa e
aiuta a proteggere i bambini. Di serie non tiene un registro delle singole
richieste: solo contatori e totali.

## Perché nodusDNS

nodusDNS è nato in casa, per sostituire il server DNS che usavo. Capita
a volte che un DNS abbia una cosa ma non l'altra, e che un altro abbia proprio
quella ma non la prima. Così ho cercato di raggruppare in uno solo quello che
mi serviva: un filtro per tutta la casa, un aiuto per i genitori con i
dispositivi dei figli e nessuna traccia di chi ha visitato cosa, a meno che
qualcuno non la accenda.

Una di queste cose sono i certificati. Il DNS cifrato ne vuole uno valido, e
rinnovarlo a mano ogni due mesi circa è una seccatura se il server DNS non lo fa
da solo. Qui lo chiedi dal pannello. Con Cloudflare, OVH o Hetzner, oppure
attraverso la porta 80, poi si rinnova da solo. Con un altro provider DNS lo
ottieni lo stesso, ma lo rinnovi a mano.

Gira sul tuo server e il filtro non dipende da un account nel cloud.

## Cosa fa

- **Blocklist**: liste pronte (HaGeZi, Threat Intelligence Feeds…) o
  qualunque lista tua (file hosts, solo domini, AdBlock/AdGuard, regex),
  aggiornate da sole ogni quanto vuoi. Puoi aggiungere blocchi, eccezioni e
  regole personali in sintassi AdBlock (`||dominio^`, `@@`, `*`, `/regex/`).
- **Risposta ai domini bloccati**: `0.0.0.0`, NXDOMAIN o una pagina di blocco
  con il tuo testo. In HTTPS il browser mostra prima un avviso sul
  certificato: è normale e non si può evitare.
- **Pausa**: blocco sospeso per 5, 30 o 60 minuti, per tutta la rete o per un
  profilo, poi riparte da solo.
- **Import ed export dei filtri** in un file JSON, oltre al backup completo.
- **Servizi**: social, giochi, streaming e altri si bloccano con un clic
  (elenco dal registro di AdGuard).
- **Ricerca sicura** su tutta la rete per Google, Bing, DuckDuckGo e YouTube.
- **Anti-aggiramento**: blocca i DNS cifrati pubblici, le VPN e i proxy usati
  per scavalcare il filtro. Ferma anche il DoH automatico di Firefox.
- **Protezioni sulle risposte**: contro i tracker nascosti dietro un CNAME e
  contro il DNS rebinding.
- **Risoluzione**:
  - forwarder cifrati (DoT, DoH, DoQ) con il certificato verificato, oppure
    ricorsione completa;
  - inoltro condizionale;
  - zone locali;
  - DNS64;
  - lo strumento «Interroga»;
  - svuotare la cache, tutta o per un solo dominio.
- **DNS cifrato** per i dispositivi: DoT, DoH, DoQ, DoH3 e DNSCrypt, ognuno
  con il suo interruttore e la sua porta.
- **Proxy**: funziona dietro un reverse proxy (`X-Forwarded-For`) o un
  bilanciatore (PROXY protocol), e può uscire da un proxy HTTP o SOCKS5.
  Dietro un reverse proxy gli indirizzi DoH usano la porta 443, o quella che
  scegli tu.
- **Dispositivi con un ID**: ogni dispositivo ha i suoi indirizzi
  (`https://dns.tuodominio.it/dns-query/<id>` e `<id>.dns.tuodominio.it`).
  nodusDNS lo riconosce anche se cambia IP e, se vuoi, anche fuori casa.
- **Dispositivi rilevati**: chi ha usato il DNS nelle ultime 24 ore, con IP,
  nome e MAC (se è nella stessa rete locale), da aggiungere con un clic. Un
  dispositivo scelto per MAC si riconosce anche se cambia IP.
- **Etichette**: reti e dispositivi divisi in Casa, Ospiti e altre a scelta,
  come le zone di un firewall. Per ogni record delle zone locali scegli cosa
  vede chi è fuori: niente, lo stesso valore o un altro IP (split DNS).
- **Profili con orari**: servizi, domini e ricerca sicura per un gruppo di
  dispositivi, con fasce orarie che bloccano tutto o solo alcuni servizi.
  Ogni servizio può seguire la rete, essere bloccato o essere permesso anche
  se sulla rete è bloccato.
- **Registro temporaneo**: le singole richieste per 5-60 minuti, per capire
  perché un sito non funziona. Spento di serie, solo in memoria.
- **Registro delle richieste**: tiene le richieste da 1 a 30 giorni, o le
  mostra dal vivo, con il motivo di ogni blocco e un tasto per sbloccare.
  Spento di serie. Salvato solo sul tuo server, senza indirizzi IP se non lo
  chiedi, con un limite di spazio ed esportazione in CSV o JSON.
- **Client**: quanti nelle ultime 24 ore e quanti non riconosciuti, con un
  avviso sopra una soglia. Solo in memoria; la classifica facoltativa dei più
  attivi salva i totali giornalieri dei dispositivi in elenco.
- **Classifiche dei domini**: i più richiesti e i più bloccati degli ultimi 30
  giorni. Solo in memoria; se vuoi che restino dopo un riavvio, nodusDNS salva
  quante volte al giorno ogni dominio è stato richiesto o bloccato, mai da chi.
- **Come collegarli**: la pagina mostra gli indirizzi da usare, le guide per
  ogni sistema, il DNS Stamp, un profilo `.mobileconfig` per iPhone, iPad e
  Mac e un `policies.json` per Firefox.
- **Dispositivi seguiti**: ti avvisa se il telefono di un bambino o di un
  ragazzo non fa richieste DNS da 24 ore (la soglia si cambia). Può essere
  spento, fuori casa, oppure qualcuno gli ha cambiato il DNS. Di questi
  dispositivi nodusDNS tiene solo l'ora dell'ultima richiesta.
- **Certificati**: li chiede a Let's Encrypt e li rinnova da solo. Puoi anche
  caricarne uno tuo.
- **Controllo di salute** ogni minuto. Gli **avvisi** arrivano su ntfy,
  Telegram, un webhook o email, in inglese, italiano o rumeno.
- **Backup** e ripristino dal pannello, con una copia automatica ogni giorno e
  una prima di ogni aggiornamento (tiene le ultime 7).
- **Utenti**: amministratore o sola lettura. Il pannello è in italiano,
  inglese e rumeno.
- **Home Assistant**: un'integrazione da scaricare dal pannello, con contatori,
  controlli di salute e l'interruttore che mette in pausa il blocco.
- **API REST** con token in sola lettura o completi, per altri programmi.
- **Manuale** dentro il pannello: funziona senza Internet e segue la versione
  installata.
- **Plugin** WebAssembly in un ambiente chiuso (vedi [Plugin](#plugin)).

## Confronto con gli altri

nodusDNS è nuovo e in beta. Pi-hole, AdGuard Home, Technitium DNS Server e
Blocky sono progetti validi e affermati, e per molte case uno di loro è la
scelta migliore.

**Scegline un altro se vuoi:**

- **qualcosa di collaudato.** Gli altri hanno alle spalle anni di uso e
  segnalazioni di sicurezza esterne. nodusDNS è nuovo e un controllo
  indipendente non c'è ancora stato;
- **Docker, Windows, macOS o un router.** nodusDNS gira solo su Debian,
  Ubuntu e openSUSE Leap 16 e non ha un'immagine Docker;
- **una macchina piccola.** nodusDNS usa tre servizi (dnsdist, PowerDNS
  Recursor e il suo) e consiglia 2 GB di RAM. AdGuard Home e Blocky sono un
  programma solo;
- **un server DHCP**: Pi-hole, AdGuard Home e Technitium ce l'hanno;
- **più server allineati tra loro, o un server DNS autorevole completo**:
  Technitium fa entrambe le cose;
- **una comunità grande**, con forum, app e strumenti fatti da altri.

**Come lo controlliamo.** Prima di ogni versione girano i test automatici e
facciamo un controllo di sicurezza interno. GitHub analizza il codice con
CodeQL. Il codice è aperto, scritto da una persona sola con l'aiuto dell'AI:
chiunque può leggerlo e segnalarci un problema in privato.

**nodusDNS può fare per te se vuoi:**

- nessuna traccia delle singole richieste, se non la accendi tu;
- profili per i bambini con gli orari, e un avviso quando un dispositivo
  seguito smette di usare il DNS;
- DNS cifrato anche fuori casa, con i certificati Let's Encrypt gestiti dal
  pannello e un indirizzo diverso per ogni dispositivo;
- ricorsione completa e DNSSEC senza installare altro;
- pannello e manuale offline in inglese, italiano e rumeno.

| | nodusDNS | Pi-hole | AdGuard Home | Technitium | Blocky |
|---|---|---|---|---|---|
| Stato | beta | affermato | affermato | affermato | affermato |
| Gira su | Debian, Ubuntu, openSUSE Leap | Linux | Linux, Windows, macOS, BSD | Linux, Windows, macOS | Linux e altri, file unico |
| Immagine Docker ufficiale | no | sì | sì | sì | sì |
| Si gestisce da | pannello web | pannello web | pannello web | pannello web | file YAML |
| Trova i nomi da solo (ricorsione) | sì | con Unbound, installato a parte | no, usa i forwarder | sì | no, usa i forwarder |
| DNS cifrato per i dispositivi | DoT, DoH, DoH3, DoQ, DNSCrypt | non ancora ¹ | DoT, DoH, DoH3, DoQ, DNSCrypt ² | DoT, DoH, DoH3, DoQ | DoT, DoH, DoH3 |
| Forwarder cifrati | DoT, DoH, DoQ | non ancora ¹ | DoT, DoH, DoH3, DoQ, DNSCrypt | DoT, DoH, DoQ | DoT, DoH, DoQ |
| Let's Encrypt integrato | sì ³ | – | no, previsto; certbot o lego a parte | – | – |
| Regole per dispositivo o gruppo | sì | sì | sì | sì, con un'app | sì |
| Blocco a orari | sì | – | sì, per i servizi | – | sì, per le liste |
| Ricerca sicura forzata | sì | no | sì | – | – |
| Avviso se un dispositivo sparisce | sì | – | – | – | – |
| Avvisi via email, Telegram, ntfy, webhook | sì | – | – | – | – |
| Singole richieste, di serie | non salvate | tenute 91 giorni | tenute 90 giorni | app facoltative | scritte in console |
| Accesso in due passaggi | sì | sì | no | sì | nessun pannello con accesso |
| Prometheus | sì | – | – | sì | sì |
| Server DHCP | no | sì | sì | sì | no |
| Più server allineati | no | – | – | sì | cache e stato del blocco, con Redis |

"–" vuol dire che non l'abbiamo trovato nella documentazione del progetto.
Può esistere come aggiunta fatta da altri.

¹ DoT e DoH sono nel ramo di sviluppo di Pi-hole, non in FTL 6.9.1.

² DNSCrypt si configura dal file di configurazione.

³ Rinnovo automatico con Cloudflare, OVH, Hetzner o la porta 80; a mano con gli
altri provider DNS.

Controllato il 22 dicembre 2026 su Pi-hole FTL 6.9.1, AdGuard Home 1.0.3,
Technitium 15.6.2 e la documentazione attuale di Blocky. Questi progetti
cambiano in fretta: se qualcosa è sbagliato o superato, apri una segnalazione.

## Come è fatto

```
 dispositivi di casa
   │  DNS 53 · DoT/DoQ 853 · DoH 443 · DoH3 443/udp
   ▼
 dnsdist ────────────────▶ PowerDNS Recursor (127.0.0.1:5300) ──▶ Internet
   │ contatori (protobuf)       forwarder o ricorsione, DNSSEC, cache
   ▼
 nodusdns: pannello web (80 → 443), liste, regole, avvisi
```

- [dnsdist](https://dnsdist.org) riceve le richieste dei dispositivi e
  applica blocchi e regole.
- [PowerDNS Recursor](https://www.powerdns.com/recursor) risolve i nomi.
- `nodusdns` è un unico programma. Scrive la configurazione di tutti e due,
  scarica le liste, conta le richieste e serve il pannello.
- `nodusdns-forwarder` è lo stesso programma in un servizio separato. Gira solo
  con i forwarder DoQ: il Recursor gli manda le richieste su 127.0.0.1 e
  continua a fare cache e DNSSEC. I forwarder DoT li usa direttamente il
  Recursor, quelli DoH passano da dnsdist.

Le richieste DoH (`https://<server>/dns-query`) passano dal pannello sulla
porta 443. Recursor, contatori e console di dnsdist ascoltano solo su
127.0.0.1.

Porte usate sul server:

| Porta | Protocollo | A cosa serve                                |
|-------|------------|---------------------------------------------|
| 53    | udp e tcp  | DNS classico                                |
| 853   | tcp        | DoT                                         |
| 853   | udp        | DoQ                                         |
| 443   | tcp        | pannello e DoH                              |
| 443   | udp        | DoH3                                        |
| 80    | tcp        | rimanda a HTTPS; verifica di Let's Encrypt  |
| 5443  | udp e tcp  | DNSCrypt, solo se lo accendi                |

## Requisiti

- Debian o Ubuntu con systemd, su amd64 o arm64.
- Oppure openSUSE Leap 16 su amd64. Lì lo script compila dnsdist e il Recursor
  dai sorgenti firmati di PowerDNS: la prima installazione dura circa mezz'ora e
  servono 4 GB di RAM (swap compreso) e 5 GB liberi su disco.
- RAM: 2 GB consigliati; con 1 GB funziona, ma è più lento.
- Le porte 53, 80, 443 e 853 libere.
- Un utente con `sudo`.
- Un indirizzo IP fisso in casa. Assegnalo nel router o nella configurazione
  di rete.

## Installazione

### In una riga

Lo script capisce da solo l'architettura e scarica il pacchetto giusto. Prima
di installare controlla `SHA256SUMS`.

```bash
curl -fsSL https://raw.githubusercontent.com/mikeleord/nodusDNS/v0.1.0-beta.4/install.sh | sudo bash
```

Le opzioni vanno dopo `-s --`. Per esempio, per accettare tutti i valori
predefiniti senza domande:

```bash
curl -fsSL https://raw.githubusercontent.com/mikeleord/nodusDNS/v0.1.0-beta.4/install.sh | sudo bash -s -- --yes
```

### Scaricare, controllare, lanciare

Questo modo permette di leggere lo script prima di lanciarlo:

```bash
curl -fsSLO https://raw.githubusercontent.com/mikeleord/nodusDNS/v0.1.0-beta.4/install.sh
less install.sh
sudo bash install.sh
```

Puoi anche scaricare a mano il pacchetto e controllarlo. Prendi questi file
dalla pagina della release `v0.1.0-beta.4`:

- `nodusdns-v0.1.0-beta.4-linux-amd64.tar.gz` (oppure `…-linux-arm64.tar.gz`);
- `SHA256SUMS`.

Poi:

```bash
sha256sum -c --ignore-missing SHA256SUMS
tar xzf nodusdns-v0.1.0-beta.4-linux-amd64.tar.gz
cd nodusdns-v0.1.0-beta.4-linux-amd64
sudo bash install.sh
```

### Da un pacchetto già sul server

Se il binario `nodusdns` è in una cartella, per esempio dopo averlo compilato:

```bash
sudo bash install.sh --from-dir ~/nodusdns --yes
```

### Opzioni

| Opzione              | Cosa fa                                                        |
|----------------------|----------------------------------------------------------------|
| `-y`, `--yes`        | accetta i valori predefiniti, senza domande                    |
| `--from-dir DIR`     | prende il binario `nodusdns` da DIR                             |
| `--from-release [V]` | scarica la release V (senza V, quella dello script)            |
| `--release-url URL`  | scarica i pacchetti da un altro indirizzo                      |
| `--no-swap`          | non propone il file di swap (con meno di 2 GB di RAM e senza swap); alla fine lo script ricorda come attivarlo |
| `--no-backup`        | aggiorna senza la copia delle impostazioni che ogni aggiornamento fa prima |
| `--no-pdns-repo`     | dnsdist e Recursor solo dalla distribuzione, invece della versione più nuova tra quella e il repository PowerDNS |
| `--dns-ip IP`        | indirizzo del server che i dispositivi useranno                |
| `--dns-port N`       | porta DNS (53)                                                 |
| `--dot-port N`       | porta DoT e DoQ (853)                                          |
| `--http-port N`      | porta HTTP del pannello (80)                                   |
| `--https-port N`     | porta HTTPS del pannello, DoH e DoH3 (443)                     |
| `--uninstall`        | disinstalla                                                    |
| `--purge`            | con `--uninstall`: cancella anche configurazione e dati        |
| `-h`, `--help`       | mostra l'aiuto                                                 |

### Cosa fa lo script

- In un aggiornamento, per prima cosa salva una copia completa delle
  impostazioni. Se la copia fallisce, l'aggiornamento non parte.
- Installa dnsdist dal repository ufficiale PowerDNS, che ha DoQ e DoH3.
  Installa anche PowerDNS Recursor.
- Su openSUSE Leap 16 invece li compila tutti e due, e apre le porte in
  firewalld. Se poi cambi una porta dal pannello, aprila tu in firewalld. Una
  volta al giorno controlla se ci sono versioni nuove e il pannello te lo dice:
  per aggiornarli rilancia lo script.
- Toglie systemd-resolved dalla porta 53. Il servizio resta acceso, così
  all'avvio il sistema aspetta ancora la rete. `/etc/resolv.conf` punta a
  nodusDNS, con 9.9.9.9 e 1.1.1.1 di riserva solo per questa macchina: i
  dispositivi non li usano mai.
- Installa `/usr/local/bin/nodusdns` e scrive `/etc/nodusdns/config.yaml`.
  Crea anche `/var/lib/nodusdns` e l'utente di sistema `nodusdns`.
- Configura dnsdist e il Recursor. dnsdist risponde solo alle reti locali.
- Salva le configurazioni che sostituisce in file `*.nodusdns-orig`.
- Avvia `nodusdns.service`.
- Se qualcosa fallisce a metà, rimette tutto a posto: il sistema com'era prima
  dell'installazione oppure, dopo un aggiornamento, la versione precedente. I
  dati e i pacchetti di dnsdist e Recursor non si toccano.
- I dettagli dell'installazione sono in `/var/log/nodusdns-install.log`

## Primo avvio

1. Alla fine lo script mostra l'indirizzo del pannello e un **codice** per
   creare il primo utente. Se l'hai perso:

   ```bash
   sudo journalctl -u nodusdns | grep "first setup"
   ```

2. Apri `https://<IP-del-server>`. All'inizio il certificato è **provvisorio
   e autofirmato**, quindi il browser mostra un avviso: accettalo solo questa
   volta. Inserisci il codice e crea l'utente amministratore.
3. Il DNS classico (porta 53) funziona subito. Il DNS cifrato (DoT, DoH, DoQ)
   ha bisogno di un certificato vero. Puoi averlo in due modi:
   - **Impostazioni › Certificati › Richiedi a Let's Encrypt**. Serve un
     dominio tuo, per esempio `dns.tuodominio.it`. La verifica può passare
     dal DNS (Cloudflare, OVH, Hetzner o a mano) oppure da HTTP sulla porta
     80. Il rinnovo è automatico.
   - **Caricalo a mano**: `fullchain.pem` e `privkey.pem`, anche da una tua
     CA. Un certificato caricato non si rinnova da solo.
4. Il nome del server si scrive una volta sola, in **Impostazioni ›
   Certificati**. Le guide e il profilo per Apple useranno quel nome.

## Configurare i dispositivi

### Tutta la casa: il router

Nelle impostazioni DHCP del router metti come **DNS primario l'IP di
nodusDNS**. Lascia vuoto il DNS secondario: un secondario pubblico farebbe
saltare il filtro. Poi ricollega i dispositivi, oppure aspetta che rinnovino
l'indirizzo.

### Un PC Linux (NetworkManager)

```bash
C=$(nmcli -g GENERAL.CONNECTION device show eth0)   # al posto di eth0, la tua scheda (ip a)
nmcli connection modify "$C" ipv4.dns 192.168.1.10 ipv4.ignore-auto-dns yes ipv6.ignore-auto-dns yes
nmcli connection up "$C"
```

Al posto di `192.168.1.10` scrivi l'IP di nodusDNS. Per controllare:

```bash
dig @192.168.1.10 example.com +short
```

### Windows

In PowerShell come amministratore (al posto di `Ethernet`, il nome della tua
scheda, che trovi con `Get-NetAdapter`):

```powershell
Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses 192.168.1.10
```

Il comando per avere DoH su Windows 11 è nella pagina **Impostazioni ›
Dispositivi** del pannello.

### Android (9 e successivi)

Vai in **Impostazioni › Rete e Internet › DNS privato** e scegli **Nome host
del provider DNS privato**. Scrivi il nome del server, per esempio
`dns.tuodominio.it`. Serve il certificato vero.

### iPhone, iPad e Mac

Scarica il profilo da **Dispositivi › Come collegarli › Profilo per iPhone, iPad
e Mac** e aprilo in Safari. Poi vai in **Impostazioni › Profilo scaricato ›
Installa**. Il profilo non è firmato e appare «Non verificato»: è normale.

### Browser e altri dispositivi

L'indirizzo DoH è `https://dns.tuodominio.it/dns-query`. Nella pagina
Dispositivi trovi anche gli indirizzi DoT e DoQ e il DNS Stamp.

### Attenzione

- **Il router intercetta la porta 53.** Alcuni router dirottano verso sé
  stessi tutto il traffico DNS che passa da loro. Se nodusDNS e i dispositivi
  sono in reti diverse, o se le risposte sembrano arrivare da un altro
  server, spegni la funzione nel router. Puoi anche usare il DNS cifrato, che
  il router non tocca.
- **Il DNS IPv6 del router.** Molti router annunciano anche un proprio DNS
  IPv6, e i dispositivi lo usano al posto di nodusDNS. Spegni l'annuncio del
  DNS IPv6 nel router, oppure, sul PC Linux, usa `ipv6.ignore-auto-dns yes`
  come sopra. Per vedere quali DNS usa davvero un PC Linux:

  ```bash
  resolvectl status
  cat /etc/resolv.conf
  ```

## Uso

- **Blocklist**:
  - scegli le liste, aggiungi blocchi personali ed eccezioni;
  - con «Questo dominio è bloccato?» vedi perché un sito non va;
  - tieni accesa la **protezione anti-aggiramento** (Impostazioni › Sicurezza).
- **Servizi**: spunta i servizi da bloccare e salva. Nella stessa pagina
  accendi la **ricerca sicura**.
- **Dispositivi › Dispositivi seguiti**: aggiungi il dispositivo
  (nome e IP), scegli bambino o ragazzo e la soglia in ore (24 di base).
  Gli avvisi compaiono nel cruscotto. Per riceverli anche fuori dal
  pannello, attiva un canale in **Impostazioni › Avvisi**: ntfy, Telegram,
  webhook o email.
- **Nomi della rete di casa.** Con nodusDNS i nomi che dava il router (per
  esempio `nas.lan` o `fritz.box`) non si risolvono più da soli. Per farli
  tornare vai in **Risoluzione › Inoltro condizionale** e aggiungi il dominio
  di casa con l'IP del router, per esempio `lan` → `192.168.1.1`. Per i nomi
  dagli indirizzi aggiungi anche la zona inversa, per esempio
  `1.168.192.in-addr.arpa` → `192.168.1.1`.
- **Protocolli, porte e proxy.** Si cambiano da **Impostazioni ›
  Protocolli**. Dopo il cambio devi confermare entro 3
  minuti. Se non confermi, per esempio perché il pannello non si raggiunge
  più, nodusDNS torna da solo alle porte di prima.
- **Reti che possono usare il DNS**: sono in **Impostazioni › Sicurezza**, con
  i limiti di richieste e di tentativi di accesso. Di base
  ci sono solo le reti locali; la porta 53 non si può aprire a
  tutta Internet. Per i telefoni fuori casa o un server pubblico c'è **DNS
  cifrato da Internet**: DoT, DoH, DoQ e DoH3 rispondono a tutti, con un
  limite di richieste regolabile, e la 53 resta riservata alle tue reti.
- **Altre protezioni**, tutte facoltative e in **Impostazioni › Sicurezza**:
  nomi DDNS per una casa con l'indirizzo che cambia, blocco automatico di chi
  abusa, collegamento a CrowdSec. La **verifica in due passaggi** si attiva da
  **Il tuo account**.
- **Prometheus**: `GET /api/v1/metrics` dà totali, controlli di salute, domini
  nelle liste e pausa, senza domini visitati né indirizzi. Serve un token API,
  basta in sola lettura (**Impostazioni › Sicurezza**). In `prometheus.yml`:

  ```yaml
  scrape_configs:
    - job_name: nodusdns
      scheme: https
      metrics_path: /api/v1/metrics
      authorization:
        type: Bearer
        credentials: nd_...
      static_configs:
        - targets: ["dns.tuodominio.it"]
  ```

  L'elenco delle metriche è nel manuale del pannello, capitolo **API REST**.

## Aggiornare, backup, disinstallare

**Aggiornare**: rilancia lo script della versione nuova, in una riga o dal
pacchetto. Configurazione e dati restano, e prima di cambiare qualcosa lo
script salva una copia completa delle impostazioni in
`/var/lib/nodusdns/backups`. Poi ricarica il pannello nel browser.

**Backup**: si fa da **Impostazioni › Backup**. Da lì scarichi una copia,
ripristini, o recuperi una delle copie automatiche giornaliere. Le copie
automatiche sono in `/var/lib/nodusdns/backups`.

**Disinstallare**:

```bash
sudo bash install.sh --uninstall            # rimette com'erano dnsdist, Recursor, resolv.conf e systemd-resolved
sudo bash install.sh --uninstall --purge    # cancella anche /etc/nodusdns e /var/lib/nodusdns
```

oppure senza pacchetto:

```bash
curl -fsSL https://raw.githubusercontent.com/mikeleord/nodusDNS/v0.1.0-beta.4/install.sh | sudo bash -s -- --uninstall
```

## Problemi comuni

**La porta 53 è occupata.** Guarda chi la usa:

```bash
sudo ss -lntup 'sport = :53'
```

Se è un altro DNS (dnsmasq, bind, AdGuard Home, Pi-hole…), fermalo e
disabilitalo, poi rilancia l'installazione.

**Dopo un riavvio il DNS è lento o non risponde.** Il Recursor aspetta che la
rete sia pronta, fino a un minuto. Nei primi 3 minuti il pannello mostra «in
avvio» e non manda avvisi. Se poi il Recursor non riesce a risolvere per 3
minuti di fila, nodusDNS lo riavvia da solo, al massimo una volta ogni 10
minuti. Per controllare:

```bash
systemctl status nodusdns dnsdist pdns-recursor
dig @127.0.0.1 example.com +short
```

**I nomi della rete di casa non si risolvono.** Aggiungi l'inoltro
condizionale verso il router (vedi [Uso](#uso)).

**Un browser non viene filtrato.** Chrome, Edge e Firefox possono usare un
proprio «DNS sicuro» e saltare nodusDNS. Ci sono tre rimedi:

- tieni accesa l'anti-aggiramento;
- spegni il DNS sicuro nelle impostazioni del browser;
- nel browser imposta come DNS sicuro l'indirizzo DoH di nodusDNS.

**Password dimenticata.** Dal server:

```bash
sudo -u nodusdns nodusdns -config /etc/nodusdns/config.yaml -users                  # elenco degli utenti
sudo -u nodusdns nodusdns -config /etc/nodusdns/config.yaml -reset-password NOME    # dà una password nuova a NOME
```

**Telefono perso, verifica in due passaggi attiva.** Usa un codice di
recupero al posto di quello dell'app. Se hai perso anche quelli, dal server:

```bash
sudo -u nodusdns nodusdns -config /etc/nodusdns/config.yaml -reset-2fa NOME         # NOME entra di nuovo con la sola password
```

**Leggere i messaggi di nodusDNS:**

```bash
sudo journalctl -u nodusdns -n 100
```

## Plugin

I plugin aggiungono funzioni senza toccare nodusDNS. Sono file WebAssembly e
girano in un ambiente chiuso. Ogni plugin dichiara cosa può fare: bloccare,
aggiungere eccezioni, leggere contatori o statistiche, mandare avvisi,
mostrare un messaggio. Si caricano come `.zip` da **Impostazioni › Plugin**.

Alcune funzioni sono **moduli ufficiali**, già dentro nodusDNS: nella stessa
pagina compaiono con il segno «Ufficiale» e si accendono o spengono, senza
installare niente. Oggi: `christmas`, auguri nella pagina di accesso e nel
cruscotto nei giorni scelti; `resources`, un riquadro nel cruscotto con CPU,
RAM e banda del server, quanto ne usano i servizi di nodusDNS e i grafici
delle ultime 24 ore (solo in memoria, circa 50 KB; spento di serie).

Esempi di plugin nella cartella `plugins/`:

- `example-banner`: mostra un messaggio nella pagina di accesso e nel
  cruscotto, nei giorni scelti (lo stesso codice del modulo christmas);
- `schedule`: blocca servizi o domini in certe ore di certi giorni, per esempio
  niente social dopo le 22;
- `summary`: una volta al giorno manda un avviso con il riassunto della
  giornata.

Per prepararne uno:

```bash
bash plugins/build.sh example-banner   # crea plugins/example-banner.zip (TinyGo se c'è, se no Go)
```

Come scriverne uno: [docs/plugin.md](docs/plugin.md). Come cambierà
l'interfaccia: [docs/plugin-api-v1.md](docs/plugin-api-v1.md) (progetto, non
ancora attivo).

## Sviluppo

Serve Go 1.26.

```bash
go test ./...                       # test (compila anche i plugin di esempio)
bash deploy/build.sh                # crea ./nodusdns
bash deploy/release.sh v0.1.0-beta.4   # crea dist/: binari amd64 e arm64, tar.gz, SHA256SUMS
bash test/instance.sh start            # istanza di prova senza sudo, su porte alte
```

L'istanza di prova gira in `/tmp/nodusdns-test`. Usa queste porte:

- pannello: `https://127.0.0.1:8456`;
- DNS: 5356;
- DoT e DoQ: 8855;
- DoH e DoH3: 8445.

Con l'istanza appena creata (`pulisci`, poi `avvia`) si lanciano le prove
complete: `python3 test/protocols.py`, `test/devices.py`, `test/filters.py`.

La configurazione è in `/etc/nodusdns/config.yaml`; le spiegazioni sono in
`config.example.yaml`. Dopo una modifica:

```bash
sudo systemctl restart nodusdns
```

Struttura del codice:

| Percorso                           | Cosa contiene                                               |
|------------------------------------|-------------------------------------------------------------|
| `main.go`                          | avvio                                                       |
| `recovery.go`                      | comandi di emergenza                                        |
| `internal/filter`                  | liste, servizi, eccezioni                                   |
| `internal/resolver`                | forwarder e zone del Recursor                               |
| `internal/forwarder`                 | forwarder DoQ                                               |
| `internal/listen`                  | protocolli e porte                                          |
| `internal/dnscrypt`                | chiavi e certificati DNSCrypt                               |
| `internal/realip`, `internal/outbound` | proxy davanti e in uscita                               |
| `internal/stats`, `internal/pblog` | contatori                                                   |
| `internal/querylog`                | registro temporaneo, solo in memoria                        |
| `internal/modules/queryhistory`    | modulo ufficiale «Registro delle richieste»: un file SQLite al giorno, vista dal vivo |
| `internal/web`                     | pannello                                                    |
| `internal/i18n`                    | traduzioni                                                  |
| `internal/watch`                   | dispositivi seguiti                                         |
| `internal/health`                  | controllo di salute                                         |
| `internal/notify`                  | avvisi                                                      |
| `internal/certs`, `internal/tlsui` | certificati                                                 |
| `internal/backup`                  | backup                                                      |
| `internal/plugins`                 | plugin                                                      |
| `deploy/`                          | regole di dnsdist, unità systemd, script di build e release |
| `install.sh`                       | installazione                                               |

## Sostieni il progetto

nodusDNS è gratuito. Se ti è utile e vuoi dare una mano, puoi donare con
[GitHub Sponsors](https://github.com/sponsors/mikeleord), una volta sola o
ogni mese. Le donazioni servono a mantenere il progetto e ad aggiungere
funzioni; non sbloccano niente.

Aiuta anche segnalare un problema, correggere una traduzione o parlarne a un
amico: vedi [CONTRIBUTING.md](CONTRIBUTING.md). Per un problema di sicurezza
non aprire una issue pubblica: segui [SECURITY.md](SECURITY.md).

## Licenza

GNU Affero General Public License v3.0 o successiva (AGPL-3.0-or-later):
vedi [LICENSE](LICENSE).

In breve: puoi usare, modificare e ridistribuire nodusDNS. Se lo modifichi e
lo fai usare ad altri attraverso la rete, devi dare a quegli utenti il codice
sorgente delle tue modifiche.
