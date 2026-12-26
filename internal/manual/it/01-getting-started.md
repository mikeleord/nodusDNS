# Primi passi

nodusDNS risponde alle richieste DNS dei tuoi dispositivi e blocca pubblicità, tracker e siti che non vuoi. Qui trovi come installarlo, collegare la rete e controllare che funzioni.

## In casa o su un server remoto
nodusDNS funziona allo stesso modo nei due casi. Cambia come riconosce i tuoi dispositivi.

| | In casa | Server remoto (VPS) |
|---|---|---|
| Chi lo usa | la rete di casa | i dispositivi a cui dai un ID |
| Come si collega il router | DNS classico, porta 53 | DNS cifrato con ID (DoH) |
| Reti in Casa | quelle già scritte vanno bene | solo `127.0.0.1` |
| DNS cifrato da Internet | nessuno, oppure solo i dispositivi con un ID | solo i dispositivi con un ID |
| Dominio e certificato | facoltativi | necessari |

Se hai dubbi, parti in casa: è più semplice e non serve un dominio.

## Cosa serve
- Debian o Ubuntu con systemd, su processore amd64 o arm64. Oppure openSUSE Leap 16 su amd64: lì dnsdist e il Recursor vengono compilati durante l'installazione, che dura circa mezz'ora e chiede 4 GB di RAM (swap compreso) e 5 GB liberi su disco. Il pannello avvisa quando esce una versione nuova dei due: per aggiornarli rilancia la riga di installazione.
- Un utente con `sudo`.
- Le porte 53, 80, 443 e 853 libere.
- In casa, un indirizzo IP fisso per il server: prenotalo nel router.
- Consigliati 2 GB di RAM. Con meno serve lo swap, vedi [Memoria e swap](#memory-and-swap).

## Installazione
Lo script riconosce il processore, scarica il pacchetto giusto e ne controlla l'integrità. La riga completa, con la versione, è nella pagina della release:

```
curl -fsSL https://raw.githubusercontent.com/mikeleord/nodusDNS/<versione>/install.sh | sudo bash
```

Se hai già il programma in una cartella del server, per esempio dopo averlo compilato:

```
sudo bash install.sh --from-dir ~/nodusdns
```

Lo script fa qualche domanda. Con `--yes` accetta tutti i valori predefiniti. Le altre opzioni sono in [Comandi da terminale](/manual/terminal#installation-options).

Alla fine mostra l'indirizzo del pannello e un **codice** per creare il primo utente.

## Primo accesso
1. Apri `https://<IP del server>`. Il browser avvisa che il certificato non è affidabile: all'inizio è provvisorio, quindi è normale. Prosegui.
2. Scrivi il codice mostrato dall'installazione e crea l'amministratore. La password deve avere almeno 10 caratteri.
3. Le liste consigliate sono già accese. La prima volta si scaricano in qualche minuto.

Se hai perso il codice:

```
sudo journalctl -u nodusdns | grep "first setup"
```

## Collegare la rete di casa
Basta cambiare il DNS nel router, una volta per tutta la casa:

1. Entra nel pannello del router, sezione LAN o DHCP.
2. Come server DNS scrivi l'IP di nodusDNS. Lascia vuoto il secondo: un DNS diverso farebbe saltare i filtri.
3. Spegni e riaccendi il Wi-Fi dei dispositivi.

Se il router annuncia anche un DNS IPv6, spegnilo. Le guide per router, Windows, Android, iPhone, Linux e browser sono in [Dispositivi › Come collegarli](/settings/devices).

## Collegare un server remoto
1. Fai puntare un nome all'IP pubblico del server, per esempio `dns.tuodominio.it`.
2. In [Impostazioni › Certificati](/settings/certificates) scrivi il nome e chiedi il certificato.
3. In [Impostazioni › Sicurezza](/settings/security), nelle reti di Casa, lascia solo `127.0.0.1`. Se svuoti il campo tornano le reti private predefinite.
4. Nella stessa pagina, in "DNS cifrato da Internet", scegli "solo i dispositivi con un ID".
5. In [Dispositivi](/devices) aggiungi il router con etichetta Casa e usa il suo indirizzo DoH. Fai lo stesso per i telefoni.
6. Nel firewall del server apri 443 (TCP e UDP) e 853 (TCP e UDP). La 80 serve per la verifica HTTP del certificato. Tieni chiusa la 53.

> Il pannello usa la stessa porta 443 del DNS cifrato, quindi è raggiungibile da Internet: scegli una password lunga e attiva la [verifica in due passaggi](/manual/settings#two-step-verification).

## Verificare che funzioni
- Nel [Cruscotto](/) le richieste aumentano mentre navighi.
- In [Blocklist](/blocklist) scrivi `adnxs.com`, un noto dominio pubblicitario, in "Questo dominio è bloccato?".
- Da un computer, con l'IP del tuo server:

```
dig @192.168.1.10 example.com +short
dig @192.168.1.10 adnxs.com +short
```

Il primo comando deve dare un indirizzo. Il secondo deve dare `0.0.0.0`, oppure l'IP di nodusDNS se hai scelto la pagina di blocco.

## Memoria e swap
Con poca RAM, un aggiornamento di liste grandi può riempire la memoria. Lo swap è una riserva su disco che evita il blocco.

- Sotto i 2 GB circa e senza swap, l'installazione propone di crearlo. `--yes` lo crea, `--no-swap` lo evita.
- Il file è `/swapfile.nodusdns`, da 2 GB. È da 1 GB se sul disco ci sono meno di 6 GB liberi.
- Non viene creato con meno di 3 GB liberi o se il disco non è ext4 o xfs.
- In un container LXC lo swap si attiva sulla macchina che lo ospita.

Per crearlo a mano:

```
sudo sh -c 'umask 077; dd if=/dev/zero of=/swapfile.nodusdns bs=1M count=2048 && mkswap /swapfile.nodusdns && swapon /swapfile.nodusdns && echo "/swapfile.nodusdns none swap sw 0 0" >>/etc/fstab'
```

Per controllare usa `swapon --show` oppure `free -h`.
