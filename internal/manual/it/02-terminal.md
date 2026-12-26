# Comandi da terminale

Tutto quello che si fa dal server: installare, aggiornare, controllare i servizi e recuperare l'accesso. Per l'uso quotidiano basta il pannello.

## Opzioni di installazione
Si scrivono dopo `sudo bash install.sh`. Con l'installazione in una riga vanno dopo `-s --`, per esempio `| sudo bash -s -- --yes`.

| Opzione | Cosa fa |
|---|---|
| `--yes` | accetta i valori predefiniti, senza domande |
| `--from-dir DIR` | usa il programma `nodusdns` che si trova in DIR |
| `--from-release V` | scarica la versione V; senza V, quella dello script |
| `--release-url URL` | scarica i pacchetti da un altro indirizzo |
| `--dns-ip IP` | indirizzo che useranno i dispositivi |
| `--dns-port N` | porta DNS (53) |
| `--dot-port N` | porta DoT e DoQ (853); poi si possono separare dal pannello |
| `--http-port N` | porta HTTP del pannello (80) |
| `--https-port N` | porta HTTPS del pannello, DoH e DoH3 (443) |
| `--no-swap` | non crea il file di swap |
| `--no-backup` | non fa la copia delle impostazioni prima di aggiornare |
| `--no-pdns-repo` | prende dnsdist e Recursor solo dalla distribuzione |
| `--uninstall` | disinstalla |
| `--purge` | con `--uninstall`: cancella anche configurazione e dati |
| `--help` | mostra l'aiuto |

## Aggiornare
Rilancia l'installazione con la versione nuova. Configurazione e dati restano. Prima di cambiare qualcosa lo script salva una copia completa delle impostazioni, che trovi in [Backup](/manual/settings#backup) con scritto "prima dell'aggiornamento". Se la copia non riesce, l'aggiornamento non parte. Poi ricarica il pannello nel browser.

Da una cartella con il codice sorgente:

```
cd ~/nodusdns && bash deploy/build.sh && sudo bash install.sh --from-dir ~/nodusdns --yes
```

Per sapere che versione hai, guarda in fondo al menu oppure:

```
nodusdns -version
```

## Disinstallare
Il primo comando rimette com'erano dnsdist, Recursor e il DNS del server, e conserva i dati. Il secondo cancella anche configurazione, dati e copie di backup: non si torna indietro.

```
sudo bash install.sh --uninstall
sudo bash install.sh --uninstall --purge
```

## Password dimenticata
Il primo comando elenca gli utenti. Il secondo stampa una password nuova per quello che scegli e chiude le sue sessioni.

```
sudo -u nodusdns nodusdns -config /etc/nodusdns/config.yaml -users
sudo -u nodusdns nodusdns -config /etc/nodusdns/config.yaml -reset-password NOME
```

Poi cambiala in [Il tuo account](/account).

## Telefono perso
Questo comando toglie la [verifica in due passaggi](/manual/settings#two-step-verification) a chi ha perso il telefono e anche i codici di recupero. L'utente entra di nuovo con la sola password.

```
sudo -u nodusdns nodusdns -config /etc/nodusdns/config.yaml -reset-2fa NOME
```

Poi riattivala dal pannello con il telefono nuovo.

## Servizi e registri
nodusDNS lavora con tre servizi: `dnsdist` riceve le richieste e applica i blocchi, `pdns-recursor` trova gli indirizzi, `nodusdns` gestisce pannello e liste.

```
systemctl status nodusdns dnsdist pdns-recursor
sudo systemctl restart nodusdns
sudo journalctl -u nodusdns -n 100
```

Se usi forwarder DoQ c'è anche `nodusdns-forwarder`, che parte e si ferma da solo quando serve:

```
systemctl status nodusdns-forwarder
```

Se si ferma solo `nodusdns`, DNS classico, DoT e DoQ continuano con gli ultimi filtri. Il DoH invece passa dal pannello e si ferma con lui.

Nei registri ci sono i messaggi del programma, mai i siti visitati.

## Controlli rapidi
```
dig @127.0.0.1 example.com +short
sudo ss -lntup 'sport = :53'
swapon --show
df -h /var/lib/nodusdns
```

Nell'ordine: il DNS risponde, chi usa la porta 53, lo swap attivo, lo spazio su disco.

## File e cartelle

| Percorso | Contenuto |
|---|---|
| `/etc/nodusdns/config.yaml` | indirizzi e porte, scritto dall'installazione |
| `/etc/nodusdns/tls` | certificato in uso |
| `/var/lib/nodusdns` | impostazioni, liste e statistiche |
| `/var/lib/nodusdns/backups` | copie automatiche |
| `/run/nodusdns`, `/run/nodusdns-dnsdist` | indirizzi bloccati e dati provvisori: solo in memoria, spariscono al riavvio |
| `/usr/local/bin/nodusdns` | il programma |
| `*.nodusdns-orig` | configurazioni di dnsdist e Recursor di prima dell'installazione |

Tutto il resto si cambia dal pannello. Dopo una modifica a `config.yaml` riavvia `nodusdns`.
