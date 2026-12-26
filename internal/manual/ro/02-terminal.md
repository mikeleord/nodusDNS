# Comenzi din terminal

Tot ce se face de pe server: instalare, actualizare, verificarea serviciilor și recuperarea accesului. Pentru folosirea zilnică ajunge panoul.

## Opțiuni de instalare
Se scriu după `sudo bash install.sh`. La instalarea dintr-o singură linie se pun după `-s --`, de exemplu `| sudo bash -s -- --yes`.

| Opțiune | Ce face |
|---|---|
| `--yes` | acceptă valorile implicite, fără întrebări |
| `--from-dir DIR` | folosește programul `nodusdns` aflat în DIR |
| `--from-release V` | descarcă versiunea V; fără V, cea a scriptului |
| `--release-url URL` | descarcă pachetele de la altă adresă |
| `--dns-ip IP` | adresa pe care o vor folosi dispozitivele |
| `--dns-port N` | portul DNS (53) |
| `--dot-port N` | portul DoT și DoQ (853); apoi se pot separa din panou |
| `--http-port N` | portul HTTP al panoului (80) |
| `--https-port N` | portul HTTPS al panoului, DoH și DoH3 (443) |
| `--no-swap` | nu creează fișierul de swap |
| `--no-backup` | nu face copia setărilor înainte de actualizare |
| `--no-pdns-repo` | ia dnsdist și Recursor doar din distribuție |
| `--uninstall` | dezinstalează |
| `--purge` | cu `--uninstall`: șterge și configurația și datele |
| `--help` | arată ajutorul |

## Actualizare
Rulează din nou instalarea cu versiunea nouă. Configurația și datele rămân. Înainte să schimbe ceva, scriptul salvează o copie completă a setărilor, pe care o găsești în [Backup](/manual/settings#backup) cu mențiunea "înainte de actualizare". Dacă copia nu reușește, actualizarea nu pornește. Apoi reîncarcă panoul în browser.

Dintr-un folder cu codul sursă:

```
cd ~/nodusdns && bash deploy/build.sh && sudo bash install.sh --from-dir ~/nodusdns --yes
```

Ca să afli ce versiune ai, uită-te în josul meniului sau rulează:

```
nodusdns -version
```

## Dezinstalare
Prima comandă readuce dnsdist, Recursor și DNS-ul serverului la starea de dinainte și păstrează datele. A doua șterge și configurația, datele și copiile de backup: nu se poate reveni.

```
sudo bash install.sh --uninstall
sudo bash install.sh --uninstall --purge
```

## Parolă uitată
Prima comandă listează utilizatorii. A doua afișează o parolă nouă pentru cel ales și îi închide sesiunile.

```
sudo -u nodusdns nodusdns -config /etc/nodusdns/config.yaml -users
sudo -u nodusdns nodusdns -config /etc/nodusdns/config.yaml -reset-password NUME
```

Apoi schimb-o în [Contul tău](/account).

## Telefon pierdut
Această comandă elimină [verificarea în doi pași](/manual/settings#two-step-verification) pentru cine a pierdut și telefonul, și codurile de recuperare. Utilizatorul intră din nou doar cu parola.

```
sudo -u nodusdns nodusdns -config /etc/nodusdns/config.yaml -reset-2fa NUME
```

Apoi activeaz-o din nou din panou, cu telefonul nou.

## Servicii și jurnale
nodusDNS lucrează cu trei servicii: `dnsdist` primește cererile și aplică blocările, `pdns-recursor` găsește adresele, `nodusdns` administrează panoul și listele.

```
systemctl status nodusdns dnsdist pdns-recursor
sudo systemctl restart nodusdns
sudo journalctl -u nodusdns -n 100
```

Dacă folosești forwarderi DoQ există și `nodusdns-forwarder`, care pornește și se oprește singur când este nevoie:

```
systemctl status nodusdns-forwarder
```

Dacă se oprește doar `nodusdns`, DNS-ul clasic, DoT și DoQ continuă cu ultimele filtre. DoH trece însă prin panou și se oprește odată cu el.

În jurnale sunt mesajele programului, niciodată site-urile vizitate.

## Verificări rapide
```
dig @127.0.0.1 example.com +short
sudo ss -lntup 'sport = :53'
swapon --show
df -h /var/lib/nodusdns
```

În ordine: DNS-ul răspunde, cine folosește portul 53, swap-ul activ, spațiul pe disc.

## Fișiere și foldere

| Cale | Conținut |
|---|---|
| `/etc/nodusdns/config.yaml` | adrese și porturi, scris de instalare |
| `/etc/nodusdns/tls` | certificatul folosit |
| `/var/lib/nodusdns` | setări, liste și statistici |
| `/var/lib/nodusdns/backups` | copii automate |
| `/run/nodusdns`, `/run/nodusdns-dnsdist` | adrese blocate și date provizorii: doar în memorie, dispar la repornire |
| `/usr/local/bin/nodusdns` | programul |
| `*.nodusdns-orig` | configurațiile dnsdist și Recursor dinainte de instalare |

Tot restul se schimbă din panou. După o modificare în `config.yaml` repornește `nodusdns`.
