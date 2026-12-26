# Primii pași

nodusDNS răspunde la cererile DNS ale dispozitivelor tale și blochează reclamele, trackerele și site-urile pe care nu le vrei. Aici afli cum îl instalezi, cum conectezi rețeaua și cum verifici că funcționează.

## Acasă sau pe un server la distanță
nodusDNS funcționează la fel în ambele cazuri. Se schimbă felul în care îți recunoaște dispozitivele.

| | Acasă | Server la distanță (VPS) |
|---|---|---|
| Cine îl folosește | rețeaua de acasă | dispozitivele cărora le dai un ID |
| Cum se conectează routerul | DNS clasic, portul 53 | DNS criptat cu ID (DoH) |
| Rețele în Acasă | cele deja scrise sunt bune | doar `127.0.0.1` |
| DNS criptat din Internet | niciunul sau doar dispozitivele cu ID | doar dispozitivele cu ID |
| Domeniu și certificat | opționale | necesare |

Dacă ai dubii, începe acasă: este mai simplu și nu ai nevoie de un domeniu.

## Ce îți trebuie
- Debian sau Ubuntu cu systemd, pe procesor amd64 sau arm64. Sau openSUSE Leap 16 pe amd64: acolo dnsdist și Recursor sunt compilate în timpul instalării, care durează cam o jumătate de oră și cere 4 GB de RAM (inclusiv swap) și 5 GB liberi pe disc. Panoul te anunță când apare o versiune nouă a celor două: pentru actualizare rulează din nou linia de instalare.
- Un utilizator cu `sudo`.
- Porturile 53, 80, 443 și 853 libere.
- Acasă, o adresă IP fixă pentru server: rezerv-o în router.
- Se recomandă 2 GB de RAM. Cu mai puțin este nevoie de swap, vezi [Memorie și swap](#memory-and-swap).

## Instalare
Scriptul recunoaște procesorul, descarcă pachetul potrivit și îi verifică integritatea. Linia completă, cu versiunea, este pe pagina versiunii:

```
curl -fsSL https://raw.githubusercontent.com/mikeleord/nodusDNS/<versiune>/install.sh | sudo bash
```

Dacă ai deja programul într-un folder de pe server, de exemplu după ce l-ai compilat:

```
sudo bash install.sh --from-dir ~/nodusdns
```

Scriptul pune câteva întrebări. Cu `--yes` acceptă toate valorile implicite. Celelalte opțiuni sunt în [Comenzi din terminal](/manual/terminal#installation-options).

La sfârșit arată adresa panoului și un **cod** pentru a crea primul utilizator.

## Prima autentificare
1. Deschide `https://<IP-ul serverului>`. Browserul avertizează că certificatul nu este de încredere: la început este provizoriu, deci este normal. Continuă.
2. Scrie codul arătat de instalare și creează administratorul. Parola trebuie să aibă cel puțin 10 caractere.
3. Listele recomandate sunt deja pornite. Prima dată se descarcă în câteva minute.

Dacă ai pierdut codul:

```
sudo journalctl -u nodusdns | grep "first setup"
```

## Conectarea rețelei de acasă
Este suficient să schimbi DNS-ul în router, o singură dată pentru toată casa:

1. Intră în panoul routerului, secțiunea LAN sau DHCP.
2. Ca server DNS scrie IP-ul nodusDNS. Lasă gol al doilea: un DNS diferit ar ocoli filtrele.
3. Oprește și repornește Wi-Fi-ul dispozitivelor.

Dacă routerul anunță și un DNS IPv6, oprește-l. Ghidurile pentru router, Windows, Android, iPhone, Linux și browsere sunt în [Dispozitive › Cum se conectează](/settings/devices).

## Conectarea unui server la distanță
1. Îndreaptă un nume către IP-ul public al serverului, de exemplu `dns.domeniultau.ro`.
2. În [Setări › Certificate](/settings/certificates) scrie numele și cere certificatul.
3. În [Setări › Securitate](/settings/security), la rețelele din Acasă, lasă doar `127.0.0.1`. Dacă golești câmpul, revin rețelele private implicite.
4. Pe aceeași pagină, la "DNS criptat din Internet", alege "doar dispozitivele cu ID".
5. În [Dispozitive](/devices) adaugă routerul cu eticheta Acasă și folosește adresa lui DoH. Fă la fel pentru telefoane.
6. În firewallul serverului deschide 443 (TCP și UDP) și 853 (TCP și UDP). Portul 80 este pentru verificarea HTTP a certificatului. Ține închis portul 53.

> Panoul folosește același port 443 ca DNS-ul criptat, deci poate fi accesat din Internet: alege o parolă lungă și activează [verificarea în doi pași](/manual/settings#two-step-verification).

## Verifică dacă funcționează
- În [Panou](/) cererile cresc în timp ce navighezi.
- În [Blocklist](/blocklist) scrie `adnxs.com`, un cunoscut domeniu de publicitate, la "Este blocat acest domeniu?".
- De pe un calculator, cu IP-ul serverului tău:

```
dig @192.168.1.10 example.com +short
dig @192.168.1.10 adnxs.com +short
```

Prima comandă trebuie să dea o adresă. A doua trebuie să dea `0.0.0.0` sau IP-ul nodusDNS, dacă ai ales pagina de blocare.

## Memorie și swap
Cu puțin RAM, actualizarea unor liste mari poate umple memoria. Swap-ul este o rezervă pe disc care evită blocarea.

- Sub aproximativ 2 GB și fără swap, instalarea propune să îl creeze. `--yes` îl creează, `--no-swap` îl evită.
- Fișierul este `/swapfile.nodusdns`, de 2 GB. Este de 1 GB dacă pe disc sunt mai puțin de 6 GB liberi.
- Nu este creat cu mai puțin de 3 GB liberi sau dacă discul nu este ext4 sau xfs.
- Într-un container LXC, swap-ul se activează pe mașina care îl găzduiește.

Pentru a-l crea manual:

```
sudo sh -c 'umask 077; dd if=/dev/zero of=/swapfile.nodusdns bs=1M count=2048 && mkswap /swapfile.nodusdns && swapon /swapfile.nodusdns && echo "/swapfile.nodusdns none swap sw 0 0" >>/etc/fstab'
```

Pentru verificare folosește `swapon --show` sau `free -h`.
