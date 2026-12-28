# Setări

Protocoale, securitate, certificate, copii, alerte, utilizatori și pluginuri. Cine are doar citire vede numai General; celelalte file sunt pentru administratori.

## General

### Răspuns pentru domeniile blocate

| Alegere | Ce se întâmplă | Când |
|---|---|---|
| `0.0.0.0` | aplicația nu mai încearcă | recomandată |
| NXDOMAIN | răspunde că domeniul nu există | dacă o aplicație se poartă rău cu 0.0.0.0 |
| Pagină de blocare | arată o pagină cu motivul | dacă vrei să explici blocarea celor care navighează |

> În DNS prin HTTPS, în loc de `0.0.0.0` răspunsul este gol și poartă avertismentul "filtrat". Altfel Firefox poate întreba DNS-ul calculatorului și poate deschide site-ul oricum. Vezi [Firefox](/manual/devices#firefox).

> Cu pagina de blocare, pe site-urile HTTPS browserul arată mai întâi o eroare de certificat. Este inevitabil: nimeni nu poate avea certificatul site-ului altcuiva. De aceea `0.0.0.0` rămâne cea mai bună alegere.

Poți schimba titlul, mesajul și contactul paginii și poți arăta motivul blocării. Este nevoie de panoul HTTP pe portul 80.

## Protocoale
În ce moduri și pe ce porturi se poate folosi DNS-ul. DNS-ul clasic și panoul sunt mereu active; DoT, DoH, DoH3, DoQ și DNSCrypt se pornesc și se opresc.

Înainte de a opri un protocol verifică dacă nu îl folosește nimeni: acele dispozitive rămân fără DNS până le schimbi. De exemplu, "DNS privat" din Android folosește DoT și are nevoie de portul 853.

După schimbare ai 3 minute să confirmi. Dacă nu confirmi, de exemplu pentru că panoul nu se mai deschide, nodusDNS revine singur la ce era înainte.

### DNSCrypt
La început este oprit. Este pentru programe precum dnscrypt-proxy și pentru routerele cu OpenWrt și nu are nevoie de certificat. După ce îl pornești, copiază ștampila `sdns://` din [Cum se conectează](/settings/devices). Funcționează doar din rețelele tale și nu recunoaște ID-urile.

### Reverse proxy pentru panou și DoH
Dacă panoul este în spatele nginx, Caddy sau Traefik, scrie adresa proxy-ului în primul câmp. Fără ea, toate dispozitivele par să aibă adresa proxy-ului. Proxy-ul trebuie să transmită numele cerut, adresa celui care cere și protocolul. Cu nginx:

```
location / {
    proxy_pass http://192.168.1.10:80;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Caddy și Traefik o fac deja singure.

Cu un proxy în această listă, adresele DoH și profilul pentru iPhone folosesc portul 443, cel al proxy-ului, în locul celui al panoului. Dacă proxy-ul tău sau routerul folosește altul, scrie-l în "Port HTTPS public". DoT, DoQ și DoH3 nu trec prin proxy și își păstrează portul.

> Când portul se schimbă, adresele puse deja pe dispozitive nu se schimbă singure: copiază-le din nou sau descarcă din nou profilul.

> Scrie doar adresa proxy-ului, niciodată o rețea întreagă: cine este în această listă poate declara orice adresă.

### PROXY protocol
Este pentru HAProxy sau un echilibrator de sarcină aflat în fața DNS-ului, DoT, DNSCrypt sau a panoului. Scrie adresa lui în al doilea câmp și activează PROXY protocol și la el. Cu HAProxy, pentru DoT:

```
frontend dot
    bind :853
    mode tcp
    default_backend nodusdns_dot

backend nodusdns_dot
    mode tcp
    server nodusdns 192.168.1.10:853 send-proxy-v2
```

De la acea adresă DNS-ul acceptă **doar** cereri cu PROXY protocol: dacă proxy-ul nu îl trimite, nu primește răspuns. De aceea nu poți scrie adresa nodusDNS însuși.

### Proxy de ieșire
Doar pentru rețelele care ies pe Internet printr-un proxy HTTP sau SOCKS5. Se folosește la descărcarea listelor și pentru certificate. Cererile DNS și alertele nu trec prin el. nodusDNS îl testează înainte de a-l salva și nu mai arată parola.

## Securitate

### Rețele care pot folosi DNS-ul
Cine nu este în aceste rețele primește un refuz. Acasă cele deja scrise sunt bune. Pe un VPS lasă doar `127.0.0.1`.

**Etichetele** împart rețelele și dispozitivele în zone. De obicei câmpul Rețele rămâne gol, iar eticheta se dă dispozitivelor. Scrie o rețea doar dacă are adrese numai ale ei, de exemplu un Wi-Fi pentru oaspeți `192.168.50.0/24`.

Portul 53 nu poate fi deschis pentru tot Internetul, pentru că ar fi folosit la atacuri.

### Nume DDNS
Sunt utile când nodusDNS este pe un server la distanță, iar furnizorul de acasă îți schimbă des adresa. Cu nodusDNS acasă nu ai nevoie de ele.

1. Activează un nume DDNS în router, de exemplu `casa.dyndns.org`.
2. Scrie-l aici, alege eticheta și apasă "Adaugă".
3. Verifică dacă apare adresa actuală. Din acel moment rețeaua ta poate folosi DNS-ul, și pe portul 53 dacă firewallul serverului îl lasă să treacă.

nodusDNS verifică din nou numele la fiecare 2 minute; poți alege de la 1 la 30. Dacă numele nu mai răspunde, ultima adresă rămâne valabilă 24 de ore.

> Folosește doar nume pe care le controlezi tu: cine poate schimba numele decide cine intră. Dacă furnizorul te pune să împarți adresa cu alți clienți (CGNAT), intră și ei: folosește în schimb dispozitivele cu ID.

### DNS criptat din Internet
- **niciunul**: funcționează doar din rețelele tale.
- **doar dispozitivele cu ID**: alegerea potrivită pentru telefoanele din afara casei și pentru un VPS. Folosește adresele DoH: cu DoT și DoQ ID-ul se citește necriptat (vezi [Listă și ID-uri](/manual/devices#list-and-ids)).
- **toți**: oricine știe adresa. Doar pentru un serviciu public.

Cu **doar dispozitivele cu ID** și cu **toți** se aplică două limite de cereri pe secundă, doar pentru cine vine din afara rețelelor tale. Cererile peste limită sunt refuzate.

- **pentru fiecare adresă din afară fără ID**: implicit 50. Toate dispozitivele din spatele aceluiași router contează ca unul singur.
- **pentru fiecare dispozitiv cu ID**: implicit 200, 0 = oprit. Ajută dacă adresa personală a unui dispozitiv ajunge la alții.

### Blocarea automată a celor care abuzează
La început este oprită. Pornește-o dacă DNS-ul criptat este deschis către Internet; acasă de obicei nu este necesară. Oprește pentru un timp adresele care depășesc unul dintre aceste praguri, numărate pe secundă, ca medie pe 10 secunde:

| Prag | La început | Ce înseamnă de obicei |
|---|---|---|
| Cereri | 100 | un program scăpat de sub control sau o supraîncărcare voită |
| Nume inexistente | 20 | un virus care încearcă nume inventate |
| Cereri eșuate | 20 | un atac asupra domeniului altcuiva |

Blocarea durează 10 minute. Poți schimba toate valorile; cu 0 acel prag nu se verifică. La "Blocate acum" vezi cine este oprit, iar "Deblochează" îl eliberează imediat. În aceeași listă apar și blocările [accesului la panou](#panel-login), cu tipul "autentificare".

- **încetinit**: prin UDP expeditorul poate fi falsificat, așa că nodusDNS nu îl blochează, ci îi cere să repete prin TCP. Un dispozitiv adevărat o face singur.
- **respins**: cererile sosesc prin TCP sau criptat, unde adresa este reală. Primește un refuz.

Rețelele tale nu se verifică decât dacă o ceri: este util pentru a descoperi un dispozitiv infectat acasă. Acest server nu este respins niciodată. La "Rețele care nu se blochează niciodată" poți adăuga altele.

Cine folosește un dispozitiv cu ID din afară are praguri proprii, mai mari: 300 de cereri, 50 de nume inexistente și 50 de cereri eșuate pe secundă. Dacă le depășește, este respinsă adresa de la care vine, nu dispozitivul: dacă ID-ul a ajuns la alții, telefonul tău continuă să funcționeze din altă rețea. Fără bifa "Aplică și celor care folosesc un dispozitiv cu ID", cine folosește un ID nu este oprit niciodată (rămâne limita pe ID).

Fiecare blocare lasă un rând în jurnalul dnsdist, de exemplu `nodusdns: dns blocked ip=203.0.113.5 network=203.0.113.5/32 reason=queries duration=600 action=rejected count=1 repeat=0 crowdsec=0`. Pentru a le vedea: `journalctl -u dnsdist | grep 'dns blocked'`. În aceste rânduri nu apar niciodată domeniile cerute.

**Cei care revin.** Dacă aceeași adresă este respinsă de mai multe ori în 24 de ore (implicit: la a 2-a blocare), cu [CrowdSec](#crowdsec) pornit o blochează CrowdSec pe toate porturile; fără el, nodusDNS o blochează singur mai mult timp (implicit 24 de ore). Contează doar cei respinși, nu cei încetiniți în UDP, și niciodată rețelele tale. Pragul și durata se schimbă sub praguri (0 = niciodată). Numărătoarea stă doar în memorie.

### CrowdSec
Este opțional și oprit. CrowdSec este un program separat, gratuit, care citește jurnalele serverului și blochează atacatorii, și primește și o listă de adrese semnalate de multe servere din lume. nodusDNS funcționează bine și fără el.

Acasă nu este necesar, pentru că din Internet nu ajunge nimeni la tine. Pe un VPS cu DNS-ul criptat sau panoul accesibile din Internet este util. Cu legătura pornită:

- nodusDNS nu răspunde adreselor din lista CrowdSec;
- cei respinși de DNS sau blocați la autentificare de mai multe ori în 24 de ore (vezi [Blocarea automată](#automatic-blocking-of-abusers) și [Acces la panou](#panel-login)) sunt blocați de CrowdSec pe **toate porturile**: DNS, panou și SSH, dacă există firewall bouncer;
- dacă în Blocarea automată este bifat „Aplică și celor care folosesc un dispozitiv cu ID”, blocarea se aplică și celor care folosesc un ID; debifat, aceștia trec;
- rețelele tale (ACL, etichete, nume DDNS), acest server și proxy-urile de încredere nu sunt blocate niciodată: nodusDNS le scrie într-o listă de permisiuni (allowlist) pe care CrowdSec o citește.

> ⚠️ **Dacă este blocată chiar adresa ta.** O blocare CrowdSec este scurtă: durează orele din profilul său (implicit 4 ore, se schimbă în `/etc/crowdsec/profiles.yaml`), nu luni. O adresă 4G sau de acasă poate fi împărțită cu alții sau reatribuită, așa că se poate întâmpla să o găsești deja blocată. Ca să intri din nou:
> - **schimbă adresa**: oprește și pornește modemul sau oprește și repornește datele 4G ale telefonului (sau modul avion);
> - sau conectează-te la **VPN-ul de acasă**, intră în panou și apasă **Deblochează** lângă adresă;
> - sau așteaptă sfârșitul blocării.
>
> De aceea rețeaua VPN trebuie pusă printre rețelele tale: de exemplu, dacă VPN-ul routerului dă adrese `10.8.0.0/24`, adaugă acea rețea în „Rețele care pot folosi DNS-ul” sau în rețelele unei etichete. O adresă 4G în schimb nu intră niciodată în allowlist, pentru că este împărțită cu mulți necunoscuți.

> **Confidențialitate.** În mod implicit nodusDNS nu înregistrează cererile. Un administrator poate porni [registrul temporar](/manual/resolution#temporary-log), doar în memorie, sau [Jurnalul cererilor](/manual/resolution#query-log), salvat pe acest server zile întregi: CrowdSec nu îl citește pe niciunul. Rândurile pe care le folosește, despre autentificările eșuate și blocări, sunt în jurnalul sistemului și conțin doar adresa, motivul, durata, contoarele și ora: niciodată domenii, dispozitive, nume de utilizator sau parole. Contoarele celor care revin stau doar în memorie și dispar la repornire.

**Procedura.** Copiază și lipește comenzile pe server, câte un bloc pe rând și în această ordine. Ține deschisă o a doua sesiune SSH cât lucrezi. Aceiași pași, cu mai multe detalii, sunt în `/usr/local/lib/nodusdns/crowdsec/README.md`.

1. Pune rețelele tale în nodusDNS: rețeaua de acasă, nume DDNS, rețeaua VPN.
2. Instalează CrowdSec din depozitul lui oficial. Primele două comenzi îl adaugă și trebuie date **înainte** de orice `apt install`: fără ele, Ubuntu și Debian instalează o versiune veche a lor, iar firewall bouncer-ul de la pasul 6 nu este găsit.

```
curl -fsSL https://install.crowdsec.net -o /tmp/crowdsec-repo.sh
sudo sh /tmp/crowdsec-repo.sh
sudo apt install -y crowdsec
cscli version
```

Versiunea trebuie să fie 1.6.8 sau mai nouă. Dacă este 1.4.6, o ai pe cea din Ubuntu: elimin-o cu `sudo apt purge crowdsec`, care îi șterge și setările și blocările, apoi repetă pasul 2. Dacă rămâne veche, vezi [documentația CrowdSec](https://docs.crowdsec.net/u/getting_started/installation/linux/).

3. Mergi în dosarul cu fișierele, pus acolo de `install.sh`: comenzile de la pașii 4 și 5 funcționează doar de acolo. Trebuie să răspundă `nodusdns-allowlist.sh`; dacă spune "No such file or directory", actualizează mai întâi nodusDNS.

```
cd /usr/local/lib/nodusdns/crowdsec
ls nodusdns-allowlist.sh
```

4. Allowlist-ul, ca să nu te blochezi singur. Ultima comandă trebuie să afișeze rețelele tale:

```
sudo install -m 0755 nodusdns-allowlist.sh /usr/local/lib/nodusdns/
sudo install -m 0644 nodusdns-crowdsec-allowlist.path nodusdns-crowdsec-allowlist.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now nodusdns-crowdsec-allowlist.path
sudo systemctl start nodusdns-crowdsec-allowlist.service
sudo cscli allowlists inspect nodusdns
```

5. Protecția SSH și rândurile nodusDNS și dnsdist. Ultimele două comenzi trebuie să arate `nodusdns/nodusdns-logs`, `nodusdns/login-repeat` și `nodusdns/dns-repeat`:

```
sudo cscli collections install crowdsecurity/linux crowdsecurity/sshd
sudo install -m 0644 acquis-nodusdns.yaml /etc/crowdsec/acquis.d/nodusdns.yaml
sudo install -m 0644 nodusdns-logs.yaml /etc/crowdsec/parsers/s01-parse/
sudo install -m 0644 nodusdns-login-repeat.yaml nodusdns-dns-repeat.yaml /etc/crowdsec/scenarios/
sudo systemctl reload crowdsec
sudo cscli parsers list | grep nodusdns
sudo cscli scenarios list | grep nodusdns
```

6. Firewall bouncer-ul, care închide toate porturile celor blocați. Fără el, blocarea se aplică doar la DNS, iar panoul te anunță. Trebuie să răspundă `active`; cheia lui și-o creează singur:

```
sudo apt install -y crowdsec-firewall-bouncer-nftables
systemctl is-active crowdsec-firewall-bouncer
```

7. Cheia pentru nodusDNS, care citește lista blocărilor. Se vede o singură dată: copiaz-o. Dacă există deja pentru că CrowdSec era conectat înainte, păstreaz-o:

```
sudo cscli bouncers add nodusdns
```

8. Credențiala mașinii, necesară doar pentru Deblochează. Parola o alege CrowdSec și o afișează: copiaz-o. `-f -` o afișează pe ecran în loc să suprascrie credențiala lui CrowdSec însuși:

```
sudo cscli machines add nodusdns --auto -f -
```

9. În panou intră cu **utilizatorul tău obișnuit**. `nodusdns` și parola de la pasul 8 nu sunt un utilizator al panoului: pe pagina de autentificare nu funcționează, se pun doar în câmpurile de la pasul 10. Ca să folosești Deblochează, activează [verificarea în doi pași](/account#two-step) pe contul tău: fără ea butonul rămâne gri.
10. Tot în panou, în Setări › Securitate › CrowdSec: pornește comutatorul; Adresa `http://127.0.0.1:8080`, Cheia de la pasul 7, „Testează și salvează”. Apoi la „Deblocare din panou”: Numele mașinii `nodusdns`, Parola de la pasul 8, „Testează și salvează”.

**Blocați acum.** În secțiunea CrowdSec vezi blocările decise pe acest server, cu motivul (scenariul) și timpul rămas; cele ale comunității sunt doar numărate. „Deblochează” elimină din CrowdSec toate blocările acelei adrese, iar firewall-ul o lasă să treacă în câteva secunde. Funcționează doar pentru administratorii cu verificarea în doi pași activată, iar fiecare deblocare lasă un rând `nodusdns: crowdsec unblocked ip=203.0.113.5 from the panel`. Parola mașinii nu se mai trimite niciodată în pagină: este păstrată criptată în baza de date, dar cine ar intra în panou ca administrator ar putea elimina blocările.

Lista se actualizează în fiecare minut și stă doar în memorie. Dacă CrowdSec se oprește, fiecare adresă rămâne blocată până la expirarea ei, iar nodusDNS te anunță.

> nodusDNS nu trimite nimic către CrowdSec. CrowdSec însă, ca program, împărtășește singur adresele care atacă serverul tău: dacă nu vrei, vezi documentația lui.

### Protecții
- **Anti-ocolire**: blochează DNS-urile criptate publice, VPN-urile, Tor și proxy-urile folosite pentru a ocoli filtrele, precum și DNS-ul automat din Firefox. Recomandată cu copii și adolescenți. Dacă un VPN de serviciu nu mai merge, adaugă domeniul lui la [excepții](/blocklist/rules).
- **Trackere ascunse în spatele unui alias**: blochează numele care par ale site-ului, dar duc la un tracker. Ține-o activă.
- **DNS rebinding**: respinge site-urile publice care trimit la adrese de acasă. Dacă un serviciu al tău o face intenționat, de exemplu un DNS dinamic, `nip.io` sau `sslip.io`, adaugă-l la lista domeniilor permise. Contează numele cerut: dacă este un alias către un domeniu permis, trebuie adăugat și el.

### Clienți necunoscuți
Te anunță dacă în 24 de ore prea multe dispozitive nu sunt în listă (0 = niciodată). Tot aici se pornesc dispozitivele detectate și clasamentul clienților.

Tot aici alegi după câte adrese diferite în 24 de ore să fii avertizat dacă același dispozitiv vine din multe rețele (implicit 5, 0 = niciodată). De obicei înseamnă că adresa lui personală (ID) a ajuns la alții: creează una nouă în [Dispozitive](/devices). Un telefon care trece des de acasă pe 4G își schimbă adresa: dacă avertizarea e inutilă, mărește pragul. Se păstrează doar amprentele adreselor, în memorie.

### Clasamentele din Panou
Oprit implicit: clasamentele domeniilor stau doar în memorie. Când e pornit, nodusDNS salvează pe acest server de câte ori pe zi a fost cerut sau blocat fiecare domeniu în toată rețeaua, așa că rămân după o repornire. Păstrează cel mult primele 1.000 din fiecare zi, timp de 30 de zile, niciodată de către cine. Numele ajung și în [copiile de rezervă](#backup). La oprire se șterg imediat cele salvate, dar nu și cele din copiile de rezervă deja făcute.

### Acces la panou
După câteva parole greșite accesul se blochează 1 minut, iar timpul se dublează la fiecare eroare. Implicit: 5 încercări, cel mult 30 de minute.

Fiecare autentificare eșuată lasă un rând în jurnal cu adresa, de exemplu `nodusdns: login failed ip=203.0.113.5 reason=password` (alte motive: `unknown-user`, `2fa-code`, `api-token`, `setup-code`). Pentru a le vedea: `journalctl -u nodusdns | grep 'login failed'`. În spatele unui reverse proxy adresa este corectă doar dacă proxy-ul este printre cele de încredere din Protocoale.

**Cei care revin.** Dacă aceeași adresă este blocată de mai multe ori în 24 de ore (implicit: la a 3-a blocare), cu [CrowdSec](#crowdsec) pornit o blochează CrowdSec pe toate porturile; fără el, nodusDNS blochează autentificarea de la acea adresă mai mult timp (implicit 24 de ore). Rețelele tale nu contează niciodată. Fiecare blocare lasă un rând ca `nodusdns: login blocked ip=203.0.113.5 duration=1800 count=3 repeat=1 crowdsec=1`.

**Blocate acum.** Blocările autentificării apar în [Blocarea automată a celor care abuzează](#automatic-blocking-of-abusers) › "Blocate acum", împreună cu cele DNS, cu tipul "autentificare". Lista se vede și cu blocarea automată oprită, atunci când există cel puțin o autentificare blocată. Pentru fiecare rând vezi:

- **adresa** blocată sau **numele de utilizator**: după prea multe parole greșite pentru același nume, acel nume rămâne blocat de la toate adresele. Așa înțelegi de ce un utilizator nu poate intra, chiar și când cineva încearcă parole la întâmplare pe numele "admin";
- **motivul**: parole greșite, coduri de verificare greșite sau "blocat de mai multe ori în 24 de ore" (blocarea lungă a celor care revin);
- câte **minute** au mai rămas.

"Deblochează" eliberează imediat rândul. Pentru o adresă este valabil atât pentru panou, cât și pentru tokenurile API, și resetează și numărul de blocări din 24 de ore. Fiecare deblocare lasă în jurnal un rând fără nume: `nodusdns: login unblocked ip=203.0.113.5 from the panel` sau `nodusdns: login unblocked user from the panel`. Blocările CrowdSec se elimină separat, în secțiunea [CrowdSec](#crowdsec). Dacă rândul spune "blocată și de CrowdSec", elimină și acea blocare: până atunci adresa rămâne blocată. Lista este păstrată doar în memorie și se golește la repornire.

Aici alegi și cine trebuie să folosească [verificarea în doi pași](#two-step-verification):

- **decide fiecare utilizator**: este opțională. Așa este la început.
- **obligatorie pentru administratori** sau **obligatorie pentru toți**: cine nu o are încă trebuie să o activeze imediat ce intră. Înainte de a alege o obligație trebuie să o ai activă tu.

Recomandată dacă panoul poate fi accesat din Internet. Tokenurile API nu o folosesc.

### Tokenuri API
Sunt pentru programele care citesc sau comandă nodusDNS. Dă fiecărui program unul diferit, doar pentru citire dacă ajunge, și revocă-le pe cele pe care nu le folosești. Vezi [API REST](/manual/api).

## Certificate
Sunt necesare pentru DNS-ul criptat (DoT, DoQ, DoH) și elimină avertismentul browserului de pe panou. DNS-ul clasic funcționează și fără.

1. Scrie **numele serverului**, de exemplu `dns.domeniultau.ro`, și salvează. Este același nume pe care îl vor folosi dispozitivele. Adresa din Internet este necesară doar dacă nodusDNS poate fi accesat din afară.
2. Alege cum dovedești că domeniul este al tău.
3. Prima dată bifează "Test" și apasă "Salvează și cere". Dacă merge bine, debifează "Test" și repetă.

| Verificare | Are nevoie de | Reînnoire | Wildcard |
|---|---|---|---|
| Cloudflare, OVH, Hetzner | un token de la furnizor | automată | da |
| Manuală | crearea unei înregistrări TXT | manuală | da |
| HTTP | portul 80 accesibil din Internet | automată | nu |

Cu Cloudflare, OVH și Hetzner serverul poate rămâne închis către Internet. Bifează **wildcard** (`*.nume`) dacă vrei să dai un ID dispozitivelor Android.

Certificatul durează 90 de zile și se reînnoiește cu 30 de zile înainte, fără să oprească DNS-ul. Dacă ai deja unul, încarcă-l din "Am deja un certificat": în acest caz nu se reînnoiește singur.

## Backup
- **Descarcă un backup**: toate setările. Cu "Și conturile și certificatele" conține parole și chei: ține-l în siguranță.
- **Restaurează**: înlocuiește setările actuale și repornește nodusDNS. Mai întâi salvează singur o copie.
- **Exportă și importă filtrele**: doar liste, blocări, excepții, reguli, servicii, căutare sigură și pagina de blocare. Comod pentru a le copia pe alt nodusDNS.
- **Copii pe server**: una pe zi, ultimele 7. Mai este una înainte de fiecare actualizare, cu mențiunea "înainte de actualizare": ca să revii la o versiune anterioară, reinstaleaz-o și restaurează acea copie.

Copiile de pe server nu te apără de un disc stricat: descarcă una din când în când.

**Credențiale criptate.** În baza de date cheia și parola CrowdSec și secretul verificării în doi pași al fiecărui utilizator sunt criptate (AES-256-GCM). Cu aceeași cheie sunt criptate și tokenurile și parolele [alertelor](#alerts) (ntfy, Telegram, webhook, email, inclusiv adresele ntfy și ale webhook-ului, care conțin deja un secret) și tokenurile furnizorului DNS pentru [certificate](#certificates). Parolele, codurile de recuperare, tokenurile API și sesiunile nu pot fi citite nici fără criptare: sunt păstrate ca amprente. Cheia care deschide credențialele este un fișier aleatoriu, `/var/lib/nodusdns/keys/db.key`, pe care îl poate citi doar nodusDNS și care este creat la prima pornire.

- Un backup **fără** "Și conturile și certificatele" are credențialele criptate, dar nu și cheia. Restaurat pe același server, totul funcționează. Pe alt server, în schimb, credențialele CrowdSec, ale alertelor și ale furnizorului DNS trebuie scrise din nou, iar cine avea verificarea în doi pași nu mai poate intra: scoate-o cu [comanda de pe server](/manual/terminal#lost-phone) și activeaz-o din nou.
- Un backup **cu** "Și conturile și certificatele" conține și cheia și funcționează oriunde.
- Criptarea apără backup-urile, copiile bazei de date și pe cine deschide fișierul din greșeală. Nu apără de cine este deja administrator al serverului: cheia stă pe același disc.

Credențialele salvate de o versiune anterioară sunt criptate singure la prima pornire. Înainte de asta nodusDNS salvează o copie pe server cu "before-encryption" în nume. Ea servește pentru a reveni la o versiune anterioară, care nu știe să citească credențialele criptate: reinstalează acea versiune și restaurează copia. Păstrează-o deoparte, pentru că după 7 zile copiile de pe server sunt înlocuite.

## Alerte
În "Ce se trimite" alegi, pentru fiecare tip de alertă, dacă o primești prin e-mail și dacă o primești pe celelalte canale. În alerte nu sunt site-uri vizitate și nici adrese.

| Alertă | Când |
|---|---|
| Defecțiuni | imediat, apoi la fiecare 24 de ore cât timp persistă |
| De verificat | imediat, apoi la fiecare 7 zile: liste neactualizate, disc, copii, certificat care expiră |
| Problemă rezolvată | imediat ce se rezolvă |
| Dispozitiv urmărit fără cereri sau revenit | o dată, după orele alese în [Dispozitive urmărite](/settings/watched) |
| Clienți necunoscuți | peste prag, cel mult una pe zi |
| ID folosit de la multe adrese | peste pragul din Securitate, cel mult una pe zi pentru fiecare dispozitiv |
| Anomalii | cereri sau blocări de peste 4 ori media acelei ore din ultimele 7 zile, cel mult una pe zi; sau aproape nicio cerere de 3 ore |
| Raport | în fiecare zi, în fiecare luni, pe data de întâi a lunii sau niciodată, la ora dorită |

Raportul spune câte cereri și câte blocări au fost, comparația cu perioada precedentă, dispozitivele urmărite fără cereri și ce trebuie rezolvat. Anomaliile încep după 3 zile de date. Dacă un canal nu răspunde, nodusDNS reîncearcă timp de 24 de ore.

"Limba alertelor" alege limba mesajelor trimise: la început engleza, sau italiana ori româna. Este aceeași pentru toate canalele și nu depinde de limba panoului. Alertele trimise de pluginuri rămân în limba pluginului.

### Canale

- **ntfy**: cel mai simplu. Instalează aplicația, alege un nume de topic lung și greu de ghicit și abonează-te.
- **Telegram**: creează un bot cu @BotFather, scrie-i un mesaj și introdu tokenul și chat id.
- **Webhook**: pentru Home Assistant, Gotify, n8n. Primește un JSON cu `title`, `text` și `time`.
- **E-mail**: cu un server SMTP. Pentru Gmail și Outlook este nevoie de o parolă pentru aplicații.

Apasă întotdeauna "Salvează și trimite un test". "Salvează și trimite raportul acum" îți arată imediat cum arată raportul.

## Utilizatori
Cine poate intra în panou. Dispozitivele nu au nevoie de un utilizator ca să folosească DNS-ul.

- **Administrator**: poate schimba totul.
- **Doar citire**: vede panoul, filtrele și manualul, fără să modifice.

Schimbarea parolei unui utilizator îi închide sesiunile.

Lângă nume vezi "2 pași" dacă folosește [verificarea în doi pași](#two-step-verification). Dacă un utilizator pierde telefonul și codurile de recuperare, "Elimină 2 pași" îl lasă să intre din nou doar cu parola.

## Pluginuri
Adaugă funcții, de exemplu un mesaj în panou sau un rezumat zilnic. Se încarcă drept fișiere .zip și rămân oprite până le pornești și aprobi permisiunile cerute.

Rulează într-un mediu închis, fără acces la fișiere și rețea, și nu văd cererile DNS individuale. Încarcă doar pluginuri în care ai încredere.

**Pluginurile WASM sunt puternic în beta și limitate.** Sunt în dezvoltare: modul în care se scriu se poate schimba în versiunile următoare. Modulele oficiale, incluse deja în nodusDNS, nu se schimbă.

Azi un plugin **poate**:

- să blocheze domenii și servicii și să deblocheze domenii, pentru toată rețeaua, și doar la anumite ore;
- să citească totalurile cererilor și ale celor blocate și clasamentele domeniilor cele mai cerute și cele mai blocate;
- să trimită alerte pe canalele deja configurate, cel mult 5 pe oră;
- să afișeze un mesaj scurt în panou și pe pagina de autentificare.

Azi un plugin **nu poate**:

- să vadă sau să schimbe cererile și răspunsurile DNS individuale, nici să răspundă în locul nodusDNS;
- să vadă dispozitive, adrese sau jurnalul temporar;
- să se aplice doar unui profil sau unui dispozitiv: se aplică mereu întregii rețele;
- să descarce liste sau date din Internet, să citească fișiere sau să folosească rețeaua;
- să aibă o pagină proprie în panou: se configurează cu un text JSON.

nodusDNS apelează fiecare plugin pornit o dată pe minut, cu cel mult 64 MiB de memorie și 2 secunde pe apel. Dacă un plugin greșește sau se blochează, DNS-ul continuă să funcționeze.

## Contul tău
În josul meniului sau în bara de sus pe telefon: [parolă și limbă](/account). Limba este valabilă doar pentru tine.

### Verificare în doi pași
Este opțională. Pe lângă parolă, panoul cere un cod de 6 cifre care se schimbă la fiecare 30 de secunde. Astfel o parolă furată nu ajunge pentru a intra.

1. Instalează pe telefon o aplicație de autentificare, de exemplu Aegis, 2FAS sau Google Authenticator. Merge și un manager de parole.
2. În [Contul tău](/account) scrie parola actuală și apasă "Activează".
3. Scanează codul QR cu aplicația și scrie codul pe care îl arată.
4. Salvează cele 8 coduri de recuperare în alt loc decât telefonul. Se văd o singură dată.

Dacă nu ai telefonul, scrie un cod de recuperare în locul codului: fiecare este valabil o singură dată. Când rămân puține, creează altele noi din aceeași pagină. Dacă le-ai pierdut și pe acelea există [comanda de pe server](/manual/terminal#lost-phone).

> Codul depinde de oră. Dacă nu este acceptat, verifică dacă telefonul și serverul au ora corectă.
