# Rezolvare

Cum găsește nodusDNS adresele: pe cine întreabă, ce domenii trimite în altă parte și ce nume știe deja. Pentru cele mai multe case valorile implicite sunt bune. Pagina este rezervată administratorilor.

## Mod
- **Forwarder**: întreabă rezolverele publice alese de tine, prin conexiune criptată. Este alegerea cea mai simplă.
- **Recursivitate completă**: pornește de la serverele rădăcină și nu depinde de nimeni. Are nevoie de portul 53 liber la ieșire: apasă mai întâi "Verifică recursivitatea completă".

## Forwarderi
Pornește-i pe cei pe care vrei să îi folosești: cu mai mulți activi, nodusDNS îl alege pe cel mai rapid. Pentru fiecare alege protocolul dintre cele oferite:

| Protocol | Port de ieșire | Când |
|---|---|---|
| DoT | 853 TCP | alegerea normală |
| DoH | 443 TCP | dacă rețeaua ta blochează portul 853 |
| DoQ | 853 UDP | rapid; îl oferă puțini forwarderi |
| DNS clasic | 53 | fără criptare, doar dacă este nevoie |

Înainte de a porni un forwarder sau de a-i schimba protocolul, nodusDNS îl testează. Dacă nu răspunde sau dacă certificatul nu este al lui, totul rămâne ca înainte.

Lângă fiecare vezi cum este protejată conexiunea:

- **verificat**: criptat, iar nodusDNS verifică certificatul. Nimeni nu se poate da drept forwarder.
- **neverificat**: criptat, dar fără să știi cu cine vorbești. Se întâmplă cu forwarderii DoT adăugați fără numele serverului.
- **necriptat**: DNS clasic.

### Adăugarea unui forwarder
Scrie numele serverului, de exemplu `dns.quad9.net`, sau adresa completă, de exemplu `https://dns.quad9.net/dns-query`. IP-urile le caută nodusDNS sau le scrii tu. Apoi apasă "Testează și adaugă".

DNSSEC este verificat întotdeauna de nodusDNS, cu orice protocol.

## Redirecționare condiționată
Trimite un domeniu către un anumit server. Ajută mai ales pentru numele de acasă pe care le știe routerul:

| Domeniu | Server | Ce obții |
|---|---|---|
| `lan` | `192.168.1.1` | `nas.lan` funcționează din nou |
| `1.168.192.in-addr.arpa` | `192.168.1.1` | numele pornind de la adresele 192.168.1.x |

Bifează "domeniu privat" dacă domeniul există doar în casa ta.

## DNSSEC și cache
- **DNSSEC**: respinge răspunsurile falsificate.
- **Răspunsuri expirate**: dacă serverele nu răspund, folosește o vreme ultimul răspuns valid.
- **DNS64**: doar pentru rețele fără IPv4 cu un gateway NAT64. Dacă nu știi ce este, lasă-l oprit.
- **Cache**: după ce un site își schimbă DNS-ul, elimină doar acel domeniu. "Golește tot" încetinește răspunsurile câteva minute.

## Avansate
Timpi de așteptare, interogări la ieșire și adâncimea de recursivitate a Recursor. Schimbă-le doar dacă știi ce cauți. "Valori implicite" pune totul la loc.

**Minimizare QNAME** trimite serverelor externe doar partea din nume de care au nevoie: ține-o activă.

## Zone locale
Un domeniu de acasă administrat de nodusDNS, de exemplu `casa.lan`.

1. În [Zone locale](/resolution/local-zones) scrie numele și apasă "Creează zona".
2. Deschide "Gestionează înregistrările" și adaugă, de exemplu, numele `nas`, tipul A, valoarea `192.168.1.20`.
3. După câteva secunde `nas.casa.lan` răspunde.

Înregistrările sunt cele ale unui panou DNS obișnuit: A, AAAA, CNAME, MX, TXT, SRV, CAA și altele. Sub formular găsești ajutorul pentru tipul ales.

> nodusDNS răspunde pentru toată zona: numele pe care nu le scrii nu există. Nu crea o zonă cu un domeniu public pe care îl folosești pe Internet, folosește mai bine un subdomeniu precum `casa.example.com`.

### În afara casei
Pentru fiecare înregistrare alegi ce vede cine are o etichetă "valori externe" sau vine din Internet: nimic, aceeași valoare sau alt IP. Astfel `nas.casa.example.com` poate da IP-ul intern acasă și pe cel public în afară.

### Import și export
În [Zone locale](/resolution/local-zones) alege un fișier și apasă "Importă". Formatul este recunoscut automat:

| Format | De unde vine | Note |
|---|---|---|
| BIND | fișierul de zonă al altui server DNS sau al unui registrar | SOA și NS ale zonei le scrie nodusDNS; rândurile DNSSEC sunt sărite |
| hosts | rânduri `IP nume`, ca `/etc/hosts` sau Pi-hole | numele din afara zonelor tale devin nume individuale |
| CSV | o foaie de calcul | primul rând are nevoie cel puțin de `name`, `type` și `value` |

- Dacă numele zonei nu este în fișier, scrie-l alături. Zona este creată dacă lipsește.
- De obicei înregistrările se adaugă. Cu "Înlocuiește înregistrările zonelor din fișier" iau locul celor actuale, doar în acele zone.
- Înregistrările nevalide sunt sărite, iar mesajul spune care și de ce. Limita este de 5000 de înregistrări pe fișier.

Ca să exporți o zonă deschide-o și alege BIND, hosts sau CSV. "Exportă totul în CSV" cuprinde toate zonele și numele individuale. CSV este formatul cel mai complet: păstrează și ALIAS, înregistrările oprite și alegerea "În afara casei".

## Nume individuale
Schimbă un singur nume, chiar și public, fără să atingă restul domeniului. Au prioritate față de filtre și de zonele locale. Aliasul răspunde cu adresele altui nume.

## Interoghează
[Interoghează](/resolution/query) face o cerere DNS ca un dispozitiv și arată răspunsul: rezultat, DNSSEC, înregistrări și TTL. Cu "Întreabă" alegi serverul, util pentru a compara răspunsul filtrat cu celelalte. "Importă" copiază o înregistrare într-o zonă locală a ta.

## Registru temporar
[Registrul](/resolution/query-log) arată cererile individuale pe măsură ce sosesc: ora, dispozitivul, domeniul, tipul, protocolul și rezultatul. Te ajută să afli de ce un site sau o aplicație nu funcționează. Este oprit în mod implicit și îl văd doar administratorii.

1. Alege cât să dureze: 5, 15, 30 sau 60 de minute. Apoi se oprește singur.
2. Deschide site-ul sau aplicația care nu funcționează.
3. Alege "doar blocate" și caută dispozitivul. Un clic pe domeniu îți spune ce listă îl blochează.
4. Adaugă excepția și apasă "Oprește și șterge".

Cu "Oprește și păstrează" rândurile mai rămân o oră, apoi se șterg. O repornire a nodusDNS le șterge imediat.

Rândurile stau doar în memorie: niciodată pe disc, în copiile de rezervă sau în API. Sunt cel mult 5.000, iar cele noi iau locul celor mai vechi. Cât timp registrul este pornit, un anunț în partea de sus îi spune asta oricui intră în panou. Mesajele serviciului notează cine l-a pornit.

> Arată cine ce a vizitat. Anunță-i pe cei care folosesc rețeaua înainte să îl pornești și ține-l pornit doar cât e nevoie.

## Jurnalul cererilor
Registrul temporar durează cel mult o oră. Jurnalul cererilor păstrează cererile zile întregi și le arată în direct. Este un modul oficial, oprit în mod implicit: pornește-l în [Pluginuri](/settings/plugins), apoi deschide-l din [Rezolvare › Registru](/resolution/query-log).

Ca să afli de ce o aplicație nu funcționează:

1. Apasă "Urmărește în direct" și alege dispozitivul.
2. Deschide aplicația care nu funcționează.
3. Alege "blocate și erori". Lângă fiecare cerere blocată vezi motivul: listă de blocare, regulă personală sau serviciu, profil, plugin, anti-ocolire, alias, adresă privată.
4. Apasă "Deblochează": vezi ce listă blochează domeniul și alegi dacă îl deblochezi pentru profilul dispozitivului sau pentru toată rețeaua.

"Pauză" oprește lista cât citești; cererile noi așteaptă. "Unește-le pe cele repetate" ține cererile identice într-un singur rând, cu numărul lor și prima și ultima oră.

Istoricul are aceleași filtre, plus date, tip, clasă, protocol și cod de răspuns. La "Domeniu" scrie o parte din nume sau `*.example.com` pentru un domeniu cu subdomeniile lui. CSV și JSON exportă toate rândurile filtrului.

- **Cod de răspuns**: `NOERROR` totul e bine, `NXDOMAIN` numele nu există, `SERVFAIL` răspunsul nu a putut fi găsit sau verificat.
- **Timp**: 0 sau 1 ms înseamnă aproape mereu că răspunsul era în cache.
- **Răspuns local**: dat direct de nodusDNS, de exemplu pentru o zonă locală.

### Ce salvează
În setările din josul paginii alegi:

- câte zile se păstrează: 1, 7, 15 sau 30, pe lângă ziua de azi;
- spațiul maxim, la început 500 MB. Când este plin se șterge ziua cea mai veche. Dacă ziua de azi îl umple singură, cererile noi nu se salvează și pagina o spune;
- doar cererile blocate și erorile, ca să economisești spațiu. Vizualizarea în direct le arată oricum pe toate;
- dispozitivele de înregistrat sau cele care nu se înregistrează niciodată;
- adresa IP, care nu se salvează decât dacă o ceri. Fără ea, dispozitivele nerecunoscute apar ca "necunoscut".

Există câte un fișier pe zi în dosarul `querylog` al datelor, scris o dată pe minut: dacă serverul rămâne fără curent, se pierde ultimul minut. Fișierele nu sunt în copiile de rezervă și nici în API.

Dacă discul serverului are mai puțin de 500 MB liberi, jurnalul nu mai salvează și repornește singur peste 700 MB. Nicio zi nu se șterge din acest motiv. Între timp istoricul și vizualizarea în direct funcționează, iar pagina numără cererile nesalvate.

Când jurnalul este pornit, dar nu salvează, din cauza discului sau a spațiului maxim, vezi asta și în [Starea serviciului](/manual/dashboard#service-status) și primești o [alertă](/manual/settings#alerts), dacă ai activat un canal.

Când îl oprești, alege dacă ștergi tot sau păstrezi cererile până expiră. Cât e oprit nu înregistrează nimic.

> Arată cine ce a vizitat. Anunță-i pe cei care folosesc rețeaua înainte să îl pornești. Cât timp este pornit, un anunț îi spune asta oricui intră în panou.
