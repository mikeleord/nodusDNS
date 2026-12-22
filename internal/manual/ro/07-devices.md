# Dispozitive

Cine folosește nodusDNS și cu ce reguli. Dacă îți ajunge să filtrezi toată casa la fel, conectează routerul și poți sări peste această secțiune.

## Listă și ID-uri
Fiecare dispozitiv pe care îl adaugi primește un **ID**, adică adrese DNS criptate doar ale lui:

```
DoH   https://dns.domeniultau.ro/dns-query/<id>
DoT   <id>.dns.domeniultau.ro
DoQ   quic://<id>.dns.domeniultau.ro
```

nodusDNS îl recunoaște chiar dacă își schimbă IP-ul și, dacă îi permiți, și în afara casei.

1. În [Dispozitive](/devices) scrie un nume, alege eticheta și profilul și apasă "Adaugă".
2. Deschide "Adrese și reguli" și copiază adresa potrivită: DoH pentru router, browser, Windows și iPhone; DoT pentru Android.
3. Lipește-o în dispozitiv. Găsești și comenzile gata făcute pentru MikroTik și profilul pentru iPhone, iPad și Mac.

Pentru DoT și DoQ cu ID este nevoie de un certificat wildcard (`*.dns.domeniultau.ro`). DoH funcționează și fără.

> Cu DoT și DoQ ID-ul circulă **necriptat**, în numele serverului (SNI): cine vede traficul, de exemplu Wi-Fi-ul unui hotel sau operatorul, îl poate citi și folosi ca și cum ar fi dispozitivul tău. Cu DoH ID-ul este în calea adresei, care circulă criptată. Pentru dispozitivele importante și pentru cele pe care le folosești în afara casei alege DoH. Pe Android "DNS privat" folosește doar DoT: dacă ai nevoie de DoH folosește o aplicație sau browserul cu DoH. Dacă crezi că un ID a fost citit, apasă "ID nou".

> ID-ul este ca o parolă. Dacă ajunge pe mâini greșite apasă "ID nou": cel vechi nu mai funcționează. Comutatorul "Activ" doar îl suspendă.

### MAC sau IP
Sunt necesare doar pentru dispozitivele care folosesc DNS-ul clasic dat de router. MAC-ul este mai bun, pentru că nu se schimbă, dar funcționează doar dacă nodusDNS este în aceeași rețea locală. Cu IP-ul, rezervă-l în router.

## Etichete
Eticheta spune din ce zonă face parte un dispozitiv, de exemplu Acasă sau Oaspeți. Hotărăște dacă vede adresele interne ale [zonelor locale](/manual/resolution#local-zones) sau pe cele externe. "După rețea" o alege după adresă. Se creează în [Setări › Securitate](/settings/security).

## Dispozitive detectate
Cele care au folosit DNS-ul în ultimele 24 de ore și nu sunt încă în listă. "Adaugă" completează formularul pentru tine. Dacă nu știi care este, deschide un site de pe dispozitiv și reîncarcă pagina: urcă în capul listei.

- **altă rețea**: este în spatele unui router sau pe Internet, deci MAC-ul nu se vede.
- **privat**: MAC inventat de telefon. În setările Wi-Fi ale telefonului ține-l fix pentru rețeaua de acasă.

## Profiluri și program
Un [profil](/devices/profiles) adaugă reguli unui grup de dispozitive, de exemplu Copii.

- **Servicii**: fiecare poate urma rețeaua, poate fi blocat sau permis. Vezi [mai jos](#inherited-blocked-allowed).
- **Domenii blocate** și **Domenii permise întotdeauna**: sunt valabile doar pentru profil.
- **Căutare sigură**: doar pentru profil.
- **Folosește și blocările întregii rețele**: de obicei ține-o pornită.
- **Program**: zile, ora de început și de sfârșit și ce se blochează. Un interval se poate termina a doua zi, de exemplu 21:30–07:00.

Exemplu "Copii": blochează tot de la 21:30 la 07:00, iar rețelele sociale "în program" de la 14:00 la 17:00.

Când un profil blochează tot, zonele locale și domeniile permise întotdeauna funcționează în continuare. Paginile deja deschise pot merge încă vreo câteva minute. Pauza din pagina profilului este valabilă doar pentru dispozitivele lui.

> Verifică fusul orar în josul paginii Profiluri: serverele închiriate folosesc de obicei UTC, cu două sau trei ore în urma României.

### Moștenit, Blocat, Permis
În profil fiecare serviciu are o alegere:

| Alegere | Ce se întâmplă cu dispozitivele profilului |
|---|---|
| Moștenit | este valabilă pagina [Servicii](/services), adică toată rețeaua. Alături vezi starea de acum: blocat sau permis |
| Blocat | mereu blocat, chiar dacă în rețea este permis |
| Blocat în program | blocat doar în intervalele acestui profil; în afara lor urmează rețeaua |
| Permis | funcționează, chiar dacă în rețea este blocat |

Exemplu: blochezi TikTok în Servicii, deci pentru toată casa. În profilul "Adolescenți" îl pui pe Permis: dispozitivele lor îl deschid, celelalte nu.

"Permis" are prioritate față de blocările rețelei: servicii, liste, reguli personale, pluginuri și anti-ocolire. Nu are prioritate față de ce hotărăște chiar profilul: un domeniu blocat în profil rămâne blocat, un interval care blochează tot blochează și serviciile permise, iar căutarea sigură rămâne pornită. Dacă două servicii folosesc același domeniu, unul Blocat și unul Permis, câștigă Blocat.

Ca să probezi: salvează, așteaptă 30 de secunde, apoi deschide serviciul de pe dispozitiv într-o fereastră privată sau închide și redeschide aplicația.

## Dispozitive urmărite
[Te anunță](/settings/watched) dacă dispozitivul unui copil sau al unui adolescent nu face cereri de prea multe ore: poate fi oprit, în afara casei sau cineva i-a schimbat DNS-ul. nodusDNS ține minte doar ora ultimei cereri.

Alege-l din [listă](/devices): este recunoscut după ID, MAC sau IP, ca la profiluri. Cu ID-ul este urmărit și în rețeaua mobilă; doar cu MAC sau IP, cererile lui din rețeaua mobilă nu se văd. Dacă îl oprești în listă nu este urmărit, iar dacă îl ștergi acolo dispare și de aici.

Un dispozitiv care nu este în listă poate fi urmărit doar după adresa IP: atunci trebuie să fie fixă, deci rezerv-o în router.

Pragul implicit este de 24 de ore. Ca să primești alerta pe telefon activează un canal în [Setări › Alerte](/settings/alerts).

## Cum se conectează
[Această pagină](/settings/devices) arată adresele valabile pentru toată rețeaua și ghidurile pentru router, Windows, Android, iPhone, Linux, Firefox, Chrome și aplicațiile AdGuard.

| Sigla | Port | Pentru ce |
|---|---|---|
| DNS clasic | 53 | router și dispozitive de acasă |
| DoT | 853 TCP | "DNS privat" din Android, Linux |
| DoQ | 853 UDP | aplicațiile AdGuard |
| DoH | 443 | browsere, Windows 11, iPhone, MikroTik |
| DNSCrypt | 5443 | dnscrypt-proxy, OpenWrt; doar din rețelele tale și fără ID |

Pagina arată doar protocoalele pornite în [Setări › Protocoale](/settings/protocols), cu porturile corecte. Dacă deschizi adresa DoH în browser găsești o pagină care explică cum se folosește: este un mod bun de a verifica dacă serverul poate fi accesat.

### Firefox
În Setări › Confidențialitate și securitate › DNS prin HTTPS alege Personalizat și scrie adresa DoH. Apoi hotărăște dacă lași bifa la "Avertizează-mă întotdeauna dacă nu este disponibil DNS securizat":

| Bifa | Numele de acasă | Site-urile blocate | Dacă nodusDNS nu răspunde |
|---|---|---|---|
| Scoasă | se deschid, dacă le cunoaște DNS-ul calculatorului | rămân blocate | Firefox folosește DNS-ul calculatorului, fără filtrele nodusDNS |
| Pusă | nu se deschid, dacă nu le adaugi în "Gestionează excepțiile" | rămân blocate | Firefox se oprește și te avertizează |

În mod implicit Firefox nu acceptă adrese de acasă, precum `192.168.1.10`, de la un DNS criptat. Fără bifă, le cere DNS-ului calculatorului.

Dacă vrei ca filtrele să fie mereu active, lasă bifa și adaugă zona ta, de exemplu `casa.lan`, în "Gestionează excepțiile".

> Dacă pe un site blocat apeși "Continuă întotdeauna pentru acest site", Firefox îl adaugă la excepții și de atunci ocolește nodusDNS. Ca să îl blochezi din nou, scoate-l din "Gestionează excepțiile".

### Firefox cu un nume de acasă
Dacă numele serverului există doar în rețeaua ta sau certificatul este de la autoritatea ta, verifică două lucruri:

1. Calculatorul trebuie să poată găsi acel nume: folosește nodusDNS ca DNS de sistem și creează numele într-o [zonă locală](/manual/resolution#local-zones). Altfel deschide `about:config` și scrie IP-ul nodusDNS în `network.trr.bootstrapAddr` (în versiunile vechi se numea `network.trr.bootstrapAddress`).
2. Firefox trebuie să aibă încredere în certificat: în Setări › Confidențialitate și securitate › Certificate importă autoritatea ta (CA).

### Firefox cu policies.json
Pentru utilizatori avansați sau pentru cine are grijă de mai multe calculatoare. `policies.json` este un fișier pe care Firefox îl citește la pornire: setează singur adresa DoH și excepțiile, iar utilizatorul nu le poate schimba. Este valabil pentru Firefox pe Windows, Mac și Linux, nu pe telefoane și tablete.

În [Cum le conectezi](/settings/devices#firefox) alege:

- **Regulile pentru**: un dispozitiv își pune ID-ul în adresă, așa că sunt valabile profilul și programul lui. "Toată rețeaua" folosește adresa fără ID.
- **Dacă nodusDNS nu răspunde**: Firefox se oprește, iar filtrele sunt mereu valabile, sau folosește DNS-ul calculatorului. Pentru un laptop care iese din casă alege prima variantă doar dacă nodusDNS poate fi accesat și din afară.
- **Cine folosește Firefox**: poate schimba setarea sau nu.

Fișierul descărcat arată așa:

```
{
  "policies": {
    "DNSOverHTTPS": {
      "Enabled": true,
      "ProviderURL": "https://dns.domeniultau.ro/dns-query/<id>",
      "Locked": true,
      "ExcludedDomains": ["casa.lan"],
      "Fallback": false
    }
  }
}
```

Excepțiile sunt numele de acasă: zonele locale, redirecționările condiționale și numele individuale, inclusiv subdomeniile. Firefox le cere DNS-ului calculatorului, care trebuie să le cunoască: de obicei este nodusDNS, dat de router.

Pune-l aici, cu drepturi de administrator. Dacă dosarul nu există, creează-l:

| Sistem | Unde se pune fișierul |
|---|---|
| Windows | `C:\Program Files\Mozilla Firefox\distribution\policies.json` |
| Linux | `/etc/firefox/policies/policies.json` |
| Mac | `/Applications/Firefox.app/Contents/Resources/distribution/policies.json` |

1. Dacă există deja un `policies.json`, nu îl înlocui: copiază în el doar partea `DNSOverHTTPS`.
2. Închide Firefox complet și deschide-l din nou.
3. Deschide `about:policies`: la "Active" trebuie să apară `DNSOverHTTPS`. Dacă există o eroare, o găsești în aceeași pagină.

Pe Windows politicile de grup (GPO) au prioritate față de fișier. Pe Mac o actualizare Firefox poate șterge fișierul: verifică după fiecare actualizare.

### Probe pentru Firefox
Folosește o fereastră privată și site-uri pe care nu le-ai deschis niciodată, altfel vezi răspunsuri deja memorate.

1. Un site normal se deschide.
2. Un site blocat nu se deschide.
3. Un nume de acasă, de exemplu `nas.casa.lan`, se deschide.
4. În `about:networking#dns` site-ul normal are "true" în coloana TRR, adică DNS criptat. Numele de acasă are "false".
5. Dacă ai ales un dispozitiv, pornește [registrul temporar](/manual/resolution#temporary-log): cererile au numele lui și protocolul DoH.

> ID-ul din fișier este ca o parolă, iar cine folosește acel calculator îl poate citi. Dacă ajunge în afara casei apasă "ID nou" și descarcă din nou fișierul. Descarcă-l din nou și când adaugi o zonă locală.

Ca să revii, șterge fișierul și repornește Firefox.
