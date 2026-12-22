# Probleme frecvente

Dificultățile cele mai des întâlnite și ce poți face, începând cu verificarea cea mai simplă.

## Un site sau o aplicație nu funcționează
1. În [Panou](/) suspendă blocarea pentru 5 minute și încearcă din nou. Dacă nu se schimbă nimic, problema nu sunt filtrele.
2. Dacă acum merge, caută domeniul în [Blocklist](/blocklist) la "Este blocat acest domeniu?".
3. Adaugă-l la excepții în [Reguli personale](/blocklist/rules). Aplicațiile folosesc adesea mai multe domenii: uită-te și la "Domenii blocate" în Panou sau pornește [registrul temporar](/manual/resolution#temporary-log) pentru 5 minute.

Browserul și telefonul țin minte răspunsurile câteva minute: închide și redeschide aplicația.

## Reclamele se văd în continuare
- Browserul folosește un DNS propriu: oprește "DNS securizat" sau introdu adresa DoH a nodusDNS. Ține activă protecția anti-ocolire.
- Routerul anunță un al doilea DNS sau un DNS IPv6: elimină-le.
- Telefonul are un VPN sau un "DNS privat" diferit.
- Reclamele vin de pe același domeniu cu conținutul, ca pe YouTube: niciun filtru DNS nu le poate elimina.

## Browserul semnalează certificatul
- **La deschiderea panoului**: certificatul este încă cel provizoriu sau folosești IP-ul în locul numelui. Vezi [Certificate](/manual/settings#certificates).
- **La deschiderea unui site blocat**: este efectul paginii de blocare pe HTTPS și nu se poate evita. Alege `0.0.0.0` în [Setări › General](/settings).

## Telefonul nu se conectează în afara casei
1. În [Setări › Securitate](/settings/security), "DNS criptat din Internet" trebuie să fie "doar dispozitivele cu ID".
2. Telefonul trebuie să folosească adresa lui cu ID, nu pe cea a rețelei.
3. DoT (Android) și DoH trebuie să fie pornite în [Setări › Protocoale](/settings/protocols), iar porturile 443 și 853 trebuie să ajungă la nodusDNS din router sau din firewall.
4. Pentru Android certificatul trebuie să fie wildcard.

## Un dispozitiv din afara casei nu mai funcționează
În [Setări › Securitate](/settings/security#abuse) uită-te la "Blocate acum". Dacă adresa lui este acolo apasă "Deblochează", apoi mărește pragul sau dă-i un [ID](/manual/devices#list-and-ids): cine are un ID are praguri proprii, mai mari.

Dacă folosești CrowdSec și telefonul are o adresă ajunsă în listă: cu un ID trece doar dacă în Blocarea automată este debifat „Aplică și celor care folosesc un dispozitiv cu ID”. Altfel schimbă adresa (oprește și repornește datele 4G sau modemul) sau conectează-te la VPN-ul de acasă și apasă „Deblochează” în secțiunea [CrowdSec](/settings/security#crowdsec). O blocare CrowdSec durează câteva ore (implicit 4).

## Un nume DDNS nu este admis
- Lângă nume nu apare o adresă: numele este greșit sau routerul nu îl actualizează.
- Adresa apare, dar nu este cea de acasă: compar-o cu cea pe care routerul o arată ca adresă de Internet. Dacă diferă, furnizorul folosește CGNAT și DDNS nu poate funcționa: folosește dispozitivele cu ID.

## Toate dispozitivele au aceeași adresă
Există un proxy în fața nodusDNS: scrie adresa lui în [Setări › Protocoale](/manual/settings#protocols). Dacă în schimb routerul este DNS pentru toți, dă dispozitivelor adresa nodusDNS.

## Un forwarder nu pornește
nodusDNS îl testează și îl lasă oprit dacă nu răspunde. Cu "nu răspunde" poate că rețeaua ta blochează portul 853: alege DoH. La o eroare de certificat verifică numele serverului.

## Numele din rețeaua de acasă nu funcționează
Nume precum `nas.lan` le știa routerul. Adaugă o [redirecționare condiționată](/manual/resolution#conditional-forwarding) către router sau o [zonă locală](/manual/resolution#local-zones).

## Portul 53 este ocupat
Vezi cine îl folosește, oprește acel program (de exemplu dnsmasq, Pi-hole sau AdGuard Home) și rulează din nou instalarea:

```
sudo ss -lntup 'sport = :53'
```

## Unele liste rămân oprite
Depășesc limita de domenii sau memoria liberă. Oprește listele de care nu ai nevoie sau adaugă RAM ori [swap](/manual/getting-started#memory-and-swap).

## După o repornire DNS-ul este lent
Recursor așteaptă ca rețeaua să fie gata, până la un minut. Dacă după 3 minute tot nu rezolvă, nodusDNS îl repornește singur.

## Nu pot intra
- Prea multe încercări: așteaptă câteva minute, blocarea expiră singură.
- Parolă pierdută: folosește [comanda de pe server](/manual/terminal#forgotten-password).
- Codul de 6 cifre nu este acceptat: verifică ora telefonului și a serverului.
- Telefon pierdut: folosește un cod de recuperare sau [comanda de pe server](/manual/terminal#lost-phone).
- După restaurarea pe alt server a unui backup fără "Și conturile și certificatele", niciun cod de 6 cifre nu este acceptat: cheia credențialelor este diferită. Scoate verificarea cu [comanda de pe server](/manual/terminal#lost-phone) și activeaz-o din nou.
- nodusDNS nu pornește și în jurnal apare "credentials key": fișierul `/var/lib/nodusdns/keys/db.key` este stricat. Pune-l la loc dintr-un backup cu "Și conturile și certificatele". Dacă nu ai unul, șterge-l: la repornire se creează unul nou, apoi scrie din nou credențialele CrowdSec și scoate și activează din nou verificarea în doi pași.
- Panoul nu se deschide după schimbarea porturilor: așteaptă 3 minute, revin cele de dinainte.
