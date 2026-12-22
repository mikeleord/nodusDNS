# Panou

Pagina de început: câte cereri sosesc, câte sunt blocate și dacă totul funcționează. Se actualizează singură la fiecare 10 secunde.

## Cifrele de sus
- **Cereri**: primite de la toate dispozitivele de când a pornit nodusDNS.
- **Blocate** și **Proporție blocată**: câte au fost blocate. Proporția diferă mult de la o casă la alta, nu există o valoare corectă.
- **Domenii în blocklist**: domenii diferite din listele pornite. Fiecare blochează și subdomeniile sale.
- **Clienți în 24 de ore**: dispozitive distincte și câte nu sunt în lista [Dispozitive](/devices).

## Pauza blocării
"Suspendă blocarea pentru" 5 minute, 30 de minute sau 1 oră ajută când un site nu merge și vrei să afli dacă filtrele sunt de vină. Repornește singură sau cu "Reactivează acum".

Este valabilă pentru toată rețeaua și oprește listele, serviciile, blocările personale și pluginurile. Regulile proprii ale profilurilor, de exemplu programul copiilor, rămân active: se suspendă din pagina profilului.

## Grafice și clasamente
- **Ultimele 24 de ore**: o bară la fiecare 30 de minute. Rămâne și după o repornire.
- **Ultimele 30 de zile**: doar totalurile zilei.
- **Cele mai cerute domenii** și **Domenii blocate**: clasamentele de la pornire.
- **Cei mai activi clienți**: se pornește sau se oprește în [Setări › Securitate](/settings/security#client).
- **După tipul cererii**: A este o adresă IPv4, AAAA una IPv6, HTTPS parametrii de conectare ai unui site.

## Ce rămâne înregistrat
În mod implicit nodusDNS nu ține un registru cu cine ce a vizitat. Un administrator poate porni un [registru temporar](/manual/resolution#temporary-log), care stă doar în memorie și se oprește singur. Clasamentele și clienții sunt doar în memorie și dispar la repornire. Pe disc nodusDNS salvează totalurile fiecărei zile și, timp de 8 zile, cele ale fiecărei jumătăți de oră: doar numere. Pentru [dispozitivele urmărite](/settings/watched) salvează și ora ultimei cereri, niciodată domeniile.

## Starea serviciului
În fiecare minut nodusDNS verifică DNS-ul, Recursor, Internetul, listele, certificatul, spațiul pe disc și copiile de backup. O problemă apare aici cu roșu și, dacă ai activat un canal, sosește și ca [alertă](/manual/settings#alerts).

În primele 3 minute după pornire vezi "în pornire": este normal.
