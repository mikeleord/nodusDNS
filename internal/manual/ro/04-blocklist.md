# Blocklist

Hotărăște ce domenii se blochează pentru toată rețeaua. Are două file: Liste, cu listele gata făcute, și Reguli personale, cu ce adaugi tu. Modificările sunt active în 30 de secunde.

## Este blocat acest domeniu?
Scrie un domeniu, de exemplu `www.youtube.com`. nodusDNS spune dacă trece sau nu și ce listă, serviciu sau regulă îl blochează. Este primul loc unde să te uiți când un site nu merge.

## Liste
Pornește și oprește listele cu comutatorul. Implicit sunt active **HaGeZi Pro** (reclame și trackere) și **HaGeZi TIF** (malware, phishing și înșelătorii).

| Dacă vrei | Pornește |
|---|---|
| mai puține site-uri cu probleme | HaGeZi Light sau Normal, în loc de Pro |
| să blochezi mai mult | HaGeZi Pro++, în loc de Pro |
| să blochezi pariurile | HaGeZi Gambling |
| să blochezi conținutul pentru adulți | HaGeZi NSFW sau OISD NSFW |

Ține pornită o singură listă pentru reclame: două împreună folosesc mai multă memorie și blochează aproape aceleași domenii.

### Adăugarea unei liste
Lipește adresa și apasă "Adaugă listă". Formatul automat recunoaște fișierele hosts, listele de domenii și sintaxa AdBlock. Alege "expresii regulate" doar pentru listele regex de la Pi-hole.

"Rânduri ignorate" numără rândurile care nu au legătură cu DNS-ul. Dacă sunt aproape toate, formatul este greșit.

### Actualizare și limită
- **Descarcă din nou listele**: la câte ore. "Descarcă din nou acum" o face imediat.
- **Limită de domenii**: protejează memoria. O listă care ar depăși-o rămâne oprită. Las-o goală pentru valoarea automată, calculată după RAM.

## Blocări personale și excepții
În fila [Reguli personale](/blocklist/rules).

- **Blocări personale**: domenii de blocat întotdeauna, inclusiv subdomeniile.
- **Excepții**: domenii care trec întotdeauna. Au prioritate față de tot restul.

Ca să deblochezi un site, caută-i numele la "Este blocat acest domeniu?" și adaugă-l la excepții.

## Reguli AdBlock
Pentru cazurile pe care un simplu domeniu nu le acoperă. O regulă pe rând:

- `||exemplu.ro^` blochează domeniul și subdomeniile.
- `@@||shop.exemplu.ro^` îl permite, chiar dacă este într-o listă.
- `||ads*.exemplu.com^` folosește `*` în locul oricărui text.
- `/^ads?[0-9]+\./` este o expresie regulată pentru nume.

Regulile cu `*` și expresiile regulate pot fi cel mult 2000, inclusiv cele din liste.

## Cine câștigă
Când mai multe reguli privesc același domeniu, câștigă prima din această listă:

1. excepțiile tale;
2. blocările tale și serviciile blocate;
3. excepțiile (`@@`) din liste;
4. listele.

## Unde sunt celelalte protecții
- Ce primesc dispozitivele când un domeniu este blocat: [Setări › General](/manual/settings#general).
- Protecție anti-ocolire: [Setări › Securitate](/manual/settings#security).
