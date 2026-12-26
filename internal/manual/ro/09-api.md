# API REST

API-ul permite altor programe să citească starea nodusDNS și să îl comande: Home Assistant, un script, un panou al tău. Schimbă date în JSON prin HTTPS.

## Autentificare
Fiecare program folosește un **token** propriu. Se creează în [Setări › Securitate](/settings/security#token) și se vede o singură dată: copiază-l imediat. Dacă îl pierzi, revocă-l și creează altul.

| Tip | Ce poate face |
|---|---|
| doar citire | statistici, stare, verificarea unui domeniu, liste |
| complet | și pauză, blocări, excepții, servicii și descărcarea din nou a listelor |

Tokenul se pune în antetul fiecărei cereri:

```
curl -H "Authorization: Bearer nd_..." https://dns.domeniultau.ro/api/v1/status
```

Un token nu poate schimba utilizatori, certificate, rețele și backupuri: pentru acestea este nevoie de panou. Cookie-ul panoului nu este valabil pentru API.

> Dacă certificatul este încă cel provizoriu, `curl` îl respinge: adaugă `-k` pentru un test acasă sau cere un certificat adevărat.

> După restaurarea unui backup revin tokenurile din acel moment: verifică lista.

## Endpointuri principale

| Metodă | Adresă | Ce face | Token |
|---|---|---|---|
| GET | `/api/v1/status` | versiune, verificări de stare, pauză, expirarea certificatului, spațiul liber | doar citire |
| GET | `/api/v1/token` | numele și tipul tokenului folosit | doar citire |
| GET | `/api/v1/stats` | totaluri, 24 de ore, clasamente din ultimele 30 de zile | doar citire |
| GET | `/api/v1/metrics` | metrici pentru [Prometheus](#prometheus) | doar citire |
| GET | `/api/v1/check?domain=` | spune dacă un domeniu este blocat și de ce anume | doar citire |
| POST | `/api/v1/pause` | suspendă blocarea | complet |
| DELETE | `/api/v1/pause` | reactivează blocarea | complet |
| GET | `/api/v1/blocks` | blocări personale | doar citire |
| POST | `/api/v1/blocks` | adaugă o blocare | complet |
| DELETE | `/api/v1/blocks/{domain}` | elimină o blocare | complet |
| GET | `/api/v1/allows` | excepții | doar citire |
| POST | `/api/v1/allows` | adaugă o excepție | complet |
| DELETE | `/api/v1/allows/{domain}` | elimină o excepție | complet |
| GET | `/api/v1/services` | servicii și care sunt blocate | doar citire |
| PUT | `/api/v1/services/{id}` | blochează sau deblochează un serviciu | complet |
| GET | `/api/v1/lists` | liste, domenii, ultima actualizare | doar citire |
| POST | `/api/v1/lists/refresh` | descarcă din nou listele | complet |
| GET | `/api/v1/devices` | nume, etichetă, profil, ultima cerere | doar citire |

`devices` nu returnează ID-urile, pentru că sunt ca niște parole.

## Exemple

### Verificarea unui domeniu
```
GET /api/v1/check?domain=adnxs.com

{"domain": "adnxs.com", "blocked": true, "reasons": ["HaGeZi Pro"]}
```

Dacă trece datorită unei excepții există și `allowed_by`.

### Citirea verificărilor de stare
`GET /api/v1/status` are în `checks` câte o intrare pentru fiecare verificare. Cu `"ok": false`, `warn` spune cât de grav este: `true` = de verificat (de exemplu o copie de rezervă veche), `false` = defecțiune. `ok` general devine `false` doar la defecțiuni. `cert_expires` și `disk_free` (în octeți) sunt `null` dacă nu există certificat sau dacă spațiul nu poate fi citit.

### Suspendarea blocării pentru 30 de minute
```
POST /api/v1/pause
{"minutes": 30}

{"paused": true, "until": "2026-01-15T18:30:00Z"}
```

`minutes` poate fi 5, 30 sau 60. Datele sunt în UTC.

### Permiterea unui domeniu
```
POST /api/v1/allows
{"domain": "vpn.serviciu.example"}
```

Răspunde 201 cu domeniul adăugat. Pentru a-l elimina, cu răspuns 204 fără text:

```
DELETE /api/v1/allows/vpn.serviciu.example
```

### Blocarea unui serviciu
```
PUT /api/v1/services/tiktok
{"blocked": true}
```

Valorile `id` sunt cele din `GET /api/v1/services`.

### Home Assistant fără integrare
Dacă nu vrei să instalezi [integrarea](#home-assistant), în `configuration.yaml` ajung un senzor cu proporția blocată și o comandă pentru pauză:

```
rest:
  - resource: https://dns.domeniultau.ro/api/v1/stats
    headers:
      Authorization: Bearer nd_...
    sensor:
      - name: nodusDNS blocate
        value_template: "{{ value_json.blocked_pct | round(1) }}"
        unit_of_measurement: "%"

rest_command:
  nodusdns_pauza:
    url: https://dns.domeniultau.ro/api/v1/pause
    method: post
    headers:
      Authorization: Bearer nd_...
    content_type: application/json
    payload: '{"minutes": 30}'
```

## Home Assistant
nodusDNS are o integrare pentru Home Assistant. O descarci din [Setări › Securitate](/settings/security#token), cu butonul **Descarcă integrarea**.

1. Creează un token pentru Home Assistant. Cu **doar citire** ai doar senzorii; cu **complet** și comutatoarele și butonul.
2. Deschide zip-ul și copiază dosarul `custom_components/nodusdns` în dosarul `config` al Home Assistant (lângă `configuration.yaml`). Dacă `custom_components` lipsește, creează-l.
3. Repornește Home Assistant.
4. Mergi la Setări › Dispozitive și servicii › Adaugă integrare › **nodusDNS** și scrie adresa acestui panou și tokenul.

Pentru actualizare, înlocuiește dosarul `custom_components/nodusdns` cu cel din noul zip și repornește Home Assistant.

Dacă folosești HACS, poți adăuga depozitul integrării ca *depozit personalizat* de tip *Integrare*: actualizările vin atunci din HACS.

Ce obții:

| Entitate | Ce arată sau ce face |
|---|---|
| Interogări, Interogări blocate, Procent blocat | de la pornirea nodusDNS, cu clasamentele și tipurile de interogări din ultimele 30 de zile ca atribute |
| Aceleași trei, ultimele 24 de ore | rămân după o repornire |
| Probleme | aprins când o verificare de stare nu e în regulă, chiar dacă e doar de verificat; atributul `level` spune `warning` (de verificat) sau `failure` (defecțiune) |
| Probleme deschise | câte verificări nu sunt în regulă |
| Unul pentru fiecare verificare de stare | DNS, Recursor, certificat, disc, copii de rezervă și celelalte, cu detaliul ca atribut |
| Certificatul expiră în, Spațiu liber pe disc | zile și GB |
| Domenii în liste, Liste actualizate, Liste cu erori | starea listelor |
| Servicii blocate | câte, cu numele ca atribut |
| Cel mai solicitat domeniu, Cel mai blocat domeniu | create dezactivate: dacă le activezi, Home Assistant păstrează numele site-urilor în istoricul său |
| În pauză până la, Versiune | starea filtrului |
| Blocare | oprit = pauză (5, 30 sau 60 de minute, în opțiuni); revine singur |
| Blochează *serviciu* | cu un token complet, doar pentru serviciile alese în opțiunile integrării (rotița) |
| Descarcă din nou listele | buton |

Există și acțiunile `nodusdns.pause` (cu minutele) și `nodusdns.resume`, pentru automatizări: de exemplu blocarea unui serviciu seara sau suspendarea blocării de la un buton.

> Dacă panoul are încă certificatul provizoriu, debifează **Verifică certificatul** când adaugi integrarea. Un certificat adevărat e mai bun.

## Prometheus
`GET /api/v1/metrics` dă numerele de bază în formatul text Prometheus în loc de JSON. Creează un token **doar citire** pentru Prometheus și adaugă acest text în `prometheus.yml`:

```
scrape_configs:
  - job_name: nodusdns
    scheme: https
    metrics_path: /api/v1/metrics
    authorization:
      type: Bearer
      credentials: nd_...
    static_configs:
      - targets: ["dns.domeniultau.ro"]
```

| Metrică | Tip | Ce arată |
|---|---|---|
| `nodusdns_queries_total` | counter | interogări de la pornirea nodusDNS, inclusiv cele blocate |
| `nodusdns_blocked_queries_total` | counter | interogări blocate de la pornirea nodusDNS |
| `nodusdns_health_check_ok{check="..."}` | gauge | una pentru fiecare verificare de stare: 1 = în regulă, 0 = problemă sau avertisment |
| `nodusdns_blocklist_domains` | gauge | domenii în liste |
| `nodusdns_pause_active` | gauge | 1 = blocarea este în pauză |
| `nodusdns_build_info{version="..."}` | gauge | mereu 1, versiunea este în etichetă |

Contoarele pornesc din nou de la zero când nodusDNS repornește: `rate()` și `increase()` țin cont de asta. Metricile nu conțin domenii, adrese sau nume de dispozitive.

> Dacă certificatul este încă cel provizoriu, Prometheus îl respinge: cere un certificat adevărat sau, doar pentru un test acasă, adaugă `tls_config` cu `insecure_skip_verify: true`.

## Erori
Răspunsul are un cod HTTP, un cod fix în `error` și un mesaj în limba cererii:

```
{"error": "invalid_domain", "message": "Domeniul nu este valid"}
```

| Cod | Semnificație |
|---|---|
| 400 | cerere scrisă greșit sau valoare nevalidă |
| 401 | token lipsă, greșit sau revocat |
| 403 | tokenul este doar pentru citire |
| 404 | elementul nu există |
| 429 | prea multe încercări cu un token greșit, încearcă mai târziu |
| 500 | eroare internă, uită-te în jurnale |

## Confidențialitate
API-ul dă doar contoare și clasamente: nu spune cine ce a vizitat. [Registrul temporar](/manual/resolution#temporary-log) se vede doar în panou.
