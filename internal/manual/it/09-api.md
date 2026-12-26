# API REST

L'API permette ad altri programmi di leggere lo stato di nodusDNS e di comandarlo: Home Assistant, uno script, un pannello tuo. Scambia dati in JSON su HTTPS.

## Autenticazione
Ogni programma usa un suo **token**. Si crea in [Impostazioni › Sicurezza](/settings/security#token) e si vede una volta sola: copialo subito. Se lo perdi, revocalo e creane un altro.

| Tipo | Cosa può fare |
|---|---|
| sola lettura | statistiche, stato, verifica di un dominio, elenchi |
| completo | anche pausa, blocchi, eccezioni, servizi, e riscaricare le liste |

Il token va nell'intestazione di ogni richiesta:

```
curl -H "Authorization: Bearer nd_..." https://dns.tuodominio.it/api/v1/status
```

Un token non può cambiare utenti, certificati, reti e backup: per quelli serve il pannello. Il cookie del pannello non vale per l'API.

> Se il certificato è ancora quello provvisorio, `curl` lo rifiuta: aggiungi `-k` per una prova in casa, oppure richiedi un certificato vero.

> Dopo il ripristino di un backup tornano i token di quel momento: controlla l'elenco.

## Endpoint principali

| Metodo | Indirizzo | Cosa fa | Token |
|---|---|---|---|
| GET | `/api/v1/status` | versione, controlli di salute, pausa, scadenza del certificato, spazio libero | sola lettura |
| GET | `/api/v1/token` | nome e tipo del token in uso | sola lettura |
| GET | `/api/v1/stats` | totali, 24 ore, classifiche degli ultimi 30 giorni | sola lettura |
| GET | `/api/v1/metrics` | metriche per [Prometheus](#prometheus) | sola lettura |
| GET | `/api/v1/check?domain=` | dice se un dominio è bloccato e da cosa | sola lettura |
| POST | `/api/v1/pause` | sospende il blocco | completo |
| DELETE | `/api/v1/pause` | riattiva il blocco | completo |
| GET | `/api/v1/blocks` | blocchi personali | sola lettura |
| POST | `/api/v1/blocks` | aggiunge un blocco | completo |
| DELETE | `/api/v1/blocks/{domain}` | toglie un blocco | completo |
| GET | `/api/v1/allows` | eccezioni | sola lettura |
| POST | `/api/v1/allows` | aggiunge un'eccezione | completo |
| DELETE | `/api/v1/allows/{domain}` | toglie un'eccezione | completo |
| GET | `/api/v1/services` | servizi e quali sono bloccati | sola lettura |
| PUT | `/api/v1/services/{id}` | blocca o sblocca un servizio | completo |
| GET | `/api/v1/lists` | liste, domini, ultimo aggiornamento | sola lettura |
| POST | `/api/v1/lists/refresh` | riscarica le liste | completo |
| GET | `/api/v1/devices` | nome, etichetta, profilo, ultima richiesta | sola lettura |

`devices` non restituisce gli ID, perché valgono come password.

## Esempi

### Verificare un dominio
```
GET /api/v1/check?domain=adnxs.com

{"domain": "adnxs.com", "blocked": true, "reasons": ["HaGeZi Pro"]}
```

Se passa grazie a un'eccezione c'è anche `allowed_by`.

### Leggere i controlli di salute
`GET /api/v1/status` ha in `checks` una voce per ogni controllo. Con `"ok": false`, `warn` dice quanto è grave: `true` = da controllare (per esempio un backup vecchio), `false` = guasto. L'`ok` generale diventa `false` solo con i guasti. `cert_expires` e `disk_free` (in byte) sono `null` se non c'è un certificato o se lo spazio non si può leggere.

### Sospendere il blocco per 30 minuti
```
POST /api/v1/pause
{"minutes": 30}

{"paused": true, "until": "2026-01-15T18:30:00Z"}
```

`minutes` può essere 5, 30 o 60. Le date sono in UTC.

### Permettere un dominio
```
POST /api/v1/allows
{"domain": "vpn.lavoro.it"}
```

Risponde 201 con il dominio aggiunto. Per toglierlo, che risponde 204 senza testo:

```
DELETE /api/v1/allows/vpn.lavoro.it
```

### Bloccare un servizio
```
PUT /api/v1/services/tiktok
{"blocked": true}
```

Gli `id` sono quelli di `GET /api/v1/services`.

### Home Assistant senza integrazione
Se non vuoi installare l'[integrazione](#home-assistant), in `configuration.yaml` bastano un sensore con la quota bloccata e un comando per la pausa:

```
rest:
  - resource: https://dns.tuodominio.it/api/v1/stats
    headers:
      Authorization: Bearer nd_...
    sensor:
      - name: nodusDNS bloccate
        value_template: "{{ value_json.blocked_pct | round(1) }}"
        unit_of_measurement: "%"

rest_command:
  nodusdns_pausa:
    url: https://dns.tuodominio.it/api/v1/pause
    method: post
    headers:
      Authorization: Bearer nd_...
    content_type: application/json
    payload: '{"minutes": 30}'
```

## Home Assistant
nodusDNS ha un'integrazione per Home Assistant. Si scarica da [Impostazioni › Sicurezza](/settings/security#token), con il pulsante **Scarica l'integrazione**.

1. Crea un token per Home Assistant. Con **sola lettura** hai solo i sensori; con **completo** anche gli interruttori e il pulsante.
2. Apri lo zip e copia la cartella `custom_components/nodusdns` dentro la cartella `config` di Home Assistant (accanto a `configuration.yaml`). Se `custom_components` non c'è, crealo.
3. Riavvia Home Assistant.
4. Vai in Impostazioni › Dispositivi e servizi › Aggiungi integrazione › **nodusDNS** e scrivi l'indirizzo di questo pannello e il token.

Per aggiornarla, sostituisci la cartella `custom_components/nodusdns` con quella del nuovo zip e riavvia Home Assistant.

Se usi HACS, puoi aggiungere il repository dell'integrazione come *repository personalizzato* di tipo *Integrazione*: così gli aggiornamenti arrivano da HACS.

Cosa ottieni:

| Entità | Cosa mostra o fa |
|---|---|
| Richieste, Richieste bloccate, Quota bloccata | dall'avvio di nodusDNS, con classifiche e tipi di richiesta degli ultimi 30 giorni come attributi |
| Le stesse tre, ultime 24 ore | restano dopo un riavvio |
| Problemi | acceso se un controllo di salute non è a posto, anche se è solo da controllare; l'attributo `level` dice `warning` (da controllare) o `failure` (guasto) |
| Problemi aperti | quanti controlli non sono a posto |
| Uno per ogni controllo di salute | DNS, Recursor, certificato, disco, backup e gli altri, con il dettaglio come attributo |
| Il certificato scade tra, Spazio libero su disco | giorni e GB |
| Domini nelle liste, Liste aggiornate, Liste con errori | stato delle liste |
| Servizi bloccati | quanti, con i nomi come attributo |
| Dominio più richiesto, Dominio più bloccato | nascono disattivati: se li accendi, Home Assistant tiene i nomi dei siti nella sua cronologia |
| In pausa fino a, Versione | stato del filtro |
| Blocco | spento = pausa (5, 30 o 60 minuti, nelle opzioni); si riaccende da solo |
| Blocca *servizio* | con un token completo, solo per i servizi che scegli nelle opzioni dell'integrazione (l'ingranaggio) |
| Riscarica le liste | pulsante |

Ci sono anche le azioni `nodusdns.pause` (con i minuti) e `nodusdns.resume`, da usare nelle automazioni: per esempio bloccare un servizio la sera o sospendere il blocco da un pulsante.

> Se il pannello ha ancora il certificato provvisorio, togli **Verifica il certificato** quando aggiungi l'integrazione. Meglio un certificato vero.

## Prometheus
`GET /api/v1/metrics` dà i numeri di base nel formato testo di Prometheus invece che in JSON. Crea un token in **sola lettura** per Prometheus e aggiungi questo a `prometheus.yml`:

```
scrape_configs:
  - job_name: nodusdns
    scheme: https
    metrics_path: /api/v1/metrics
    authorization:
      type: Bearer
      credentials: nd_...
    static_configs:
      - targets: ["dns.tuodominio.it"]
```

| Metrica | Tipo | Cosa mostra |
|---|---|---|
| `nodusdns_queries_total` | counter | richieste dall'avvio di nodusDNS, comprese le bloccate |
| `nodusdns_blocked_queries_total` | counter | richieste bloccate dall'avvio di nodusDNS |
| `nodusdns_health_check_ok{check="..."}` | gauge | una per controllo di salute: 1 = a posto, 0 = problema o avviso |
| `nodusdns_blocklist_domains` | gauge | domini nelle liste |
| `nodusdns_pause_active` | gauge | 1 = blocco in pausa |
| `nodusdns_build_info{version="..."}` | gauge | sempre 1, la versione è nell'etichetta |

I contatori ripartono da zero quando nodusDNS si riavvia: `rate()` e `increase()` ne tengono conto. Le metriche non contengono domini, indirizzi o nomi dei dispositivi.

> Se il certificato è ancora quello provvisorio, Prometheus lo rifiuta: richiedi un certificato vero oppure, solo per una prova in casa, aggiungi `tls_config` con `insecure_skip_verify: true`.

## Errori
La risposta ha un codice HTTP, un codice fisso in `error` e un messaggio nella lingua della richiesta:

```
{"error": "invalid_domain", "message": "Il dominio non è valido"}
```

| Codice | Significato |
|---|---|
| 400 | richiesta scritta male o valore non valido |
| 401 | token mancante, sbagliato o revocato |
| 403 | il token è in sola lettura |
| 404 | l'elemento non esiste |
| 429 | troppi tentativi con un token sbagliato, riprova più tardi |
| 500 | errore interno, guarda i registri |

## Privacy
L'API dà solo contatori e classifiche: non dice chi ha visitato cosa. Il [registro temporaneo](/manual/resolution#temporary-log) si vede solo nel pannello.
