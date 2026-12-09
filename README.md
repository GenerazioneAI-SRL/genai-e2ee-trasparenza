# Registro di trasparenza del codice web della chat cifrata (E12)

Registro **pubblico e append-only** dei manifesti firmati dell'origine E2EE di Generazione AI (le pagine e il Worker della chat cifrata
end-to-end serviti da `e2ee(-stg).skillera.it`, `e2ee(-stg).bebops.it`, `e2ee(-stg).generazioneai.it`). Ogni rilascio dell'origine aggiunge
una riga; l'estensione di verifica «Verifica della chat cifrata – Generazione AI» legge questo registro e diventa rossa se il codice servito
non è quello di una voce, se una voce manca o se il registro viene riscritto.

| File | Cosa |
|---|---|
| `prod/log.jsonl` | produzione: una busta `genai-e2ee-signed-manifest/v1` per riga |
| `stg/log.jsonl` | staging: stesso formato, firmato con la chiave di staging (non vale per la produzione) |
| `chiavi/prod.json`, `chiavi/stg.json` | le chiavi **pubbliche** Ed25519 del manifesto (`{kid, kty, crv, x, envs}`), le stesse dell'estensione |

Un registro per ambiente: l'estensione degli store conosce solo la chiave di produzione e verifica ogni riga del suo registro.

Le voci le firma la CI di `genai-e2ee` (workflow `firma-manifesto`, chiave privata solo nel segreto di un GitHub Environment: `e2ee-prod` con
approvazione manuale), e ogni busta firmata ha anche una voce su **Sigstore Rekor** (cosign keyless, identità del workflow
`https://github.com/GenerazioneAI-SRL/genai-e2ee/.github/workflows/firma-manifesto.yml@refs/heads/main`): busta e bundle sono asset della release
`web-<commit>`. Per controllarla: `cosign verify-blob --bundle e2ee-manifest-<env>-<seq>-<run>.sigstore.json --certificate-identity <identità>
--certificate-oidc-issuer https://token.actions.githubusercontent.com e2ee-manifest-<env>-<seq>-<run>.json`.

## Regole

- Si **aggiunge** soltanto: niente force-push, niente righe tolte o cambiate (regola del branch e CI `verifica`, che rifiuta un registro di
  cui la versione precedente non è un prefisso).
- Ogni voce ha `seq` = numero della riga − 1, `prev` = `sha256-…` dei byte del contenuto della voce precedente (la prima `null`), `issuedAt`
  non decrescente e non oltre 5 minuti nel futuro.
- Una voce scritta qui va portata in produzione entro 30 minuti dal suo `issuedAt` (runbook del rilascio).

## Come verificare da sé

Con il repo `genai-e2ee` al commit di una voce (il campo `commit` del contenuto):

```
node web/manifest.mjs verify-log --log prod/log.jsonl --keys chiavi/prod.json      # tutta la catena; stampa dimensione e testa
curl -s https://e2ee.bebops.it/e2ee-manifest.json > m.json
node web/manifest.mjs verify --manifest m.json --keys chiavi/prod.json --log prod/log.jsonl
```

Per rifare il codice: il pacchetto della release `web-<commit>` di `genai-e2ee` si ricostruisce dal sorgente con le versioni degli strumenti di
`strumenti.txt` (build riproducibile: tre build della CI identiche byte per byte); gli hash dei file serviti sono nel contenuto della voce
(`files`, SRI SHA-384), insieme alla Content-Security-Policy servita (`csp`).

La testa (`{size, head}` di `verify-log`) è il **checkpoint**: chi ne conserva uno scopre ogni riscrittura successiva.

## Registro delle chiavi E2EE di GenAI ID

Oltre al codice web, GenAI ID tiene un **registro di trasparenza delle chiavi pubbliche** della chat cifrata (formato `genai-keylog v1`):
una catena di voci in sola aggiunta e, a intervalli, una **testa** firmata Ed25519,
`LP("genai-keylog-head:v1", u64be(seq), hash, u64be(atMs))`, scritta su **Sigstore Rekor** come voce `hashedrekord` (lo sha256 della
dichiarazione, firmato con la chiave P-256 di Rekor di ID). Le rotte pubbliche, senza login, sono su `auth.generazioneai.it` (staging
`auth-stg.generazioneai.it`): `/e2ee/log/jwks`, `/e2ee/log/heads?afterSeq&afterAtMs`, `/e2ee/log/chain?afterSeq`.

| File | Cosa |
|---|---|
| `chiavi/registro-chiavi-prod.json`, `chiavi/registro-chiavi-stg.json` | `{rekorPublicKeyPem, headKeys: {kid: x}}`: la chiave pubblica di Rekor di ID e quelle delle teste, **fissate qui** con una PR (vuote finché le chiavi non sono generate) |
| `monitor/registro-chiavi.mjs` | il monitor (Node 22, nessuna dipendenza) |
| `monitor/allarmi.mjs` | gli allarmi sul monitor stesso: giri falliti di fila, workflow fermo |
| `monitor/vettori/keylog-v1.json`, `monitor/vettori/estrai.mjs` | i vettori di prova, estratti da quelli di GENAI-ID-BE |
| `.github/workflows/monitor-registro-chiavi.yml` | lo lancia ogni ora e a mano; poi `allarme-giri` |
| `.github/workflows/keepalive-monitor.yml` | ogni 6 ore: allarme se il monitor è fermo, poi lo riattiva (e riattiva sé stesso) |

Il monitor cerca su Rekor **tutte** le voci firmate con la chiave di ID (non solo quelle che ID dichiara), scarica teste e catena e controlla che
ogni voce di Rekor corrisponda a una testa pubblicata (altrimenti: possibile **vista divisa**), che ogni testa abbia la sua voce su Rekor e una
firma valida di una chiave fissata, che ci sia un solo hash per `seq`, che `seq` e `atMs` non tornino indietro e che la catena sia continua
(`prev` = hash precedente, la testa uguale alla voce al suo `seq`). Ogni problema apre una issue (o commenta quella aperta con lo stesso titolo).
Non tiene stato: ricalcola tutto a ogni giro, e non scrive mai su Rekor.

**Chiavi non fissate.** Se `chiavi/registro-chiavi-<env>.json` è vuoto il controllo si salta solo finché anche ID non pubblica chiavi
(`/e2ee/log/jwks` risponde 503 o senza chiavi né `rekorKeySha256`). Se ID le pubblica e qui mancano è un **problema** (issue «ID pubblica le
chiavi del registro ma qui non sono fissate»): il monitor sarebbe cieco. Le chiavi si fissano con una PR approvata da una seconda persona.

**Monitor cieco.** Un giro che fallisce (rete, Rekor, codice, prove) non apre issue di registro ma è rosso; dopo **3 giri falliti di fila** il
job `allarme-giri` apre l'issue con l'etichetta `monitor-registro` (o commenta quella aperta) e al primo giro riuscito la chiude. Il conto
dei giri sta nelle esecuzioni di GitHub (`gh run list`, solo giri pianificati e a mano), non in un file. GitHub **disattiva i workflow
pianificati dopo 60 giorni** senza attività nel repo: `keepalive-monitor.yml` ogni 6 ore li riattiva (`gh workflow enable`, il monitor e sé
stesso) e, prima, apre l'issue con l'etichetta `monitor-fermo` se il monitor è disattivato o non fa un giro pianificato da più di 3 ore
(cron orario); l'issue si chiude da sola quando il monitor riprende. Tutte le azioni sono fissate per SHA (versione nel commento).

### Limiti di `index/retrieve` (Rekor v1)

Il monitor trova le voci con `POST /api/v1/index/retrieve` per chiave pubblica. Dal codice di Rekor (v1.6.5, `pkg/api/index.go` e
`pkg/indexstorage/`) e dal blog di Sigstore:

- **L'indice non è verificabile né garantito.** Non fa parte dell'albero di Merkle: niente prova che sia completo, e Rekor potrebbe omettere
  una voce senza che si veda. È scritto **dopo** la voce, in modo asincrono (MySQL a lotti ogni 250 ms, al più 2 nuovi tentativi; un lotto
  fallito perde le chiavi d'indice finché un backfill non le rimette). Una voce appena scritta può quindi non comparire per un po', o mai.
  Conseguenze nel monitor: una voce **in più** trovata con l'indice è una prova (vista divisa); una voce **assente** dall'indice non prova
  niente, e per ogni testa la cui voce l'indice non restituisce il monitor la legge per UUID (`log/entries/retrieve`, dal log) prima di
  segnalare «testa senza voce su Rekor». Le voci firmate con la chiave di ID ma **mai indicizzate** restano invisibili: l'indice non le
  trova, ed è il limite che resta.
- **Nessun limite di risultati e nessuna paginazione**: la risposta è l'elenco di tutti gli UUID della chiave (Redis `LRANGE 0 -1`, MySQL
  senza `LIMIT`). Con una voce su Rekor all'ora sono ~8.800 UUID all'anno in una sola risposta. Un tetto alla dimensione della risposta o al
  tempo dell'istanza pubblica non è documentato: non ho trovato un numero. Se la risposta diventa troppo grande, il giro fallisce (e dopo 3
  giri scatta `monitor-registro`).
- **Ricerca per chiave**: Rekor indicizza lo sha256 della forma canonica della chiave, quindi un PEM scritto diversamente trova le stesse voci;
  si può cercare anche per hash del dato (`hash`), con `operator` `or` (di serie) o `and`.
- **Rekor v2 non ha l'indice di ricerca** (Sigstore, «Rekor v2 GA»: tolto perché era un servizio best effort; al suo posto è annunciato un
  servizio di indice verificabile). L'istanza pubblica resta su Rekor v1, in manutenzione. Se ID passa a Rekor v2 questo monitor non trova
  più le voci in più: prima serve un'altra strada (l'indice verificabile, o la lettura delle tile del log).

Per farlo girare da sé: `node monitor/registro-chiavi.mjs --a-secco` (stampa i problemi senza aprire issue); prove con risposte finte:
`node --test monitor/registro-chiavi.test.mjs monitor/allarmi.test.mjs`. I vettori di prova si rigenerano dai vettori di ID con
`node monitor/vettori/estrai.mjs <GENAI-ID-BE>/src/shared/e2ee/key-log/vectors/keylog-v1.json "<ramo, commit>"`.
