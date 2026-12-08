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
| `.github/workflows/monitor-registro-chiavi.yml` | lo lancia ogni ora e a mano |

Il monitor cerca su Rekor **tutte** le voci firmate con la chiave di ID (non solo quelle che ID dichiara), scarica teste e catena e controlla che
ogni voce di Rekor corrisponda a una testa pubblicata (altrimenti: possibile **vista divisa**), che ogni testa abbia la sua voce su Rekor e una
firma valida di una chiave fissata, che ci sia un solo hash per `seq`, che `seq` e `atMs` non tornino indietro e che la catena sia continua
(`prev` = hash precedente, la testa uguale alla voce al suo `seq`). Ogni problema apre una issue (o commenta quella aperta con lo stesso titolo).
Non tiene stato: ricalcola tutto a ogni giro, e non scrive mai su Rekor.

Per farlo girare da sé: `node monitor/registro-chiavi.mjs --a-secco` (stampa i problemi senza aprire issue); prove con risposte finte:
`node --test monitor/registro-chiavi.test.mjs`.
