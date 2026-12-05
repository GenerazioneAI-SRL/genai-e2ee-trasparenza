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
