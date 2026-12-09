#!/usr/bin/env node
// Rigenera monitor/vettori/keylog-v1.json dai vettori di GENAI-ID-BE (src/shared/e2ee/key-log/vectors/keylog-v1.json, uguali a
// box/vectors/keylog-v1.json di genai-e2ee): solo le parti pubbliche che servono al monitor (JWKS delle teste, chiave P-256 di chi scrive su
// Rekor, catena, teste con la loro voce di Rekor di prova). Chiavi di prova, non di un ambiente.
//
//   node monitor/vettori/estrai.mjs <percorso dei vettori di ID> "<origine: repo, ramo, commit>"
import { readFileSync, writeFileSync } from 'node:fs';
import { createPublicKey } from 'node:crypto';

const [sorgente, origine] = process.argv.slice(2);
if (!sorgente || !origine) {
  console.error('uso: node monitor/vettori/estrai.mjs <keylog-v1.json di ID> "<origine>"');
  process.exit(2);
}
const V = JSON.parse(readFileSync(sorgente, 'utf8'));
if (V.format !== 'genai-keylog v1' || !V.log?.heads) throw new Error('non sono i vettori del registro di ID (genai-keylog v1)');
// SPKI DER in esadecimale; rifatta da Node per controllare che sia una chiave pubblica valida.
const der = createPublicKey({ key: Buffer.from(V.trust.rekor.submitterKey, 'hex'), format: 'der', type: 'spki' }).export({ type: 'spki', format: 'der' });
const uscita = {
  origine: `GENAI-ID-BE src/shared/e2ee/key-log/vectors/keylog-v1.json (${origine}): solo le parti pubbliche che servono al monitor. Chiavi di prova, non di un ambiente.`,
  headJwks: V.trust.headJwks,
  rekorSubmitterKeyDerHex: der.toString('hex'),
  chain: V.log.views.map(({ seq, prev, hash }) => ({ seq, prev, hash })),
  heads: V.log.heads.map(({ statement, view }) => ({ ...view, statementHex: statement })),
};
writeFileSync(new URL('./keylog-v1.json', import.meta.url), `${JSON.stringify(uscita, null, 2)}\n`);
console.log(`monitor/vettori/keylog-v1.json: ${uscita.heads.length} teste, ${uscita.chain.length} voci di catena`);
