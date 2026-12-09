// node --test monitor/   — prove del monitor del registro delle chiavi con risposte finte (nessuna rete, nessuna scrittura su Rekor).
// Le teste e la catena vengono dai vettori di GENAI-ID-BE (monitor/vettori/keylog-v1.json): firme vere con la chiave di prova, voci di Rekor
// vere di una Rekor di prova. Ogni guasto parte dal caso buono e ne cambia un pezzo.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { controllaAmbiente, controlla, dichiarazioneTesta, apriOCommenta, spkiSha256 } from './registro-chiavi.mjs';

const V = JSON.parse(readFileSync(new URL('./vettori/keylog-v1.json', import.meta.url), 'utf8'));
const PEM = createPublicKey({ key: Buffer.from(V.rekorSubmitterKeyDerHex, 'hex'), format: 'der', type: 'spki' }).export({ type: 'spki', format: 'pem' });
const CHIAVI = { rekorPublicKeyPem: PEM, headKeys: Object.fromEntries(V.headJwks.keys.map((k) => [k.kid, k.x])) };
const BASE = 'https://auth-prova.example';
const REKOR = 'https://rekor-prova.example';
const clona = (x) => structuredClone(x);
const testePulite = () => V.heads.map(({ statementHex, ...h }) => h);

// Un mondo finto: ID (jwks, heads, chain) e Rekor (index/retrieve, entries/retrieve), costruito dallo stato.
function mondo({ teste = testePulite(), catena = clona(V.chain), voci, jwks, chiamate = [] } = {}) {
  const vociRekor = voci ?? Object.fromEntries(V.heads.map((h) => [h.rekor.uuid, { body: h.rekor.body, integratedTime: h.rekor.integratedTime, logID: h.rekor.logID, logIndex: h.rekor.logIndex }]));
  const j = jwks ?? { keys: V.headJwks.keys.map(({ kty, crv, kid, x }) => ({ kty, crv, kid, x })), rekorKeySha256: spkiSha256(PEM) };
  const http = async (url, { method = 'GET', body } = {}) => {
    chiamate.push({ url, method, body });
    const u = new URL(url);
    if (u.origin === BASE && u.pathname === '/e2ee/log/jwks') return j;
    if (u.origin === BASE && u.pathname === '/e2ee/log/heads') {
      const s = Number(u.searchParams.get('afterSeq')), a = Number(u.searchParams.get('afterAtMs'));
      return { heads: teste.filter((t) => t.seq > s || (t.seq === s && t.atMs > a)).slice(0, 2) }; // pagine piccole: la paginazione si prova
    }
    if (u.origin === BASE && u.pathname === '/e2ee/log/chain') {
      const s = Number(u.searchParams.get('afterSeq'));
      return { entries: catena.filter((e) => e.seq > s).slice(0, 4), last: catena.length ? catena[catena.length - 1].seq : 0 };
    }
    if (u.origin === REKOR && u.pathname === '/api/v1/index/retrieve' && method === 'POST') {
      assert.equal(body.publicKey.format, 'x509');
      assert.equal(spkiSha256(Buffer.from(body.publicKey.content, 'base64').toString('utf8')), spkiSha256(PEM));
      return Object.keys(vociRekor);
    }
    if (u.origin === REKOR && u.pathname === '/api/v1/log/entries/retrieve' && method === 'POST') {
      assert.ok(body.entryUUIDs.length <= 10);
      return body.entryUUIDs.map((id) => ({ [id]: vociRekor[id] }));
    }
    throw new Error(`richiesta inattesa ${method} ${url}`);
  };
  return { http, chiamate };
}
const giro = (m, chiavi = CHIAVI) => controllaAmbiente({ env: 'prova', base: BASE, rekor: REKOR, http: m.http, leggiChiavi: async () => chiavi });
const titoli = (esito) => esito.problemi.map((p) => p.titolo);

test('i vettori: la dichiarazione rifatta è quella di ID e il suo sha256 è nella voce di Rekor', () => {
  for (const h of V.heads) {
    const d = dichiarazioneTesta(h);
    assert.equal(d.toString('hex'), h.statementHex);
    const corpo = JSON.parse(Buffer.from(h.rekor.body, 'base64').toString('utf8'));
    assert.equal(corpo.spec.data.hash.value, createHash('sha256').update(d).digest('hex'));
  }
});

test('caso buono: nessun problema, teste e catena paginate, solo letture', async () => {
  const m = mondo();
  const e = await giro(m);
  assert.deepEqual(e.problemi, []);
  assert.deepEqual(e.conteggi, { rekor: 3, teste: 3, catena: 15 });
  assert.ok(m.chiamate.filter((c) => c.url.includes('/e2ee/log/heads')).length >= 2);
  assert.ok(m.chiamate.every((c) => c.method === 'GET' || /\/api\/v1\/(index|log\/entries)\/retrieve$/.test(c.url)));
});

test('rinfresco orario: due teste della stessa seq con lo stesso hash vanno bene se ognuna ha la sua voce', async () => {
  const kp = generateKeyPairSync('ed25519');
  const x = kp.publicKey.export({ format: 'jwk' }).x;
  const t = { ...testePulite()[2] };
  const t2 = { ...t, atMs: t.atMs + 3600000, kid: 'altra' };
  t2.signature = sign(null, dichiarazioneTesta(t2), kp.privateKey).toString('base64url');
  // la voce di Rekor di t2 qui non c'è: deve dirlo, e nient'altro
  const e = await giro(mondo({ teste: [...testePulite(), t2], jwks: { keys: [...V.headJwks.keys, { kty: 'OKP', crv: 'Ed25519', kid: 'altra', x }], rekorKeySha256: spkiSha256(PEM) } }),
    { ...CHIAVI, headKeys: { ...CHIAVI.headKeys, altra: x } });
  assert.deepEqual(titoli(e), [`[registro-chiavi prova] testa senza voce su Rekor (seq ${t.seq}, atMs ${t2.atMs})`]);
});

test('voce di Rekor senza testa pubblicata: vista divisa', async () => {
  const teste = testePulite().filter((t) => t.seq !== 10);
  const e = await giro(mondo({ teste }));
  assert.equal(e.problemi.length, 1);
  assert.match(e.problemi[0].titolo, /voce di Rekor senza testa pubblicata \(logIndex \d+\)/);
  assert.match(e.problemi[0].dettaglio, /vista divisa/);
});

test('due hash diversi per la stessa seq', async () => {
  const teste = testePulite();
  const falsa = { ...teste[1], atMs: teste[1].atMs + 1, hash: teste[2].hash };
  const e = await giro(mondo({ teste: [teste[0], teste[1], falsa, teste[2]] }));
  assert.ok(titoli(e).includes('[registro-chiavi prova] due hash diversi per la seq 10'));
});

test('seq e atMs all\'indietro', () => {
  const [a, b, c] = testePulite();
  const p = controlla({ env: 'prova', chiavi: CHIAVI, jwks: { keys: [], rekorKeySha256: spkiSha256(PEM) }, vociRekor: [], teste: [a, c, { ...b, atMs: a.atMs - 1 }], catena: { voci: clona(V.chain), last: 15 } });
  const t = p.map((x) => x.titolo);
  assert.ok(t.some((x) => x.includes("seq all'indietro (15 → 10)")));
  assert.ok(t.some((x) => x.includes('atMs all\'indietro alla seq 10')));
});

test('catena rotta: prev diverso dall\'hash precedente', async () => {
  const catena = clona(V.chain);
  catena[7].prev = catena[2].hash;
  const e = await giro(mondo({ catena }));
  assert.deepEqual(titoli(e), ['[registro-chiavi prova] catena rotta alla seq 8']);
});

test('catena con un buco e testa diversa dalla voce al suo seq', async () => {
  const catena = clona(V.chain).filter((v) => v.seq !== 4);
  const cambiata = catena.map((v) => (v.seq === 15 ? { ...v, hash: catena[0].hash } : v));
  const e = await giro(mondo({ catena: cambiata }));
  const t = titoli(e);
  assert.ok(t.includes('[registro-chiavi prova] catena con un buco alla seq 4'));
  assert.ok(t.includes('[registro-chiavi prova] testa diversa dalla catena alla seq 15'));
});

test('firma della testa non valida e kid non fissato', async () => {
  const teste = testePulite();
  teste[0] = { ...teste[0], signature: teste[1].signature };
  const e = await giro(mondo({ teste }));
  assert.deepEqual(titoli(e), [`[registro-chiavi prova] firma della testa non valida (seq 6, atMs ${teste[0].atMs})`]);
  const e2 = await giro(mondo({ jwks: { keys: [{ kty: 'OKP', crv: 'Ed25519', kid: 'nuova', x: 'A'.repeat(43) }], rekorKeySha256: spkiSha256(PEM) } }));
  assert.deepEqual(titoli(e2), ['[registro-chiavi prova] chiave delle teste non fissata (kid nuova)']);
});

test('chiave di Rekor dichiarata da ID diversa da quella fissata', async () => {
  const e = await giro(mondo({ jwks: { keys: V.headJwks.keys, rekorKeySha256: '00'.repeat(32) } }));
  assert.deepEqual(titoli(e), ['[registro-chiavi prova] chiave di Rekor di ID diversa da quella fissata']);
});

test('chiavi non fissate ma ID le pubblica: problema, non un salto', async () => {
  const m = mondo();
  const e = await giro(m, { rekorPublicKeyPem: '', headKeys: {} });
  assert.equal(e.avviso, undefined);
  assert.deepEqual(titoli(e), ['[registro-chiavi prova] ID pubblica le chiavi del registro ma qui non sono fissate']);
  // basta il JWKS: niente Rekor, niente teste
  assert.deepEqual(m.chiamate.map((c) => new URL(c.url).pathname), ['/e2ee/log/jwks']);
  // anche solo rekorKeySha256 senza chiavi delle teste
  const solo = await giro(mondo({ jwks: { keys: [], rekorKeySha256: spkiSha256(PEM) } }), { rekorPublicKeyPem: '', headKeys: {} });
  assert.equal(solo.problemi.length, 1);
});

test('chiavi non fissate e ID non ne pubblica: avviso e salto', async () => {
  const vuoto = await giro(mondo({ jwks: { keys: [] } }), { rekorPublicKeyPem: '', headKeys: {} });
  assert.match(vuoto.avviso, /senza chiavi fissate/);
  assert.deepEqual(vuoto.problemi, []);
  const giu = async () => { throw Object.assign(new Error('HTTP 503'), { status: 503 }); };
  const e = await controllaAmbiente({ env: 'prova', base: BASE, rekor: REKOR, http: giu, leggiChiavi: async () => ({ rekorPublicKeyPem: '', headKeys: {} }) });
  assert.match(e.avviso, /HTTP 503/);
  // con le chiavi fissate un 503 non è un salto: il giro fallisce
  await assert.rejects(controllaAmbiente({ env: 'prova', base: BASE, rekor: REKOR, http: giu, leggiChiavi: async () => CHIAVI }), /503/);
});

test('issue: nuova se non ce n\'è una aperta con lo stesso titolo, altrimenti un commento', () => {
  const pr = { titolo: '[registro-chiavi prod] due hash diversi per la seq 7', dettaglio: 'x' };
  const fatte = [];
  const gh = (aperte) => (args) => { fatte.push(args); return args[1] === 'list' ? JSON.stringify(aperte) : ''; };
  assert.deepEqual(apriOCommenta(pr, { repo: 'o/r', gh: gh([]) }), { azione: 'nuova' });
  assert.equal(fatte.at(-1)[1], 'create');
  assert.deepEqual(apriOCommenta(pr, { repo: 'o/r', gh: gh([{ number: 12, title: '[registro-chiavi prod] due hash diversi per la seq 7 (vecchia)' }, { number: 9, title: pr.titolo }]) }), { azione: 'commento', numero: 9 });
  assert.deepEqual(fatte.at(-1).slice(0, 3), ['issue', 'comment', '9']);
});

test('testa che l\'indice di Rekor non mostra ancora: letta per UUID, nessun problema; se la voce non c\'è resta il problema', async () => {
  const tutte = Object.fromEntries(V.heads.map((h) => [h.rekor.uuid, { body: h.rekor.body, integratedTime: h.rekor.integratedTime, logID: h.rekor.logID, logIndex: h.rekor.logIndex }]));
  const ultima = V.heads.at(-1).rekor.uuid;
  // l'indice non ha l'ultima voce, il log sì
  const base = mondo({ voci: tutte });
  const http = async (url, o = {}) => {
    if (new URL(url).pathname === '/api/v1/index/retrieve') return Object.keys(tutte).filter((u) => u !== ultima);
    return base.http(url, o);
  };
  const ok = await controllaAmbiente({ env: 'prova', base: BASE, rekor: REKOR, http, leggiChiavi: async () => CHIAVI });
  assert.deepEqual(ok.problemi, []);
  // né nell'indice né nel log: testa senza voce
  const senza = { ...tutte }; delete senza[ultima];
  const m = mondo({ voci: senza });
  const http2 = async (url, o = {}) => {
    if (new URL(url).pathname === '/api/v1/log/entries/retrieve') return o.body.entryUUIDs.filter((id) => senza[id]).map((id) => ({ [id]: senza[id] }));
    return m.http(url, o);
  };
  const ko = await controllaAmbiente({ env: 'prova', base: BASE, rekor: REKOR, http: http2, leggiChiavi: async () => CHIAVI });
  assert.equal(ko.problemi.length, 1);
  assert.match(ko.problemi[0].titolo, /testa senza voce su Rekor/);
});
