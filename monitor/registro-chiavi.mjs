#!/usr/bin/env node
// Monitor del registro delle chiavi E2EE di GenAI ID (genai-keylog v1).
//
// Per ogni ambiente (stg, prod):
//   1. legge le chiavi fissate in chiavi/registro-chiavi-<env>.json ({rekorPublicKeyPem, headKeys: {kid: x}}); vuote = salto solo se anche
//      ID non ne pubblica, altrimenti problema (monitor cieco);
//   2. controlla che la chiave di Rekor fissata sia quella che ID dichiara (rekorKeySha256 di GET /e2ee/log/jwks) e che ID non dichiari chiavi
//      delle teste che qui non sono fissate;
//   3. cerca su Rekor TUTTE le voci firmate con la chiave di Rekor di ID (index/retrieve, poi log/entries/retrieve a gruppi);
//   4. scarica da ID tutte le teste testimoniate (/e2ee/log/heads, a pagine) e la catena (/e2ee/log/chain);
//   5. rifà la dichiarazione di ogni testa, LP("genai-keylog-head:v1", u64be(seq), hash, u64be(atMs)), ne verifica la firma Ed25519 con le
//      chiavi fissate e controlla che il suo sha256 sia fra le voci di Rekor.
// Un problema (voce di Rekor senza testa pubblicata, due hash per lo stesso seq, seq o atMs all'indietro, catena rotta, firma non valida…)
// apre una issue nel repo (una per problema; se è già aperta, un commento). Nessuno stato su file: ricalcola tutto a ogni giro.
//
//   node monitor/registro-chiavi.mjs                      # tutti e due gli ambienti, issue con `gh` (GH_TOKEN, GITHUB_REPOSITORY)
//   node monitor/registro-chiavi.mjs --env stg --a-secco  # stampa i problemi senza aprire issue
//
// Node 22, nessuna dipendenza. Non scrive mai su Rekor: solo letture.

import { createHash, createPublicKey, verify as verifySig } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

export const AMBIENTI = {
  prod: 'https://auth.generazioneai.it',
  stg: 'https://auth-stg.generazioneai.it',
};
export const REKOR = 'https://rekor.sigstore.dev';
const ETICHETTA_TESTA = 'genai-keylog-head:v1';
const PAGINA_TESTE = 100;
const GRUPPO_REKOR = 10; // log/entries/retrieve: al più 10 UUID per richiesta
const MAX_PAGINE = 100000;

// ── codifiche ────────────────────────────────────────────────────────────────
export function b64urlDecode(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('base64url non valido');
  return Buffer.from(s, 'base64url');
}
function u32be(n) { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; }
function u64be(n) {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error(`intero non valido: ${n}`);
  const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b;
}
// LP(tag, a, b, …) = u32be(|tag|)‖tag‖u32be(|a|)‖a‖…
export function lp(tag, ...campi) {
  const parti = [];
  for (const c of [Buffer.from(tag, 'utf8'), ...campi]) parti.push(u32be(c.length), c);
  return Buffer.concat(parti);
}
export function dichiarazioneTesta({ seq, hash, atMs }) {
  const h = b64urlDecode(hash);
  if (h.length !== 32) throw new Error('hash della testa non di 32 byte');
  return lp(ETICHETTA_TESTA, u64be(seq), h, u64be(atMs));
}
const sha256 = (b) => createHash('sha256').update(b).digest('hex');
export function spkiSha256(pem) {
  return sha256(createPublicKey(pem).export({ type: 'spki', format: 'der' }));
}

// ── accesso alla rete (iniettabile nei test) ─────────────────────────────────
export function httpJson(fetchImpl = globalThis.fetch) {
  return async (url, { method = 'GET', body } = {}) => {
    const r = await fetchImpl(url, {
      method,
      headers: body ? { 'content-type': 'application/json', accept: 'application/json' } : { accept: 'application/json' },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!r.ok) throw Object.assign(new Error(`${method} ${url}: HTTP ${r.status}`), { status: r.status });
    return r.json();
  };
}

// ── Rekor ────────────────────────────────────────────────────────────────────
// Tutte le voci della chiave: { uuid, hash (sha256 hex del dato), logIndex, integratedTime }.
export async function vociRekor(http, rekor, pem) {
  const contenuto = Buffer.from(pem, 'utf8').toString('base64');
  const uuids = await http(`${rekor}/api/v1/index/retrieve`, { method: 'POST', body: { publicKey: { format: 'x509', content: contenuto } } });
  if (!Array.isArray(uuids)) throw new Error('Rekor index/retrieve: risposta non è un elenco');
  return vociPerUuid(http, rekor, pem, uuids);
}

// Le voci dati gli UUID (log/entries/retrieve, a gruppi). Serve anche per le teste che l'indice non mostra ancora: l'indice di ricerca di
// Rekor v1 è scritto dopo la voce, a lotti e senza garanzie (README, «Limiti di index/retrieve»), mentre la voce per UUID è nel log.
export async function vociPerUuid(http, rekor, pem, uuids) {
  const attesa = spkiSha256(pem);
  // la chiave della voce si confronta per SPKI (stessa chiave anche con un PEM scritto diversamente)
  const stessaChiave = (b64) => { try { return spkiSha256(Buffer.from(b64, 'base64').toString('utf8')) === attesa; } catch { return false; } };
  const unici = [...new Set(uuids)];
  const voci = [];
  for (let i = 0; i < unici.length; i += GRUPPO_REKOR) {
    const gruppo = unici.slice(i, i + GRUPPO_REKOR);
    const risposta = await http(`${rekor}/api/v1/log/entries/retrieve`, { method: 'POST', body: { entryUUIDs: gruppo } });
    for (const blocco of Array.isArray(risposta) ? risposta : [risposta]) {
      for (const [uuid, e] of Object.entries(blocco ?? {})) {
        let corpo;
        try { corpo = JSON.parse(Buffer.from(e.body, 'base64').toString('utf8')); } catch { corpo = null; }
        const valore = corpo?.kind === 'hashedrekord' ? corpo?.spec?.data?.hash?.value : undefined;
        const algoritmo = corpo?.spec?.data?.hash?.algorithm;
        const chiave = corpo?.spec?.signature?.publicKey?.content;
        voci.push({
          uuid, logIndex: e.logIndex, integratedTime: e.integratedTime,
          hash: typeof valore === 'string' && algoritmo === 'sha256' ? valore.toLowerCase() : null,
          kind: corpo?.kind ?? null,
          chiaveGiusta: typeof chiave === 'string' && stessaChiave(chiave),
        });
      }
    }
  }
  return voci;
}

// ── ID ───────────────────────────────────────────────────────────────────────
export async function tutteLeTeste(http, base) {
  const teste = [];
  let afterSeq = 0, afterAtMs = 0;
  for (let p = 0; p < MAX_PAGINE; p++) {
    const r = await http(`${base}/e2ee/log/heads?afterSeq=${afterSeq}&afterAtMs=${afterAtMs}&limit=${PAGINA_TESTE}`);
    const pagina = Array.isArray(r) ? r : r?.heads;
    if (!Array.isArray(pagina)) throw new Error('/e2ee/log/heads: manca heads');
    if (pagina.length === 0) break;
    teste.push(...pagina);
    const u = pagina[pagina.length - 1];
    // il cursore deve avanzare, altrimenti ID ripete la stessa pagina
    if (!(u.seq > afterSeq || (u.seq === afterSeq && u.atMs > afterAtMs))) throw new Error('/e2ee/log/heads: il cursore non avanza');
    afterSeq = u.seq; afterAtMs = u.atMs;
    // si va avanti fino a una pagina vuota: ID può dare pagine più corte del limite
  }
  return teste;
}
export async function tuttaLaCatena(http, base) {
  const voci = [];
  let afterSeq = 0, last = null;
  for (let p = 0; p < MAX_PAGINE; p++) {
    const r = await http(`${base}/e2ee/log/chain?afterSeq=${afterSeq}&limit=500`);
    if (!Array.isArray(r?.entries)) throw new Error('/e2ee/log/chain: manca entries');
    if (r.last != null) last = r.last;
    if (r.entries.length === 0) break;
    voci.push(...r.entries);
    const u = r.entries[r.entries.length - 1].seq;
    if (!(u > afterSeq)) throw new Error('/e2ee/log/chain: il cursore non avanza');
    afterSeq = u;
    if (last != null && typeof last === 'number' && afterSeq >= last) break;
  }
  return { voci, last };
}

// ── controlli (puri: nessuna rete) ───────────────────────────────────────────
// Ogni problema: { chiave, titolo, dettaglio }. Il titolo è quello della issue (stabile fra un giro e l'altro: niente orari dentro).
export function controlla({ env, chiavi, jwks, vociRekor: voci, teste, catena }) {
  const problemi = [];
  const p = (chiave, titolo, dettaglio) => problemi.push({ chiave, titolo: `[registro-chiavi ${env}] ${titolo}`, dettaglio });

  // chiavi dichiarate da ID contro quelle fissate qui
  const attesa = spkiSha256(chiavi.rekorPublicKeyPem);
  if (String(jwks?.rekorKeySha256 ?? '').toLowerCase() !== attesa) {
    p('rekor-key', 'chiave di Rekor di ID diversa da quella fissata',
      `ID dichiara rekorKeySha256=${jwks?.rekorKeySha256 ?? '(assente)'}, quella fissata in chiavi/registro-chiavi-${env}.json ha ${attesa}.`);
  }
  for (const k of Array.isArray(jwks?.keys) ? jwks.keys : []) {
    if (chiavi.headKeys[k.kid] !== k.x) {
      p(`head-key-${k.kid}`, `chiave delle teste non fissata (kid ${k.kid})`,
        `GET /e2ee/log/jwks dichiara kid=${k.kid} x=${k.x}, che non è in chiavi/registro-chiavi-${env}.json. Una chiave nuova si fissa con una PR prima di usarla.`);
    }
  }

  // voci di Rekor
  const hashRekor = new Set();
  for (const v of voci) {
    if (!v.chiaveGiusta || v.kind !== 'hashedrekord' || !v.hash) {
      p(`rekor-strana-${v.uuid}`, `voce di Rekor non riconosciuta (${v.uuid.slice(-16)})`,
        `La voce ${v.uuid} (logIndex ${v.logIndex}) trovata con la chiave di ID non è un hashedrekord sha256 con quella chiave.`);
      continue;
    }
    hashRekor.add(v.hash);
  }

  // teste: ordine, un hash per seq, firme, voce su Rekor
  const chiaviTeste = new Map(Object.entries(chiavi.headKeys).map(([kid, x]) => [kid, createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x }, format: 'jwk' })]));
  const hashPerSeq = new Map();
  const dichiarazioniTeste = new Set();
  let prima = null;
  for (const t of teste) {
    const id = `seq ${t.seq}, atMs ${t.atMs}`;
    if (!Number.isSafeInteger(t.seq) || !Number.isSafeInteger(t.atMs)) { p(`testa-malformata-${t.seq}-${t.atMs}`, `testa malformata (${id})`, JSON.stringify(t)); continue; }
    if (prima) {
      if (t.seq < prima.seq) p(`seq-indietro-${t.seq}`, `seq all'indietro (${prima.seq} → ${t.seq})`, `Le teste pubblicate vanno in ordine di seq: dopo seq ${prima.seq} (atMs ${prima.atMs}) arriva seq ${t.seq} (atMs ${t.atMs}).`);
      if (t.atMs < prima.atMs) p(`atms-indietro-${t.seq}-${t.atMs}`, `atMs all'indietro alla seq ${t.seq}`, `Dopo la testa seq ${prima.seq} con atMs ${prima.atMs} viene la testa seq ${t.seq} con atMs ${t.atMs}, precedente.`);
    }
    prima = t;
    const visto = hashPerSeq.get(t.seq);
    if (visto !== undefined && visto !== t.hash) {
      p(`due-hash-${t.seq}`, `due hash diversi per la seq ${t.seq}`, `La seq ${t.seq} ha le teste con hash ${visto} e ${t.hash}: il registro è stato riscritto o mostrato in due versioni.`);
    } else if (visto === undefined) hashPerSeq.set(t.seq, t.hash);

    let dich;
    try { dich = dichiarazioneTesta(t); } catch (e) { p(`testa-malformata-${t.seq}-${t.atMs}`, `testa malformata (${id})`, String(e.message)); continue; }
    const chiave = chiaviTeste.get(t.kid);
    let firmaOk = false;
    try { firmaOk = !!chiave && verifySig(null, dich, chiave, b64urlDecode(t.signature)); } catch { firmaOk = false; }
    if (!firmaOk) p(`firma-${t.seq}-${t.atMs}`, `firma della testa non valida (${id})`, `La testa (kid ${t.kid}) non è firmata da una chiave fissata in chiavi/registro-chiavi-${env}.json.`);
    const h = sha256(dich);
    dichiarazioniTeste.add(h);
    if (!hashRekor.has(h)) p(`testa-senza-rekor-${t.seq}-${t.atMs}`, `testa senza voce su Rekor (${id})`, `Nessuna voce di Rekor della chiave di ID ha sha256 ${h}: ID mostra una testa che Rekor non ha testimoniato.`);
  }
  // voci di Rekor senza testa: la prova di una vista divisa
  for (const v of voci) {
    if (v.hash && v.chiaveGiusta && v.kind === 'hashedrekord' && !dichiarazioniTeste.has(v.hash)) {
      p(`rekor-senza-testa-${v.hash}`, `voce di Rekor senza testa pubblicata (logIndex ${v.logIndex})`,
        `La voce ${v.uuid} (logIndex ${v.logIndex}, integratedTime ${v.integratedTime}, sha256 ${v.hash}) è firmata con la chiave di Rekor di ID ma non corrisponde a nessuna testa di /e2ee/log/heads: possibile vista divisa (una testa mostrata solo a qualcuno) o chiave usata fuori dal job delle teste.`);
    }
  }

  // catena: seq da 1 senza buchi, prev = hash precedente, la prima prev = 32 zeri
  const perSeq = new Map();
  let attesoSeq = 1;
  let hashPrima = Buffer.alloc(32).toString('base64url');
  for (const v of catena.voci) {
    if (v.seq !== attesoSeq) { p(`catena-buco-${attesoSeq}`, `catena con un buco alla seq ${attesoSeq}`, `Attesa la seq ${attesoSeq}, arrivata ${v.seq}.`); attesoSeq = v.seq; }
    if (v.prev !== hashPrima) p(`catena-prev-${v.seq}`, `catena rotta alla seq ${v.seq}`, `prev della seq ${v.seq} = ${v.prev}, hash della seq ${v.seq - 1} = ${hashPrima}.`);
    perSeq.set(v.seq, v.hash);
    hashPrima = v.hash; attesoSeq = v.seq + 1;
  }
  if (typeof catena.last === 'number' && catena.voci.length && catena.voci[catena.voci.length - 1].seq !== catena.last) {
    p('catena-corta', 'catena più corta di quella dichiarata', `/e2ee/log/chain dichiara last=${catena.last}, l'ultima voce scaricata è la seq ${catena.voci[catena.voci.length - 1].seq}.`);
  }
  for (const [seq, hash] of hashPerSeq) {
    const c = perSeq.get(seq);
    if (c === undefined) p(`testa-oltre-catena-${seq}`, `testa oltre la catena (seq ${seq})`, `La testa della seq ${seq} non ha la voce corrispondente in /e2ee/log/chain.`);
    else if (c !== hash) p(`testa-catena-${seq}`, `testa diversa dalla catena alla seq ${seq}`, `Testa: ${hash}; catena: ${c}.`);
  }
  return problemi;
}

// ── un ambiente ──────────────────────────────────────────────────────────────
// Senza chiavi fissate qui il controllo si salta SOLO se anche ID non ne pubblica (503 da /e2ee/log/jwks, o nessuna chiave né rekorKeySha256):
// se ID le pubblica e qui mancano, il monitor sarebbe cieco, ed è un problema.
export async function controllaAmbiente({ env, base, rekor = REKOR, http, leggiChiavi }) {
  const chiavi = await leggiChiavi(env);
  const fissate = !!chiavi?.rekorPublicKeyPem && !!chiavi?.headKeys && Object.keys(chiavi.headKeys).length > 0;
  let jwks;
  try {
    jwks = await http(`${base}/e2ee/log/jwks`);
  } catch (e) {
    if (!fissate && (e.status === 503 || e.status === 404)) {
      return { env, avviso: `chiavi/registro-chiavi-${env}.json senza chiavi fissate e ID non ne pubblica (HTTP ${e.status}): controllo saltato`, problemi: [] };
    }
    throw e;
  }
  if (!fissate) {
    const pubblicate = (Array.isArray(jwks?.keys) && jwks.keys.length > 0) || !!jwks?.rekorKeySha256;
    if (!pubblicate) {
      return { env, avviso: `chiavi/registro-chiavi-${env}.json senza chiavi fissate e ID non ne pubblica: controllo saltato`, problemi: [] };
    }
    return {
      env,
      problemi: [{
        chiave: 'chiavi-non-fissate',
        titolo: `[registro-chiavi ${env}] ID pubblica le chiavi del registro ma qui non sono fissate`,
        dettaglio: `GET /e2ee/log/jwks dichiara ${Array.isArray(jwks?.keys) ? jwks.keys.length : 0} chiavi delle teste e rekorKeySha256=${jwks?.rekorKeySha256 ?? '(assente)'}, ma chiavi/registro-chiavi-${env}.json è vuoto: il monitor non controlla niente. Fissa le chiavi con una PR approvata da una seconda persona (vault «Runbook - Registro delle chiavi E2EE»).`,
      }],
    };
  }
  const voci = await vociRekor(http, rekor, chiavi.rekorPublicKeyPem);
  const teste = await tutteLeTeste(http, base);
  // teste la cui voce (rekor.uuid della testa) l'indice non restituisce: si leggono per UUID. Se la voce c'è ed è giusta il controllo passa;
  // se non c'è o non è della chiave di ID resta il problema «testa senza voce su Rekor».
  const note = new Set(voci.map((v) => v.uuid));
  const mancanti = teste.map((t) => t?.rekor?.uuid).filter((u) => typeof u === 'string' && /^[0-9a-f]{64,80}$/.test(u) && !note.has(u));
  if (mancanti.length) {
    try { voci.push(...(await vociPerUuid(http, rekor, chiavi.rekorPublicKeyPem, mancanti)).filter((v) => !note.has(v.uuid))); } catch { /* resta il problema */ }
  }
  const catena = await tuttaLaCatena(http, base);
  const problemi = controlla({ env, chiavi, jwks, vociRekor: voci, teste, catena });
  return { env, problemi, conteggi: { rekor: voci.length, teste: teste.length, catena: catena.voci.length } };
}

// ── issue con gh ─────────────────────────────────────────────────────────────
export function apriOCommenta(problema, { gh = ghCli, repo } = {}) {
  // tutte le aperte e confronto esatto del titolo (la ricerca di GitHub spezza le parole e le parentesi: potrebbe non trovarla)
  const aperte = JSON.parse(gh(['issue', 'list', '--repo', repo, '--state', 'open', '--json', 'number,title', '--limit', '1000']) || '[]');
  const stessa = aperte.find((i) => i.title === problema.titolo);
  const corpo = `${problema.dettaglio}\n\nTrovato dal monitor del registro delle chiavi (\`monitor/registro-chiavi.mjs\`), giro del ${new Date().toISOString()}.`;
  if (stessa) { gh(['issue', 'comment', String(stessa.number), '--repo', repo, '--body', corpo]); return { azione: 'commento', numero: stessa.number }; }
  gh(['issue', 'create', '--repo', repo, '--title', problema.titolo, '--body', `${corpo}\n\nÈ un possibile incidente di sicurezza: vault «Runbook - Registro delle chiavi E2EE».`]);
  return { azione: 'nuova' };
}
function ghCli(args) {
  const r = spawnSync('gh', args, { encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`gh ${args[0]} ${args[1]}: ${r.stderr.trim()}`);
  return r.stdout;
}

// ── main ─────────────────────────────────────────────────────────────────────
async function main(argv) {
  const qui = path.dirname(fileURLToPath(import.meta.url));
  const radice = path.resolve(qui, '..');
  const i = argv.indexOf('--env');
  const ambienti = i >= 0 ? [argv[i + 1]] : Object.keys(AMBIENTI);
  const aSecco = argv.includes('--a-secco');
  const repo = process.env.GITHUB_REPOSITORY;
  if (!aSecco && !repo) throw new Error('GITHUB_REPOSITORY assente: per le issue serve il repo (oppure --a-secco)');
  const http = httpJson();
  const leggiChiavi = async (env) => JSON.parse(await readFile(path.join(radice, 'chiavi', `registro-chiavi-${env}.json`), 'utf8'));
  let errori = 0, trovati = 0;
  for (const env of ambienti) {
    if (!AMBIENTI[env]) throw new Error(`ambiente sconosciuto: ${env}`);
    let esito;
    try {
      esito = await controllaAmbiente({ env, base: AMBIENTI[env], http, leggiChiavi });
    } catch (e) {
      // una rete giù non è un problema del registro: il giro fallisce (rosso nella CI), nessuna issue
      console.log(`::error::${env}: controllo non eseguito: ${e.message}`); errori++; continue;
    }
    if (esito.avviso) { console.log(`::warning::${env}: ${esito.avviso}`); continue; }
    console.log(`${env}: ${esito.conteggi.rekor} voci su Rekor, ${esito.conteggi.teste} teste, ${esito.conteggi.catena} voci di catena, ${esito.problemi.length} problemi`);
    for (const pr of esito.problemi) {
      trovati++;
      console.log(`::error::${pr.titolo}: ${pr.dettaglio}`);
      if (!aSecco) console.log(`   issue: ${JSON.stringify(apriOCommenta(pr, { repo }))}`);
    }
  }
  if (errori || trovati) process.exitCode = 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((e) => { console.log(`::error::${e.message}`); process.exitCode = 1; });
}
