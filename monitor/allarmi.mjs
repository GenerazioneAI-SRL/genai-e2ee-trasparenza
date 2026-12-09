#!/usr/bin/env node
// Allarmi sul monitor stesso: un monitor che non gira o che fallisce sempre è cieco, e deve dirlo.
//
//   node monitor/allarmi.mjs giri --esito <success|failure> --run <id>
//       Dopo ogni giro del monitor (anche fallito). Con 3 giri falliti DI FILA (questo e i 2 precedenti, letti con `gh run list`: lo stato
//       sta nelle esecuzioni di GitHub, non in un file) apre l'issue con l'etichetta `monitor-registro`, o commenta quella aperta; al primo
//       giro riuscito la commenta e la chiude.
//   node monitor/allarmi.mjs fermo --ore <N>
//       Dal workflow di keepalive. Se il monitor è disattivato, o il suo ultimo giro pianificato è partito più di N ore fa, apre l'issue con
//       l'etichetta `monitor-fermo` (o la commenta); quando il monitor riprende la chiude.
//
// Variabili: GH_TOKEN, GITHUB_REPOSITORY. Le prove (allarmi.test.mjs) passano un `gh` finto.
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const WORKFLOW = 'monitor-registro-chiavi.yml';
export const GIRI_DI_FILA = 3;
export const ETICHETTA_GIRI = 'monitor-registro';
export const ETICHETTA_FERMO = 'monitor-fermo';
const TITOLO_GIRI = `[monitor-registro] il monitor del registro delle chiavi fallisce da ${GIRI_DI_FILA} giri di fila`;
const TITOLO_FERMO = '[monitor-fermo] il monitor del registro delle chiavi non gira';

// ── decisioni (pure) ─────────────────────────────────────────────────────────
/**
 * `esito`: quello di questo giro; `esecuzioni`: le esecuzioni del workflow da `gh run list` (le più recenti prima). Contano solo i giri veri
 * (schedule e workflow_dispatch), conclusi, diversi da questo. → 'apri' | 'chiudi' | 'niente'.
 */
export function decidiGiri({ esito, runId, esecuzioni }) {
  if (esito === 'success') return 'chiudi';
  const precedenti = esecuzioni
    .filter((r) => String(r.databaseId) !== String(runId))
    .filter((r) => r.event === 'schedule' || r.event === 'workflow_dispatch')
    .filter((r) => r.status === 'completed' && r.conclusion !== 'cancelled' && r.conclusion !== 'skipped')
    .slice(0, GIRI_DI_FILA - 1);
  if (precedenti.length < GIRI_DI_FILA - 1) return 'niente';
  return precedenti.every((r) => r.conclusion !== 'success') ? 'apri' : 'niente';
}

/** `stato`: quello del workflow (`active`, `disabled_inactivity`, `disabled_manually`…); `ultimo`: createdAt dell'ultimo giro pianificato. */
export function decidiFermo({ stato, ultimo, ore, adesso = Date.now() }) {
  if (stato !== 'active') return { azione: 'apri', motivo: `il workflow ${WORKFLOW} è nello stato «${stato}»` };
  if (!ultimo) return { azione: 'apri', motivo: `il workflow ${WORKFLOW} non ha nessun giro pianificato` };
  const fa = (adesso - Date.parse(ultimo)) / 3_600_000;
  if (fa > ore) return { azione: 'apri', motivo: `l'ultimo giro pianificato di ${WORKFLOW} è partito ${fa.toFixed(1)} ore fa (soglia ${ore})` };
  return { azione: 'chiudi', motivo: `ultimo giro pianificato ${fa.toFixed(1)} ore fa` };
}

// ── issue ────────────────────────────────────────────────────────────────────
export function aperta(gh, repo, etichetta) {
  const issue = JSON.parse(gh(['issue', 'list', '--repo', repo, '--state', 'open', '--label', etichetta, '--json', 'number,title', '--limit', '5']) || '[]');
  return issue[0] ?? null;
}
export function apriOCommenta(gh, repo, { etichetta, titolo, corpo }) {
  gh(['label', 'create', etichetta, '--repo', repo, '--color', 'b60205', '--force', '--description', 'Allarme sul monitor del registro delle chiavi']);
  const i = aperta(gh, repo, etichetta);
  if (i) { gh(['issue', 'comment', String(i.number), '--repo', repo, '--body', corpo]); return { azione: 'commento', numero: i.number }; }
  gh(['issue', 'create', '--repo', repo, '--title', titolo, '--label', etichetta, '--body', `${corpo}\n\nVault «Runbook - Registro delle chiavi E2EE», sezione «Monitor».`]);
  return { azione: 'nuova' };
}
export function chiudiSeAperta(gh, repo, etichetta, corpo) {
  const i = aperta(gh, repo, etichetta);
  if (!i) return { azione: 'niente' };
  gh(['issue', 'close', String(i.number), '--repo', repo, '--comment', corpo]);
  return { azione: 'chiusa', numero: i.number };
}

export function giri({ gh, repo, esito, runId, adesso = new Date() }) {
  const esecuzioni = JSON.parse(gh(['run', 'list', '--repo', repo, '--workflow', WORKFLOW, '--limit', '20', '--json', 'databaseId,event,status,conclusion,createdAt']) || '[]');
  const d = decidiGiri({ esito, runId, esecuzioni });
  const quando = adesso.toISOString();
  if (d === 'apri') {
    return apriOCommenta(gh, repo, {
      etichetta: ETICHETTA_GIRI,
      titolo: TITOLO_GIRI,
      corpo: `Il giro ${runId} (${quando}) è fallito, come i ${GIRI_DI_FILA - 1} precedenti: il monitor non sta controllando il registro. Guarda i log dei giri (rete verso ID o Rekor, chiavi, codice del monitor).`,
    });
  }
  if (d === 'chiudi') return chiudiSeAperta(gh, repo, ETICHETTA_GIRI, `Il giro ${runId} (${quando}) è riuscito: il monitor è tornato a controllare.`);
  return { azione: 'niente' };
}

export function fermo({ gh, repo, ore, adesso = Date.now() }) {
  const wf = JSON.parse(gh(['workflow', 'view', WORKFLOW, '--repo', repo, '--json', 'state']) || '{}');
  const ultimi = JSON.parse(gh(['run', 'list', '--repo', repo, '--workflow', WORKFLOW, '--event', 'schedule', '--limit', '1', '--json', 'createdAt']) || '[]');
  const d = decidiFermo({ stato: wf.state, ultimo: ultimi[0]?.createdAt, ore, adesso });
  if (d.azione === 'apri') {
    return apriOCommenta(gh, repo, {
      etichetta: ETICHETTA_FERMO,
      titolo: TITOLO_FERMO,
      corpo: `${d.motivo} (${new Date(adesso).toISOString()}). Senza giri il registro non è sorvegliato: riattiva il workflow (\`gh workflow enable ${WORKFLOW}\`) e lancialo a mano.`,
    });
  }
  return chiudiSeAperta(gh, repo, ETICHETTA_FERMO, `Il monitor gira di nuovo: ${d.motivo}.`);
}

function ghCli(args) {
  const r = spawnSync('gh', args, { encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`gh ${args.slice(0, 2).join(' ')}: ${r.stderr.trim()}`);
  return r.stdout;
}
const opzione = (argv, nome) => { const i = argv.indexOf(nome); return i >= 0 ? argv[i + 1] : undefined; };

function main(argv) {
  const repo = process.env.GITHUB_REPOSITORY;
  if (!repo) throw new Error('GITHUB_REPOSITORY assente');
  const [comando] = argv;
  if (comando === 'giri') {
    const esito = opzione(argv, '--esito');
    const runId = opzione(argv, '--run');
    if (!esito || !runId) throw new Error('uso: giri --esito <success|failure> --run <id>');
    console.log(JSON.stringify(giri({ gh: ghCli, repo, esito, runId })));
  } else if (comando === 'fermo') {
    const ore = Number(opzione(argv, '--ore'));
    if (!(ore > 0)) throw new Error('uso: fermo --ore <N>');
    console.log(JSON.stringify(fermo({ gh: ghCli, repo, ore })));
  } else throw new Error('uso: allarmi.mjs giri|fermo …');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { main(process.argv.slice(2)); } catch (e) { console.log(`::error::${e.message}`); process.exitCode = 1; }
}
