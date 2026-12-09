// node --test monitor/allarmi.test.mjs — allarmi sul monitor (giri falliti di fila, workflow fermo) con un `gh` finto.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decidiGiri, decidiFermo, giri, fermo, ETICHETTA_GIRI, ETICHETTA_FERMO } from './allarmi.mjs';

const r = (id, conclusion, event = 'schedule', status = 'completed') => ({ databaseId: id, event, status, conclusion, createdAt: '2026-12-09T00:00:00Z' });

test('giri: 3 falliti di fila aprono, 2 no, uno riuscito in mezzo no', () => {
  assert.equal(decidiGiri({ esito: 'failure', runId: 10, esecuzioni: [r(10, null, 'schedule', 'in_progress'), r(9, 'failure'), r(8, 'failure')] }), 'apri');
  assert.equal(decidiGiri({ esito: 'failure', runId: 10, esecuzioni: [r(9, 'failure'), r(8, 'success'), r(7, 'failure')] }), 'niente');
  assert.equal(decidiGiri({ esito: 'failure', runId: 10, esecuzioni: [r(9, 'failure')] }), 'niente');
  // le PR, i giri annullati e quelli in corso non contano
  assert.equal(decidiGiri({ esito: 'failure', runId: 10, esecuzioni: [r(13, 'success', 'pull_request'), r(12, 'cancelled'), r(11, null, 'schedule', 'in_progress'), r(9, 'failure', 'workflow_dispatch'), r(8, 'failure')] }), 'apri');
  // un timeout è un giro fallito
  assert.equal(decidiGiri({ esito: 'failure', runId: 10, esecuzioni: [r(9, 'timed_out'), r(8, 'failure')] }), 'apri');
  assert.equal(decidiGiri({ esito: 'success', runId: 10, esecuzioni: [r(9, 'failure'), r(8, 'failure')] }), 'chiudi');
});

function ghFinto({ esecuzioni = [], aperte = [], stato = 'active' } = {}) {
  const fatte = [];
  const gh = (args) => {
    fatte.push(args);
    if (args[0] === 'run' && args[1] === 'list') return JSON.stringify(esecuzioni);
    if (args[0] === 'issue' && args[1] === 'list') return JSON.stringify(aperte.filter((i) => i.label === args[args.indexOf('--label') + 1]));
    if (args[0] === 'workflow' && args[1] === 'view') return JSON.stringify({ state: stato });
    return '';
  };
  return { gh, fatte };
}

test('giri: apre l\'issue con l\'etichetta, poi commenta quella aperta, poi la chiude al primo giro riuscito', () => {
  const tre = [r(9, 'failure'), r(8, 'failure')];
  const a = ghFinto({ esecuzioni: tre });
  assert.deepEqual(giri({ gh: a.gh, repo: 'o/r', esito: 'failure', runId: 10 }), { azione: 'nuova' });
  const crea = a.fatte.find((f) => f[0] === 'issue' && f[1] === 'create');
  assert.equal(crea[crea.indexOf('--label') + 1], ETICHETTA_GIRI);
  assert.ok(a.fatte.some((f) => f[0] === 'label' && f[1] === 'create' && f[2] === ETICHETTA_GIRI));

  const b = ghFinto({ esecuzioni: tre, aperte: [{ number: 4, label: ETICHETTA_GIRI }] });
  assert.deepEqual(giri({ gh: b.gh, repo: 'o/r', esito: 'failure', runId: 10 }), { azione: 'commento', numero: 4 });

  const c = ghFinto({ esecuzioni: tre, aperte: [{ number: 4, label: ETICHETTA_GIRI }] });
  assert.deepEqual(giri({ gh: c.gh, repo: 'o/r', esito: 'success', runId: 10 }), { azione: 'chiusa', numero: 4 });
  assert.deepEqual(c.fatte.at(-1).slice(0, 3), ['issue', 'close', '4']);

  const d = ghFinto({ esecuzioni: [r(9, 'success')] });
  assert.deepEqual(giri({ gh: d.gh, repo: 'o/r', esito: 'failure', runId: 10 }), { azione: 'niente' });
  assert.ok(!d.fatte.some((f) => f[0] === 'issue' && f[1] !== 'list'));
});

test('fermo: disattivato o senza giri da più di N ore apre; ripreso chiude', () => {
  const adesso = Date.parse('2026-12-09T12:00:00Z');
  assert.equal(decidiFermo({ stato: 'disabled_inactivity', ultimo: '2026-12-09T11:17:00Z', ore: 3, adesso }).azione, 'apri');
  assert.equal(decidiFermo({ stato: 'active', ultimo: '2026-12-09T08:00:00Z', ore: 3, adesso }).azione, 'apri');
  assert.equal(decidiFermo({ stato: 'active', ultimo: undefined, ore: 3, adesso }).azione, 'apri');
  assert.equal(decidiFermo({ stato: 'active', ultimo: '2026-12-09T11:17:00Z', ore: 3, adesso }).azione, 'chiudi');

  const a = ghFinto({ esecuzioni: [{ createdAt: '2026-12-09T05:17:00Z' }] });
  assert.deepEqual(fermo({ gh: a.gh, repo: 'o/r', ore: 3, adesso }), { azione: 'nuova' });
  const crea = a.fatte.find((f) => f[0] === 'issue' && f[1] === 'create');
  assert.equal(crea[crea.indexOf('--label') + 1], ETICHETTA_FERMO);

  const b = ghFinto({ esecuzioni: [{ createdAt: '2026-12-09T11:17:00Z' }], aperte: [{ number: 7, label: ETICHETTA_FERMO }] });
  assert.deepEqual(fermo({ gh: b.gh, repo: 'o/r', ore: 3, adesso }), { azione: 'chiusa', numero: 7 });
});
