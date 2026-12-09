import test from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Worker } from 'node:worker_threads';
import { AcceptanceLedger, openAndAcceptBooklet } from '../research/palette-pq/acceptance-ledger.mjs';

const now = 1807300000;
const receipt = {
  recipientId: '1'.repeat(64), bookletId: '2'.repeat(64), producerId: '3'.repeat(64),
  policyVersion: 'research-v1', issuedAt: now - 1, expiresAt: now + 30,
};

function temporary(t) {
  const directory = mkdtempSync(join(tmpdir(), 'palette-ledger-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return directory;
}

test('acceptance persists across close and reopen; a replay is rejected', t => {
  const directory = temporary(t);
  const first = new AcceptanceLedger(directory);
  first.claim(receipt, now);
  first.close();
  const second = new AcceptanceLedger(directory);
  t.after(() => second.close());
  assert.throws(() => second.claim(receipt, now), /replayed_booklet/);
  second.claim({ ...receipt, bookletId: '4'.repeat(64) }, now);
});

test('capacity is bounded and never deletes history to admit a new booklet', t => {
  const ledger = new AcceptanceLedger(temporary(t), { maximumEntries: 1 });
  t.after(() => ledger.close());
  ledger.claim(receipt, now);
  assert.throws(() => ledger.claim({ ...receipt, bookletId: '4'.repeat(64) }, now), /capacity/);
  assert.throws(() => ledger.claim(receipt, now), /replayed/);
});

test('invalid and expired claims do not consume an identifier', t => {
  const ledger = new AcceptanceLedger(temporary(t));
  t.after(() => ledger.close());
  assert.throws(() => ledger.claim({ ...receipt, bookletId: 'not-an-id' }, now), /invalid/);
  assert.throws(() => ledger.claim(receipt, receipt.expiresAt), /not_current/);
  assert.throws(() => ledger.claim(receipt, receipt.issuedAt - 31), /not_current/);
  ledger.claim(receipt, now);
  ledger.close();
  assert.throws(() => ledger.claim(receipt, now), /closed/);
});

test('private state directory and regular file are required', t => {
  const directory = temporary(t);
  chmodSync(directory, 0o755);
  if (typeof process.getuid === 'function') {
    assert.throws(() => new AcceptanceLedger(directory), /must_be_private/);
  }
  chmodSync(directory, 0o700);
  const other = temporary(t);
  symlinkSync(join(other, 'absent.sqlite'), join(directory, 'acceptance.sqlite'));
  assert.throws(() => new AcceptanceLedger(directory), /path_type/);
});

test('two independent workers racing one identifier yield exactly one acceptance', { timeout: 10000 }, async t => {
  const directory = temporary(t);
  // Initialize schema before simultaneous claims; no crypto or secret is sent.
  new AcceptanceLedger(directory).close();
  const gate = new Int32Array(new SharedArrayBuffer(4));
  const moduleURL = new URL('../research/palette-pq/acceptance-ledger.mjs', import.meta.url).href;
  const workers = [0, 1].map(() => new Worker(`
    const { parentPort, workerData } = require('node:worker_threads');
    (async () => {
      const { AcceptanceLedger } = await import(workerData.moduleURL);
      const ledger = new AcceptanceLedger(workerData.directory);
      const gate = new Int32Array(workerData.gate);
      parentPort.postMessage('ready');
      Atomics.wait(gate, 0, 0);
      try {
        ledger.claim(workerData.receipt, workerData.now);
        parentPort.postMessage('accepted');
      } catch (error) { parentPort.postMessage(error.message); }
      finally { ledger.close(); }
    })().catch(error => { throw error; });
  `, { eval: true, workerData: { moduleURL, directory, receipt, now, gate: gate.buffer } }));
  t.after(async () => Promise.all(workers.map(worker => worker.terminate())));
  let ready = 0;
  const results = await Promise.all(workers.map(worker => new Promise((resolve, reject) => {
    worker.on('error', reject);
    worker.on('message', message => {
      if (message === 'ready') {
        if (++ready === workers.length) { Atomics.store(gate, 0, 1); Atomics.notify(gate, 0); }
      } else resolve(message);
    });
  })));
  assert.deepEqual(results.sort(), ['accepted', 'replayed_booklet']);
});

test('acceptance wrapper requires a durable ledger before processing a bundle', async () => {
  await assert.rejects(openAndAcceptBooklet({}, { claim() {} }), /durable_ledger_required/);
});
