import test from 'node:test';
import assert from 'node:assert/strict';
import { modelBrief, compileModelProposal } from '../research/palette-pq/model-proposals.mjs';

const policy = {
  palette: 'violet', operations: ['scan.submit'], scopes: ['private-site-identifier'],
  recipientId: 'PRIVATE_RECIPIENT_METADATA', producerId: 'PRIVATE_PRODUCER_METADATA',
};

test('model brief omits private routing metadata and payload', () => {
  const brief = modelBrief(policy);
  assert.deepEqual(brief.scopeSlots, [0]);
  assert.deepEqual(brief.operations, ['scan.submit']);
  const text = JSON.stringify(brief);
  for (const value of [policy.palette, ...policy.scopes, policy.recipientId, policy.producerId]) {
    assert.equal(text.includes(value), false);
  }
});

test('valid proposal creates only an unsigned candidate with caller-local payload', () => {
  const payload = { data: 'never sent in the model brief' };
  const job = compileModelProposal('{"operation":"scan.submit","scopeSlot":0}', policy, payload);
  assert.deepEqual(job, { palette: 'violet', operation: 'scan.submit', scope: 'private-site-identifier', payload });
  assert.deepEqual(Object.keys(job).sort(), ['operation', 'palette', 'payload', 'scope']);
});

test('model cannot override scope, palette, algorithms, keys, entropy, or command execution', () => {
  for (const text of [
    '{"operation":"shell.execute","scopeSlot":0}',
    '{"operation":"scan.submit","scopeSlot":1}',
    '{"operation":"scan.submit","scopeSlot":-1}',
    '{"operation":"scan.submit","scopeSlot":0,"palette":"cyan"}',
    '{"operation":"scan.submit","scopeSlot":0,"nonce":"chosen"}',
    '{"operation":"scan.submit","scopeSlot":0,"key":"chosen"}',
    '{"operation":"scan.submit","scopeSlot":0,"algorithm":"none"}',
    '{"operation":"scan.submit","scopeSlot":0,"command":"anything"}',
    '{"operation":"scan.submit","scopeSlot":0,"__proto__":{}}',
  ]) assert.throws(() => compileModelProposal(text, policy, {}), /invalid_model_proposal/);
});

test('duplicate fields, ambiguous numbers, alternate formatting and oversize output fail', () => {
  for (const text of [
    '{"operation":"scan.submit","scopeSlot":1,"scopeSlot":0}',
    '{"operation":"scan.submit","scopeSlot":-0}',
    '{"operation":"scan.submit","scopeSlot":0.0}',
    '{"scopeSlot":0,"operation":"scan.submit"}',
    ' {"operation":"scan.submit","scopeSlot":0}',
    ' '.repeat(513),
  ]) assert.throws(() => compileModelProposal(text, policy, {}));
});
