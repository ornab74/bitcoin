import test, { before } from 'node:test';
import assert from 'node:assert/strict';
import { ml_dsa87 } from '../cloudflare/node_modules/@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256s } from '../cloudflare/node_modules/@noble/post-quantum/slh-dsa.js';
import {
  SUITE, LIMITS, PALETTES, generateRecipientKeys, generateProducerKeys,
  recipientId, producerId, sealBooklet, openBooklet,
} from '../cloudflare/pq-booklets.mjs';

const now = 1_800_000_000;
const enc = new TextEncoder();
const canon = value => {
  if (Array.isArray(value)) return '[' + value.map(canon).join(',') + ']';
  if (value && typeof value === 'object') return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canon(value[key])).join(',') + '}';
  return JSON.stringify(value);
};
const hex = bytes => Buffer.from(bytes).toString('hex');
const changedHex = value => (value[0] === '0' ? '1' : '0') + value.slice(1);
let recipient, otherRecipient, producer, otherProducer, policy, job, small, large, otherLarge;
let options;

before(async () => {
  recipient = generateRecipientKeys();
  otherRecipient = generateRecipientKeys();
  producer = generateProducerKeys();
  otherProducer = generateProducerKeys();
  policy = {
    palette: 'cyan', version: 'policy-1',
    recipientId: await recipientId(recipient.publicKey),
    producerId: await producerId(producer.publicKeys),
    operations: ['scan.submit'], scopes: ['route-17'], maxTtlSeconds: 600,
  };
  job = { palette: 'cyan', operation: 'scan.submit', scope: 'route-17', payload: { message: 'private booklet payload', measurement: 1.25 } };
  options = { recipientKeys: recipient, trustedProducer: producer.publicKeys, policy, now };
  const seal = { recipientPublicKey: recipient.publicKey, producerKeys: producer, policy, now };
  small = await sealBooklet({ ...seal, job });
  large = await sealBooklet({ ...seal, job: { ...job, payload: { message: 'a'.repeat(5000) } } });
  otherLarge = await sealBooklet({ ...seal, job: { ...job, payload: { message: 'b'.repeat(5100) } } });
});

function mutated(encoded, mutate) {
  const value = JSON.parse(encoded);
  mutate(value);
  return canon(value);
}
function resign(value) {
  const transcript = enc.encode(canon({ domain: 'QRS-Palette-transcript-v1', header: value.header, records: value.records }));
  value.signatures = {
    mlDsa: hex(ml_dsa87.sign(transcript, producer.secretKeys.mlDsa, { context: enc.encode('QRS-Palette-Booklet-v1/ML-DSA-87') })),
    slhDsa: hex(slh_dsa_sha2_256s.sign(transcript, producer.secretKeys.slhDsa, { context: enc.encode('QRS-Palette-Booklet-v1/SLH-DSA-SHA2-256s') })),
  };
  return canon(value);
}

test('real ML-KEM-1024 and dual PQ signatures round-trip a complete typed job', async () => {
  const { job: opened, receipt } = await openBooklet({ ...options, encoded: small });
  assert.deepEqual(opened, job);
  assert.equal(receipt.suite, SUITE);
  assert.deepEqual(PALETTES, ['cyan', 'amber', 'violet']);
  assert.equal(receipt.palette, 'cyan');
  assert.equal(receipt.policyVersion, 'policy-1');
  assert.equal(receipt.recipientId, policy.recipientId);
  assert.equal(receipt.producerId, policy.producerId);
  assert.equal(receipt.issuedAt, now);
  assert.equal(receipt.expiresAt, now + 600);
  assert.equal(receipt.recordCount, 1);
  assert.equal(receipt.paddedBytes, 4096);
  assert.equal(small.includes('private booklet payload'), false);
  assert.equal(small.includes('cyan'), false);
  assert.equal(small.includes('route-17'), false);
  assert.equal(small.includes('scan.submit'), false);
});

test('inner lengths within a bucket have equal visible record sizes', async () => {
  const a = JSON.parse(large), b = JSON.parse(otherLarge);
  assert.equal(a.header.recordCount, 2);
  assert.equal(b.header.recordCount, 2);
  assert.equal(large.length, otherLarge.length);
  assert.ok(a.records.every(record => record.length === 2 * (LIMITS.recordBytes + 16)));
  assert.equal((await openBooklet({ ...options, encoded: otherLarge })).job.payload.message.length, 5100);
});

test('maximum allowed payload stays within the largest padded and wire bounds', async () => {
  const payload = { text: 'x'.repeat(LIMITS.maxPayloadBytes - 11) };
  assert.equal(enc.encode(canon(payload)).length, LIMITS.maxPayloadBytes);
  const encoded = await sealBooklet({ job: { ...job, payload }, recipientPublicKey: recipient.publicKey, producerKeys: producer, policy, now });
  const value = JSON.parse(encoded);
  assert.equal(value.header.recordCount, LIMITS.maxRecords);
  assert.ok(enc.encode(encoded).length <= LIMITS.maxEncodedBytes);
  const opened = await openBooklet({ ...options, encoded });
  assert.deepEqual(opened.job.payload, payload);
  assert.equal(opened.receipt.paddedBytes, LIMITS.recordBytes * LIMITS.maxRecords);
});

test('new seals allocate fresh KEM, salt, booklet ID and ciphertext contexts', () => {
  const a = JSON.parse(large), b = JSON.parse(otherLarge);
  for (const key of ['bookletId', 'salt', 'kem']) assert.notEqual(a.header[key], b.header[key]);
  assert.notEqual(a.records[0], b.records[0]);
  assert.notEqual(a.records[0], a.records[1]);
});

test('recipient and ordered producer-key-pair enrollment are required', async () => {
  assert.notEqual(await recipientId(otherRecipient.publicKey), policy.recipientId);
  assert.notEqual(await producerId({ mlDsa: producer.publicKeys.mlDsa, slhDsa: otherProducer.publicKeys.slhDsa }), policy.producerId);
  await assert.rejects(openBooklet({ ...options, encoded: small, recipientKeys: otherRecipient }), /key_policy_mismatch/);
  await assert.rejects(openBooklet({ ...options, encoded: small, trustedProducer: otherProducer.publicKeys }), /key_policy_mismatch/);
  await assert.rejects(openBooklet({ ...options, encoded: small, recipientKeys: { publicKey: recipient.publicKey, secretKey: otherRecipient.secretKey } }), /record_authentication/);
});

test('both signatures are mandatory and neither verifier alone accepts a booklet', async () => {
  for (const field of ['mlDsa', 'slhDsa']) {
    await assert.rejects(openBooklet({ ...options, encoded: mutated(small, value => { delete value.signatures[field]; }) }), /invalid_signatures/);
    await assert.rejects(openBooklet({ ...options, encoded: mutated(small, value => { value.signatures[field] = changedHex(value.signatures[field]); }) }), /producer_signature/);
  }
});

test('sender-controlled algorithm changes and signature fallbacks fail closed', async () => {
  for (const mutate of [
    value => { value.header.suite = 'ML-KEM-768/AES-GCM'; },
    value => { value.header.v = 2; },
    value => { value.header.recordSize = 2048; },
    value => { value.signatures.optional = true; },
    value => { value.header.allowClassical = true; },
  ]) await assert.rejects(openBooklet({ ...options, encoded: mutated(small, mutate) }));
});

test('whole transcript authentication rejects changed header, KEM and ciphertext', async () => {
  for (const mutate of [
    value => { value.header.bookletId = changedHex(value.header.bookletId); },
    value => { value.header.salt = changedHex(value.header.salt); },
    value => { value.header.kem = changedHex(value.header.kem); },
    value => { value.records[0] = changedHex(value.records[0]); },
  ]) await assert.rejects(openBooklet({ ...options, encoded: mutated(small, mutate) }), /producer_signature/);
});

test('missing, appended, duplicated, reordered and cross-booklet records are rejected', async () => {
  const replacement = JSON.parse(otherLarge).records[0];
  for (const mutate of [
    value => { value.records.pop(); },
    value => { value.records.push(value.records[0]); },
    value => { value.records[1] = value.records[0]; },
    value => { value.records.reverse(); },
    value => { value.records[0] = replacement; },
  ]) await assert.rejects(openBooklet({ ...options, encoded: mutated(large, mutate) }));
});

test('even a correctly re-signed corrupt final record releases no partial job', async () => {
  const value = JSON.parse(large);
  value.records[1] = changedHex(value.records[1]);
  let released;
  await assert.rejects((async () => {
    released = await openBooklet({ ...options, encoded: resign(value) });
  })(), /record_authentication/);
  assert.equal(released, undefined);
  // Failure has not modified the enrolled private key or original bundle.
  assert.equal((await openBooklet({ ...options, encoded: large })).job.payload.message.length, 5000);
});

test('record index and bundle context remain bound after legitimate re-signing', async () => {
  for (const mutate of [
    value => { value.records.reverse(); },
    value => { value.header.bookletId = changedHex(value.header.bookletId); },
    value => { value.records[1] = JSON.parse(otherLarge).records[1]; },
  ]) {
    const value = JSON.parse(large);
    mutate(value);
    await assert.rejects(openBooklet({ ...options, encoded: resign(value) }), /record_authentication/);
  }
});

test('policy changes revoke palette, scope, operation and version access', async () => {
  for (const replacement of [
    { palette: 'violet' }, { scopes: ['route-18'] },
    { operations: ['report.store'] }, { version: 'policy-2' }, { maxTtlSeconds: 300 },
  ]) await assert.rejects(openBooklet({ ...options, encoded: small, policy: { ...policy, ...replacement } }), /policy/);
});

test('expiry and bounded future clock skew are enforced', async () => {
  await assert.rejects(openBooklet({ ...options, encoded: small, now: now + 600 }), /manifest_policy/);
  await assert.rejects(openBooklet({ ...options, encoded: small, now: now - LIMITS.clockSkewSeconds - 1 }), /manifest_policy/);
  assert.deepEqual((await openBooklet({ ...options, encoded: small, now: now + 599 })).job, job);
  await assert.rejects(openBooklet({ ...options, encoded: small, now: NaN }), /invalid_time/);
});

test('opening validates but deliberately does not claim acceptance or execution', async () => {
  const first = await openBooklet({ ...options, encoded: small });
  const again = await openBooklet({ ...options, encoded: small });
  assert.deepEqual(first, again);
  assert.equal('accepted' in first.receipt, false);
  assert.equal('executed' in first.receipt, false);
});

test('noncanonical, duplicate-field and invalid JSON are rejected before crypto', async () => {
  const value = JSON.parse(small);
  const duplicate = small.replace('"header":', '"header":{},"header":');
  for (const encoded of [
    ' ' + small, JSON.stringify(value, null, 2), duplicate, small + '\n', '{',
    small.replace('"v":1', '"v":1.0'),
    small.replace('"records":', '"__proto__":{},"records":'),
  ]) await assert.rejects(openBooklet({ ...options, encoded }));
});

test('unknown envelope fields, noncanonical hex and record-count manipulation fail', async () => {
  for (const mutate of [
    value => { value.extra = true; },
    value => { value.records[0] = value.records[0].toUpperCase(); },
    value => { value.header.recordCount = 3; },
    value => { value.header.recordCount = 2; },
    value => { value.header.recipientId = 'not-a-fingerprint'; },
    value => { value.header.kem = value.header.kem.slice(2); },
    value => { value.signatures.slhDsa = value.signatures.slhDsa.slice(2); },
  ]) await assert.rejects(openBooklet({ ...options, encoded: mutated(small, mutate) }));
});

test('encoded size, nested input and unsafe numerical values are bounded', async () => {
  await assert.rejects(openBooklet({ ...options, encoded: ' '.repeat(LIMITS.maxEncodedBytes + 1) }), /encoded_size/);
  const seal = { recipientPublicKey: recipient.publicKey, producerKeys: producer, policy, now };
  for (const payload of [
    { text: 'x'.repeat(LIMITS.maxPayloadBytes) },
    { number: Infinity }, { number: Number.MAX_SAFE_INTEGER + 1 }, { number: -0 },
    JSON.parse('{"__proto__":{"danger":true}}'),
    { object: new Date() },
    { nested: JSON.parse('['.repeat(14) + '0' + ']'.repeat(14)) },
  ]) await assert.rejects(sealBooklet({ ...seal, job: { ...job, payload } }));
});

test('canonical snapshots reject accessor properties without invoking them', async () => {
  let reads = 0;
  const array = [0];
  Object.defineProperty(array, '0', { enumerable: true, get() { reads++; return 1; } });
  const object = {};
  Object.defineProperty(object, 'value', { enumerable: true, get() { reads++; return 1; } });
  for (const payload of [{ array }, object]) {
    await assert.rejects(sealBooklet({ job: { ...job, payload }, recipientPublicKey: recipient.publicKey, producerKeys: producer, policy, now }));
  }
  assert.equal(reads, 0);
});

test('untrusted job proposals cannot inject shell operations, keys or entropy options', async () => {
  const seal = { recipientPublicKey: recipient.publicKey, producerKeys: producer, policy, now };
  for (const modifiedJob of [
    { ...job, operation: 'shell.exec' }, { ...job, palette: 'violet' },
    { ...job, scope: 'route-17;uname' }, { ...job, nonce: '0'.repeat(24) },
    { ...job, randomSeed: 'model generated randomness' },
  ]) await assert.rejects(sealBooklet({ ...seal, job: modifiedJob }));
  await assert.rejects(sealBooklet({ ...seal, job, recipientPublicKey: otherRecipient.publicKey }), /key_policy_mismatch/);
  await assert.rejects(sealBooklet({ ...seal, job, policy: { ...policy, maxTtlSeconds: 0 } }), /invalid_policy/);
});

test('generated secret and public keys are separate identities and remain usable', async () => {
  assert.notEqual(producer.secretKeys.mlDsa, producer.secretKeys.slhDsa);
  assert.notDeepEqual(recipient.secretKey, otherRecipient.secretKey);
  assert.equal(await producerId(producer.publicKeys), policy.producerId);
  assert.equal(await recipientId(recipient.publicKey), policy.recipientId);
  assert.deepEqual((await openBooklet({ ...options, encoded: small })).job, job);
});
