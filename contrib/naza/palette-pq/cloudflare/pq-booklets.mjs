/**
 * Experimental color-compartment booklets. Not a reviewed encryption standard.
 *
 * One immutable booklet belongs to one independently enrolled recipient/palette.
 * Colors name policy compartments; they contribute no cryptographic entropy.
 * Both independently keyed producer signatures are mandatory. This module never
 * executes jobs and does not provide replay prevention: a durable acceptance
 * service must atomically claim the returned receipt before releasing a job.
 *
 * This is deliberately separate from deployed report encryption and SSH.
 */
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';

export const SUITE = 'QRS-Palette-Booklet-v1/ML-KEM-1024/HKDF-SHA-512/AES-256-GCM/ML-DSA-87+SLH-DSA-SHA2-256s';
export const PALETTES = Object.freeze(['cyan', 'amber', 'violet']);
export const LIMITS = Object.freeze({
  recordBytes: 4096,
  maxRecords: 16,
  maxPayloadBytes: 60 * 1024,
  maxInnerBytes: 64 * 1024 - 4,
  maxEncodedBytes: 256 * 1024,
  maxTtlSeconds: 3600,
  clockSkewSeconds: 30,
  maxJsonDepth: 12,
  maxJsonNodes: 4096,
});
const OPERATIONS = Object.freeze(['scan.submit', 'report.store', 'telemetry.record']);
const utf8 = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const ML_CONTEXT = utf8.encode('QRS-Palette-Booklet-v1/ML-DSA-87');
const SLH_CONTEXT = utf8.encode('QRS-Palette-Booklet-v1/SLH-DSA-SHA2-256s');
const ID_PATTERN = /^[a-f0-9]{64}$/;
const NAME_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,63}$/;
const forbiddenKeys = new Set(['__proto__', 'constructor', 'prototype']);

function fail(code) { throw new Error(code); }
function plainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}
function exactKeys(value, keys, code = 'invalid_schema') {
  if (!plainObject(value)) fail(code);
  const actual = Reflect.ownKeys(value);
  if (actual.length !== keys.length || actual.some(key => !keys.includes(key))) fail(code);
  for (const key of actual) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor.enumerable || !('value' in descriptor)) fail(code);
  }
}

// A deliberately small canonical JSON profile, not a general RFC 8785 claim.
// Reject ambiguous/dangerous structures rather than silently changing them.
function canonical(value) {
  let nodes = 0;
  function visit(item, depth) {
    if (++nodes > LIMITS.maxJsonNodes || depth > LIMITS.maxJsonDepth) fail('json_limits');
    if (item === null || typeof item === 'boolean') return JSON.stringify(item);
    if (typeof item === 'string') {
      if (item.length > LIMITS.maxEncodedBytes) fail('json_limits');
      return JSON.stringify(item);
    }
    if (typeof item === 'number') {
      if (!Number.isFinite(item) || Object.is(item, -0) ||
          (Number.isInteger(item) && !Number.isSafeInteger(item))) fail('invalid_number');
      return JSON.stringify(item);
    }
    if (Array.isArray(item)) {
      if (item.length > LIMITS.maxJsonNodes ||
          Object.keys(item).length !== item.length ||
          Reflect.ownKeys(item).length !== item.length + 1) fail('invalid_array');
      const entries = [];
      for (let index = 0; index < item.length; index++) {
        const descriptor = Object.getOwnPropertyDescriptor(item, String(index));
        if (!descriptor || !descriptor.enumerable || !('value' in descriptor)) fail('invalid_array');
        entries.push(visit(descriptor.value, depth + 1));
      }
      return '[' + entries.join(',') + ']';
    }
    if (!plainObject(item)) fail('invalid_json_type');
    const keys = Reflect.ownKeys(item);
    if (keys.some(key => typeof key !== 'string' || forbiddenKeys.has(key))) fail('invalid_json_key');
    keys.sort();
    return '{' + keys.map(key => {
      const descriptor = Object.getOwnPropertyDescriptor(item, key);
      if (!descriptor.enumerable || !('value' in descriptor)) fail('invalid_json_property');
      return JSON.stringify(key) + ':' + visit(descriptor.value, depth + 1);
    }).join(',') + '}';
  }
  return visit(value, 0);
}

function parseCanonical(text, maximum) {
  if (typeof text !== 'string' || text.length > maximum || utf8.encode(text).length > maximum) fail('encoded_size');
  let value;
  try { value = JSON.parse(text); } catch { fail('invalid_json'); }
  if (canonical(value) !== text) fail('noncanonical_json');
  return value;
}
const hex = value => Array.from(value, byte => byte.toString(16).padStart(2, '0')).join('');
function unhex(value, length) {
  if (typeof value !== 'string' || value.length !== 2 * length || !/^[a-f0-9]+$/.test(value)) fail('invalid_encoding');
  return Uint8Array.from(value.match(/../g), pair => Number.parseInt(pair, 16));
}
function bytes(value, length) {
  if (!(value instanceof Uint8Array) || value.length !== length) fail('invalid_key');
  return Uint8Array.from(value);
}
function timestamp(value) {
  if (!Number.isSafeInteger(value) || value < 0 || value > 253402300799) fail('invalid_time');
  return value;
}
const currentTime = () => Math.floor(Date.now() / 1000);
function nonce(index) {
  const iv = new Uint8Array(12);
  new DataView(iv.buffer).setBigUint64(4, BigInt(index), false);
  return iv;
}
async function digest(value, algorithm = 'SHA-256') {
  return new Uint8Array(await crypto.subtle.digest(algorithm, value));
}

export function generateRecipientKeys() { return ml_kem1024.keygen(); }
export function generateProducerKeys() {
  const ml = ml_dsa87.keygen();
  const slh = slh_dsa_sha2_256s.keygen();
  return {
    publicKeys: { mlDsa: ml.publicKey, slhDsa: slh.publicKey },
    secretKeys: { mlDsa: ml.secretKey, slhDsa: slh.secretKey },
  };
}
export async function recipientId(publicKey) {
  const key = bytes(publicKey, ml_kem1024.lengths.publicKey);
  return hex(await digest(utf8.encode(canonical(['QRS-Palette-recipient-v1', hex(key)]))));
}
export async function producerId(publicKeys) {
  exactKeys(publicKeys, ['mlDsa', 'slhDsa'], 'invalid_producer');
  const ml = bytes(publicKeys.mlDsa, ml_dsa87.lengths.publicKey);
  const slh = bytes(publicKeys.slhDsa, slh_dsa_sha2_256s.lengths.publicKey);
  return hex(await digest(utf8.encode(canonical(['QRS-Palette-producer-v1', hex(ml), hex(slh)]))));
}

function policySnapshot(policy) {
  exactKeys(policy, ['palette', 'version', 'recipientId', 'producerId', 'operations', 'scopes', 'maxTtlSeconds'], 'invalid_policy');
  const text = canonical(policy);
  if (text.length > 4096) fail('invalid_policy');
  const p = JSON.parse(text);
  if (!PALETTES.includes(p.palette) || typeof p.version !== 'string' || !NAME_PATTERN.test(p.version) ||
      !ID_PATTERN.test(p.recipientId) || !ID_PATTERN.test(p.producerId) ||
      !Number.isInteger(p.maxTtlSeconds) || p.maxTtlSeconds < 1 || p.maxTtlSeconds > LIMITS.maxTtlSeconds) fail('invalid_policy');
  for (const [name, allowed, max] of [['operations', OPERATIONS, 3], ['scopes', null, 16]]) {
    const values = p[name];
    if (!Array.isArray(values) || values.length < 1 || values.length > max || new Set(values).size !== values.length ||
        values.some(value => typeof value !== 'string' || !NAME_PATTERN.test(value) || (allowed && !allowed.includes(value)))) fail('invalid_policy');
  }
  return p;
}
function jobSnapshot(job, policy) {
  exactKeys(job, ['palette', 'operation', 'scope', 'payload'], 'invalid_job');
  if (job.palette !== policy.palette || !policy.operations.includes(job.operation) || !policy.scopes.includes(job.scope)) fail('policy_rejected');
  if (!plainObject(job.payload)) fail('invalid_payload');
  const payload = canonical(job.payload);
  if (utf8.encode(payload).length > LIMITS.maxPayloadBytes) fail('payload_size');
  return JSON.parse(canonical(job));
}
function recordCount(innerLength) {
  if (innerLength < 1 || innerLength > LIMITS.maxInnerBytes) fail('payload_size');
  let count = 1;
  while (count * LIMITS.recordBytes < innerLength + 4) count *= 2;
  if (count > LIMITS.maxRecords) fail('payload_size');
  return count;
}
function checkHeader(header) {
  exactKeys(header, ['v', 'suite', 'bookletId', 'recipientId', 'producerId', 'salt', 'kem', 'recordSize', 'recordCount'], 'invalid_header');
  if (header.v !== 1 || header.suite !== SUITE || header.recordSize !== LIMITS.recordBytes ||
      ![1, 2, 4, 8, 16].includes(header.recordCount)) fail('unsupported_suite');
  for (const field of ['bookletId', 'recipientId', 'producerId', 'salt']) {
    if (typeof header[field] !== 'string' || !ID_PATTERN.test(header[field])) fail('invalid_header');
  }
  unhex(header.kem, ml_kem1024.lengths.cipherText);
}
async function keyContext(sharedSecret, header) {
  const root = await crypto.subtle.importKey('raw', sharedSecret, 'HKDF', false, ['deriveKey']);
  const headerHash = hex(await digest(utf8.encode(canonical(header)), 'SHA-512'));
  return { root, headerHash };
}
async function recordKey(context, header, index, operation) {
  return crypto.subtle.deriveKey({
    name: 'HKDF', hash: 'SHA-512', salt: unhex(header.salt, 32),
    info: utf8.encode(canonical(['QRS-Palette-record-key-v1', context.headerHash, index])),
  }, context.root, { name: 'AES-GCM', length: 256 }, false, [operation]);
}
function recordParameters(header, index) {
  return {
    name: 'AES-GCM', iv: nonce(index), tagLength: 128,
    additionalData: utf8.encode(canonical(['QRS-Palette-record-v1', header, index])),
  };
}
function transcript(header, records) {
  return utf8.encode(canonical({ domain: 'QRS-Palette-transcript-v1', header, records }));
}
function trustedProducerSnapshot(publicKeys) {
  exactKeys(publicKeys, ['mlDsa', 'slhDsa'], 'invalid_producer');
  return {
    mlDsa: bytes(publicKeys.mlDsa, ml_dsa87.lengths.publicKey),
    slhDsa: bytes(publicKeys.slhDsa, slh_dsa_sha2_256s.lengths.publicKey),
  };
}

/** Seal one typed data job; this function does not run or transmit it. */
export async function sealBooklet({ job, recipientPublicKey, producerKeys, policy, now = currentTime() }) {
  const p = policySnapshot(policy);
  const j = jobSnapshot(job, p);
  timestamp(now);
  timestamp(now + p.maxTtlSeconds);
  const recipient = bytes(recipientPublicKey, ml_kem1024.lengths.publicKey);
  exactKeys(producerKeys, ['publicKeys', 'secretKeys'], 'invalid_producer');
  const publicKeys = trustedProducerSnapshot(producerKeys.publicKeys);
  exactKeys(producerKeys.secretKeys, ['mlDsa', 'slhDsa'], 'invalid_producer');
  const secretKeys = {
    mlDsa: bytes(producerKeys.secretKeys.mlDsa, ml_dsa87.lengths.secretKey),
    slhDsa: bytes(producerKeys.secretKeys.slhDsa, slh_dsa_sha2_256s.lengths.secretKey),
  };
  let sharedSecret, padded;
  try {
    if (await recipientId(recipient) !== p.recipientId || await producerId(publicKeys) !== p.producerId) fail('key_policy_mismatch');
    const inner = utf8.encode(canonical({
      job: j, policyVersion: p.version, issuedAt: now, expiresAt: now + p.maxTtlSeconds,
    }));
    const count = recordCount(inner.length);
    // One fresh KEM context per immutable booklet. Retrying transport must resend
    // the existing encoded string; changed plaintext requires a new seal call.
    const encapsulated = ml_kem1024.encapsulate(recipient);
    sharedSecret = encapsulated.sharedSecret;
    const header = {
      v: 1, suite: SUITE,
      bookletId: hex(crypto.getRandomValues(new Uint8Array(32))),
      recipientId: p.recipientId, producerId: p.producerId,
      salt: hex(crypto.getRandomValues(new Uint8Array(32))),
      kem: hex(encapsulated.cipherText), recordSize: LIMITS.recordBytes, recordCount: count,
    };
    padded = crypto.getRandomValues(new Uint8Array(count * LIMITS.recordBytes));
    new DataView(padded.buffer).setUint32(0, inner.length, false);
    padded.set(inner, 4);
    inner.fill(0);
    const context = await keyContext(sharedSecret, header);
    sharedSecret.fill(0);
    const records = [];
    for (let index = 0; index < count; index++) {
      const key = await recordKey(context, header, index, 'encrypt');
      const plaintext = padded.subarray(index * LIMITS.recordBytes, (index + 1) * LIMITS.recordBytes);
      records.push(hex(new Uint8Array(await crypto.subtle.encrypt(recordParameters(header, index), key, plaintext))));
    }
    const signed = transcript(header, records);
    const signatures = {
      mlDsa: hex(ml_dsa87.sign(signed, secretKeys.mlDsa, { context: ML_CONTEXT })),
      slhDsa: hex(slh_dsa_sha2_256s.sign(signed, secretKeys.slhDsa, { context: SLH_CONTEXT })),
    };
    // Reject mismatched supplied public/private pairs rather than emit a booklet
    // which claims an enrolled producer but can never validate as that producer.
    if (!ml_dsa87.verify(unhex(signatures.mlDsa, ml_dsa87.lengths.signature), signed, publicKeys.mlDsa, { context: ML_CONTEXT }) ||
        !slh_dsa_sha2_256s.verify(unhex(signatures.slhDsa, slh_dsa_sha2_256s.lengths.signature), signed, publicKeys.slhDsa, { context: SLH_CONTEXT })) fail('producer_key_mismatch');
    const encoded = canonical({ header, records, signatures });
    if (utf8.encode(encoded).length > LIMITS.maxEncodedBytes) fail('encoded_size');
    return encoded;
  } finally {
    sharedSecret?.fill(0);
    padded?.fill(0);
    secretKeys.mlDsa.fill(0);
    secretKeys.slhDsa.fill(0);
  }
}

/**
 * Validate the entire immutable bundle before returning any job data.
 * This is NOT acceptance/execution: the caller must claim the receipt in its
 * durable ledger before releasing data or causing a side effect. Private key
 * retention, clock integrity, key enrollment and policy custody are external.
 */
export async function openBooklet({ encoded, recipientKeys, trustedProducer, policy, now = currentTime() }) {
  const p = policySnapshot(policy);
  timestamp(now);
  const envelope = parseCanonical(encoded, LIMITS.maxEncodedBytes);
  exactKeys(envelope, ['header', 'records', 'signatures'], 'invalid_envelope');
  const { header, records, signatures } = envelope;
  checkHeader(header);
  exactKeys(signatures, ['mlDsa', 'slhDsa'], 'invalid_signatures');
  if (!Array.isArray(records) || records.length !== header.recordCount) fail('record_count');
  const ciphertexts = records.map(record => unhex(record, LIMITS.recordBytes + 16));
  const mlSignature = unhex(signatures.mlDsa, ml_dsa87.lengths.signature);
  const slhSignature = unhex(signatures.slhDsa, slh_dsa_sha2_256s.lengths.signature);
  if (header.recipientId !== p.recipientId || header.producerId !== p.producerId) fail('key_policy_mismatch');
  const publicKeys = trustedProducerSnapshot(trustedProducer);
  exactKeys(recipientKeys, ['publicKey', 'secretKey'], 'invalid_recipient');
  const recipientPublic = bytes(recipientKeys.publicKey, ml_kem1024.lengths.publicKey);
  const recipientSecret = bytes(recipientKeys.secretKey, ml_kem1024.lengths.secretKey);
  let sharedSecret, padded;
  try {
    if (await recipientId(recipientPublic) !== header.recipientId || await producerId(publicKeys) !== header.producerId) fail('key_policy_mismatch');
    const signed = transcript(header, records);
    if (!ml_dsa87.verify(mlSignature, signed, publicKeys.mlDsa, { context: ML_CONTEXT })) fail('producer_signature');
    if (!slh_dsa_sha2_256s.verify(slhSignature, signed, publicKeys.slhDsa, { context: SLH_CONTEXT })) fail('producer_signature');
    // The producer must authenticate the complete bounded envelope before KEM
    // decapsulation or record decryption. No stream/partial-release API exists.
    sharedSecret = ml_kem1024.decapsulate(unhex(header.kem, ml_kem1024.lengths.cipherText), recipientSecret);
    const context = await keyContext(sharedSecret, header);
    sharedSecret.fill(0);
    padded = new Uint8Array(header.recordCount * LIMITS.recordBytes);
    for (let index = 0; index < header.recordCount; index++) {
      const key = await recordKey(context, header, index, 'decrypt');
      let plaintext;
      try {
        plaintext = new Uint8Array(await crypto.subtle.decrypt(recordParameters(header, index), key, ciphertexts[index]));
      } catch { fail('record_authentication'); }
      padded.set(plaintext, index * LIMITS.recordBytes);
      plaintext.fill(0);
    }
    const innerLength = new DataView(padded.buffer).getUint32(0, false);
    if (innerLength < 1 || innerLength > LIMITS.maxInnerBytes || innerLength + 4 > padded.length ||
        recordCount(innerLength) !== header.recordCount) fail('inner_size');
    let innerText;
    try { innerText = decoder.decode(padded.subarray(4, 4 + innerLength)); } catch { fail('invalid_inner_utf8'); }
    const inner = parseCanonical(innerText, LIMITS.maxInnerBytes);
    exactKeys(inner, ['job', 'policyVersion', 'issuedAt', 'expiresAt'], 'invalid_manifest');
    timestamp(inner.issuedAt);
    timestamp(inner.expiresAt);
    if (inner.policyVersion !== p.version || inner.expiresAt <= inner.issuedAt ||
        inner.expiresAt - inner.issuedAt > p.maxTtlSeconds ||
        inner.issuedAt > now + LIMITS.clockSkewSeconds || now >= inner.expiresAt) fail('manifest_policy');
    const job = jobSnapshot(inner.job, p);
    return {
      job,
      receipt: {
        bookletId: header.bookletId, recipientId: header.recipientId, producerId: header.producerId,
        palette: job.palette, policyVersion: inner.policyVersion,
        issuedAt: inner.issuedAt, expiresAt: inner.expiresAt,
        recordCount: header.recordCount, paddedBytes: padded.length, suite: SUITE,
      },
    };
  } finally {
    recipientSecret.fill(0);
    sharedSecret?.fill(0);
    padded?.fill(0);
  }
}
