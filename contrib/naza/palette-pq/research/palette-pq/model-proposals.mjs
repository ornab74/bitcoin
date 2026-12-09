/** A narrow adapter for untrusted model proposals; no model or network calls. */
const OPERATIONS = new Set(['scan.submit', 'report.store', 'telemetry.record']);

function choices(policy) {
  if (!policy || !Array.isArray(policy.operations) || !policy.operations.length ||
      policy.operations.length > 3 || policy.operations.some(value => !OPERATIONS.has(value)) ||
      !Array.isArray(policy.scopes) || !policy.scopes.length || policy.scopes.length > 16 ||
      policy.scopes.some(value => typeof value !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,63}$/.test(value)) ||
      !['cyan', 'amber', 'violet'].includes(policy.palette)) throw new Error('invalid_proposal_policy');
  return { operations: [...policy.operations], scopes: [...policy.scopes], palette: policy.palette };
}

/**
 * Deliberately omit keys, key fingerprints, payload, palette, scope names and
 * ciphertext. Operation choices and scope count are still metadata; deciding
 * whether to share even this projection with a model remains an operator task.
 */
export function modelBrief(policy) {
  const allowed = choices(policy);
  return {
    task: 'Choose an allowed operation and scope slot for operator review.',
    operations: allowed.operations,
    scopeSlots: allowed.scopes.map((_, index) => index),
    outputFormat: '{"operation":"ALLOWED_OPERATION","scopeSlot":0}',
  };
}

/**
 * Produce an unsigned candidate. Signing, encryption, full policy validation
 * and durable acceptance still occur through their separate APIs. Model output
 * cannot select a key, algorithm, color, nonce, entropy source or shell command.
 */
export function compileModelProposal(text, policy, localPayload) {
  const allowed = choices(policy);
  if (typeof text !== 'string' || text.length > 512) throw new Error('invalid_model_proposal');
  let parsed;
  try { parsed = JSON.parse(text); } catch { throw new Error('invalid_model_proposal'); }
  if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object' ||
      Object.keys(parsed).length !== 2 ||
      !Object.hasOwn(parsed, 'operation') || !Object.hasOwn(parsed, 'scopeSlot') ||
      typeof parsed.operation !== 'string' || !allowed.operations.includes(parsed.operation) ||
      !Number.isInteger(parsed.scopeSlot) || Object.is(parsed.scopeSlot, -0) ||
      parsed.scopeSlot < 0 || parsed.scopeSlot >= allowed.scopes.length) {
    throw new Error('invalid_model_proposal');
  }
  // Fixed order/exact canonical spelling rejects duplicate keys and hidden
  // extra fields. A model must retry formatting, never weaken the parser.
  if (text !== JSON.stringify({ operation: parsed.operation, scopeSlot: parsed.scopeSlot })) {
    throw new Error('noncanonical_model_proposal');
  }
  return {
    palette: allowed.palette, operation: parsed.operation,
    scope: allowed.scopes[parsed.scopeSlot], payload: localPayload,
  };
}
