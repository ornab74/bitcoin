/** Local research demonstration using disposable keys and synthetic data only. */
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import {
  SUITE, LIMITS, generateProducerKeys, generateRecipientKeys,
  producerId, recipientId, sealBooklet, openBooklet,
} from '../../cloudflare/pq-booklets.mjs';
import { AcceptanceLedger, openAndAcceptBooklet } from './acceptance-ledger.mjs';

const arguments_ = process.argv.slice(2);
if (arguments_.some(argument => argument !== '--write-report') || arguments_.length > 1) {
  console.error('Usage: node research/palette-pq/demo.mjs [--write-report]');
  process.exitCode = 2;
} else {
  const directory = mkdtempSync(join(tmpdir(), 'palette-pq-demo-'));
  const producer = generateProducerKeys();
  const recipients = [];
  let ledger;
  try {
    ledger = new AcceptanceLedger(directory);
    const now = Math.floor(Date.now() / 1000);
    const producerFingerprint = await producerId(producer.publicKeys);
    const scenarios = [
      { palette: 'cyan', operation: 'telemetry.record', scope: 'demo-telemetry', size: 500 },
      { palette: 'amber', operation: 'report.store', scope: 'demo-reports', size: 5500 },
      { palette: 'violet', operation: 'scan.submit', scope: 'demo-scans', size: 17000 },
    ];
    const measurements = [];
    let denialChecks = 0;
    let first;
    for (const scenario of scenarios) {
      const recipient = generateRecipientKeys();
      recipients.push(recipient);
      const policy = {
        palette: scenario.palette, version: 'research-v1',
        recipientId: await recipientId(recipient.publicKey), producerId: producerFingerprint,
        operations: [scenario.operation], scopes: [scenario.scope], maxTtlSeconds: 300,
      };
      const job = {
        palette: scenario.palette, operation: scenario.operation, scope: scenario.scope,
        payload: { sample: 'SYNTHETIC-ONLY:' + 'x'.repeat(scenario.size) },
      };
      const sealStart = performance.now();
      const encoded = await sealBooklet({ job, recipientPublicKey: recipient.publicKey, producerKeys: producer, policy, now });
      const sealMs = performance.now() - sealStart;
      const openOptions = { encoded, recipientKeys: recipient, trustedProducer: producer.publicKeys, policy, now };
      const openStart = performance.now();
      const opened = await openAndAcceptBooklet(openOptions, ledger);
      const openMs = performance.now() - openStart;
      assert.deepEqual(opened.job, job);
      assert.equal(encoded.includes('SYNTHETIC-ONLY'), false);
      assert.equal(encoded.includes(scenario.palette), false);
      assert.equal(encoded.includes(scenario.scope), false);
      await assert.rejects(openAndAcceptBooklet(openOptions, ledger), /replayed_booklet/);
      denialChecks++;
      await assert.rejects(openBooklet({ ...openOptions, now: opened.receipt.expiresAt }), /manifest_policy/);
      denialChecks++;
      const wire = JSON.parse(encoded);
      measurements.push({
        palette: scenario.palette,
        ciphertextBytes: Buffer.byteLength(encoded),
        recordCount: opened.receipt.recordCount,
        paddedBytes: opened.receipt.paddedBytes,
        sealMs: Number(sealMs.toFixed(2)), openMs: Number(openMs.toFixed(2)),
        signatures: { mlDsaBytes: wire.signatures.mlDsa.length / 2, slhDsaBytes: wire.signatures.slhDsa.length / 2 },
      });
      first ??= { openOptions, receipt: opened.receipt };
    }
    const recipientFingerprints = await Promise.all(recipients.map(key => recipientId(key.publicKey)));
    assert.equal(new Set(recipientFingerprints).size, scenarios.length);
    await assert.rejects(openBooklet({ ...first.openOptions, recipientKeys: recipients[1] }), /key_policy_mismatch/);
    denialChecks++;
    ledger.close();
    ledger = new AcceptanceLedger(directory);
    await assert.rejects(openAndAcceptBooklet(first.openOptions, ledger), /replayed_booklet/);
    denialChecks++;
    const report = {
      generatedAt: new Date().toISOString(),
      suite: SUITE, status: 'experimental-local-demonstration', runtime: process.version,
      data: 'synthetic-only; keys discarded; no network or command execution',
      tests: {
        kind: 'demo assertions, not the complete test suite',
        acceptedRoundTrips: measurements.length,
        rejectedCases: denialChecks,
        distinctRecipientKeys: recipientFingerprints.length,
        replayRejectedAfterReopen: true,
        plaintextAndPaletteAbsentFromWire: true,
      },
      demo: { ...measurements[0], recordBytes: LIMITS.recordBytes, measurements },
      limitations: [
        'Single local run; timings are not comparative or production benchmarks.',
        'Independent keys share one demo process; this does not demonstrate separate hardware custody.',
        'Ledger state rollback, endpoint compromise, timing traffic analysis and forward secrecy are not solved.',
        'The complete protocol has not received independent cryptographic review.',
      ],
    };
    if (arguments_.includes('--write-report')) {
      const here = fileURLToPath(new URL('.', import.meta.url));
      // The report contains fixed summary fields and synthetic measurements only.
      writeFileSync(join(here, 'validation-data.json'), JSON.stringify(report, null, 2) + '\n');
      writeFileSync(join(here, 'validation-data.js'), 'window.PALETTE_VALIDATION = ' + JSON.stringify(report, null, 2) + ';\n');
    }
    console.log(JSON.stringify(report, null, 2));
  } finally {
    ledger?.close();
    for (const key of recipients) key.secretKey.fill(0);
    producer.secretKeys.mlDsa.fill(0);
    producer.secretKeys.slhDsa.fill(0);
    rmSync(directory, { recursive: true, force: true });
  }
}
