'use strict';

// This file is a local state-machine illustration. It performs no cryptography,
// network access, secret input, ledger mutation, or job execution.
(() => {
  const byId = (id) => document.getElementById(id);
  const palettes = Object.freeze({
    cyan: { title: 'Cyan', operation: 'telemetry.record' },
    amber: { title: 'Amber', operation: 'report.store' },
    violet: { title: 'Violet', operation: 'scan.submit' },
  });
  const steps = Object.freeze([
    'Envelope + enrolled key identities',
    'ML-DSA-87 signature',
    'SLH-DSA-SHA2-256s signature',
    'ML-KEM-1024 decapsulation',
    'Every record authenticated',
    'Palette, scope, policy, expiry',
    'Durable acceptance claim',
  ]);
  const scenarios = Object.freeze({
    valid: { stop: -1, title: 'Eligible for release', detail: 'Every simulated check passes. A complete typed job can be returned after the ledger accepts its identifier.' },
    palette: { stop: 5, title: 'Policy mismatch · no release', detail: 'The authenticated palette does not match the trusted policy. A visual color change cannot grant a different recipient or operation.' },
    lattice: { stop: 1, title: 'Lattice signature rejected', detail: 'The first required signature fails. The receiver stops before hash-signature verification, decapsulation, or decryption.' },
    hash: { stop: 2, title: 'Hash signature rejected', detail: 'The lattice signature alone is insufficient. Both independently keyed signatures must verify before decryption.' },
    replay: { stop: 6, title: 'Already accepted · no release', detail: 'Cryptography and policy can pass for a replay. A previously consumed identifier must be rejected by the acceptance ledger.' },
    missing: { stop: 0, title: 'Incomplete envelope rejected', detail: 'The declared record count does not match the supplied records. Bounded structural validation stops the booklet before signature work.' },
    reordered: { stop: 1, title: 'Ordered transcript changed', detail: 'Changing ciphertext order changes the signed transcript. The first signature fails; record-index authentication is an additional check.' },
    recipient: { stop: 0, title: 'Recipient mismatch · no release', detail: 'The supplied recipient identity does not match the enrolled key for this compartment. Identity checks stop the booklet before signature verification or decapsulation.' },
    expired: { stop: 5, title: 'Expired booklet rejected', detail: 'Valid encryption and signatures do not extend authorization. The trusted time and lifetime policy must also accept the job.' },
  });

  const create = (tag, text, className) => {
    const element = document.createElement(tag);
    if (text !== undefined) element.textContent = text;
    if (className) element.className = className;
    return element;
  };

  function renderRecords() {
    const bodyKiB = Number(byId('body-size').value);
    const framedBytes = bodyKiB * 1024 + 4;
    const contentCount = Math.ceil(framedBytes / 4096);
    const recordCount = 2 ** Math.ceil(Math.log2(contentCount));
    const grid = byId('record-grid');
    grid.replaceChildren();
    for (let index = 0; index < recordCount; index++) {
      const padding = index >= contentCount;
      const record = create('div', undefined, `record${padding ? ' padding' : ''}`);
      record.setAttribute('role', 'listitem');
      record.setAttribute('aria-label', `Record ${index + 1}, ${padding ? 'padding only' : 'contains encoded content'}, padded plaintext size 4 kibibytes`);
      record.append(create('span', `R${String(index + 1).padStart(2, '0')}`));
      const symbol = create('span', padding ? 'P' : 'C', 'record-symbol');
      symbol.setAttribute('aria-hidden', 'true');
      record.append(symbol);
      grid.append(record);
    }
    byId('body-value').textContent = `${bodyKiB} KiB`;
    byId('body-size').setAttribute('aria-valuetext', `${bodyKiB} kibibytes serialized inner body plus a 4-byte length prefix, ${recordCount * 4} kibibytes padded plaintext`);
    byId('bucket-label').textContent = `${recordCount} × 4 KiB`;
    byId('padded-size').textContent = `${recordCount * 4} KiB`;
    byId('padding-size').textContent = `${new Intl.NumberFormat('en').format(recordCount * 4096 - framedBytes)} bytes`;
  }

  function renderScenario() {
    const scenario = scenarios[byId('scenario').value] || scenarios.valid;
    const list = byId('verification-steps');
    list.replaceChildren();
    for (let index = 0; index < steps.length; index++) {
      const stopped = index === scenario.stop;
      const unreached = scenario.stop >= 0 && index > scenario.stop;
      const state = stopped ? 'blocked' : unreached ? 'unreached' : 'passed';
      const item = create('li', undefined, `verification-step ${state}`);
      const icon = create('span', stopped ? '×' : unreached ? '·' : '✓', 'step-icon');
      icon.setAttribute('aria-hidden', 'true');
      item.append(icon, create('span', steps[index], 'step-name'), create('span', stopped ? 'reject' : unreached ? 'not run' : 'pass', 'step-state'));
      list.append(item);
    }
    const denied = scenario.stop >= 0;
    byId('decision').className = `decision ${denied ? 'blocked' : 'accepted'}`;
    byId('decision-symbol').textContent = denied ? '×' : '✓';
    byId('decision-title').textContent = scenario.title;
    byId('decision-description').textContent = scenario.detail;
  }

  function renderPalette() {
    const selection = document.querySelector('input[name="compartment"]:checked');
    const palette = palettes[selection.value];
    byId('booklet-pane').dataset.palette = selection.value;
    byId('booklet-title').textContent = `${palette.title} / ${palette.operation}`;
  }

  function plainRecord(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
  }
  function limitedText(value, limit = 180) {
    return typeof value === 'string' ? value.slice(0, limit) : null;
  }
  function finiteNumber(value) {
    return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null;
  }
  const numberFormat = new Intl.NumberFormat('en', { maximumFractionDigits: 1 });

  function renderEvidence() {
    const evidence = window.PALETTE_VALIDATION;
    if (!plainRecord(evidence) || !plainRecord(evidence.demo)) return;
    const demo = evidence.demo;
    const bytes = finiteNumber(demo.ciphertextBytes);
    const records = finiteNumber(demo.recordCount);
    const seal = finiteNumber(demo.sealMs);
    const open = finiteNumber(demo.openMs);
    if ([bytes, records, seal, open].some((value) => value === null)) return;
    byId('evidence-empty').hidden = true;
    byId('evidence-loaded').hidden = false;
    const measuredPalette = palettes[demo.palette];
    byId('evidence-status').textContent = measuredPalette ? `Reported run · ${measuredPalette.title}` : 'Reported local run';
    byId('measured-bytes').textContent = `${numberFormat.format(bytes / 1024)} KiB`;
    byId('measured-records').textContent = String(records);
    byId('measured-seal').textContent = `${numberFormat.format(seal)} ms`;
    byId('measured-open').textContent = `${numberFormat.format(open)} ms`;
    byId('measured-date').textContent = limitedText(evidence.generatedAt, 60) || 'Not supplied';
    byId('measured-suite').textContent = limitedText(evidence.suite, 220) || 'Not supplied';
    const commit = limitedText(evidence.sourceCommit, 80);
    if (commit) {
      byId('commit-row').hidden = false;
      byId('measured-commit').textContent = commit;
    }
    const entries = plainRecord(evidence.tests) ? Object.entries(evidence.tests).slice(0, 30) : [];
    for (const [key, value] of entries) {
      const item = create('li');
      let text;
      let status = '';
      if (typeof value === 'boolean') {
        text = value ? 'Passed' : 'Failed';
        status = value ? 'pass' : 'fail';
      } else if (finiteNumber(value) !== null) {
        text = String(value);
      } else if (typeof value === 'string') {
        text = value.slice(0, 80);
      } else if (plainRecord(value)) {
        if (typeof value.passed === 'number' && typeof value.total === 'number') text = `${value.passed} / ${value.total} passed`;
        else if (typeof value.status === 'string') text = value.status.slice(0, 80);
      }
      if (!text) continue;
      item.append(create('span', key.slice(0, 100)), create('strong', text, status));
      byId('test-results').append(item);
    }
  }

  byId('body-size').addEventListener('input', renderRecords);
  byId('scenario').addEventListener('change', renderScenario);
  for (const input of document.querySelectorAll('input[name="compartment"]')) input.addEventListener('change', renderPalette);
  renderPalette();
  renderRecords();
  renderScenario();
  renderEvidence();
})();
