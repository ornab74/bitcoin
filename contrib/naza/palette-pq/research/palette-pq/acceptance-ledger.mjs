// Experimental local acceptance state. This file does not execute a job.
import { DatabaseSync } from 'node:sqlite';
import { closeSync, lstatSync, mkdirSync, openSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { LIMITS, openBooklet } from '../../cloudflare/pq-booklets.mjs';

const HEX_ID = /^[a-f0-9]{64}$/;
const VERSION = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,63}$/;
const MAXIMUM_ENTRIES = 100000;

function privatePath(path, directory) {
  const stat = lstatSync(path);
  if (stat.isSymbolicLink() || (directory ? !stat.isDirectory() : !stat.isFile())) {
    throw new Error('ledger_path_type');
  }
  if (typeof process.getuid === 'function' &&
      (stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0)) {
    throw new Error('ledger_path_must_be_private');
  }
}

function validateReceipt(receipt) {
  if (!receipt || typeof receipt !== 'object' ||
      !HEX_ID.test(receipt.bookletId) || !HEX_ID.test(receipt.recipientId) ||
      !HEX_ID.test(receipt.producerId) || !VERSION.test(receipt.policyVersion) ||
      !Number.isSafeInteger(receipt.issuedAt) || !Number.isSafeInteger(receipt.expiresAt) ||
      receipt.issuedAt < 0 || receipt.expiresAt <= receipt.issuedAt) {
    throw new Error('invalid_acceptance_receipt');
  }
}

/**
 * One successful claim per recipient/booklet in this SQLite database state.
 * The directory must be owner-controlled. A restored/deleted database loses
 * acceptance history; this is not rollback protection or exactly-once work.
 */
export class AcceptanceLedger {
  #db;
  #maximum;

  constructor(directory, { maximumEntries = MAXIMUM_ENTRIES } = {}) {
    if (typeof directory !== 'string' || !directory ||
        !Number.isSafeInteger(maximumEntries) || maximumEntries < 1 ||
        maximumEntries > MAXIMUM_ENTRIES) throw new Error('invalid_ledger_configuration');
    const absolute = resolve(directory);
    try { mkdirSync(absolute, { mode: 0o700 }); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
    privatePath(absolute, true);
    const filename = join(absolute, 'acceptance.sqlite');
    try { closeSync(openSync(filename, 'wx', 0o600)); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
    privatePath(filename, false);
    this.#maximum = maximumEntries;
    this.#db = new DatabaseSync(filename);
    try {
      this.#db.exec('PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;');
      const version = this.#db.prepare('PRAGMA user_version').get().user_version;
      if (version !== 0 && version !== 1) throw new Error('unsupported_ledger_version');
      this.#db.exec(`
        CREATE TABLE IF NOT EXISTS accepted (
          recipient_id TEXT NOT NULL,
          booklet_id TEXT NOT NULL,
          producer_id TEXT NOT NULL,
          policy_version TEXT NOT NULL,
          issued_at INTEGER NOT NULL,
          expires_at INTEGER NOT NULL,
          accepted_at INTEGER NOT NULL,
          PRIMARY KEY (recipient_id, booklet_id)
        ) WITHOUT ROWID;
        PRAGMA user_version = 1;
      `);
    } catch (error) {
      this.#db.close();
      this.#db = undefined;
      throw error;
    }
  }

  claim(receipt, now = Math.floor(Date.now() / 1000)) {
    validateReceipt(receipt);
    if (!this.#db) throw new Error('ledger_closed');
    if (!Number.isSafeInteger(now) || now < 0 ||
        now < receipt.issuedAt - LIMITS.clockSkewSeconds || now >= receipt.expiresAt) {
      throw new Error('booklet_not_current');
    }
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      if (this.#db.prepare('SELECT 1 FROM accepted WHERE recipient_id = ? AND booklet_id = ?')
        .get(receipt.recipientId, receipt.bookletId)) throw new Error('replayed_booklet');
      if (this.#db.prepare('SELECT COUNT(*) AS count FROM accepted').get().count >= this.#maximum) {
        throw new Error('ledger_capacity_exhausted');
      }
      this.#db.prepare(`INSERT INTO accepted
        (recipient_id, booklet_id, producer_id, policy_version, issued_at, expires_at, accepted_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)`).run(
        receipt.recipientId, receipt.bookletId, receipt.producerId,
        receipt.policyVersion, receipt.issuedAt, receipt.expiresAt, now,
      );
      this.#db.exec('COMMIT');
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
  }

  close() {
    this.#db?.close();
    this.#db = undefined;
  }
}

/** Return plaintext only after complete cryptographic/policy validation and claim. */
export async function openAndAcceptBooklet(options, ledger) {
  if (!(ledger instanceof AcceptanceLedger)) throw new Error('durable_ledger_required');
  const explicitNow = options.now;
  const now = explicitNow ?? Math.floor(Date.now() / 1000);
  const result = await openBooklet({ ...options, now });
  // At acceptance, use current time again for normal operation. An explicitly
  // supplied clock is for controlled tests; production callers own clock trust.
  ledger.claim(result.receipt, explicitNow ?? Math.floor(Date.now() / 1000));
  return result;
}
