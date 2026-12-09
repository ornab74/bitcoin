# Encrypted job booklets — requirements and research implementation

**Status: a bounded experimental implementation now exists; production
integration and independent cryptographic review remain outstanding.**
The [Palette PQ research guide](../research/palette-pq/README.md) describes the
implemented suite, API, tests, local demo, and offline colorized surface.
The OpenSSH fork supplies separate transport policy. This document preserves
the broader application requirements for confidentiality and authorization
through queues, storage, relays, backups, or delayed execution.

## Implemented scope

The isolated prototype in `cloudflare/pq-booklets.mjs` implements ML-KEM-1024,
HKDF-SHA-512, independently derived AES-256-GCM record keys, and mandatory
ML-DSA-87 **and** SLH-DSA-SHA2-256s signatures. One booklet belongs to one enrolled
palette/recipient. Its palette and typed job manifest are encrypted; equal-size
records are padded into bounded power-of-two buckets. Complete authentication
and policy validation precede plaintext release.

The research adapter adds local SQLite acceptance state and an unsigned model
proposal parser. The demo uses synthetic payloads and temporary keys; it does
not execute jobs, contact a model, change deployed reports, or modify SSH.
Distinct keys in one demo process are not evidence of independent hardware
custody. This new protocol design is not a new primitive, a proof of greater
security, or a claim that similar constructions do not exist elsewhere.

| Requirement | Current evidence / remaining work |
| --- | --- |
| Canonical bounded format and complete-bundle authentication | Implemented and tested locally |
| Wrong key, altered records/context, palette/scope/expiry rejection | Implemented, including re-signed ciphertext cases reaching AEAD rejection |
| Independent recipient and producer identities | Separate keys implemented; production registry, rotation, and custody remain external |
| Replay handling | Atomic local SQLite claims survive reopen; rollback, replication, and execution recovery remain unsolved |
| LLM boundary | Narrow unsigned proposal adapter implemented; no model/network integration |
| Hardware and entropy claims | No hardware integration; a measurement/validation specification is required |
| Production execution and protocol assurance | No executor or deployed endpoint; independent review and integration work remain required |

## Objective and boundary

A booklet is an immutable, authenticated job bundle addressed to one execution
service. A service accepts typed, allowlisted operations after validating the
entire authorization unit. A language model may propose a job plan, but a
deterministic policy engine owns acceptance. The design does not provide an
arbitrary shell-command channel or an autonomous model-controlled executor.

Encrypt before the first intermediary that should not see the data. Only the
intended recipient should hold the corresponding decryption authority. If
the DigitalOcean VM is that recipient and performs the operation, plaintext
necessarily exists there. Protecting against the execution environment itself
would require a different computation/trust model, not an extra encoding step.

## Separation of responsibilities

| Responsibility | Owner | Required invariant |
| --- | --- | --- |
| Network transport | Reviewed OpenSSH | Required negotiated PQ KEX, peer authentication and AEAD |
| Recipient enrollment | Operator-controlled trust registry | Keys are bound to the intended service and epoch |
| Object encryption | Experimental bounded envelope over maintained primitives; production selection remains open | One defined wire format and unique key/nonce pairs |
| Producer authentication | Separate signing authority | A valid ciphertext alone cannot authorize a job |
| Authorization | Deterministic policy service | Intended recipient, scope, expiry and operation are allowed |
| Assembly | Bounded staging service | Complete authenticated bundle before execution |
| Replay/idempotency | Durable transactional ledger plus operation-specific recovery | A previously accepted operation is not repeated within the defined surviving state and recovery model |
| Execution | Restricted service identity | Allowlisted typed operations with explicit resource limits |
| Audit | Separate log service/key | Decisions and identifiers without sensitive plaintext |

## Format requirements

The research guide specifies the implemented experimental wire format and exact
KEM/KDF/signature composition. Production selection must still compare an
existing maintained encrypted-object or streaming-AEAD format against these
requirements. No new handshake, KEM combiner, or established security level is
claimed by this document.

The authenticated manifest must bind a protocol/version, opaque booklet ID,
producer identity, recipient identity/key epoch, operation type, authorized
scope, creation/expiry policy, policy version, exact content length, chunk
count/order and a commitment to the complete contents. Encoding must be
canonical and unambiguous, with bounded field lengths and rejection of
unknown critical fields. Sensitive fields belong inside encrypted content;
AEAD associated data is authenticated but remains visible.

Each record must be inseparable from its manifest/booklet, recipient, record
type, sequence/index and key context. The receiver must reject missing,
appended, duplicate, cross-booklet or reordered records according to the
defined format. No chunk may cause an action before the complete job's
cryptographic and authorization checks have succeeded.

## AES-GCM lifecycle requirements

Use a maintained implementation with full-length authentication tags and
documented record/key usage limits. Allocate independent key contexts and
ensure that a key/nonce pair is never repeated, including across crashes,
parallel workers, retries, VM snapshots and cloned machines. A counter reset
is not safe merely because a process restarted. Retransmit immutable
ciphertext verbatim; changed content needs a fresh encryption allocation.

These are protocol obligations rather than an instruction to add arbitrary
randomness. AEAD alone does not provide replay prevention or access control.
Those limits, and rollback/nonce considerations, are documented in
[RFC 5116](https://www.rfc-editor.org/rfc/rfc5116.html).

## Authorization and recovery

Public recipient encryption keys normally allow anyone to produce a
ciphertext for that recipient. Require independently authenticated producers
and check their actual permission for the target operation. Keep transport,
envelope, producer-signing and audit keys separate, with documented rotation,
revocation, backup and incident-recovery behavior.

Persist job acceptance/consumption and coordinate it with side effects.
Explicitly define retry behavior when a worker crashes before, during or
after execution. Expiry does not prevent replays inside the allowed interval.
Avoid a promise of exactly-once execution across arbitrary external systems;
use operation-specific idempotency or transactional boundaries that can be
tested.

Static recipient-key envelope encryption does not automatically provide
forward secrecy after that private key is stolen. Use an established,
authenticated ephemeral-session design when that property is required. Do
not confuse recoverable encrypted archives with ephemeral session secrecy.
[RFC 9180, section 9.7](https://www.rfc-editor.org/rfc/rfc9180.html#section-9.7)
illustrates the static-recipient limitation; HPKE's name alone does not mean
post-quantum cryptography.

## LLMs, palette labels and physical randomness

| Idea | Useful role | Security claim that is not made |
| --- | --- | --- |
| LLM | Explain redacted policy failures, draft typed job plans and tests | Key entropy, signature verification, nonce allocation, decryption or final authorization |
| Color palette | Visual display of authenticated classification/policy IDs | Extra secret key bits or stronger AES/KEM security |
| Padding/grouping | Evaluated size buckets or bounded traffic shaping for a defined observer model | Hiding timing/volume automatically or increasing cipher key strength |
| Quantum random source | A separately validated local entropy input with health tests and defined failure behavior | A guarantee from the word quantum alone |
| Decoherence hardware | A separate research interface after hardware and measurable claims are specified | A replacement for the KEM/AEAD, remote erasure or an ability to hide plaintext from its executing host |

Model output and simulated quantum noise are not treated as secret entropy.
Use the platform's established cryptographic randomness interfaces. A proposed
physical entropy source must be evaluated under an appropriate model and
validation process, including conditioning and health testing; see
[NIST SP 800-90B](https://csrc.nist.gov/pubs/sp/800/90/b/final).

The inspected Roadscanner Python code publishes its palette metadata in the
envelope, and `ColorSync.sample()` assigns `entropy_norm` a constant `1.0`.
Those fields are not a measured min-entropy estimate. The existing Worker
derives KEM/signing key pairs from one retained report root; that is a
different custody boundary from an independent producer and recipient.
These source observations motivated explicit keys and policy boundaries in the
experimental booklet layer; they do not identify a deployed disclosure mechanism.

## Required acceptance work before production activation

1. Review the experimental implementation against maintained format alternatives;
   establish interoperability, a full threat model, and production key ownership.
2. Demonstrate rejection of altered content/context, wrong recipients and
   unauthorized/revoked producers before any execution.
3. Exercise missing/reordered/duplicate/appended/cross-booklet records and
   truncated bundles against the selected format's intended semantics.
4. Extend current local reopen/replay tests to retries, crashes, restored/cloned
   state, and application-specific nonce/replay/idempotency guarantees.
5. Bound incomplete bundles, record sizes, total work, memory and storage.
6. Confirm that models, telemetry, temporary files and audit records receive
   only their explicitly permitted nonsecret data.
7. Review the integrated protocol and perform an independent security review
   before treating the booklet channel as a production control.

ML-KEM establishes shared secrets and ML-DSA authenticates signed messages;
neither by itself specifies this application workflow. Parameter names such
as ML-KEM-1024 are not interchangeable SSH algorithm identifiers. See
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). The prototype's additional
hash-based signature family is specified in
[FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).
