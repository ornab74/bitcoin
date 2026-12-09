# Palette PQ booklet research

This prototype implements a new application protocol design for color-bound,
encrypted job booklets. It combines independent recipient compartments, two
mandatory signature families, padded authenticated records, deterministic
policy checks, and durable local acceptance state. It is an executable research
construction using established primitives. It has no proof of superiority,
claim of global novelty, independent cryptographic review, or production
deployment.

The work extends the [booklet requirements](../../docs/pq-booklets-design.md).
It does not alter the OpenSSH wire protocol, deployed report encryption, or
existing Worker routes. No component executes shell commands or model plans.

## Run the experiment

Node **24.22.3** was tested. The SQLite adapter uses Node's `node:sqlite` module;
check runtime support before using a different Node release. From the repository
root, install the existing locked dependencies without lifecycle scripts:

```bash
(cd cloudflare && npm ci --ignore-scripts --no-audit --no-fund)
node --test tests/cloudflare-pq-booklets.test.mjs tests/palette-ledger.test.mjs tests/palette-model-proposals.test.mjs
node research/palette-pq/demo.mjs
```

The demo generates disposable signing keys and three distinct recipient keys,
seals synthetic jobs, verifies and accepts them, checks rejection cases, reopens
the ledger, and removes its temporary SQLite directory. It makes no network or
model calls. Secret buffers are cleared where practical; JavaScript cannot
promise complete memory erasure.

To replace the checked-in **synthetic measurement report**, run:

```bash
node research/palette-pq/demo.mjs --write-report
node research/palette-pq/build-surface.mjs
```

The demo writes `validation-data.json` and its browser-readable sibling
`validation-data.js`. The build command bundles the local assets and measurements
into [surface-standalone.html](surface-standalone.html), which can be opened as
one offline file. Its inline scripts and styles have content-security-policy
hashes. Alternatively, open [surface.html](surface.html) with `surface.css`,
`surface.js`, and `validation-data.js` alongside it. The offline surface separates
illustrative scenario controls from measured evidence. Moving a slider or
selecting a rejection case does not execute cryptography or create a test result.
Its content security policy disables network connections.

The scenario and evidence logic was checked locally, including framing and
padding boundaries. A browser executable was unavailable in the build
environment, so desktop/mobile appearance has not been screenshot-verified.
Set `TMPDIR` to an existing writable directory if the runtime's default
temporary directory is unavailable.

## Research hypotheses and boundaries

| Hypothesis | Implemented mechanism | Limit of the claim |
| --- | --- | --- |
| One failed signature family need not enable forgery | Independently keyed ML-DSA and SLH-DSA signatures must both validate the identical transcript | Depends on the remaining scheme, enrollment, implementation, and key custody; security bits do not add |
| One compartment key need not expose other compartments | Each palette can be enrolled to a different ML-KEM recipient key | The demo uses distinct keys in one process, not separate hardware or administrators |
| A disclosed record key need not expose every record | HKDF derives a different AES key for each record and bundle context | A compromised KEM secret or recipient private key defeats this separation |
| Exact message lengths can be less visible | Encrypted manifest and random padding fill power-of-two record buckets | Bucket sizes, key-ID correlation, timing, and traffic volume remain visible |
| Modified or repeated jobs can be refused before release | Complete signature/tag/policy checks followed by an atomic ledger claim | Ledger rollback and external side effects require additional recovery design |

These are explicit construction goals and assumptions, not a reduction proof.
The tests establish particular acceptance and rejection behaviors. They cannot
establish resistance to every cryptanalytic or implementation attack.

Color names identify authenticated policy compartments. There is no numeric
security ranking between cyan, amber, and violet. A palette change alone cannot
grant access, increase key entropy, or select an algorithm. The trusted policy
and recipient enrollment determine access.

## Fixed cryptographic suite

The core is [pq-booklets.mjs](../../cloudflare/pq-booklets.mjs). It uses the
repository's pinned `@noble/post-quantum` **0.7.1** and platform WebCrypto:

| Purpose | Algorithm |
| --- | --- |
| Recipient shared secret | ML-KEM-1024 |
| Record key derivation | HKDF-SHA-512 |
| Record confidentiality/integrity | AES-256-GCM with 128-bit tags |
| Producer authentication, first check | ML-DSA-87 |
| Producer authentication, second check | SLH-DSA-SHA2-256s |
| Enrollment fingerprints | Context-separated SHA-256 |

ML-KEM is specified in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final),
ML-DSA in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), and hash-based
SLH-DSA in [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).
[HKDF](https://www.rfc-editor.org/rfc/rfc5869.html) supplies the existing
extract-and-expand construction. This prototype does not modify those
primitives or invent a KEM combiner.

Both signature keys are generated independently. A producer fingerprint binds
the ordered pair of public keys; neither an optional second signature nor an
OR-verification mode exists. Signature diversification protects authentication
under stated assumptions, not confidentiality after an ML-KEM failure. The
complete protocol, including fingerprints and implementation, should not be
advertised as uniformly “category 5.”

The [library's security guidance](https://github.com/paulmillr/noble-post-quantum#security)
states its audit and JavaScript side-channel limitations. Using standardized
algorithms does not certify this implementation or this new composition.

## Wire format and key schedule

Define `C(x)` as this module's compact JSON encoding: recursively sorted object
keys, fixed permitted protocol fields, finite safe numeric values, bounded
depth/node counts, and no accessors or dangerous property names. Decoding
requires the input to equal its canonical reserialization exactly. This rejects
duplicate fields, extra whitespace, alternative numeric spellings, and unknown
fields; it is a restricted profile, not a general RFC 8785 implementation.

The envelope contains exactly `header`, `records`, and `signatures`. Its public
header carries version `1`, the exact suite identifier, random 32-byte booklet
ID and salt, recipient/producer fingerprints, ML-KEM ciphertext, record size,
and padded record count. Binary fields use lowercase hex. No key is accepted
from inside the envelope as a new trust anchor.

The encrypted inner object carries the typed job, policy version, issue time,
and expiry. Its encoding is prefixed with a four-byte big-endian length, then
padded with CSPRNG bytes to the selected bucket. The job contains palette,
operation, scope, and payload. No compression is used.

For each fresh seal, ML-KEM encapsulation supplies secret `S`. Let `H` be the
complete public header and `i` the zero-based record index. The AES key derives
from `S` through HKDF-SHA-512 with the header's salt and the exact info encoding:

```text
C(["QRS-Palette-record-key-v1", hex(SHA-512(UTF8(C(H)))), i])
```

The 96-bit nonce is four zero bytes followed by the big-endian 64-bit index.
Associated data is:

```text
C(["QRS-Palette-record-v1", H, i])
```

Each derived key encrypts one record. Fresh KEM encapsulation, salt, and booklet
identity establish a new context; caller-supplied entropy or nonces are not
exposed. Retransmit the immutable encoded result verbatim. Changed plaintext
requires a new sealing operation. These calls still depend on a working
platform CSPRNG; cloned VM state or entropy failures need separate analysis.
AEAD lifecycle requirements are described in
[RFC 5116](https://www.rfc-editor.org/rfc/rfc5116.html).

Both producer signatures cover the same canonical object containing the fixed
transcript domain, full header, and complete ordered ciphertext list. Each uses
its own fixed signature context and the library's default randomized signing.
The faster ML-DSA check runs before SLH-DSA. No plaintext is returned until all
records and the encrypted policy manifest validate.

### Enforced bounds

| Field/resource | Limit |
| --- | --- |
| Payload canonical encoding | 61,440 bytes |
| Inner manifest encoding | 65,532 bytes |
| Padded plaintext record | 4,096 bytes |
| Record count | Exactly 1, 2, 4, 8, or 16 |
| Ciphertext record including tag | 4,112 bytes |
| Entire encoded envelope | 262,144 bytes |
| JSON depth / nodes | 12 / 4,096 |
| Policy TTL / future clock allowance | 1–3,600 seconds / 30 seconds |

## APIs and policy enrollment

`generateRecipientKeys()` returns `{publicKey, secretKey}`.
`generateProducerKeys()` returns separate `publicKeys` and `secretKeys` objects,
each containing `mlDsa` and `slhDsa`. The async `recipientId(publicKey)` and
`producerId(publicKeys)` functions compute contextual fingerprints.

An operator-controlled policy has this exact shape:

```js
const policy = {
  palette: 'cyan', version: 'research-v1',
  recipientId: await recipientId(recipient.publicKey),
  producerId: await producerId(producer.publicKeys),
  operations: ['telemetry.record'], scopes: ['demo-telemetry'],
  maxTtlSeconds: 300,
};
const job = {
  palette: 'cyan', operation: 'telemetry.record', scope: 'demo-telemetry',
  payload: { sample: 'synthetic data' },
};
const encoded = await sealBooklet({
  job, recipientPublicKey: recipient.publicKey, producerKeys: producer, policy,
});
```

The allowed operation vocabulary is `scan.submit`, `report.store`, and
`telemetry.record`. These names describe typed data jobs; no executor is
provided. Payloads are bounded plain JSON objects, not fully implemented
operation-specific business schemas.

`openBooklet({encoded, recipientKeys, trustedProducer, policy})` returns
`{job, receipt}` only after validation. Set `trustedProducer` to the enrolled
`producer.publicKeys`. Optional `now` is integer epoch seconds for controlled
tests. Production callers must protect their clock, policy, and key registry.
The core permits reopening an otherwise valid bundle: opening is not acceptance.

## Acceptance state and recovery

[acceptance-ledger.mjs](acceptance-ledger.mjs) supplies `AcceptanceLedger` and
`openAndAcceptBooklet(options, ledger)`. The latter validates the complete
booklet, atomically claims its receipt, and only then returns the job. A private
owner-controlled directory holds SQLite state; the adapter uses transactions,
a unique recipient/booklet key, WAL, and full synchronization. Its bounded
capacity fails closed instead of silently discarding history.

The guarantee is one successful claim in the surviving database state. Reopening
the database preserves replay rejection. Deleting, rolling back, or restoring
an older database can lose that history. Independent replicas require a shared
consistency design; this local ledger is not a distributed consensus service.

A crash after claim but before an external action can lose work. A crash after
an external action but before its completion record can make recovery ambiguous.
Exactly-once effects need operation-specific idempotency or an application
transaction/outbox design. This prototype provides no automatic execution,
retry, rollback recovery, or pruning policy.

## LLM and hypothetical hardware interfaces

[model-proposals.mjs](model-proposals.mjs) creates a deliberately narrow
`modelBrief(policy)`: allowed operation names and numeric scope slots. It omits
payload, color, scope names, key material, key fingerprints, and ciphertext.
Even operation choices and scope count are metadata that an operator must
approve sharing.

`compileModelProposal(text, policy, localPayload)` accepts a bounded, exact JSON
shape containing only `operation` and `scopeSlot`, then produces an **unsigned**
job candidate with locally supplied payload. Subsequent signing, encryption,
full policy validation, and acceptance remain separate. No model is called;
model output cannot set a key, suite, nonce, entropy source, palette, or shell
command.

A proposed decoherence device remains a research specification. A useful next
experiment would define physical inputs and outputs, adversary/environment
assumptions, measured entropy, health tests, conditioning, failure behavior,
and an independently testable benefit. An entropy device should be evaluated
against [SP 800-90B](https://csrc.nist.gov/pubs/sp/800/90/b/final). Simulated
quantum noise, an LLM, or a large palette is not accepted as secret entropy.
No hardware integration or claim of remote plaintext erasure is implemented.

## Evidence and next research gates

The combined local test run passed **30 tests**: 20 core booklet tests, six
acceptance-ledger tests, and four model-proposal tests. This verifies the
implemented cases in the tested runtime, not the cryptographic assumptions.

The recorded [synthetic run](validation-data.json) contains three accepted
round trips, eight rejection checks, three distinct recipient keys, and replay
rejection after reopening SQLite. These are demo assertions, not a substitute
for the separate test suite. The core tests also re-sign corrupted and
reordered ciphertext with legitimate test keys to exercise record authentication
beyond the outer signature boundary.

That local run measured approximately **2.65–2.97 seconds to seal** and
**19.61–26.62 milliseconds to open and accept** each booklet. SLH-DSA signatures
alone occupy 29,792 bytes; ML-DSA adds 4,627 bytes before hex encoding. This is
an offline object experiment, not a suitable per-keystroke SSH framing change.
These timings are one host/run, not comparative benchmarks or a performance
guarantee. Existing PQ SSH remains the transport layer.

Before production consideration, the complete composition needs independent
cryptographic review, interoperability vectors, native/backend side-channel
and memory review, a threat-modelled key service, authenticated enrollment and
rotation, and operation-specific recovery tests. Static recipient keys provide
no forward secrecy against later key theft. A recipient executing a job sees
its plaintext; endpoint compromise, cloud-account access, logging, backups,
and model-provider boundaries are not solved here. No result establishes the
cause or resolution of a DigitalOcean data-disclosure incident.
