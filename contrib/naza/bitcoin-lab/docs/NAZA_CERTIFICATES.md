# NAZA advisory certificates and authority

## Implemented boundary

`naza_adapter.py` imports a bounded export matching the reviewed NAZA road-scanner JSON. `naza_attest.py` lets separately configured reviewer keys authenticate their review of that exact evidence digest. Both operate outside Bitcoin consensus. Neither can activate the fork, change fork choice, freeze inherited coins, or spend them. Native transaction rules do not consult NAZA, a model, a web service, or an engineer's live vote.

The application profile is experimental. It uses standardized signature algorithms through a pinned library; it is not a standardized hybrid blockchain protocol, a FIPS-validated module claim, or an independently audited release. Existing transaction spending keys remain Bitcoin's ECDSA/Schnorr keys.

## What the source actually supplies

The reviewed public repository is [ornab74/naza at 65914e1a5f950f8a6b43811bfd54c792ce8c4cd1](https://github.com/ornab74/naza/tree/65914e1a5f950f8a6b43811bfd54c792ce8c4cd1). Its exported object contains `input`, `prompt`, `result`, and an unzoned local `timestamp`. The result is Low, Medium, or High under road-scanner semantics. A parser fallback can select Medium. The export does not carry a public producer signature, model hash, inference seed, backend identity, chain identifier, or expiration.

Live device inputs and inference are unsuitable as implicit deterministic block-validation inputs. The existing AES-GCM code uses no associated context data; encryption alone does not bind the export to a chain or identify a public producer. No original installer, device collector, model, or NAZA runtime was executed in this work. The independent adapter does not copy its GPL runtime into the node.

`docs/NAZA_SOURCE_REVIEW.md` contains the detailed source review; `sources/naza-reference-manifest.json` records the exact inspected file hashes and primary URLs.

## Evidence identity and provenance

The adapter hashes the exact original export bytes. It also records canonical input and prompt digests, the original local timestamp, the caller-declared source kind, and the inspected code revision. It omits plaintext location, sensor notes, and prompts from the wrapper.

The inspected revision is `adapter_reviewed_source_commit`. It is not relabeled as the revision that actually produced an export. Executed revision, model, backend, seed, producer identity, and timestamp timezone remain `UNKNOWN` until another evidence format can establish them.

A real supplied export receives `IMPORTED` provenance, not MEASURED. The included demonstration fixture is `SIMULATED`. A reviewer signature does not upgrade either label. The original NAZA producer remains unauthenticated even after a reviewer quorum signs the wrapper.

Every record binds exactly these context fields:

| Field | Purpose |
| --- | --- |
| `chain_id` | Select the history split's transaction-signing domain |
| `manifest_hash` | Bind the full immutable launch description |
| `activation_height` and `anchor_hash` | Identify the boundary and exact parent checkpoint |
| `subject_digest` | Identify the transaction, configuration, or review subject |
| `observed_height` and `expires_height` | Define the inclusive applicability interval |
| `purpose` | Separate activation-readiness, node-health, and research reports |

The declared road-risk label has no calibrated Bitcoin-threat interpretation. A future node-health adapter should ingest actual identified node telemetry under a different versioned schema rather than repurpose a road label.

## Hybrid reviewer profile

The implemented suite is `Ed25519+ML-DSA-65-BOTH/v1`. Each reviewer has a separate Ed25519 key and ML-DSA-65 key. Both signatures must verify over the same review body and reviewer identity. No fallback to one algorithm is permitted. ML-DSA also uses its explicit context-string interface.

The review body commits to the exact suite, evidence digest, complete context, registry digest, epoch, monotonically scoped sequence number, provenance, advisory decision, and fixed absence of consensus/spending authority. Allowed decisions are `ACKNOWLEDGE` and `REQUEST_REVIEW`. A reviewer signature authenticates this assertion; it does not declare the assertion true.

The registry fixes four distinct key pairs and a threshold of three. Reuse of either key component, duplicate identities, unsorted/unknown signatures, an unexpected registry digest, a changed epoch, or a changed suite is rejected. The verifier requires a **separately selected trusted registry digest** and expected context. Supplying a registry inside a package does not make it trusted by itself.

This is a signature quorum for advisory review. It is not a leader-election protocol, a complete Byzantine agreement implementation, or proof that four independent people operated the keys. The demonstration deliberately generates all four test key pairs in one local process and keeps the private keys in memory only. No private signing keys are saved in the delivered example bundle.

ML-DSA is standardized in [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). This implementation uses the documented [cryptography 51.0.1 ML-DSA API](https://cryptography.io/en/51.0.1/hazmat/primitives/asymmetric/mldsa/) and [Ed25519 API](https://cryptography.io/en/51.0.1/hazmat/primitives/asymmetric/ed25519/). This combination does not add algorithm security levels arithmetically and does not make Bitcoin transaction signatures post-quantum.

## Freshness, conflicts, and failure behavior

A pure `verify_certificate` call authenticates an advisory certificate against an explicitly supplied registry, context, and current height. It does not consume a sequence. Stateful acceptance uses `ReplayLedger.accept` and a local SQLite database bound to the exact registry epoch.

The ledger records accepted body digests and per-reviewer/per-purpose sequence high-water marks. Re-signing the same body with fresh randomized signatures or another valid quorum cannot bypass its replay key. `BEGIN IMMEDIATE` serializes acceptance; the tests use two separate simultaneous SQLite connections and require exactly one acceptance.

Authenticated conflicting votes at the same reviewer/purpose/sequence cause persistent quarantine of that advisory epoch. Further acceptance fails until an operator explicitly installs a new trusted epoch and state. The implementation does not automatically rotate keys or let a certificate authorize its own replacement registry. Invalid signatures are rejected before they can quarantine the ledger.

| Condition | Implemented behavior | Effect on block validity |
| --- | --- | --- |
| No report | Operator lacks authenticated advisory evidence; import/verification cannot manufacture one | None |
| Malformed export or certificate | Reject schema/encoding/size/field error | None |
| Wrong chain, manifest, anchor, subject, purpose, or interval | `WRONG_CONTEXT` | None |
| Wrong registry or epoch | `UNTRUSTED_REGISTRY` | None |
| Before observation or after expiry | `OUTSIDE_INTERVAL` | None |
| Fewer than three valid distinct reviewers | Reject quorum | None |
| Either signature fails | `AUTHENTICATION_FAILED` | None |
| Same previously consumed review body | `REPLAY` | None |
| Older sequence | `STALE_SEQUENCE` | None |
| Valid conflicting signed votes | `CONFLICTING`; quarantine committed | None |
| Subsequent acceptance in quarantined epoch | `CONFLICTED_SCOPE` | None |
| Missing required crypto backend/version | Fail closed; no signature downgrade | None |

The supplied height is caller input. A real operator must obtain it from its own validated node and expected chain context. The library does not authenticate a remote height service.

Persistence was tested across normal restarts and concurrent local connections. This does not prove power-loss recovery, protection against restoring an old database, anti-rollback hardware, independent reviewer behavior, or resilience to compromised signing endpoints. A restored database can forget accepted sequences; production deployment would need an independently protected monotonic state/checkpoint policy.

## Meaning of the native chain anchor

The integrated native test commits `NZAR` followed by the SHA-256 of exact certificate file bytes, including the final newline, in a zero-value OP_RETURN output. The full certificate stays off-chain. Inclusion was checked by the fork node before and after reorganization, reindex and restart.

Inclusion and advisory acceptance remain separate. A valid transaction can commit an invalid, expired, replayed, or disputed certificate; full nodes do not interpret that certificate. The advisory verifier and its protected local state make that separate decision. The lab demo intentionally creates conflicting reviews in a disposable ledger to test quarantine; putting the original certificate on-chain does not undo that quarantine or create authority.

## Dependencies and execution

The tested environment pins `cryptography==51.0.1`, `cffi==2.1.1`, and `pycparser==3.12`. The selected Linux x86_64 wheels were hashed and matched against their version-specific PyPI HTTPS metadata before installation. `security-dependencies.json` preserves the selected wheel hashes, sizes, and metadata URLs. No pqcrypto package is used.

For the tested CPython 3.12 / Linux x86_64 environment:

```bash
python3 -m venv .work/security-env
.work/security-env/bin/python -m pip install --require-hashes -r requirements-security-linux-x86_64.lock
.work/security-env/bin/python naza_attest.py preflight
.work/security-env/bin/python -m unittest discover -s security_tests -v
```

The wheel-hash lock is platform-specific. `requirements-security.txt` records the same versions for other environments, whose wheel hashes and compatibility require separate verification. Runtime checks refuse mismatched package versions. The preflight performs actual signing/verification, tamper rejection for both algorithms, and an ML-DSA wrong-context check with fresh random lab keys.

Create and test a certificate bundle using an already-created split manifest:

```bash
.work/security-env/bin/python naza_attest.py demo --manifest manifest.json --output-dir .state/advisory-run-001
```

The demo's NAZA payload is visibly synthetic. Its cryptographic signatures and persistence checks are real. Its public output includes manifest, context, record, registry, certificate and report; keys are not written. Creating a certificate from a manifest does not independently establish that the checkpoint block exists. The native split test provides that separate evidence when the workflows are combined.

For an externally trusted registry digest:

```bash
.work/security-env/bin/python naza_attest.py verify --certificate certificate.json --record record.json --registry registry.json --context context.json --trusted-registry-digest <trusted-digest> --height <validated-height>
```

Use `accept` with `--ledger` for stateful replay checks. `--initialize-ledger` creates a new database exclusively and refuses to overwrite one. Subsequent accepts open the same state without that flag.

## Recovery authority

No engineer registry receives emergency keys for inherited coins. An owner could opt into separately specified recovery conditions, such as a precommitted recovery key and timelock, by moving its coins into an explicit script. That future wallet/consensus design is not implemented by these review certificates. A NAZA report can request operator review but cannot modify an owner's authorization conditions.
