# Split design review and observed validation

## Review status

The history-preserving split is implemented and exercised on private regtest nodes built from pinned Bitcoin Core revision `f0de87f040621468b956f01f526a43a010310501`. The native build completed successfully; nine selected CTest suites passed, including seven new split cases. The native-only functional scenario passed 18 recorded checks, and the integrated NAZA scenario passed 20. The project passed 113 standard-library Python checks and 24 separate tests using real hybrid cryptography. These are recorded outcomes for this increment, not projections from the earlier prototype. See the [build validation](native-split/build-validation.json), [native-only report](native-split/functional-report.json), [integrated report](native-split/integrated-report.json), [CTest results](native-split/unit-results.xml), [Python log](split-python-tests.log), and [cryptographic log](split-crypto-tests.log).

The selected protocol is documented in [SPLIT_PROTOCOL.md](SPLIT_PROTOCOL.md). The review supports a bounded private-laboratory claim: mandatory transaction encoding separates raw replay, while chain-bound digests separate reuse of required owner signatures. It does not add authorization to inherited unsigned spending paths. This review and the selected tests are not an independent consensus audit, a full upstream test run, or validation of Bitcoin mainnet history.

## Findings and integration treatment

### A. Historical and activation contexts are explicit

The native pilot uses fixed activation height `H`, exact parent checkpoint `F`, and nonzero domain `C`. Configuration is regtest-only and all-or-none. Both the manifest and native configuration accept `1 <= H <= 2147483646` (`INT_MAX - 1`). A persistent datadir marker refuses a changed activation tuple. The candidate block's height and ancestry decide the epoch; wall clock, model score, and evidence-service availability do not participate.

For `h < H`, the rule preserves upstream encoding and transaction behavior and forbids a split domain. At `h >= H`, it requires the checkpoint ancestry and exact domain on every transaction, including coinbase. The mempool evaluates the next candidate height rather than treating the current tip height as the transaction's execution height.

**Observed coverage and limits:** the new `activation_and_anchor` unit case passed. The native scenario exercised a shared historical prefix and inherited UTXO, rejected a premature tagged transaction, activated at height 104, rejected old-format transactions after activation, rejected an alternate ancestor and wrong configured anchor, and rejected partial or changed startup configuration. Manifest tests cover both accepted height endpoints and rejection above the bound. The regtest-only restriction was confirmed in source; no public network was contacted to test it.

### B. Block connection and reindex use the rule

Pinned `src/validation.cpp` notes that `ConnectBlock` does not call every early contextual check, including on the `-reindex-chainstate` path. The patch therefore uses a shared checkpoint/domain helper in `ConnectBlock` as well as early contextual checks and mempool admission. The rule is not conditional on a live NAZA result or on whether ordinary script verification is optimized away.

**Observed coverage and limits:** source inspection confirmed placement before acceptance of the affected chain state. The native scenario accepted the valid split, restarted with `-reindex-chainstate`, and retained its valid tip and anchored transaction proof. This positive reindex result does not establish exhaustive rejection coverage for every possible malformed on-disk history or database failure.

### C. The domain is committed by base identity

The pinned original parser rejects optional-data flags other than its supported witness bit. The fork adds flag `0x02` and a 32-byte domain, retains that domain in `TX_NO_WITNESS`, and therefore includes it in the txid. The zero value represents absence internally; explicitly encoding flag `0x02` with an all-zero domain is rejected.

Source review confirmed propagation through mutable and immutable transaction construction, equality, hashing, size calculation, wallet handling, and block assembly. The witness-hash path remains consistent when the extension is present without a script witness. Domain data is not discarded as ordinary witness-only metadata.

**Observed coverage and limits:** `base_serialization_and_identity` and `reject_null_and_unknown_envelopes` passed. Tests cover nonuniform domain bytes, identity changes, retained domain during no-witness serialization, and invalid envelope flags. The functional scenario passed the unchanged fork transaction to the actual original baseline daemon and observed parser rejection. The fixed independent byte-order/signature vector in the protocol document also passed in native code.

### D. Every signature return path binds the domain

Pinned ECDSA `SignatureHash` has an early legacy `SIGHASH_SINGLE` return, a cached-midstate return, and a normal return. Taproot/Tapscript use a separate Schnorr calculation. The patch wraps all of these with:

```text
TaggedHash("BitcoinInnovationLab/HistorySplit/Sig/v1",
           chain_id_wire || uint8(SigVersion) || upstream_digest_wire)
```

The legacy SINGLE-one result is retained inside this wrapper. The patch does not repair its other historical semantics or introduce a special rejection rule. Transactions without a domain retain their upstream digest. Signing and verification share the selected construction.

**Observed coverage and limits:** `ecdsa_modes_cache_and_single_one` and `schnorr_key_and_script_modes` passed, including the supported sighash modes and cached/uncached ECDSA paths. The functional scenario rejected a Bitcoin signature after domain injection and a fork signature after envelope stripping. It confirmed an inherited legacy output spend and native raw-wallet SegWit v0 and Taproot key-path spends. Schnorr script-path coverage here is digest-level; the scenario did not execute every possible Tapscript program, annex, code-separator combination, or wallet path.

### E. Cache inputs and independent context checks remain aligned

Pinned `CheckInputScripts` keys its full-script cache by wtxid and script flags, assuming relevant transaction context is committed by those values. The signature cache includes the final digest, public key, and signature. The patch commits its domain in transaction identity and enforces activation context independently rather than hiding chain state only inside a signature-cache decision.

**Observed coverage and limits:** source review confirmed the domain commitment and independent contextual checks. The selected `txvalidationcache_tests`, `sighash_tests`, and new cached-digest checks passed. Native activation and reorganization scenarios exercised incompatible transaction removal/revalidation. This is targeted coverage rather than an exhaustive audit of every cache lifetime or concurrent validation path.

### F. Wallet, mempool and mining transitions agree in the pilot

The raw constructor, funder, signer, internal regtest block assembler, and validator use the applicable domain. Boundary crossings and disconnects remove or revalidate incompatible mempool entries. Internal regtest generation is supported; `getblocktemplate` is explicitly refused when the split is configured, and IPC is disabled in this build.

Domain-bearing PSBT conversion is explicitly rejected. The PSBT unsigned-transaction decoder first attempts complete domain-aware parsing, refuses a recognized domain, and retains a legacy-only fallback for historical zero-input construction objects. This prevents a supported construction object from being confused with the new envelope while avoiding accidental claims of external-signer support.

The wallet weight correction is present in `src/wallet/spend.cpp`: domain transactions add 34 base bytes (32 domain bytes plus marker/flags), or 136 weight units. Ordinary witness-marker overhead is added only when there is no split domain, avoiding a second charge for the same marker/flags. Coin selection likewise adds 34 bytes to its transaction size estimate.

**Observed coverage and limits:** actual raw funding/signing succeeded for SegWit v0 and Taproot key-path wallets. The native scenario exercised tagged coinbase/inherited spends, mempool clearing at activation, reorganization through the boundary, reindex, external-template refusal, and domain PSBT refusal. New unit cases `reject_domain_psbt_conversion` and `legacy_empty_input_psbt_roundtrip` passed. Fee accounting was confirmed in source and exercised by the funding workflow; no separate exact-feerate benchmark or hardware-wallet integration was performed.

### G. Unsigned spending paths limit the replay guarantee

An inherited script can succeed without a checked owner signature. This includes ordinary unsigned branches and specified witness/Tapscript upgrade paths. An encoding rule prevents identical-byte replay but cannot prevent an independently constructed spend allowed by the original conditions.

The protocol consequently distinguishes byte replay, reuse of a checked owner signature, and independently permitted unsigned spends. It neither freezes these inherited outputs nor assigns engineer recovery keys. Future recovery remains an owner-selected policy requiring precommitted keys and timelocks; it is not implemented by this increment.

### H. NAZA provenance remains separate from consensus authority

The inspected NAZA source is pinned to `65914e1a5f950f8a6b43811bfd54c792ce8c4cd1`. Its [main.py](https://github.com/ornab74/naza/blob/65914e1a5f950f8a6b43811bfd54c792ce8c4cd1/main.py) exports `input`, `prompt`, `result`, and an unzoned timestamp. This export does not authenticate the producer, inference revision, model, backend, or seed. The pin establishes which source was inspected, not which source generated an arbitrary imported export.

The implemented clean adapter preserves the exact input-byte digest, distinguishes `IMPORTED` from `SIMULATED`, and retains unavailable identities as `UNKNOWN`. No original NAZA model was executed, and no original GPL implementation source was copied into this project. Native consensus does not call the adapter or consume a model score.

**Observed coverage and limits:** all 15 adapter tests passed within the aggregate 113-check Python suite. They include changed-byte commitments, strict export/context handling, separate expected-digest comparison, and provenance constraints. The integrated workflow used a `SIMULATED` payload. Neither parsing nor subsequent engineer signatures verify the physical truth of that payload.

### I. Hybrid certificates have precise authority and replay-state boundaries

The implemented optional certificate profile requires three distinct reviewers from four configured key pairs. Each counted reviewer supplies both a valid Ed25519 signature and a valid ML-DSA-65 signature, using the pinned `cryptography==51.0.1` provider. The statement binds the chain/manifest/checkpoint/subject, purpose, trusted registry and epoch, sequence, height interval, and declared provenance. Duplicate signer identities are rejected. Provider failure does not silently select a weaker signature policy.

Pure verification returns `AUTHENTICATED_ADVISORY` without consuming replay state. `ReplayLedger.accept` uses a SQLite transaction and returns `ACCEPTED_ADVISORY` only after its state update. Body reuse produces `REPLAY`; high-water marks are maintained per reviewer and purpose. Authenticated same-sequence conflict produces `CONFLICTING`, persists quarantine of the registry epoch, and causes subsequent submissions to receive `CONFLICTED_SCOPE`. Operator selection of a new trusted epoch is explicit.

**Observed coverage and limits:** all 24 real cryptographic/state tests passed, including signature tampering, threshold/signers/context/interval checks, repeat and conflict behavior, restart persistence, required-provider failure, and a two-connection concurrency check in which exactly one acceptance succeeds. The integrated demonstration also observed the expected tamper, expiry, wrong-chain, replay, and quarantine statuses. The local database is not independently resistant to administrator compromise or disk-snapshot rollback. The demonstration generated its four key pairs in one process; it does not establish four independent human reviewers. Private reviewer keys were not retained in the public bundle.

### J. The integrated certificate has an actual native-chain commitment

The integrated workflow derived its chain identity from the actual activation manifest, created its synthetic evidence and real hybrid certificate, and hashed the exact `certificate.json` bytes **including the final newline**. It placed `b"NZAR" || SHA256(certificate_file_bytes)` in a 36-byte, zero-value OP_RETURN payload in the signed inherited-output spend. This file hash is distinct from the certificate module's canonical record/body digests.

The recorded certificate-file hash is `bf0fa270450089a635707d207802e76463ae692eb259838ba5caec95ca8d77ba`. The containing transaction is `3f830595d5d1f59dac15f3e60cd2d27f19ae27a97d7fa8d7043bcf899a507922`, in private block 104. The workflow checked exactly one matching zero-value output, active-chain membership, and the native transaction Merkle proof. It verified the proof again after the exercised reorganization/restoration and reindex restart. Details and the chain-specific receipt are in [the protocol document](SPLIT_PROTOCOL.md) and [native-anchor-receipt.json](../examples/naza-split/native-anchor-receipt.json).

This establishes inclusion of particular bytes in the exercised private chain. The crypto sub-demo itself does not establish anchor existence; the surrounding node workflow supplies that observation separately. Neither a Merkle proof nor a valid signature confers spending authority or proves a nonlocal physical claim.

## Resolved integration findings

The initial read-only review identified three concrete integration issues that are resolved in the final source and evidence:

1. **Historical PSBT construction compatibility:** the bounded complete-parse/legacy-fallback behavior is present, and the new historical empty-input round-trip test passed alongside explicit domain PSBT refusal.
2. **Wallet size accounting:** the 32-byte domain plus mandatory marker/flags now count as 34 base bytes, without duplicated witness overhead. Coin selection includes the same extension, and actual raw wallet funding/signing passed.
3. **Activation-height bound:** the manifest and native parser now share `1..INT_MAX-1`; focused manifest boundary tests passed.

The independent fixed digest vector also passed in native code, supplying a check against accidentally reversing the displayed chain identity or expected digest bytes.

## Evidence ledger for this increment

| Item | Observed status and evidence |
| --- | --- |
| Pinned baseline/parser/cache review and authoritative BIP semantics | Source and primary-document inspection completed |
| Exact wire, signature tag, manifest and activation configuration | Implemented; protocol and patch agree |
| Source/patch identity | 27-path `split.lock.json` verified; ordered baseline and delta patches verified against upstream in an isolated temporary index |
| Original baseline | Preserved; existing baseline controller still reports the expected patched state |
| Native compilation | Successful, exit code zero; [build-validation.json](native-split/build-validation.json) |
| Selected native CTest suites | Nine passed, zero failed/skipped; seven new split cases included; [unit-results.xml](native-split/unit-results.xml) |
| Native-only functional scenario | 18 recorded checks passed; [functional-report.json](native-split/functional-report.json) |
| Native plus NAZA functional scenario | 20 recorded checks passed; actual shared-prefix activation, inherited spends, replay rejection, certificate commitment and proof; [integrated-report.json](native-split/integrated-report.json) |
| Owned native processes | All stopped after both recorded scenarios |
| Aggregate Python suite | 113 passed, including 15 adapter, 14 manifest and 19 split-controller tests; [split-python-tests.log](split-python-tests.log) |
| Hybrid cryptographic/state suite | 24 passed with real signatures; [split-crypto-tests.log](split-crypto-tests.log) |
| Full upstream suite and Bitcoin mainnet historical validation | Not performed |
| Public launch parameters, signed public release, or deployment | Not selected/performed |

The nine selected CTest suites are `mempool_tests`, `miner_tests`, `psbt_tests`, `script_tests`, `serialize_tests`, `sighash_tests`, `labsplit_tests`, `transaction_tests`, and `txvalidationcache_tests`. The 18 native-only and 20 integrated counts are recorded checks within two substantially overlapping functional scenarios, not 38 independent test cases. The integrated count includes its aggregate completion check. Neither those counts nor the Python totals imply exhaustive validation of the consensus change.

The build log preserves earlier unsuccessful compile attempts as well as the final successful build. The source issues were corrected before the reported native test results. Final build status is recorded explicitly in the validation JSON; a historical error line in the aggregate log is not the final build outcome.

## Primary references

- Pinned Bitcoin Core source at `f0de87f040621468b956f01f526a43a010310501`: `src/primitives/transaction.h`, `src/primitives/transaction.cpp`, `src/script/interpreter.cpp`, `src/script/sigcache.cpp`, `src/validation.cpp`, `src/psbt.h`, and `src/wallet/spend.cpp`.
- [BIP144 — Segregated Witness peer services](https://github.com/bitcoin/bips/blob/master/bip-0144.mediawiki).
- [BIP143 — SegWit v0 signature verification](https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki).
- [BIP341 — Taproot spending rules](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki).
- [BIP342 — Tapscript](https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki).
- [Pinned NAZA implementation](https://github.com/ornab74/naza/blob/65914e1a5f950f8a6b43811bfd54c792ce8c4cd1/main.py).
