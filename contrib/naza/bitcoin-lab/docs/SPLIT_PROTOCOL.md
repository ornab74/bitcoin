# History-preserving split protocol

## Status and scope

This document defines the next private-laboratory increment of Bitcoin Innovation Lab. The chosen chain mode is a **history-preserving split**: both branches validate the same block history and UTXO state before an explicit activation boundary, then apply different transaction rules. It is not a snapshot distribution or a new genesis.

**Implemented and exercised on actual private regtest nodes.** The isolated native split build completed successfully. Nine selected CTest suites passed, including seven new split cases. The native-only workflow passed 18 recorded checks, and the integrated NAZA workflow passed 20. The project also passed 113 standard-library Python checks and 24 separate tests using real hybrid cryptography. Exact results are in [native build validation](native-split/build-validation.json), [integrated report](native-split/integrated-report.json), [Python test log](split-python-tests.log), and [cryptographic test log](split-crypto-tests.log). These results concern this new increment, separately from the earlier regtest prototype.

The native pilot is restricted to regtest. No public activation height, Bitcoin mainnet checkpoint, public chain identity, premine, airdrop, or monetary-policy change has been selected. The successful local common-prefix experiment establishes the exercised regtest behavior only. This document does not claim that actual Bitcoin mainnet history has been imported or validated.

## 1. Universe and authority contract

The physical baseline is conventional local computation, hashing, digital signatures, Bitcoin proof of work, and deterministic validation. NAZA outputs enter as identified reports with provenance. A model score or purported nonlocal observation is not authenticated physical evidence and confers no spending authority.

The authority allocation is:

| Role | Authority in this increment |
| --- | --- |
| Coin owner | Authorizes transactions through the inherited script's actual spending conditions, evaluated under the applicable signature domain |
| Full node | Independently applies the fixed activation manifest, transaction rules, and inherited proof-of-work fork choice |
| Miner | Proposes blocks; cannot waive the domain, checkpoint, signature, or monetary rules |
| NAZA adapter | Preserves the exact imported export digest and labels what is known, derived, or unknown |
| Evidence signer | Authenticates an explicitly scoped statement; cannot activate consensus, freeze balances, or spend coins by signing that statement |
| Evidence quorum | Provides a threshold advisory certificate; does not replace full-node validation or proof of work |
| Operator | May pause a local wallet workflow or investigate an alert; this does not change network consensus |

Live model execution, network requests, wall-clock judgments, and external services are excluded from consensus validation. A block's validity cannot depend on whether a particular operator can reach NAZA or agrees with a prediction.

## 2. Activation manifest and history

A launch manifest identifies:

- The parent network and its genesis hash.
- Activation height `H`, greater than zero.
- The exact parent checkpoint `F`, the hash of block `H - 1`.
- A fixed, nonzero 32-byte chain identity `C`.
- The serialization and signature-domain versions.
- The consensus rule document/source revision and configuration commitments used for this launch.

The private pilot exposes `-labsplitheight`, `-labsplitanchor`, and `-labsplitchainid`. They are regtest-only and all-or-none. Height is bounded to `1 <= H <= 2147483646` (`INT_MAX - 1`) in both the manifest and native configuration. An unconfigured node remains the baseline laboratory node. A partial or invalid configuration fails startup rather than guessing a network identity. The task-owned datadir marker binds the selected tuple and refuses a later mismatch.

The implemented manifest module is `split_manifest.py`, schema `bitcoin-innovation-lab/history-split-manifest/v1`. It fixes the parent network to regtest and the previously pinned upstream revision. It binds `H`, `F`, a 32-byte nonce, and the exact selected rule fields. A new nonce comes from `secrets.token_hex(32)` unless the caller supplies one for a reproducible scenario. The chain identity is the hexadecimal tagged-SHA256 digest of canonical base-manifest JSON excluding the `chain_id` field, with tag `BitcoinInnovationLab/HistorySplit/ChainID/v1`.

Canonical JSON uses sorted keys, compact separators, UTF-8, and no nonfinite values. The full manifest has its own digest: SHA-256 over the UTF-8 prefix `bitcoin-innovation-lab:history-split-manifest:v1`, followed by one NUL byte and then canonical full-manifest bytes. Strict validation rejects unknown fields, changed fixed rules, malformed values, and an inconsistent derived identity. The native process receives the resulting identity as its explicit configuration value.

The identity is fixed for the split. It is not a score, an automatically changing model identifier, or the hash of the activation block itself. Using the activation block hash to define a value committed inside that same block would introduce circular dependence. Manifest integrity also does not prove that the named anchor exists or that the parent history has been validated; those require actual node checks. The module's result explicitly keeps those claims false until independently established.

For a candidate block at height `h`:

| Context | Rule |
| --- | --- |
| `h < H` | Preserve original Bitcoin consensus behavior and transaction encoding. A split-domain transaction is forbidden. |
| `h == H` | The parent must be `F`. Every transaction, including coinbase, must carry domain `C`. |
| `h > H` | The ancestor at height `H - 1` must be `F`. Every transaction, including coinbase, must carry domain `C`. |
| Required ancestry unavailable | The node cannot establish this chain context; it must not accept the block on an external assertion. |
| Different ancestor at `H - 1` | The branch is invalid under this manifest, irrespective of its later work. |

The last condition is an explicit checkpoint choice. It is stronger than a synchronization hint. Within the permitted ancestry, the inherited proof-of-work chain-selection rule remains in force; engineer signatures do not rank tips.

The mempool evaluates the **next candidate height**. When the tip is `H - 1`, newly accepted transactions must be valid for height `H`. Crossing or disconnecting the boundary requires revalidation of affected mempool state. Historical blocks below `H` keep their original meaning after activation and during reindexing.

The implementation enforces the rule from `ConnectBlock`, as well as appropriate early contextual checks and mempool admission. In pinned Core, `-reindex-chainstate` does not rerun every contextual check. A rule implemented only in an early contextual function is insufficient. See [SPLIT_REVIEW.md](SPLIT_REVIEW.md).

## 3. Mandatory transaction envelope

The selected extended wire form is:

```text
version
00 marker
flags
vin
vout
optional script witnesses
32-byte split domain
locktime
```

The marker and flag are one byte each. Flag bit `0x01` indicates script witnesses. Flag bit `0x02` indicates the split domain. The domain follows witnesses when witnesses are present; otherwise it follows the outputs. Other flag bits remain invalid. A declared domain containing all zero bytes is invalid rather than an alternate encoding for an absent domain.

The field is named `split_domain` in the native transaction representation. Its `uint256` serialization defines the exact 32 wire bytes. Configuration/RPC hex uses Core's normal `uint256` display convention. Implementers must not silently equate displayed hex order with wire-byte order; nonuniform-byte serialization vectors are required.

**The domain is part of base transaction identity.** It remains present in `TX_NO_WITNESS` serialization and therefore in the txid. Removing script witnesses does not remove the domain. Witness-hash behavior must remain consistent for both transactions with script witnesses and those with only the domain extension.

This deliberately changes the base-identity semantics from simply adding ordinary witness metadata. [BIP144](https://github.com/bitcoin/bips/blob/master/bip-0144.mediawiki) describes Bitcoin's existing serialization and txid/wtxid distinction. The pinned baseline parser rejects remaining optional-data flags after processing witness bit `0x01`, so an unchanged domain-bearing fork transaction is not a valid baseline transaction encoding.

Every post-activation transaction includes the envelope, **including coinbase**. This ensures the rule also applies to coinbase-only blocks. Domain bytes count according to their base serialization; implementation must preserve correct weight, size, txid, witness-hash, Merkle-root, and outpoint calculations.

Legacy parsing is retained for pre-activation transactions and temporary zero-input raw/PSBT construction objects. Parser fallback must not reinterpret a malformed domain-bearing transaction as an accepted post-activation transaction. Zero-input construction objects are not consensus-valid spends.

## 4. Chain-bound signature digest

For a domain-bearing transaction, let `D_BTC` be the exact upstream signature digest for its signature version, script context, input, and sighash mode. The fork digest is:

```text
tag = "BitcoinInnovationLab/HistorySplit/Sig/v1"
D_fork = TaggedHash(tag, C_wire || sigversion_u8 || D_BTC_wire)
```

`TaggedHash` uses the existing tagged-SHA256 construction. The payload is 65 bytes: 32 chain-identity bytes, one signature-version byte, and the 32-byte upstream digest representation. The selected signature-version values match the pinned Core enum:

| Signature version | Byte |
| --- | --- |
| Legacy `BASE` | `0` |
| SegWit v0 `WITNESS_V0` | `1` |
| Taproot key path `TAPROOT` | `2` |
| Tapscript `TAPSCRIPT` | `3` |

Transactions without a domain continue using the exact upstream digest. Contextual consensus rules determine when an absent or present domain is permitted. The signature calculation itself does not consult a live network tip, external service, or model state.

An independent byte-order vector fixes the cross-language interpretation. With displayed chain identity `72ac0cbf6254aa893347d27393edeb10af28b14fc4184ae874be032192ac7850`, signature version `0`, and upstream digest `uint256::ONE` (wire `01` followed by 31 zero bytes), the resulting raw digest is `91c72a7629d4c06662f306203665860197dcb5e220bb27432675e5de1e7b2f05`. Its Core `GetHex()` display is `052f7b1edee575264327bb20e2b5dc97018665362006f36266c0d429762ac791`. This vector was calculated independently with Python's standard-library SHA-256 and its fixed expected value passed in the native split unit suite.

The wrapper applies to every upstream return path. This includes the cached ECDSA path, ordinary ECDSA computation, the legacy out-of-range `SIGHASH_SINGLE` return, and the separate Schnorr calculation. The pilot **preserves** upstream `SIGHASH_SINGLE` special-case semantics inside the chain-bound wrapper; it does not claim to repair that historical behavior or introduce a rejection rule for it. At and after activation the resulting checked signature is nevertheless bound to `C` and the signature version.

[BIP143](https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki), [BIP341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki), and [BIP342](https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki) define the relevant upstream signing semantics. The wrapper retains their sighash choices within a new outer domain. It does not add an undocumented fork bit to Taproot's allowed sighash-type byte.

Wallet signing and verification use the same digest construction. The pilot exercised raw-transaction funding/signing with SegWit v0 and Taproot key-path wallets, in addition to an inherited legacy output spend. **Domain-bearing PSBT conversion is explicitly unsupported and rejected.** Historical PSBT parsing remains supported, including a tested zero-input construction-object round trip. A fork-aware PSBT format and external/hardware-wallet signing integration require a separate specification and tests. Internal regtest block generation is the pilot's mining workflow; `getblocktemplate` is explicitly refused for the configured split, and IPC is disabled.

This is replay-domain separation using existing signature algorithms. It is not a post-quantum spending signature scheme.

## 5. Replay guarantees and their boundary

The intended guarantees have two distinct layers:

1. **Encoding separation:** Bitcoin-format transactions lack the required post-activation domain, and unchanged fork transactions use an encoding rejected by the pinned Bitcoin parser. This applies even to unsigned transactions and coinbase.
2. **Required-signature separation:** where an inherited spending path actually checks an owner signature, a signature over one chain's digest cannot be reused merely by adding, removing, or re-encoding the envelope for the other chain.

Neither statement creates ownership protection for a script that does not require a checked signature. Inherited anyone-can-spend paths, unknown witness versions, committed `OP_SUCCESS` paths, and some future-key-type paths can succeed without ordinary signature verification. Such outputs remain independently spendable according to their actual conditions on both histories. [BIP342](https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki) specifies the relevant Tapscript extension mechanisms.

The protocol therefore does **not** claim universal semantic protection for inherited unsigned branches. Automatically forbidding them or assigning emergency owners would change spending authority and is not part of this pilot.

No UTXO namespace rewrite occurs at activation. Before `H`, inherited outputs retain their amount, script, and outpoint. After `H`, domain-bearing transaction identities naturally distinguish their newly created outputs. No balances are reassigned through NAZA reports or engineer certificates.

## 6. NAZA evidence adapter

The reviewed NAZA source is pinned to commit `65914e1a5f950f8a6b43811bfd54c792ce8c4cd1`, with the relevant implementation in [main.py](https://github.com/ornab74/naza/blob/65914e1a5f950f8a6b43811bfd54c792ce8c4cd1/main.py). It is referenced rather than copied into this project.

The inspected export contains `input`, `prompt`, `result`, and `timestamp`. It does not itself contain an authenticated producer signature, inference revision, model hash, backend identity, or seed. Its timestamp is generated without an explicit timezone. The inspected finite-shot quantum simulator and model-generation paths do not establish reproducible consensus execution. These are source-inspection findings, not results from executing the original application.

The implemented clean adapter is `naza_adapter.py`, schema `bitcoin-innovation-lab/naza-evidence-v1`. It retains an exact digest of imported bytes and represents an imported report as `IMPORTED`; generated test fixtures are labeled `SIMULATED`. It records independently verified inspection metadata separately. The reviewed repository pin must not be presented as proof that a particular supplied export was generated by that revision. Unavailable export identity, model, backend, seed, producer, and timestamp timezone remain `UNKNOWN`.

Its context binds `chain_id`, `manifest_hash`, `activation_height`, `anchor_hash`, `subject_digest`, `observed_height`, `expires_height`, and `purpose`. The permitted purposes are `activation-readiness`, `node-health`, and `research`. APIs support construction, strict validation, canonical bytes, a digest, and comparison with a separately retained expected digest. Fifteen adapter tests passed within the final 113-check standard-library suite, separately from native consensus tests.

An imported score cannot activate the fork, select a block, override a script, freeze an inherited coin, or instruct the node to repair an alleged attack. It can support an advisory investigation linked to a concrete chain context.

## 7. Optional engineer evidence certificates

**Implemented in `naza_attest.py` and exercised with real signatures.** The application profile `Ed25519+ML-DSA-65-BOTH/v1` uses four configured reviewer key pairs and requires three distinct signers, each using both Ed25519 and ML-DSA-65 for the same review body and bound signer identity. The provider is pinned `cryptography==51.0.1`, with `cffi==2.1.1` and `pycparser==3.12`. It uses the provider's Ed25519 and MLDSA65 APIs. The ML-DSA context is exactly `BitcoinInnovationLab/NAZA/Review/v1`; the application signing prefix uses the same text followed by a NUL byte. Exact wheel hashes and provider checks are recorded with the dependency artifacts and demonstration report.

The demonstration generated the four key pairs locally in one process. It did not demonstrate four independent human engineers, and it did not execute the original NAZA model. The source payload is explicitly `SIMULATED`; the cryptographic signatures and verification are real. Private reviewer keys were not saved in the public bundle. This profile does not change Bitcoin's spending signatures, claim whole-chain post-quantum security, or claim a certified cryptographic module.

Both signature mechanisms must verify for a signer to count. An unavailable required provider or failed self-test does not silently downgrade the policy to one mechanism. Repeated signer identities are rejected rather than counted again. The registry identifies each public-key pair and its epoch; its digest must match a separately selected trusted value. Arbitrary signer-supplied registry material is not a trust root.

The signed statement binds, at minimum:

- Protocol/schema and certificate purpose.
- Chain identity and manifest digest.
- Parent checkpoint and declared chain observation.
- The exact subject/import digest.
- Registry identity and epoch.
- Scoped sequence number.
- Issuance and expiry heights under an explicit local chain view.

Verification combines cryptographic checks, exact context matching, height bounds, and durable replay state. The caller supplies the independently expected context and current height; the pure certificate verifier does not itself contact a node to establish them. It returns `AUTHENTICATED_ADVISORY` without consuming state. `ReplayLedger.accept` uses a SQLite transaction to consume an accepted body and returns `ACCEPTED_ADVISORY`. Signatures provide integrity and signer authentication. They do not prove that a model statement is true. A three-of-four certificate is an advisory attestation, not three-of-four control over the blockchain.

Malformed evidence is rejected. Wrong context, untrusted registry/epoch, wrong bound record, and an inapplicable height produce `WRONG_CONTEXT`, `UNTRUSTED_REGISTRY`, `WRONG_RECORD`, and `OUTSIDE_INTERVAL`. Insufficient quorum, unknown/repeated signers, and a failed required signature produce `INSUFFICIENT_QUORUM`, `INVALID_SIGNERS`, and `AUTHENTICATION_FAILED`.

Replay state is scoped to a trusted registry epoch, with sequence high-water marks per reviewer and purpose. An already consumed review body yields `REPLAY`; older sequences yield `STALE_SEQUENCE`. Authenticated conflicting bodies signed at the same reviewer/purpose/sequence yield `CONFLICTING` and quarantine the registry epoch. Subsequent acceptance in that scope yields `CONFLICTED_SCOPE`, requiring explicit operator review and a new trusted epoch. Missing evidence grants no acceptance or authority. Native consensus remains unchanged by every advisory outcome.

Durable replay tracking only holds while its trusted local state and registry assumptions hold. A plain local file or database does not itself establish rollback resistance against a restored disk snapshot or a compromised administrator. Any stronger claim needs an independently anchored monotonic state or an explicitly managed recovery procedure.

### Actual certificate anchor on the split

The integrated native workflow used its actual activation manifest as the advisory context, generated the public synthetic-evidence/hybrid-certificate bundle, and computed SHA-256 over the **exact `certificate.json` file bytes, including the final newline**. This is a file commitment; it is distinct from the certificate module's domain-separated canonical body and record digests. Reformatting the certificate file changes this particular on-chain commitment.

The transaction carries a zero-value OP_RETURN with the 36-byte payload `b"NZAR" || certificate_file_sha256`. Its script is `6a24` followed by that payload. The spending transaction itself carries the mandatory fork envelope and uses the fork signature digest. The complete certificate stays off-chain.

In the recorded integrated run:

```text
Activation height: 104
Parent checkpoint at 103:
5669d46ab2e47b32047ce7f647d63be6b94d18ee00c8ebabf4b765c557486f43

Derived chain identity:
54112534cad82a8b2b60a9372fffb639b8c2a3de2608af5815fbe7f068652f67

Exact certificate-file SHA-256:
bf0fa270450089a635707d207802e76463ae692eb259838ba5caec95ca8d77ba

Anchor transaction:
3f830595d5d1f59dac15f3e60cd2d27f19ae27a97d7fa8d7043bcf899a507922

Containing block at 104:
1d8b6114900b4388a812005a18c5c7210b74b6706c17f4010eca491ad14b3abf
```

The native workflow checked exactly one matching zero-value output, current active-chain membership, and Core's transaction Merkle proof. The proof verified again after the exercised reorganization/restoration and `-reindex-chainstate` restart. The retained receipt is [examples/naza-split/native-anchor-receipt.json](../examples/naza-split/native-anchor-receipt.json). It belongs to this particular private test chain; a fresh run generates its own blocks, manifest, certificate and receipt.

The crypto sub-demo correctly reports that it does not establish anchor existence by itself. The surrounding native workflow supplies that separate chain observation. Neither layer verifies the physical truth of the synthetic payload or authenticates an original NAZA model producer.

## 8. Recovery policy

This increment adds no global recovery, freeze, clawback, or balance reassignment authority. Proposed recovery features are **future opt-in wallet policies**: owners precommit recovery keys, thresholds and timelocks in their spending conditions and can inspect those choices before funding.

NAZA may inform a local operator's decision to pause a signing workflow. An engineer certificate may document review. Neither substitutes for the owner-authorized script or creates a recovery path for existing coins.

## 9. Acceptance matrix

The following are protocol behavior examples. Actual executed coverage is identified in the validation section and reports; the matrix is not a claim that every possible script, parser, or network case has been exhaustively tested.

| Candidate or event | Expected outcome |
| --- | --- |
| Valid historical transaction in a block below `H` | Accept under original rules |
| Domain-bearing transaction below `H` | Reject |
| Bitcoin-format transaction at or above `H` | Reject: missing split domain |
| Correct domain, signature and ordinary transaction conditions | Accept |
| Another chain identity | Reject |
| All-zero domain encoded with flag `0x02` | Reject serialization |
| Unknown optional-data flag | Reject serialization |
| Unchanged fork transaction presented to the baseline parser | Reject serialization |
| Bitcoin owner signature wrapped in a fork envelope | Reject on a path requiring that checked signature |
| Fork owner signature reused after stripping its envelope | Reject on a path requiring that checked signature |
| Legacy out-of-range `SIGHASH_SINGLE` | Preserve its upstream inner digest, then apply the fork wrapper |
| Coinbase without the required post-activation domain | Reject block |
| Correct envelope but wrong `H - 1` ancestor | Reject block |
| Historical reindex below `H` | Preserve historical validity and hashes |
| Reindex at or after `H` | Reapply checkpoint/domain rules through `ConnectBlock` |
| Mempool evaluated at tip `H - 1` | Apply height-`H` rules |
| Disconnect through the activation boundary | Revalidate mempool against the new next height |
| Domain-bearing PSBT conversion | Explicit unsupported-operation failure |
| Inherited path without a required checked signature | Evaluate its actual script; no signature-based replay protection claim |
| Missing or conflicting NAZA evidence | Deterministic advisory status; no consensus or balance mutation |
| Evidence quorum asks to activate, freeze, or spend | No such authority exists in this protocol |

## 10. Executed validation and reproduction

| Layer | Observed result | Evidence |
| --- | --- | --- |
| Source and patches | Exact 27-path split lock verified; ordered baseline/delta patches verified; original baseline preserved | `split.lock.json`, native build validation |
| Native build | Completed, exit code zero | `docs/native-split/build-validation.json` and `build.log` |
| Selected CTest suites | Nine passed, zero failures/skips; includes seven new split cases | `docs/native-split/unit-results.xml` |
| Native-only scenario | Eighteen recorded checks passed | `docs/native-split/functional-report.json` |
| Native plus NAZA scenario | Twenty recorded checks passed, ending at height 105; all owned nodes stopped | `docs/native-split/integrated-report.json` |
| Standard-library Python suite | 113 passed | `docs/split-python-tests.log` |
| Real hybrid cryptographic/state tests | 24 passed | `docs/split-crypto-tests.log` |

The native scenario imports common historical regtest blocks, checks an inherited output's amount and script, activates at height 104, rejects old-domain and wrong-ancestor candidates, verifies both original-parser rejection and signature stripping/injection rejection, and confirms actual legacy, SegWit v0 and Taproot key-path spends. It also exercises mempool transitions, reorganization through activation, reindex, configuration marker failures, and explicit unsupported-operation refusals.

The nine native suites are `mempool_tests`, `miner_tests`, `psbt_tests`, `script_tests`, `serialize_tests`, `sighash_tests`, `labsplit_tests`, `transaction_tests`, and `txvalidationcache_tests`. The seven new split cases include serialization/identity, invalid envelopes, ECDSA modes/cache/SINGLE-one, Schnorr key/script digest modes, activation/anchor rules, domain PSBT refusal, and historical empty-input PSBT compatibility. Digest tests are distinguished from actual native wallet transfers; the functional scenario did not demonstrate every possible Tapscript spending program.

The private source workflow is reproducible through `splitctl.py`: `prepare`, `verify`, `build`, and `test`. Fresh preparation uses a verified local baseline and never resets or cleans it. The actual final checkout passed `python3 splitctl.py verify`. After building both the original baseline and split executables, the integrated command is:

```bash
python3 splitctl.py test --report .state/new-split-report.json --naza-python .work/security-env/bin/python
```

Choose a new report path. The interpreter must already contain the pinned advisory-signature dependencies. Omitting `--naza-python` runs the native-only scenario. The test wrapper requires a successful report and confirmed owned-node cleanup.

## 11. Release boundary

The recorded build and tests establish a working private prototype for the exercised scenarios. Public operation additionally requires complete historical replay validation, wallet and PSBT specifications, adversarial network and broader reorganization testing, independent consensus review, reproducible builds, signing-key trust, and chosen public activation parameters. The full upstream test suite and a public-chain launch were not performed.

Inheriting Bitcoin difficulty rules without enough participating hash power may affect liveness. Any changed difficulty schedule is a distinct consensus decision and is not hidden in this activation/replay specification. No network-performance, nonlocal-physics, or post-quantum monetary-security claim follows from a successful private laboratory run.
