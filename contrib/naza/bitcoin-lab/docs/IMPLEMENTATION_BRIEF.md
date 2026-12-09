# NAZA history-preserving Bitcoin split

**Implementation and validation brief — December 9, 2026**

## Delivered result

This increment implements a native Bitcoin Core history-preserving split with an explicit activation boundary, mandatory transaction domains, chain-bound signing, and a separate NAZA advisory certificate workflow. It was compiled and exercised on actual private regtest nodes. A transaction spending an inherited coin committed a hybrid-signed NAZA certificate in the first fork block. Its inclusion was checked again after reorganization, chainstate reindexing, and restart.

The parent history, existing unspent outputs, genesis, issuance rules, and proof of work are inherited from the parent **regtest** chain. The observed activation height was **104**, with an exact checkpoint at height **103**. No Bitcoin mainnet history was imported, no public launch parameters were selected, and no public funds were used. The native implementation refuses split configuration outside regtest.

This is a concrete implementation of the activation and replay-protection work requested after the initial research prototype. It also defines engineer membership, authenticated review inputs, missing-evidence behavior, disagreement handling, and authority. The complete security redesign discussed in the recording, mobile operation, new spending cryptography, and owner recovery remain separate development work.

## Files and code baseline

| Deliverable | Contents |
| --- | --- |
| `naza-history-split-lab.zip` | Project source, two ordered native patches, pinned source identities, controllers, Python and native test definitions, protocol documents, execution evidence, public signed example, and the recording transcript |
| `naza-history-split-linux-x86_64.tar.gz` | Development checkpoint containing split and baseline executables, build metadata, upstream license, and integrity hashes |
| `NAZA_Signed_Evidence.zip` | Public manifest, context, evidence record, reviewer registry, hybrid certificate, native inclusion receipt, and demonstration report |
| `NAZA_History_Split_Protocol.md` | This standalone explanation of the decisions, implemented behavior, observed results, and remaining boundaries |

The native source is Bitcoin Core **v32.1**, commit `f0de87f040621468b956f01f526a43a010310501`. The source archive contains patches and a reproducible fetch/verification workflow, rather than an embedded full upstream checkout. The two patches must be applied in order:

1. `0001-private-regtest-transport.patch` changes the private regtest transport identity and matching fixtures.
2. `0002-history-split-lab.patch` adds the actual consensus extension, transaction serialization and signing changes, wallet support, and native tests.

`split.lock.json` records both patch hashes and exact upstream, baseline, and split identities for 27 source paths. Both patches were applied sequentially in an isolated Git index and checked against those identities. The original transport-only source and binaries were preserved. The GitHub API reported a signed upstream tag; independent local GPG verification was not performed.

## Decision 1: what changes validity

The immutable launch context is the tuple **activation height H, parent checkpoint F at H−1, and nonzero 32-byte chain identity C**. The manifest also fixes the parent genesis, upstream revision, rule version, transaction extension, signature tag, and a nonce. Its chain identity is a tagged SHA-256 digest of the canonical base manifest, excluding the identity field itself. A separate domain-separated digest commits the complete manifest.

The chain identity is not derived from the activation block: that would create circular dependence when the same identity must appear inside that block's transactions. The manifest's nonce permits distinct laboratory launches with the same parent and height. Integrity checking alone does not establish that the named checkpoint exists; the native node must establish the actual ancestry.

| Candidate context | Accepted behavior | Rejected or unavailable behavior |
| --- | --- | --- |
| Before H | Original transaction encoding and signature semantics; original parent consensus rules | A transaction carrying the split domain |
| At H | Exact parent F; every transaction, including coinbase, carries C | Wrong parent; absent, zero, or wrong domain |
| After H | Ancestor at H−1 remains F; every transaction carries C | A competing checkpoint or any transaction without the required domain |
| Parent history is unavailable | Wait for sufficient validated context | Accepting a block merely because a report asserts its ancestry |
| Correct encoding but invalid spend | None | Invalid owner signature, unavailable input, inflation, or any other inherited consensus failure |
| Missing or disputed NAZA report | Otherwise valid transaction/block remains eligible | Treating a model label or reviewer disagreement as a new validity rule |

For example, a valid historical transaction in block 103 remains valid historical data. A new untagged transaction presented when the next block is 104 is rejected. A correctly signed domain-bearing spend of an inherited output is accepted at 104 if all inherited rules also pass. A domain-bearing coinbase-only block still has to satisfy the activation rules; there is no empty-block escape.

The node enforces these rules during early contextual checks, `ConnectBlock`, next-height mempool admission, mining, reorganization handling, and reindexing. The `ConnectBlock` enforcement matters because rebuilding chainstate must not omit a rule that ran only during initial reception. Transactions that become ineligible when crossing the boundary are removed from the mempool. Reorganizations across the boundary cause the relevant eligibility changes again.

The all-or-none configuration arguments are `-labsplitheight`, `-labsplitanchor`, and `-labsplitchainid`. Heights are bounded to `1..2147483646`. A persistent datadir marker binds the chosen tuple, so changing or disabling the split in the same datadir is refused. There is no live committee vote, external API call, local clock reading, or model inference in transaction validation.

## Two complementary replay protections

### Transaction encoding and identity

Every post-activation transaction carries a 32-byte domain in an extended encoding. The marker/flags convention retains witness flag `0x01` and uses `0x02` for the domain. The domain follows any witnesses and precedes locktime. Unknown flags and a declared zero domain are rejected.

The domain remains in **base, non-witness serialization**. It therefore participates in transaction identity and weight, rather than disappearing when witnesses are stripped. This affects txids, newly created outpoints, transaction caches, and block commitments. Wallet funding accounts for the 34 base-byte extension and avoids counting a second witness marker. The flag assignment is a private pilot convention, not a registered Bitcoin protocol assignment. Bitcoin's existing extended serialization is specified in [BIP144](https://github.com/bitcoin/bips/blob/master/bip-0144.mediawiki).

The actual original baseline executable rejected unchanged fork transaction bytes. Conversely, the split rejects unchanged Bitcoin-format transactions at and after activation. This raw-byte separation applies even to coinbase and signature-free transactions. A different P2P magic value or network port alone would not provide this property.

### Owner-signature domain

For domain-bearing transactions the native implementation wraps the exact upstream signing digest:

```text
D_fork = TaggedSHA256(
    "BitcoinInnovationLab/HistorySplit/Sig/v1",
    C_wire || signature_version_byte || D_upstream_raw
)
```

`C_wire` follows Core's uint256 wire order; it is the reverse of the displayed hexadecimal byte sequence. Signature versions distinguish legacy, SegWit v0, Taproot key path, and Tapscript. A fixed independently calculated vector tests this byte ordering.

Every applicable return path is covered, including cached ECDSA results, the historical out-of-range `SIGHASH_SINGLE` return, and Schnorr digest paths. The special historical SINGLE behavior is preserved inside the new wrapper; this change does not repair its within-chain semantics. Historical domain-less transactions keep their original digests. The existing sighash choices defined by [BIP143](https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki), [BIP341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki), and [BIP342](https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki) remain the inner signing rules.

Consequently, copying a Bitcoin owner signature into an otherwise modified fork transaction fails, and stripping a valid fork transaction's domain does not make its checked signature valid on the parent. The native functional scenario exercised both directions.

**The guarantee has a precise boundary.** Inherited scripts that require no checked owner signature remain spendable under their actual conditions. Anyone-can-spend, unknown witness, or successful upgrade paths do not acquire ownership protection from this wrapper. Reconstructing a different permissible signature-free spend on each chain is outside the claimed semantic replay guarantee. The implementation does not confiscate these outputs, assign them new owners, or silently forbid their inherited conditions. BIP342 documents relevant Tapscript extension behavior.

## Decision 2: authority and NAZA's role

| Actor | Implemented authority |
| --- | --- |
| Coin owner | Satisfies the output's inherited spending conditions under the applicable signing domain |
| Full node | Enforces its selected fixed launch context and all deterministic rules |
| Miner | Proposes blocks; greatest-work selection operates within the permitted checkpoint ancestry |
| NAZA export/adapter | Supplies a bounded, identified advisory record with explicit provenance |
| Engineer/reviewer key | Authenticates a scoped advisory statement |
| Three-of-four reviewer quorum | Produces a certificate that an application may accept as advisory evidence |
| Local operator | Selects trusted configuration and reviewer registry; may pause its own workflow or investigate |

Reviewer certificates cannot activate the chain, waive a signature, freeze a balance, reverse a transaction, or recover inherited funds. There is no permissioned validator membership in block consensus. Recovery would require a future owner opt-in design with precommitted keys, thresholds, and timelocks before funds are placed under those conditions.

### Integration with the actual inspected NAZA source

The adapter targets the export shape of [ornab74/naza at commit 65914e1a5f950f8a6b43811bfd54c792ce8c4cd1](https://github.com/ornab74/naza/blob/65914e1a5f950f8a6b43811bfd54c792ce8c4cd1/main.py). Its inspected road-scanner export contains `input`, `prompt`, `result`, and an unzoned local timestamp. The Low/Medium/High label has no defined or calibrated Bitcoin security meaning. The reviewed source uses live device data and potentially stochastic processing; the export does not authenticate a producer or identify the actual executed model, revision, backend, or seed.

The new `naza_adapter.py` independently consumes bounded JSON in that shape. It rejects duplicate keys, unknown fields, incorrect types and malformed values. It preserves exact original-byte integrity plus input/prompt digests, while omitting their plaintext from the wrapper. It binds the expected chain, complete-manifest hash, checkpoint, activation height, subject digest, purpose, and inclusive observation/expiry heights.

A source review pin is explicitly distinguished from the source revision that actually produced an export. Unknown provenance stays `UNKNOWN`. Externally supplied data is `IMPORTED`, not silently promoted to a measured physical observation. The delivered fixture is explicitly **SIMULATED**. No original NAZA installer, device collector, model, or runtime was executed. Its GPL application source is not bundled into the clean adapter runtime.

### Hybrid authenticated review

The implemented advisory suite requires **Ed25519 and ML-DSA-65 together** for every counted reviewer. The registry contains four distinct key pairs and requires three distinct reviewers. Both signature components must verify; there is no classical-only fallback. ML-DSA uses an explicit context string in addition to the signed message's domain separation.

The signed body commits the evidence digest, full chain/subject context, registry digest, epoch, sequence, suite, provenance, and an advisory decision: `ACKNOWLEDGE` or `REQUEST_REVIEW`. The verifier requires an independently selected trusted registry digest and expected context. An attached registry does not authorize itself. Three key signatures prove control of three configured key pairs, not the independence or honesty of three human engineers.

[NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) standardizes ML-DSA. This implementation uses the documented [cryptography 51.0.1 ML-DSA API](https://cryptography.io/en/51.0.1/hazmat/primitives/asymmetric/mldsa/), with pinned dependencies and selected wheel hashes. The hybrid application profile is experimental. It is not a FIPS-validated module claim, a standardized blockchain protocol, or post-quantum transaction spending. Bitcoin-derived ECDSA/Schnorr spending remains in place.

### Missing, stale, replayed, or conflicting reviews

Stateless verification authenticates a certificate. Stateful acceptance additionally uses a local SQLite ledger tied to the trusted registry epoch. Transactions use `BEGIN IMMEDIATE`; accepted body digests and per-reviewer/per-purpose sequence high-water marks persist. Re-signing the same body with different randomized signatures does not change its replay identity.

| Condition | Advisory result | Block or spending effect |
| --- | --- | --- |
| No report | No authenticated advisory evidence is available | None |
| Wrong chain, manifest, subject, purpose, or expected interval | `WRONG_CONTEXT` | None |
| Wrong registry or epoch | `UNTRUSTED_REGISTRY` | None |
| Outside the signed height interval | `OUTSIDE_INTERVAL` | None |
| Missing quorum or failed signature component | Reject quorum or `AUTHENTICATION_FAILED` | None |
| Already consumed review body | `REPLAY` | None |
| Older sequence | `STALE_SEQUENCE` | None |
| Authenticated contradictory votes at the same scoped sequence | `CONFLICTING`; persist quarantine | None |
| Later acceptance within the quarantined epoch | `CONFLICTED_SCOPE` | None |

Invalid signatures cannot quarantine the ledger. Resolving a quarantined epoch requires an operator to install a newly trusted registry epoch and state; a certificate cannot approve its own replacement authority. Normal restart and competing local connections were tested. This is not protection against an administrator restoring an old database, compromised signers, or hardware rollback. The current height is caller-supplied and should come from the operator's own validated chain context.

## Decision 3: preserve history and separate the branch explicitly

This increment chooses the history-preserving mode. It neither creates a new genesis nor redistributes a snapshot. At activation the inherited UTXO amounts, scripts, and outpoints remain unchanged. New domain-bearing transactions then create branch-specific transaction identities. Parent regtest monetary and proof-of-work parameters remain unchanged.

The checkpoint is a consensus restriction for this configured split: later work cannot make a different height-103 ancestor acceptable under the demonstrated manifest. A real public deployment would need a fixed published parent network/checkpoint, activation policy, public identity, economic decision, and compatibility work. Parameterizing a private regtest experiment does not validate mainnet history or constitute that deployment.

## Actual certificate anchor

The integrated run committed the SHA-256 of the **exact certificate file bytes, including its final newline**, in a zero-value OP_RETURN. The 36-byte payload is ASCII `NZAR` followed by the 32-byte certificate digest. The full certificate stays off-chain.

| Recorded item | Value |
| --- | --- |
| Activation height | `104` |
| Height-103 checkpoint | `5669d46ab2e47b32047ce7f647d63be6b94d18ee00c8ebabf4b765c557486f43` |
| Chain identity | `54112534cad82a8b2b60a9372fffb639b8c2a3de2608af5815fbe7f068652f67` |
| Certificate SHA-256 | `bf0fa270450089a635707d207802e76463ae692eb259838ba5caec95ca8d77ba` |
| Transaction | `3f830595d5d1f59dac15f3e60cd2d27f19ae27a97d7fa8d7043bcf899a507922` |
| First fork block | `1d8b6114900b4388a812005a18c5c7210b74b6706c17f4010eca491ad14b3abf` |

The node verified the exact output, active-chain inclusion, and native Merkle proof before and after reorganization and reindexing. The delivered public bundle contains the receipt and all public material needed for separate certificate verification. It belongs to this specific authoring chain; a newly generated regtest chain will have different hashes.

Inclusion is independent of advisory acceptance. Full nodes can include commitments to invalid, expired, or disputed certificates because they do not interpret those certificates. The cryptographic sub-demo deliberately produced a conflicting review in a disposable ledger to test persistent quarantine. Anchoring the original certificate does not undo that quarantine. All demo reviewer private keys were generated in memory; none were saved. The signatures are real, while the underlying NAZA payload remains synthetic and no physical claim is validated.

## Validation results and practical limits

| Validation layer | Observed result | Scope |
| --- | --- | --- |
| Standard-library/project Python tests | **113 passed**, no failures or skips | Baseline controllers plus manifest, adapter, and strict split controller |
| Separate cryptographic/state tests | **24 passed**, no failures or skips | Real signatures, tampering, trust context, replay, normal restart, concurrent acceptance, conflicts, and output failures |
| Native C++ build | Successful complete configured build | GCC 14.2, CMake 3.31.6, Boost 1.83, SQLite 3.46.1; wallet/tests enabled; GUI/IPC disabled |
| Selected CTest regression suites | **9 suites passed**, including **7 new split cases** | Serialization/weight, ECDSA and Schnorr digest modes, scripts, PSBT, mempool, mining, transactions, and caches |
| Native-only functional scenario | **18 recorded checks passed** | Shared history, inherited spend, activation, replay rejection, wallets, reorg/reindex/startup guards |
| Native plus NAZA scenario | **20 recorded checks passed** | The same scenario plus hybrid certificate commitment and later proof verification |

The functional counts are check flags within two overlapping scenarios, not 38 independent tests. The entire upstream suite, fuzz campaigns, cross-platform matrix, and hostile public-network operation were not run. The functional wallet coverage includes an inherited legacy spend, SegWit v0, and Taproot key path. Native unit tests cover Tapscript digest paths; this is not a complete mined script-path wallet demonstration.

Domain-bearing PSBT conversion and external `getblocktemplate` are explicitly refused in this pilot. Historical PSBT handling remains supported. Raw transaction funding/signing and internal regtest mining are the exercised paths. Hardware wallets, external mining pools, GUI/mobile clients, new post-quantum spending opcodes, and opt-in recovery still require design and implementation.

The binary checkpoint contains five executables and was checked for version output, split flags, chain parameters, resolved local loader dependencies, and absence of embedded RPATH/RUNPATH. Full functional tests were run on the original built executables, not repeated on stripped distribution copies. The checkpoint is unsigned development output for the recorded Linux x86_64 host; runtime libraries and the upstream functional-test framework are not bundled. Always use explicit regtest procedures; bare `bitcoind` retains its upstream network default.

## Reproduce the implementation

After extracting the source archive, the default test suite uses only Python's standard library:

```bash
unzip naza-history-split-lab.zip
cd naza-history-split-lab
python3 -m unittest discover -s tests -v
```

With native compiler, CMake, Boost and SQLite development dependencies installed:

```bash
python3 forkctl.py fetch
python3 forkctl.py patch
python3 forkctl.py build --jobs 2
python3 splitctl.py prepare
python3 splitctl.py build --jobs 2
python3 splitctl.py verify
```

For the tested CPython 3.12/Linux x86_64 cryptographic environment:

```bash
python3 -m venv .work/security-env
.work/security-env/bin/python -m pip install --require-hashes -r requirements-security-linux-x86_64.lock
.work/security-env/bin/python naza_attest.py preflight
.work/security-env/bin/python -m unittest discover -s security_tests -v
python3 splitctl.py test --report .state/my-split-report.json --naza-python .work/security-env/bin/python
```

Omitting `--naza-python` runs the native-only scenario. Use a new report filename; controllers refuse to overwrite protected outputs. The functional test creates a fresh parent history and manifest. Do not apply the archived demonstration checkpoint to a different fresh chain and expect it to exist there. Other platforms require separately verified compatible dependency artifacts; the provided wheel hash lock is specific to the tested environment.

`splitctl.py` supports normal source-build paths and does not offer arbitrary binary override flags. The binary checkpoint's README describes its limited use with the matching source framework. It is a development convenience, not a replacement for verifying and building source.

## Evidence and next engineering boundary

The source archive's `docs/SPLIT_PROTOCOL.md` is the detailed protocol contract; `docs/SPLIT_REVIEW.md` explains reviewed edge cases. `docs/NAZA_CERTIFICATES.md` documents authentication and advisory state. `docs/native-split/` retains actual build/test logs, machine-readable reports, and checkpoint metadata. `examples/naza-split/` contains the portable public certificate and anchor receipt. `MANIFEST.sha256` supplies package integrity checks; hashes are not independent publisher signatures.

The recorded discussion motivates independent operation, inspectable software, experiments, mesh participation, and engineer review. Its automatic transcript remains an unverified speech transcription. Claims about nonlocal key access or predictive protection were not adopted as protocol facts. The implementation advances the verifiable parts: deterministic branch identity, preserved ownership conditions, authenticated scoped review, explicit failure behavior, and observable chain commitments.

The next public-chain milestone is to specify wallet/PSBT and external-mining interoperability, then subject the fixed consensus extension to broader differential testing, fuzzing, independent audit, and public-network parameter review. A separate milestone is genuine post-quantum **spending** and owner opt-in recovery. The completed private split provides executable code and evidence for those decisions without assigning a model or review committee authority over inherited coins.
