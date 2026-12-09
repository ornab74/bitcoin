# Design: owner-opt-in recovery with advisory NAZA evidence

## Current phase and retained baseline

The current implementation is a **private history-preserving split** of Bitcoin Core v32.1 at commit `f0de87f040621468b956f01f526a43a010310501`, with private PSBT wallets, bounded fee replacement and owner-opt-in recovery. Phase 2 introduced activation, transaction/signature domains and advisory certificates. Phase 3 added private PSBT v0/v2 and independent unsigned-intent inspection. Phase 4 added explicit same-inputs/one-change fee proposals, a separate fee comparison and refreshed intent acknowledgements. Phase 5 uses existing P2WSH/Miniscript conditions for immediate owner spending or delayed two-of-three recovery, without another native patch. Actual current execution is in [VALIDATION.md](VALIDATION.md); [RECOVERY_PROTOCOL.md](RECOVERY_PROTOCOL.md) specifies the new profile. Earlier protocols retain their historical phase-specific rules and coverage statements.

Phase 1 provided the narrowly patched regtest transport, source controller, experiment records, ordinary transaction anchors, and local mesh. Those tools remain available. Its transaction consensus was unchanged from upstream regtest; that statement applies to the baseline, not to a configured phase-2 split at or after activation. The old overview and validation are preserved in [BASELINE_README.md](BASELINE_README.md), [BASELINE_VALIDATION.md](BASELINE_VALIDATION.md), and [baseline-validation.json](../baseline-validation.json).

The phase-2 overview/results remain in [PHASE2_README.md](PHASE2_README.md), [PHASE2_VALIDATION.md](PHASE2_VALIDATION.md), and [phase2-validation.json](../phase2-validation.json). Phase-3 records remain in [PHASE3_README.md](PHASE3_README.md), [PHASE3_VALIDATION.md](PHASE3_VALIDATION.md), and [phase3-validation.json](../phase3-validation.json). The preceding phase-4 overview, design, requirements and validation are preserved in their `PHASE4_` snapshots and [phase4-validation.json](../phase4-validation.json). Earlier patches, locks and execution evidence remain intact. The fifth increment uses the unchanged four-patch source and binaries, with a separate lock for its 12 runtime helpers.

The source [post](https://x.com/graylanj/status/2129783170790834206) resolved to the [recorded Space](https://x.com/i/spaces/1evZRBJpkedoBm). The complete recording was recovered and transcribed locally. Its SHA-256 is `eae531e8a9f24bf46e8d7ad9f075f9cdebe273c5221d9991a1f987c8c92790a3`. The ASR transcript is not human-verified or speaker-diarized. [REQUIREMENTS.md](REQUIREMENTS.md) distinguishes source statements from our concrete engineering decisions; the recording did not supply this exact wire protocol or establish nonlocal private-key access.

## Architecture and trust boundaries

| Component | Responsibility | What its result establishes |
| --- | --- | --- |
| `forkctl.py` | Pin, verify, patch and build the original baseline | Selected upstream identity and exact baseline patch state |
| `splitctl.py` | Prepare a separate split checkout, verify the lock, build and run the native scenario | Exact split source and observed native behavior |
| `psbtctl.py` | Retain the two-patch source, prepare/verify/build a separate three-patch checkout and require named native workflow checks | Exact wallet-increment source and completion of the requested recorded workflow |
| `feectl.py` | Retain earlier source stages, prepare/verify/build a separate four-patch checkout and require native replacement/fee-review/advisory evidence | Exact fee-increment source and completion of the requested bounded workflow |
| `recoveryctl.py` | Verify the unchanged fee-stage source and 12 locked helpers; run the fixed isolated recovery scenario | Exact selected source/executable identities before and after the observed run |
| `recovery_policy.py` | Construct public recovery policies and compare bounded unsigned sweeps with explicit trust choices | Exact script/profile/conditional-fee predicates; no maturity, owner authorization or current-chain validation |
| Recovery integration scenario | Import the selected descriptor, sign through separate local wallets, exercise maturity/reorganization and commit a recovery-intent certificate | Actual native spending branches and chain observations on the owned private test nodes |
| `split_manifest.py` | Bind parent network/genesis, height, checkpoint, nonce, fixed rules and upstream pin; derive a nonzero chain identity | Internal launch-description integrity; checkpoint existence still requires a node |
| Native split patch | Envelope, signing domain, contextual block/mempool rules, wallet and mining integration | Transaction/block validity under the configured private protocol |
| Private PSBT patch | Preserve C in v0/v2 and check the independently configured H/F/C tuple at guarded wallet RPCs | Correctly bound wallet operations under the observed native chain context |
| `psbt_review.py` | Parse bounded private containers, compare the trusted manifest and reconstruct unsigned bytes | Structural/intent checks and labeled UTXO evidence; no script, signature or current-chain validation |
| `fee_review.py` | Compare a selected original and unsigned candidate under explicit original intent, fee-source index and two fee caps | Exact same-inputs/one-change relation and conditional fee predicates; no owner authorization or live replacement decision |
| `psbt_advisory.py` | Bind hybrid reviewer assertions to the independent unsigned-intent digest | Stateless authentication of an advisory statement, without durable acceptance or owner authority |
| `naza_adapter.py` | Hash original export bytes and bind them to a declared context without filling unknown producer/model fields | Identified input bytes, strict schema and retained provenance |
| `naza_attest.py` | Require hybrid reviewer signatures and track advisory replay/conflict state | Authentication of a scoped reviewer assertion under externally trusted keys |
| Native NAZA anchor | Commit exact certificate bytes, then check output, active-chain membership and Merkle proof | Inclusion of those bytes in the node's observed private chain |

The consensus path contains no model execution, HTTP request, external service dependency or live engineer vote. Spending authority follows the actual script, including a recovery quorum only where an owner has funded that branch. Nodes enforce the fixed rules; miners propose blocks under inherited proof of work. A certificate's presence, absence, score or disagreement does not change transaction validity.

## Activation, history and transaction identity

The regtest-only configuration is the all-or-none tuple `-labsplitheight`, `-labsplitanchor`, and `-labsplitchainid`. Both Python and native code bound `H` to `1..2147483646`. The persistent datadir marker refuses a tuple change. The manifest binds the exact block hash `F` at `H - 1` and derives a fixed chain identity from canonical manifest data and a nonce.

Before `H`, historical transaction semantics and hashes remain unchanged, and domain-bearing transactions are forbidden. At or after `H`, every transaction, including coinbase, requires the selected nonzero domain, and the branch must contain the exact checkpoint `F`. Within that ancestry, inherited proof-of-work fork choice remains. All inherited UTXOs retain their original amounts, scripts and outpoints. No new genesis or UTXO redistribution occurs.

The mandatory envelope uses flag `0x02` as a **private experimental convention**, not a standardized Bitcoin extension. Its 32-byte domain follows any script witnesses and precedes locktime. The field remains in no-witness serialization and txid; it is not witness-only metadata. A declared zero domain and unknown flags are rejected. Wallet accounting includes 34 base bytes for the domain plus marker/flags, avoiding duplicate witness-marker overhead.

The rule is enforced from `ConnectBlock` as well as appropriate early checks and mempool admission. This covers reindex paths that skip some early contextual checks. The mempool evaluates the next candidate height, and activation/reorganization handling revalidates incompatible entries. The recorded scenario exercised those transitions and retained the valid chain after `-reindex-chainstate`.

## Replay separation and signing support

The original parser rejects unchanged fork encoding; the activated fork rejects original-format transactions. For paths requiring a checked owner signature, a tagged outer digest binds the chain identity, signature version and exact upstream signature digest. It covers legacy ECDSA, SegWit v0 and Schnorr key/script digest paths, including cached ECDSA returns and legacy SINGLE-one. The upstream inner sighash semantics are retained; there is no new Taproot sighash-byte bit.

This design separates raw replay and reuse of a checked signature. It cannot prevent an independently reconstructed spend already permitted by a signature-free inherited script or specified upgrade path. The pilot does not silently freeze such outputs or assign engineer keys to them. Transaction signatures remain ECDSA/Schnorr; the advisory ML-DSA profile is not a replacement spending scheme.

The pilot supports internal regtest mining and has exercised actual legacy, SegWit v0 and Taproot key-path transfers. Phase 3 adds domain-preserving private PSBT v0/v2 creation, funding, signing, combination and finalization, including two local signer wallets for multisig. Tapscript coverage includes phase-2 digest-level unit cases. External `getblocktemplate` remains refused; IPC is disabled. Historical standard PSBT construction remains supported. External/hardware signing is explicitly outside this private profile.

## Private PSBT intent and native context

The private container starts with `lpsb\xff`. Its mandatory global context records version 1, H, F and C in a fixed 69-byte value. Distinct magic prevents an ordinary PSBT implementation from silently interpreting a transaction whose signing domain it does not understand. The native object retains the context as first-class state, so both v0 and v2 reconstruction preserve C through signing and extraction. Merely carrying an optional unknown field would not satisfy this property.

Native creation/funding obtains context from the configured node. Wallet and descriptor processing, UTXO updating and finalization compare the entire received tuple to the eligible observed next-block context and verify active checkpoint ancestry. A reorganization can remove eligibility. The check is an observed state snapshot; it does not make a signature expire or hold chain state fixed through eventual broadcast. Consensus and mempool validation remain separate admission gates.

Combination checks full context before mutation. Its inherited v2 unique ID normalizes sequences, so it cannot replace the separate unsigned-intent digest. Private joins accept unsigned v0 only; signed/final fields, Taproot signatures and MuSig2 nonce state are refused. Finalization verifies completed input scripts after assembly instead of treating a supplied final field as proof of validity. Automatic sending, automatic fee-bump signing/broadcast and private external signing remain refused. The fourth increment adds the separate bounded unsigned `psbtbumpfee` path below.

The independent inspector accepts private v0/v2 under a bounded profile and an independently expected manifest digest. It preserves actual input sequences and locktime in the unsigned-intent identity. It also hashes the exact container separately; a signature addition may preserve intent while changing the container hash. Unknown signing metadata is identified as opaque. A supplied full previous transaction can bind an amount to its txid, but cannot establish active-chain inclusion or unspent status. Witness-only amounts are labeled unverified and do not produce a claimed verified fee.

The NAZA advisory verifier recomputes unsigned intent for the received private container and requires the independently trusted registry/context/height interval. Owner signatures do not create reviewer authority, and reviewer signatures do not create owner authority. This binding uses stateless certificate authentication; durable sequence consumption remains a separate application choice using the existing replay ledger. [PSBT_ADVISORY.md](PSBT_ADVISORY.md) specifies the exact identity mapping and artifact schema.

## Bounded fee proposals and refreshed intent

The private fee RPC requires an explicit fee rate and caller-designated original output index. The output must be wallet-owned, the original must be observed in the current mempool, and the active configured context must be eligible. The original transaction stores C only; H/F are supplied by trusted node configuration. A received container cannot establish either ownership or launch trust.

The native construction preserves version, locktime, ordered outpoints and actual sequences, adds no inputs, and changes only the designated output. If retained, its script/index stay exact and its amount decreases. If removed, every other output retains its script, amount and relative order. A final structural postcondition enforces those restrictions after the inherited transaction-building machinery runs. Missing or insufficient designated change does not trigger broader coin selection.

The result is a fresh private v0/v2 PSBT with no copied owner signatures, final fields or MuSig2 nonce state. The operation does not sign, broadcast or mark a replacement committed. State is checked before construction and again before return; the guards do not reserve the original or hold the mempool/chain fixed through later signing. Full-RBF admission policy is a node policy layer and remains distinct from these narrow wallet rules and consensus.

The independent comparison requires separately selected manifest and original-intent digests, the fee-source index, and maximum additional/total fees. It accepts exact same-index reduction or exact-index deletion. Supplied previous-output claims must agree across containers, and complete absolute fee review requires full txid-bound prior transactions. Missing evidence yields an incomplete policy result. Offline byte consistency neither establishes owner authorization nor replaces native admission.

The native scenario retains exact RPC proposals separately from review/signing containers enriched with the known local funding transaction. The raw Taproot proposal's witness-only value evidence remains incomplete for offline absolute fees; adding the full previous transaction changes container bytes while preserving unsigned intent. Native admission supplies the separate current-chain and owner-script validation.

A fee change alters the unsigned-intent identity. The old NAZA acknowledgement fails exact-intent binding; a fresh certificate can acknowledge the new intent and survive owner signatures that preserve it. The fresh certificate does not automatically authenticate the independent comparison report or fee caps. Clearing signature state and requiring a new owner workflow does not imply universal cryptographic invalidation of every inherited sighash mode. [FEE_REVIEW_TOOL.md](FEE_REVIEW_TOOL.md) specifies inspection and [FEE_REVIEW.md](FEE_REVIEW.md) separates source review from observed execution.

The recorded original and replacement acknowledgements use separate locally generated demo registries. Each certificate is checked against its own explicitly selected registry; the run does not establish persistent independent reviewer membership or authorize registry rotation. A separate on-chain transaction commits the exact fresh certificate bytes, avoiding a circular commitment inside the reviewed replacement itself.

## Owner-opt-in recovery

The selected descriptor is `wsh(or_i(pk(O),and_v(v:older(D),multi(2,R1,R2,R3))))`. The public policy preserves the owner/recovery roles and recovery-key ordering, with delay `D` in 1..65,535 blocks. The independent builder validates compressed curve points, refuses duplicate or opposite-parity roles, emits the exact CSV-`VERIFY` template and derives its P2WSH scriptPubKey. These structural checks do not establish independent custody. The policy digest contains no chain identity; the proposal review separately pins the complete manifest and policy.

An owner-authorized funding transaction opts an output into the script. The immediate branch requires the owner signature. The delayed branch requires two committed recovery-key signatures plus inherited CSV and relative-locktime conditions. No existing output acquires this right through a policy file, software upgrade or NAZA statement. Recovery membership is the set in the funded script; changing it requires a valid spend to a new output.

For funding at height `h`, the first eligible recovery block is `h + D`; mempool policy considers the next candidate block. The native run observed funding 104, delay six, refusal at tip 108 and eligibility at tip 109 for inclusion at 110. Reconfirming the same funding at 105 shifted eligibility to 111. A reorganization evicted the pending immature recovery, and all five exercised spends were confirmed after reindex.

The delay measures active-chain confirmation age. It is not an inactivity detector, key-loss proof, wall-clock timer or challenge period that begins with a recovery request. After maturity, both branches remain available. The native run validated an owner-signed alternative for the same outpoint at the maturity boundary without broadcasting it; no owner priority or race outcome is inferred. A recovery quorum can authorize arbitrary destinations under the script, so an offline expected-destination/fee check does not create a covenant.

The independent recovery review is a one-input/one-output sweep profile with version 2, locktime zero and exact owner (`0xfffffffd`) or recovery (`D`) sequence. The caller independently selects manifest, policy, outpoint, destination, requested branch and fee cap. Exact witness script and full txid-bound parent evidence are required for complete approval. Witness-only or missing parent values remain incomplete; conflicts are refused. Reports explicitly leave maturity, final branch, unspent status, signatures and native admission unverified.

The unsigned transaction does not select the final witness branch. The native scenario inspects actual owner/recovery selectors and uses only the selected recovery wallets' partials for recovery finalization. Its fresh hybrid certificate authenticates unchanged recovery intent before/after signing; it does not automatically attest the policy JSON, requested branch, fee cap or maturity. The separate anchor commits the certificate after the exercised reorganization. [RECOVERY_PROTOCOL.md](RECOVERY_PROTOCOL.md) defines accepted/refused cases and [RECOVERY_REVIEW.md](RECOVERY_REVIEW.md) records focused review.

## NAZA evidence, reviewer membership and disagreement

The inspected [NAZA revision](https://github.com/ornab74/naza/tree/65914e1a5f950f8a6b43811bfd54c792ce8c4cd1) exports `input`, `prompt`, `result`, and an unzoned timestamp. It does not authenticate the producer, inference revision, model hash, seed or backend. No original installer/model/runtime was executed. The clean independent adapter does not copy that GPL runtime into Bitcoin Core; see [NAZA_SOURCE_REVIEW.md](NAZA_SOURCE_REVIEW.md).

The adapter's schema is separate from the original CHSH record schema. It preserves exact-byte identity, labels imported data `IMPORTED` and fixtures `SIMULATED`, and retains missing identity information as `UNKNOWN`. Inspected source revision is not relabeled as executed model provenance. A road-risk label has no established Bitcoin-threat meaning.

The implemented reviewer profile is three distinct configured signers from four key pairs. Every counted signer must provide both Ed25519 and ML-DSA-65 signatures over the same scoped review statement. The registry digest and expected context must be selected independently by the verifier. Repeated/unknown signers, signature failures, wrong context, changed registry/epoch, and out-of-interval statements are rejected. A supplied registry cannot authenticate itself.

Pure authentication does not consume a sequence. Stateful acceptance uses SQLite, with consumed body digests and sequence high-water marks per reviewer and purpose. Replays fail. Authenticated same-sequence conflicting statements quarantine the registry epoch; subsequent acceptance fails until an operator explicitly installs a new trusted epoch and state. Invalid signatures cannot cause that quarantine. Missing evidence grants no acceptance or authority.

The demonstration used real hybrid signatures over synthetic evidence and generated the four key pairs in one process. It did not establish four independent human reviewers. Normal restart persistence and concurrent acceptance were tested; administrative rollback, power loss and endpoint compromise were not solved. [NAZA_CERTIFICATES.md](NAZA_CERTIFICATES.md) specifies the profile and state boundaries.

## Meaning of the two anchor formats

| Format | Phase and committed material | Signing path |
| --- | --- | --- |
| `ORL1` plus 32-byte digest | Baseline illustrative experiment record; its domain-separated canonical record commitment | Ordinary baseline Bitcoin/PSBT workflow |
| `NZAR` plus 32-byte hash | NAZA certificate file, SHA-256 of exact file bytes including its final newline | Phase-2 raw transaction or phase-3 private PSBT workflow; same fork signature digest |

Both payloads are 36 bytes in a zero-value OP_RETURN. The full record/certificate stays off-chain. Native workflows check exactly one matching output, active-chain membership and Core's transaction Merkle proof. The phase-2 [receipt](../examples/naza-split/native-anchor-receipt.json) belongs to its authoring chain. The phase-3 [wallet bundle](../examples/psbt-wallet/) records a new chain and new receipts.

An advisory about a transaction is anchored by a separate transaction. Otherwise a certificate committing to the same transaction that contains the certificate hash would require circular construction. The executed phase-3 workflow acknowledged a funded v2 intent, verified the same advisory after owner signing, then mined the certificate commitment in a separate private v2 spend and rechecked the proof after reindex.

Receipt verification is an application rule. The native split validates the envelope, ancestry and transaction conditions, but does not parse the certificate. A valid transaction can commit an invalid, expired or conflicted certificate. Independent advisory verification supplies that decision. Inclusion proves neither physical truth nor producer identity, and does not override ledger quarantine.

## Retained phase-1 illustrative model

The recording discusses nonlocal information systems but does not specify these CHSH equations or a PR-box protocol. Phase 1 selected an illustrative model from the Nonlocal Oracle Lab skill. For binary settings and outputs, `S = E00 + E01 + E10 - E11`, with visibility `v` and oracle strength `eta` between zero and one:

| Branch | Analytic expected CHSH | Required provenance |
| --- | --- | --- |
| Null | `0` | `SIMULATED` |
| Physical correlation model | `2 * sqrt(2) * v` | `SIMULATED` |
| Declared PR-box mixture | `(1 - eta) * 2 * sqrt(2) * v + 4 * eta` | `ASSUMED-IMPOSSIBLE` |

The quantum bound is `2 * sqrt(2)` and algebraic bound is `4`. At zero oracle strength the samples match the physical branch, while provenance remains `ASSUMED-IMPOSSIBLE`. The centralized classical sampler knows both settings; it is not a physical Bell experiment. It supplies no evidence of faster-than-light messaging, hidden observations, private-key access or mining advantage. This illustrative model does not enter current consensus or certify NAZA predictions.

The retained baseline schema binds its records to the lab, regtest, recording hash, URL, model version, seed and bounded parameters. Decimal results are strings. Strict validation rejects floats, NaN, duplicate keys, unknown fields, changed provenance, inconsistent counts and non-replaying samples. Integrity comparison needs a separately retained expected commitment; a recomputed self-hash alone is not authentication.

The baseline three-node ring demonstrated local relay and tip convergence. It was not a phase-2 large-network or partition/rejoin benchmark. Its single-node controllers use task-owned state, loopback RPC and cookie credentials; the mesh uses explicit loopback peers. Those historical operating boundaries remain in the baseline documentation.

## Completion boundary and future choices

The work resolves the requested private fork mode, deterministic validity change, replay-domain construction, advisory membership/disagreement policy and a concrete private wallet workflow. The fourth increment added bounded fee proposals. The fifth adds explicit owner-funded recovery spending conditions and their native demonstration using the unchanged script rules. Current execution and limitations are recorded in [VALIDATION.md](VALIDATION.md), while earlier successful runs retain their historical records. They do not establish the recording's entire proposed redesign or physical claims.

Public deployment still requires selected public parameters, complete historical validation, independent consensus review, third-party wallet/signing-device and external-mining interoperability, broader network/reorganization analysis, and a release/signing trust process. The private dialect is not a standardized interoperability format. Inherited difficulty assumptions would need explicit liveness review before a public split. No new public economics, premine, airdrop or balance reassignment was chosen.

The selected recovery profile is implemented, while stronger recovery constructions, independent-custodian operation, production backup procedures and post-quantum spending remain separate work. Its native spending keys remain classical secp256k1 keys. Neither a NAZA score nor an engineer certificate creates emergency authority over inherited funds.
