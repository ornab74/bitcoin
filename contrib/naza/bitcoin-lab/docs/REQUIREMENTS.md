# Source-linked requirements and current implementation decisions

## Recovered evidence and interpretation

The [original post](https://x.com/graylanj/status/2129783170790834206) was recovered through its linked [recorded Space](https://x.com/i/spaces/1evZRBJpkedoBm). The complete audio lasts 34 minutes 7.595 seconds. Local automatic transcription produced 371 segments; 59 triggered heuristic uncertainty flags. Those flags are not a complete error detector. No manual listening verification or speaker diarization was performed.

Audio SHA-256: `eae531e8a9f24bf46e8d7ad9f075f9cdebe273c5221d9991a1f987c8c92790a3`. This identifies source bytes without verifying the spoken claims. Timestamps below refer to that audio and its automatic transcript.

The original public NAZA reference was followed by phase-2 inspection of [commit 65914e1a5f950f8a6b43811bfd54c792ce8c4cd1](https://github.com/ornab74/naza/tree/65914e1a5f950f8a6b43811bfd54c792ce8c4cd1). An independent adapter and hybrid review-certificate workflow are now implemented. No original installer or model was executed, and imported road-risk labels are not evidence of nonlocal capabilities or calibrated Bitcoin-threat detection.

The mappings below are engineering translations, not claims that the speaker specified these algorithms or approved a public protocol. Phase 1 established the development baseline. Phase 2 implemented the requested history-preserving split with activation/replay protection and advisory NAZA inputs. Phase 3 added explicit private wallets and intent-bound advisories. Phase 4 added bounded fee proposals, independent comparison and refreshed intent acknowledgement. Phase 5 selects existing-script owner-opt-in recovery with precommitted keys and a block delay, plus independent policy/proposal inspection and actual native validation. Earlier successful phases retain their original records, including the [phase-4 overview](PHASE4_README.md), [requirements](PHASE4_REQUIREMENTS.md) and [validation](PHASE4_VALIDATION.md).

## Evidence-to-implementation mapping

| ID | Recording evidence | Current engineering translation | Remaining boundary |
| --- | --- | --- | --- |
| `REQ-001` | **01:55–03:27:** individual participation, code inspection, running software oneself | Pinned Core source, four exact sequential patches, preserved earlier stages, guarded controllers, independent intent/fee inspection, public evidence and reproduction commands | No claim that mining concentration is eliminated |
| `REQ-002` | **12:49–13:07; 20:08–20:28:** redesign infrastructure beyond algorithm substitution | Separate consensus, manifest, evidence, reviewer, private PSBT wallet and native-chain validation components; implemented private history split | The entire proposed security redesign and public operation remain broader than this increment |
| `REQ-003` | **18:20–18:41:** classical hardware and eventual approximately 8 GB phone operation | Standard-library source/evidence tools, native local node, optional real hybrid-signature provider | Phone compatibility, memory and throughput require actual benchmarks |
| `REQ-004` | **18:43–18:58:** mesh, decentralization, shared consensus, detection | Phase-1 three-node ring; phase-2 independently validating native nodes with checkpoint/domain rules and inherited PoW | No new AI attack predictor, large-network benchmark or phase-2 partition/rejoin result |
| `REQ-005` | **21:22–21:33:** experimental prediction tests | Retained reproducible experiment model plus explicit imported/synthetic NAZA provenance and review receipts | CHSH remains our illustration; no supplied color-prediction dataset or physical validation |
| `REQ-006` | **28:13–28:31:** engineers building nonlocal information systems to secure Bitcoin | Four configured reviewer key pairs, three-of-four hybrid advisory threshold, bound context, replay tracking/conflict quarantine, and stateless acknowledgement of exact unsigned wallet intent | Keys were generated in one process; no independent human governance or spending authority was demonstrated |
| `REQ-007` | **26:36–26:46:** reference to an existing NAZA implementation | Pinned source review, clean versioned export adapter, real Ed25519/ML-DSA-65 review signatures and native certificate anchor | No original model execution; producer, model identity and physical claims remain unverified |

At **32:19–32:27**, the speaker names the theory “non-locality information theory,” or NLIT. This is source-defined research terminology. Assertions of nonlocal key access, universal cryptographic failure, predictive protection, or effects on particular people are not established by this audio. They do not authorize changes to funds or constitute authenticated sensor evidence.

## Decisions requested in the continuation

### 1. Define what changes transaction or block validity

**Implemented:** regtest-only activation uses fixed height `H`, exact parent checkpoint `F` at `H - 1`, and nonzero chain identity `C`. Below `H`, a domain-bearing transaction is rejected and historical rules remain. At or after `H`, every transaction, including coinbase, needs the exact domain, and block ancestry must contain `F`. Owner signature verification uses a chain-bound outer digest for every applicable signature path.

The wire flag `0x02` is a private convention, not a standardized Bitcoin extension. Missing or conflicting NAZA evidence has no effect on these deterministic rules. The accepted/rejected matrix and exact wire/digest construction are in [SPLIT_PROTOCOL.md](SPLIT_PROTOCOL.md). Native source enforces the rule through block connection, mempool transitions and reindex.

### 2. Define authenticated inputs, membership and authority

**Implemented:** the adapter commits exact export bytes and explicit context without upgrading unknown producer/model information. Four configured reviewer key pairs form a fixed registry; three distinct signers must each satisfy Ed25519 and ML-DSA-65 verification. The verifier separately trusts a registry digest and expected context. The demonstration proves key-based authentication, not four independent people.

Missing evidence grants no advisory acceptance. Malformed inputs, wrong context, wrong registry/epoch, insufficient quorum and either failed signature are rejected. Stateful acceptance rejects repeated bodies and stale sequences. Authenticated same-sequence disagreement persists a quarantine of that registry epoch; installing a new trusted epoch requires an explicit operator action. Local state does not independently resist administrative rollback.

**Authority boundary:** full nodes and inherited proof of work continue to determine consensus. Spending follows each output's actual script. Advisory reviewers cannot activate, select tips, freeze, recover or spend inherited coins. Phase 5 implements a separate owner-opt-in output policy: the owner retains an immediate branch and two of three precommitted recovery keys obtain a delayed spending right. That right comes from the funded script, not advisory membership or an engineer declaration.

### 3. Select the chain mode and activation/replay treatment

**Implemented:** a history-preserving private regtest split inherits the actual pre-activation history and UTXOs. It does not create a new genesis, snapshot distribution or rewritten UTXO namespace. Mandatory encoding separates exact-byte replay; final signature-domain binding prevents reuse of required checked owner signatures after adding/removing the envelope. Inherited unsigned paths retain their actual conditions and are outside that signature-based protection.

The recorded integrated run activated at private height 104 and checked inherited output value/script, required-signature rejection in both directions, actual fork spends, reorganization and reindex. No mainnet history or public chain launch occurred. Public height/checkpoint, economics and operating parameters remain unselected.

## Established phase-2 consensus acceptance criteria

| Feature | Observable criterion | Observed evidence |
| --- | --- | --- |
| Source workflow | Pinned source and both patches match; baseline remains intact; unrelated/staged edits and symlink paths are refused | 27-path lock verification; 19 split-controller tests within the 113-check Python suite |
| Manifest | Fixed schema/rules, derived identity and strict height/checkpoint fields; inconsistent or altered manifest rejected | 14 manifest tests; actual native manifest used by the integrated run |
| Historical continuity | Same historical prefix and inherited outpoint/amount/script before activation | Native shared-prefix and inherited-UTXO check |
| Activation | Reject premature domains, missing/wrong domains and wrong parent checkpoint; include coinbase | New native unit cases and functional activation checks |
| Replay separation | Original parser rejects fork bytes; signed envelope injection/stripping fails where a signature is required | Actual baseline/fork native checks |
| Wallet/transition behavior | Raw funded/signed transfers, mempool boundary/reorg handling, valid reindex and tuple persistence | Native legacy, SegWit v0 and Taproot key-path scenario; explicit unsupported-operation checks |
| Evidence import | Exact original-byte digest, context binding, retained provenance/unknowns | 15 adapter tests; integrated payload labeled `SIMULATED` |
| Advisory authentication | Three distinct reviewers, both algorithms, trusted registry/context and scoped replay state | 24 real cryptographic/state tests and integrated certificate report |
| Native certificate anchor | Exact 36-byte `NZAR` output, certificate file hash including newline, active-chain status and proof | Actual private transaction receipt; proof rechecked after reorg/reindex |
| Process ownership | All native nodes started by the scenario stop before success | Both native reports confirm cleanup |

The phase-2 observed totals were **113 standard-library tests**, **24 real cryptographic/state tests**, **9 selected CTest suites including 7 new split cases**, **18 native-only checks**, and **20 integrated checks**. Those two functional scenarios overlap and are not 38 independent cases. [PHASE2_VALIDATION.md](PHASE2_VALIDATION.md) identifies the historical logs and limits. Phase-3 results are reported separately below and in the current validation record.

## Phase-3 wallet acceptance criteria

The private wallet workflow implements the following requirements without adding a new consensus or owner-authority rule:

| Area | Required behavior | Observed evidence |
| --- | --- | --- |
| Explicit dialect | Private `lpsb` magic and required 69-byte H/F/C context; standard software must not silently interpret the private transaction | Native baseline rejects private magic; missing context and standard-magic downgrade are refused |
| Reconstruction | Preserve C for private v0 and v2 in funding, signing, conversion, combination and extraction | Actual legacy, SegWit v0, Taproot key-path and local 2-of-2 multisig transactions accepted and mined |
| Current native context | Guard processing/finalization with independently configured tuple, observed next-block height and active checkpoint ancestry | Wrong H/F/C and preactivation/reorganization cases refused |
| Input evidence | Preserve previous-transaction domains and reject inconsistent full/witness UTXOs | Native contradictory-UTXO refusal plus independent parser checks |
| Finalization and mutation | Verify final fields; refuse signed private joins and mixed contexts; v0 unsigned joins only | Native invalid-final-script, join and combination cases exercised |
| Independent intent | Require expected manifest digest; distinguish exact container from unsigned intent; do not authenticate opaque metadata | Nine native containers compared with independently reconstructed identities; inspector tests and explicit unverified fields |
| Advisory binding | Both reviewer algorithms, separately trusted registry/context, unchanged actual unsigned intent | Real hybrid advisory verified before and after owner signing; spending/consensus authority remain false |
| Noncircular anchor | A different transaction commits the reviewed transaction's certificate file hash | Separate private v2 anchor mined; proof verified after reindex |
| Unsupported paths | Refuse active automatic sending/fee bumping and private external signing | Source guards reviewed; sendtoaddress and psbtbumpfee refusal exercised |
| Compatibility and cleanup | Retain ordinary PSBT operation and stop owned nodes before reporting success | Pinned upstream `rpc_psbt.py` passed; integrated report confirms cleanup |

The phase-3 integrated workflow recorded **24 true checks**, including its aggregate completion marker. It produced **nine** private vectors. Its results also included **10 passed native suites**, **156 standard-library tests**, **30 real cryptographic/state tests**, the successful ordinary `rpc_psbt.py` run, and **20 true inherited-regression checks**. These counts are different evidence units, not additive measures of correctness. [PHASE3_VALIDATION.md](PHASE3_VALIDATION.md) preserves the actual historical logs. The exact format, context trust and supported operations at that stage are in [PSBT_PROTOCOL.md](PSBT_PROTOCOL.md); source findings and limits are in [PSBT_REVIEW.md](PSBT_REVIEW.md).

## Phase-4 fee replacement acceptance criteria

Phase 4 implemented a bounded unsigned fee proposal. It extends the private wallet workflow without changing consensus or reviewer authority.

| Area | Required behavior | Evidence boundary |
| --- | --- | --- |
| Explicit selection | Require a fee rate and original wallet-owned fee-source index | Caller selection does not prove historical change intent |
| Exact construction | Preserve H/F/C, domain, version, locktime, ordered outpoints/sequences and every other output | Only same-index amount reduction or exact deletion is allowed; no new inputs or recipient override |
| Current original | Observe the selected original in the current mempool and eligible configured ancestry; recheck before return | These observations do not reserve state through signing/broadcast |
| Unsigned proposal | Return private v0/v2 without copied owner signatures, final fields or nonce state | Fresh owner workflow; no universal claim about all sighash modes |
| Independent trust | Require expected manifest and original-intent digests, selected index and two caps | Original/candidate files cannot authenticate their own trust selection |
| Conditional fees | Full txid-bound previous transactions for complete fee result; contradictory evidence rejects | Witness-only or missing values remain incomplete; unspent/chain state remains unverified |
| Actual replacement | Owner signs explicitly; native admission removes the original and the replacement is mined | Mempool policy remains distinct from consensus and offline review |
| Refreshed advisory | Old-intent certificate fails; fresh replacement certificate survives owner signing of unchanged new intent | Candidate identity authentication does not automatically attest fee caps or the comparison report |
| Compatibility and preservation | Ordinary fee RPCs retain upstream behavior; prior stages/evidence stay separate | No old successful run is counted as execution of the fourth patch |

Phase-4 source review and execution are in [FEE_REVIEW.md](FEE_REVIEW.md) and [PHASE4_VALIDATION.md](PHASE4_VALIDATION.md). The protocol remains in [FEE_PROTOCOL.md](FEE_PROTOCOL.md), and the independent review contract in [FEE_REVIEW_TOOL.md](FEE_REVIEW_TOOL.md). That native fee scenario recorded 22 true check entries, the updated phase-3 wallet regression recorded 24, and the ordinary upstream fee compatibility run passed. Independent inspection rechecked 16 vectors and three fee comparisons. The complete build and 11 selected native suites passed. Its consolidated suites passed 193 standard-library and 30 real cryptographic/state cases. Those are separately identified historical results, not additional fresh recovery execution.

## Phase-5 owner-opt-in recovery acceptance criteria

The continuation selects a concrete existing-script recovery policy. It introduces no fifth native patch or new consensus rule. [RECOVERY_PROTOCOL.md](RECOVERY_PROTOCOL.md) fixes the accepted/refused profile and authority; [VALIDATION.md](VALIDATION.md) records current execution.

| Area | Required behavior | Observed evidence and limit |
| --- | --- | --- |
| Explicit opt-in | Fund the exact P2WSH policy through a valid spend | Five actual outputs were funded; other inherited scripts were not rewritten |
| Public policy | Immediate owner or CSV-delayed two-of-three recovery; four valid distinct roles; ordered recovery keys; delay 1..65,535 blocks | Independent script derivation matches native descriptor output; structural key checks do not prove custody independence |
| Owner branch | Owner can spend before recovery maturity | Private v0/v2 cases mined at height 105, before initial recovery eligibility 110 |
| Recovery quorum | One signer or duplicate partial cannot satisfy threshold; two different committed keys can | Actual separate local signer wallets combined; final false witness branch checked |
| Native maturity | Candidate inclusion height equals active funding height plus delay | Funding104/delay6 refused at tip108 and accepted at tip109 for block110 |
| Reorganization | Funding reconfirmation changes age and invalidates stale maturity assumptions | Same funding reconfirmed at105; pending recovery evicted, then admitted for111 and confirmed after reindex |
| Mature owner access | Immediate branch persists once recovery is eligible | Conflicting owner alternative passed native eligibility; not broadcast, so no race winner is asserted |
| Independent review | Require manifest/policy pins, exact outpoint/destination/branch and maximum fee | Six complete one-input/one-output proposal comparisons; missing full-parent data stays incomplete in tool tests |
| Branch distinction | Unsigned branch request does not claim actual final witness branch or maturity | Offline flags remain false; native final witness inspection supplies actual branch evidence |
| Advisory separation | Hybrid acknowledgement binds actual unsigned recovery intent | Verified before/after recovery signing; separate certificate commitment verified after reindex |
| Preservation | Existing native source/binaries unchanged; fixed controller paths and new report destinations | Twelve-helper source lock and pre/post executable hashes verified through canonical controller run |

The current consolidated suite passed **227 standard-library tests**, including 22 new policy-inspector and 12 recovery-controller cases. The canonical native run recorded **29 true check entries**, including its aggregate and two advisory markers, retained **19 containers** and **six proposal reviews**, and confirmed **five spending cases** after reindex. Prior 30 cryptographic unit/state tests and 11 selected CTest suites are preserved historical phase-4 results and were not rerun here; the native recovery run did perform fresh real hybrid verification.

The selected delay starts at funding confirmation, not owner loss or inactivity. After maturity the recovery quorum can race the owner and can authorize arbitrary destinations under the actual script. The profile provides no challenge window, owner priority, recovery destination covenant, automatic key rotation, independent-human custody proof or post-quantum spending condition.

## Retained baseline acceptance criteria

Phase 1 established reproducible source patching; task-owned loopback regtest operation; mature-coin transfer confirmation; deterministic experiment counts/commitment; strict schema/provenance validation; independent expected-commitment comparison; exact `ORL1` output/proof/active-chain checks; inactive-block rejection/restoration; and convergence of three local ring nodes. The original validation records preserve those observations and their timing.

Those baseline tests are still part of the standard-library suite, but the old native mesh/anchor runs do not count as testing later consensus/wallet changes. The old PSBT anchor workflow operates on the baseline. Phase-2 domain-bearing PSBT refusal was replaced by the phase-3 private dialect; the fourth patch adds a bounded unsigned fee proposal. Automatic private fee signing/broadcast and external `getblocktemplate` remain refused.

## Work remaining beyond the private pilot

Public deployment requires explicit public launch parameters, historical replay validation, independent consensus review, third-party signing-device/PSBT and external-mining interoperability, broad network/reorganization testing, and a release/signing trust process. The private format is not a standardized hardware-wallet format. Native Tapscript tests cover digests; exhaustive script-path wallet integration was not performed. The selected suites are not a full upstream suite or fuzz campaign.

Future prediction research needs identified datasets, controlled tests, calibrated observables, and authenticated producer/model evidence. The current synthetic demonstration establishes neither those results nor nonlocal physics. More durable reviewer state needs an explicit anti-rollback/recovery design, and independent human participation must be demonstrated separately. No phone-scale performance, global-network resilience, public monetary security, or automatic recovery result is claimed.
