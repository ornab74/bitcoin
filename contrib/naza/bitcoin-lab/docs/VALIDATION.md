# Validation: owner-opt-in recovery

## Current result

The phase-5 recovery profile passed the canonical controller-driven native run on the unchanged fee-stage binaries. The standard-library suite passed **227 tests**. The native run produced **29 true check entries**, **19 private transaction containers**, **six bounded proposal reviews**, and **five mined spending cases** still confirmed after reindex. All owned nodes stopped.

This increment introduces no native consensus patch and performs no new C++ build. It adds a public policy builder/inspector, a source/run controller and a native integration scenario. The four native patches, earlier locks and phase-4 evidence are preserved. [RECOVERY_PROTOCOL.md](RECOVERY_PROTOCOL.md) specifies the selected spending conditions; [RECOVERY_REVIEW.md](RECOVERY_REVIEW.md) records the focused implementation review.

## Evidence index

| Record | What it establishes |
| --- | --- |
| [Native integrated report](native-recovery/integrated-report.json) | Actual policies, transactions, native accept/refuse results, maturity observations, reorganization, reindex and cleanup |
| [Controller receipt](native-recovery/integrated-controller.json) | Selected command, helper/native source checks, exact executable identities and unchanged identities after the run |
| [Command](native-recovery/integrated-command.json), [result](native-recovery/integrated-result.json), [log](native-recovery/integrated.log) | Canonical wrapper invocation and process outcome |
| [Standard-library result](native-recovery/python-suite-result.json) and [log](native-recovery/python-tests.log) | Current 227-test result |
| [Independent post-run verification](native-recovery/independent-vector-validation.json) | Recomputed retained bytes, policy/proposal/intent relationships, raw witness shapes and real hybrid bindings |
| [Source verification](native-recovery/source-verification.json) | Preserved native source stages and recovery helper identity |
| [Phase-4 preservation](native-recovery/phase4-preservation.json) | Exact earlier overview, design, requirements and validation snapshots |
| [Public vectors](../examples/recovery-wallet/README.md) and [index](../examples/recovery-wallet/index.json) | Exact retained public container/evidence bytes and portable entry points |

Independent post-run verification passed against all 89 indexed public files. It reparsed 19 containers (six v0, thirteen v2), matched six complete proposal reviews, compared six unsigned/signed intent pairs, checked three partial-key combination groups and six raw sweep witness shapes, and performed two real hybrid advisory bindings at recorded height 112. It also checked the exact certificate hash, one matching zero-value `NZAR` output and recorded block-header hash. It did not repeat ECDSA script execution, live-chain/maturity or full Merkle validation; those checks belong to the native run. The [verification method](../integration/verify_recovery_vectors.py) is included for reproduction.

## Current checks and inherited checks

| Validation | Current phase result |
| --- | --- |
| Standard-library Python suite | **227 passed**: prior 193 plus 22 policy-inspector and 12 recovery-controller cases |
| Canonical controller-driven native recovery run | **Passed**, 29 true check entries including aggregate and two advisory entries |
| Current native execution time | Approximately 9.6 seconds including wrapper/source verification |
| Public private-PSBT containers | **19** retained and independently revalidated: six v0, thirteen v2 |
| Complete independent proposal reviews | **6**, recomputed in post-run verification |
| Independent intent/partial/witness checks | Six unsigned/signed pairs, three partial groups, six raw sweep shapes |
| Independently indexed public files | **89** exact matches to original run files |
| Actual owner/recovery spending cases | **5** confirmed on the final active chain after reindex |
| Mature owner alternative | Valid at the observed candidate height; **not broadcast** |
| Fresh hybrid advisory verification | Performed on unsigned and signed versions of one recovery intent; separate commitment verified after reindex |
| Prior cryptographic unit/state suite | **30 passed in phase 4**; not rerun here |
| Prior selected native CTest suites | **11 passed in phase 4**; not rerun here |

The source cryptographic modules and native code did not change. This distinction prevents historical results from being counted as fresh execution. Counts of suites, test cases, report markers, artifacts and transactions are different units. The selected native suites were never a claim that the entire upstream test suite passed.

## Source and executable identity

The upstream pin remains Bitcoin Core v32.1 at commit `f0de87f040621468b956f01f526a43a010310501`, tag object `94f59fa45ea443882655625f4a647608274453e2`. The existing `fee.lock.json` SHA-256 is `529004096313141fa9a9bee505c26e5dcfef545472e268a81a8cd97ffc6ace1f`.

The new recovery source lock binds 12 runtime helpers to that parent lock. Its SHA-256 is `498d7b9cc1541bcace41ae0bbdec6396b0c9c1acd02bc13b8b50118a57121103`. It adds no fifth patch and leaves the native stage named `fee`. The controller verifies the fixed helper set, preserved native sources, native test configuration, fixed binary paths and executable hashes before and after the scenario.

| Original executable used by the run | SHA-256 |
| --- | --- |
| Baseline `bitcoind` | `0e966f036e25c0e626acf4d17e908bce2aaa0e1803aa45a1aab751ad36557e97` |
| Fee-stage `bitcoind` | `cbaa298a20ac2ab223a85932da5671bbbbb2a0240ef545e3292037db738df33a` |
| Fee-stage `bitcoin-cli` | `6a643883509bbac47823d66b6349ea834e2b641307c9ff76ef3a595afee38d70` |
| Fee-stage `bitcoin-util` | `0a8e00aeb3db7309ca810730975aed8cadeb6839aea598020cdb24c99dbb617c` |

No native binary was rebuilt or transformed for this increment. The earlier optional binary checkpoint, `naza-fee-wallet-linux-x86_64.tar.gz`, remains 19,019,501 bytes with SHA-256 `823af9fe360b5a3127adeeadf9f2093cf923ddaa95dd8db3cf00ead2431aa68e`. Its stripping, loader/startup checks and runtime limits remain phase-4 evidence in [native-fee/packaging-validation.json](native-fee/packaging-validation.json). No new binary archive or cross-platform/reproducible-release claim is made.

## Actual spending and maturity observations

The canonical run opted five outputs of 800,000,000 sat each into the same public policy through an actual signed funding transaction. Funding initially confirmed at height 104; the selected block delay was six. The policy digest is `3d755ad3f50ad4fb5cf9ac2bfb5afe5f02ca0b0d49f370b21adb38d93ee2044a`.

| Case | Private version | Actual witness branch | Initial inclusion | Final inclusion after changed funding history | Fee |
| --- | ---: | --- | ---: | ---: | ---: |
| Owner | 0 | Owner | 105 | 106 | 1,000 sat |
| Owner | 2 | Owner | 105 | 106 | 1,000 sat |
| Recovery | 0 | Two recovery signatures | 110 | 111 | 1,000 sat |
| Recovery | 2 | Two recovery signatures | 110 | 111 | 1,000 sat |
| Reorganization recovery | 2 | Two recovery signatures | Pending before rollback | 111 | 1,000 sat |

The first two owner spends confirmed before recovery maturity. Each recovery signer wallet held one selected private key, with other descriptor keys public. Each individual partial and a duplicate combination of the same partial remained incomplete. Combining signatures from the first two recovery keys allowed native finalization. The demonstration does not exercise all three possible recovery-key pairs or establish independent human custody.

The native scenario inspected the final witness selectors and stack sizes. The owner examples used true (`01`) with three witness items; recovery examples used false (empty) with five. This establishes the actual demonstrated branch separately from the unsigned reviewer request.

At tip 108, both recovery transactions failed with `non-BIP68-final` for next-block inclusion at 109. At tip 109 they were admitted for inclusion at 110 and mined there. Version-one, too-short and disabled-sequence variants reached CSV and failed with a locktime error. The time-type variant failed earlier with `non-BIP68-final`; that result is not relabeled as an observed CSV type-check failure. Wrong transaction domain and wrong private-container activation context were also refused.

An owner-signed alternative spending the same outpoint as the v2 recovery case was independently reviewed and accepted by `testmempoolaccept` at tip 109. It was not broadcast. That observation demonstrates that owner eligibility persists once the delayed branch is also eligible; it does not test a mined race winner or assign the owner priority.

## Reorganization and reindex

The scenario queued a third recovery spend, the fifth exercised spending case, then invalidated the original funding block. The pending recovery transaction left the mempool. It mined an empty replacement block at 104 and reconfirmed the same funding transaction at 105. The funding txid stayed `e212cd5d54ae067e34dc80d342ce9a6f138cad21c1a2fe5b35c4f2232ceff179`; only its active-chain confirmation placement changed.

The new first eligible inclusion height was 111. At tip 109 the pending recovery was again refused; at tip 110 it passed. The three recovery transactions confirmed at 111, and the previously confirmed owner transactions were also present on the replacement active chain. After chainstate reindex, all five spending cases were confirmed. The final chain height was 112.

This is a controlled local invalidation/reconfirmation scenario. It is not a public network partition, proof-of-work competition benchmark, or demonstration that administrative observations cannot be rolled back.

## Advisory evidence

A fresh local three-of-four hybrid reviewer registry authenticated the recovery-v2 unsigned intent `1e659ac95b461bcb25b617fd27a038911b0d3cb6fa540e28befb08f322fb4db5`. Both its unsigned and recovery-signed containers verified as `AUTHENTICATED_INTENT_ADVISORY`.

The exact certificate-file SHA-256 is `c6f5ea618213627006c48dad16a95a2fca66482fc6cf4ba143fee9c5f1a249a0`. Separate transaction `c9b27fb9e390067c05cd066c762ad4c2f2fea43aeef6a7a72e4626100d5b498a` committed `NZAR` plus that hash in a zero-value output. The native run verified its exact output, active-chain membership and transaction proof after reindex.

Payload provenance is `SIMULATED`; cryptographic signatures are real. The original NAZA model was not executed. The certificate acknowledges the unsigned intent, not automatically the policy JSON, branch request, fee cap, owner loss or current maturity. It supplies no spending authority, and its stateless authentication does not consume durable replay-ledger state.

## Focused review and development corrections

Independent source review covered the policy parser, curve/role checks, exact script encoding, explicit trust pins, full-parent evidence and fee conditions, unsigned/final-state handling, subject binding and CLI boundaries. Controller review covered exact helper/source identity, fixed paths, no-overwrite destinations, post-run identities, required native evidence and authority limits. The native harness was reviewed for actual witness selection, off-by-one maturity, quorum incompleteness, reorganization, final active-chain checks and advisory separation.

Early development attempts corrected the inherited framework's `generateblock` invocation and the need to reload the recipient wallet after node restart. These were harness adjustments; no native source or binary changed. The canonical successful execution was run through the final controller after the source lock was sealed.

## Reproduction and limits

[README.md](../README.md) gives reconstruction and controller commands. The report path must be new and inside the project. The source archive includes public vectors and exact reports; raw reports preserve authoring paths, with portable paths documented in their example/evidence indexes. No operational signer private keys, wallet databases or RPC cookies are included in the public run bundle.

The offline inspector establishes restricted byte/evidence relationships. It leaves maturity, active ancestry, unspent status, recipient identity, actual final branch, signatures and native admission unverified. Missing full parent data stays incomplete. Actual chain/script outcomes above are attributed to the native run.

This profile provides no post-quantum spending, inactivity detector, automatic key recovery, challenge window, recovery-destination covenant, custodian independence guarantee or public monetary security result. Hardware signing, mainnet-history validation, broader network operation, public release engineering and stronger recovery constructions remain separate work. [PHASE4_VALIDATION.md](PHASE4_VALIDATION.md) preserves the preceding build/test and packaging record unchanged.
