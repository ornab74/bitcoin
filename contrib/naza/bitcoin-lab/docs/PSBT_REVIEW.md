# Fork-aware PSBT design and implementation review

## Current status

The protocol contract in [PSBT_PROTOCOL.md](PSBT_PROTOCOL.md) was selected after inspecting the phase-2 native patch, the pinned upstream PSBT reconstruction/serialization code, and BIP174/370/371. The native source and independent intent parser received a focused read-only review. The integrated private-wallet scenario passed all 24 recorded checks, with owned-node cleanup confirmed. The inherited activation/replay scenario passed 20 checks, the ordinary upstream `rpc_psbt.py` compatibility test passed, and all ten selected native unit suites passed. The final consolidated suites passed 156 standard-library and 30 real cryptographic/state tests.

The phase-2 source archive was recovered using its retained receipt and SHA-256, and its packaged file manifest was checked before further work. Existing phase-2 patches, source lock and execution evidence are preserved. A new patch and validation record must distinguish this increment from those earlier results.

## A. Different magic is deliberate

The selected magic is `lpsb\xff`, not Bitcoin's `psbt\xff`. A fork domain changes both transaction identity and signature meaning. Unknown PSBT fields are designed to pass through unaware tools, so an optional private field with standard magic would not make those tools understand the fork.

This profile is consequently described as a private PSBT-derived dialect. The wire file is not claimed to be standard BIP174/370 interoperable. The original baseline executable should reject the private magic, and ordinary-magic input in the new node must refuse the recognized split context or domain-bearing v0 transaction.

## B. The domain must survive reconstruction

Pinned Core stores transaction fields inside `PartiallySignedTransaction` and reconstructs an unsigned transaction in `GetUnsignedTx()`, even when the incoming format is v0. Merely deleting phase-2's constructor refusal would drop the domain.

The inspected constructor, global-map parse, serialization, object copies, `GetUnsignedTx()`, `GetUniqueID()`, signature precomputation, finalization and extraction retain or validate the same first-class optional context. Reconstruction assigns C before returning the unsigned transaction. Private v0 parsing checks the embedded C; private v2 gets C from its mandatory context. The resulting txid and signature digest retain the phase-2 domain.

The selected implementation supports private v2 with mandatory context used during reconstruction. Ordinary historical v2 remains supported independently. No operation may silently downgrade private data to ordinary PSBT. Pinned Core has no standalone `convertpsbtversion` RPC; review the actual constructor and creation/conversion paths instead of inventing such an interface.

## C. Full tuple equality is stronger than equal transaction IDs

The required context identifies version1, height H, checkpoint F and chain ID C. The manifest convention derives C from a fixed launch description, but the native arguments can be supplied directly. Therefore equal C does not independently prove that two supplied H/F contexts match.

Combination/joining must compare all context fields before mutation, even if two unsigned transactions have the same txid. Received context is not a trust anchor: key-holding native workflows compare it to configured values and the appropriate validated ancestry.

The exact context key is global proprietary type `0xFC`, identifier `BitcoinInnovationLab`, subtype1 with no subkey data. The value has 69 bytes. Malformed recognition must fail rather than become an ordinary unknown field. Generic unknown-field pass-through does not apply to malformed variants of a protocol field the implementation recognizes.

## D. Parsing and current eligibility are different checks

An offline parser can show the requested tuple and check that C agrees with the unsigned transaction. It cannot establish the current chain, checkpoint existence or unspent status. Its output must keep those claims separate.

Native signing policy uses the configured regtest tuple, next block height and active checkpoint ancestry. The new helper is applied to wallet/descriptor processing and finalization. Descriptor processing and `utxoupdatepsbt` share the same guarded `ProcessPSBT` entry point. Creation/funding chooses the private context from the configured node state, and conversion requires the raw transaction to match it. Decoder/analyzer and structural combine/join operations intentionally remain independent of current-chain eligibility.

Read-only historic decoding can remain available. After activation a domain-less historical PSBT should not become a newly signed, currently eligible fork spend. Reorganization tests should confirm that the signing policy follows validated chain context instead of stale cached height.

## E. Prior transactions must retain their own identity

Inherited non-witness UTXOs can be domain-less, while later fork UTXOs carry C. Their hashes must be calculated from their actual serialization. A parser must not remove a previous transaction's domain before comparing its txid to the input outpoint.

Legacy signing requires a full previous transaction. If both witness and full UTXO forms are supplied, their referenced amount/script must agree. A missing, wrong, inconsistent or out-of-range previous output must not produce a supposedly valid signature. Fee display needs sufficient trustworthy input data and is not proof of current spendability.

## F. Mutation invalidates more than legacy partial signatures

Joining changes the unsigned transaction. The inspected implementation accepts unsigned v0 private objects only, checks full context equality, and refuses legacy partial/final fields, Taproot key/script signatures and MuSig2 nonce/partial-signature state. This avoids carrying signing state into a different transaction. The existing native v2 join refusal remains in place.

Version conversion can preserve intent when it reconstructs the same domain-bearing transaction. Conversion to standard magic or stripping context is a change of protocol and must be refused rather than marketed as compatibility.

## G. Findings resolved during source review

Two concrete policy gaps in the first implementation were reported to its owner and then checked in the revised source:

| Finding | Revised behavior observed in source |
| --- | --- |
| `sendtoaddress` and `sendmany` use `SendMoney`, bypassing the initially guarded `FinishTransaction` path | `SendMoney` now refuses an active private split before unlocking, constructing or committing a spend |
| Refusing `send`/`sendall` only in `FinishTransaction` occurs after funding or optional coin locking | Both RPCs now refuse at entry before funding/locking; the completion guard remains as a second check |

The source also explicitly refuses active-split `bumpfee`/`psbtbumpfee` and private external-signer wallet processing with signing requested. No external signing-device compatibility is claimed.

The private finalization path now verifies all resulting input scripts after assembly. This matters because receiving an existing final field is different from verifying it. A passing focused local unit case supplies an invalid final field against an unspendable synthetic previous output and requires incomplete extraction. The executed functional scenario separately confirmed that an invalid supplied final script cannot extract a complete transaction.

No further concrete defect was identified in this focused source pass. This statement is limited to the changed private-container, reconstruction, context-checking, combination/joining and specified wallet RPC paths; it is not an exhaustive review of Core.

## H. Independent parser review

The separate `psbt_review.py` parser was read against the native encoding and reconstruction. Its private v0/v2 domain byte order, v2 locktime selection, default sequences and sequence-zero PSBT identity match the inspected native paths. Its unsigned-intent digest includes actual sequences and the expected canonical manifest digest; it is distinct from both the PSBT unique ID and exact-container subject digest.

The expected manifest digest is mandatory at the API and CLI boundaries. The tool verifies manifest derivation and exact context equality, preserves previous-transaction domains when checking txids, and refuses inconsistent full/witness UTXO values. A conditional fee is available only if every input's supplied full previous transaction matches its txid. A witness-only amount remains an unverified claim.

The result makes no signature, current-chain, ownership or spending-authority claim. Signing metadata beyond its implemented checks remains explicitly opaque and bounded. The inspector's 8 MiB profile and rejection of misplaced laboratory namespace fields are stricter than native parsing in some areas; inspector success is not a native-acceptance guarantee and native acceptance is not proof the inspector supports that object.

The final consolidated test log includes 29 passing inspector cases. The executed native scenario produced nine public container vectors and compared their independently reconstructed transaction identities against the native implementation. Those vectors cover inherited legacy v0, funded/signed SegWit v0, funded/signed Taproot v2, combined multisig v0/v2, unsigned v0 join, and the separate v2 advisory anchor. A subsequent [fresh verification](native-psbt/independent-vector-validation.json) matched the retained reviews, checked binary/base64 agreement, and reverified the hybrid advisory over funded and signed forms. It used the recorded final height and did not rerun native nodes or full Merkle verification. These checks support the exercised cases, not equivalence for every possible container.

## Executed native workflow

The authoring run's report is packaged as [integrated-report.json](native-psbt/integrated-report.json), with its transcript in [integrated.log](native-psbt/integrated.log). All 24 recorded checks are true, `success` is true, and `cleanup.all_owned_nodes_stopped` is true. The count includes an aggregate completion marker and groups several assertions; it is not a count of 24 independent tests.

| Executed area | Observation |
| --- | --- |
| History and activation | Standard historical v0/v2 retained; exact next-height/checkpoint signing policy enforced |
| Owner workflow | Inherited legacy output spent; SegWit v0 and Taproot key-path funding, signing, extraction and native admission succeeded |
| Multiple owners | Separate local wallets supplied 2-of-2 multisig signatures; v0/v2 combination finalized and mined |
| Context failures | Wrong H/F/C, incompatible context, removed context and magic downgrade refused |
| Evidence and finalization | Contradictory UTXO metadata refused; invalid final field did not establish completeness |
| Join | Unsigned v0 context preserved; signed and mixed-context inputs refused |
| Chain transitions | Private signing became ineligible below activation; mined transactions and proofs survived restoration and reindex |
| Inspector | Nine native-produced vectors matched independently reconstructed transaction identities |
| NAZA | Real hybrid signatures acknowledged unchanged unsigned intent after owner signing; a separate private v2 transaction committed that certificate; proof checked after reindex |

The upstream [PSBT compatibility log](native-psbt/upstream-rpc-psbt.log) ends with `Tests successful`. It ran the pinned `rpc_psbt.py` on ordinary unconfigured regtest, exercising historical PSBT workflows, metadata handling, descriptor processing and signature/script checks. This is targeted compatibility evidence, not a full upstream functional-suite result.

The ten selected native suites include `psbt_tests`, `psbt_wallet_tests` and the 12-case `labsplit_tests` suite. Five cases were newly added for private version round trips/identity, context/magic/namespace handling, context-atomic merge, previous-output evidence, and invalid final fields. Other selected suites cover scripts, serialization, signature hashes, transactions, validation caches, mempool and mining. Their [JUnit report](native-psbt/unit-results.xml) records ten passes and no failures/skips; this is not the entire upstream suite.

The [inherited regression](native-psbt/phase2-regression-report.json) also passed on the phase-3 executable. It re-exercised the activation, ancestry, domain/replay, raw-wallet, mempool, reorganization, reindex and startup-tuple rules. Its former PSBT-refusal check was updated to require private conversion preserving context. The original phase-2 source and evidence remain preserved.

## I. Limits retained by design

- The new native guards protect the documented PSBT RPC workflow. The phase-2 manual raw signing path is unchanged, and generic C++ wallet/GUI interfaces are not claimed to enforce this new RPC policy.
- Active context is observed under the chain-state lock at the guard. The operation does not hold that lock through every later action. A reorganization can change eligibility afterward; signatures do not expire and broadcast still requires consensus/mempool validation.
- Full H/F/C equality prevents conflicting configured tuples from merging. It cannot authenticate how an operator selected a manifest or prevent an operator from supplying an incorrectly reused chain ID in native configuration.
- Unknown metadata passing through a container cannot supply authority. The private dialect's distinct magic is a compatibility boundary, not evidence of a signer's correctness.
- All native signing tests use local laboratory wallets. Script-path, hardware-wallet, external-signer, GUI, distributed signer and public-chain deployment coverage must not be inferred from a Taproot key-path or same-node multisig result.
- NAZA certificates remain advisory. No reviewer membership, model result or certificate replaces transaction-owner keys, and a mined digest establishes inclusion rather than the certificate's factual correctness.

## Focused acceptance matrix

| Area | Positive case | Required negative case |
| --- | --- | --- |
| Dialect | Private magic plus valid complete context | Standard magic with context/domain; private magic without context |
| Context encoding | Exact69-byte version1 H/F/C | Bad length/version, zero values, invalid height, extra recognized key data, duplicate key |
| Byte order | Nonuniform displayed/wire vector | Swapped bytes rejected against expected tuple |
| v0 reconstruction | Domain survives full serialize/parse/extract round trip | Context/embedded-domain mismatch; malformed private tx fallback |
| v2 reconstruction | Same C and transaction intent in selected v2 support | Missing context or silent standard-format conversion |
| History compatibility | Ordinary v0/v2 and zero-input construction objects | Domain smuggled into ordinary dialect |
| Native policy | Exact tuple with next-height activation and F present | Wrong C/H/F, preactivation, unavailable/wrong ancestry |
| UTXO data | Inherited and same-domain previous outputs | Wrong txid, vout bound, witness/full mismatch, wrong-domain previous tx |
| Ownership | Native legacy/SegWit/Taproot signature verifies | Different domain or changed output fails |
| Combine | Same unsigned transaction, compatible context | Mixed dialect/context or changed transaction |
| Join | Unsigned private v0 with exact shared context | Signed/final/Taproot/MuSig2 state; mixed context; v2 join |
| Conversion | Preserved private context and final transaction | Context stripping, unsupported version or silent downgrade |
| Finalization | Owner signatures produce verified extracted fork tx | Existing final fields used to bypass context or script verification |
| End to end | Native admission and mined confirmation | Original baseline refuses private profile/transaction |
| NAZA | Advisory digest identifies exact reviewed bytes | Certificate treated as owner signature or native authority |

These are review targets, not a count of executed tests. Final results must identify the actual suites/scenarios and their limitations.

## Primary references inspected

- [BIP174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki): maps, role separation, unknown-field handling and unsigned transaction requirements.
- [BIP370](https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki): v2 reconstruction, unique identity and version requirements.
- [BIP371](https://github.com/bitcoin/bips/blob/master/bip-0371.mediawiki): Taproot PSBT fields and UTXO behavior.
- [Pinned Core psbt.cpp](https://github.com/bitcoin/bitcoin/blob/f0de87f040621468b956f01f526a43a010310501/src/psbt.cpp): constructor, reconstruction and merge behavior.
- [Pinned Core psbt.h](https://github.com/bitcoin/bitcoin/blob/f0de87f040621468b956f01f526a43a010310501/src/psbt.h): serialization, global parsing and input/output map structure.

This is a local design/source review. It is not an independent public security audit, a hardware-wallet certification, or evidence of the recording's physical claims.
