# NAZA Bitcoin fork: owner-opt-in recovery

**Completed:** the private history-preserving Bitcoin split now has an executable owner-controlled recovery workflow, an independent policy builder and transaction inspector, and a native demonstration covering both spending branches, relative maturity, reorganization, reindexing, and authenticated NAZA intent acknowledgements.

The spending policy uses Bitcoin's existing script rules. An owner deliberately funds an output with an immediate owner branch and a delayed two-of-three recovery branch. After the delay, the recovery quorum has actual script-defined spending authority over that output. Advisory reviewers retain their separate, non-spending role.

The canonical run passed 29 check entries, including its aggregate marker, and all 227 standard-library Python tests passed. Five spending cases were mined. An independent pass checked 19 private transaction containers, six proposal reviews, six unsigned/signed pairs, and two real hybrid advisory bindings. All 89 exported public run files match their originals.

## 1. Deliverables and chain scope

The complete development package is `naza-recovery-lab.zip`, with root `naza-recovery-lab/`. It includes the earlier four native patches, all source locks, the new recovery helpers and integration script, tests, current and historical specifications, and public evidence. `NAZA_Recovery_Evidence.zip` supplies the current public evidence and validation records separately.

This increment adds **no native consensus patch** and requires **no newly built daemon**. The daemon, CLI, utility, and comparison-baseline hashes matched the original binaries recorded in the phase-four execution metadata. The earlier activation height/checkpoint/chain-identity rules and transaction replay separation remain in force. Monetary rules and genesis remain those of the private history-preserving regtest split.

Existing outputs acquire no new recovery branch. An authorized spend must first create an output committing to the selected recovery script. Neither an engineer title nor a NAZA statement can add a recovery condition to an already existing output.

The demonstration uses temporary local regtest funds and locally generated keys. Six blocks is an executable fixture parameter, not a recommended operational recovery delay. No public chain was launched.

## 2. Exact spending conditions

The supported policy descriptor is:

```text
wsh(or_i(pk(OWNER),and_v(v:older(DELAY),multi(2,R1,R2,R3))))
```

`OWNER` is one compressed secp256k1 public key. `R1`, `R2`, and `R3` are three ordered compressed recovery public keys. `DELAY` is an integer from 1 through 65,535, measured in blocks. The public policy contains the keys, threshold, delay, descriptor, exact witness script, and P2WSH output script. Its digest commits to the complete canonical policy.

The exact Miniscript compilation uses this script structure:

```text
IF
    <OWNER> CHECKSIG
ELSE
    <DELAY> CHECKSEQUENCEVERIFY VERIFY
    2 <R1> <R2> <R3> 3 CHECKMULTISIG
ENDIF
```

The `VERIFY` opcode is part of the exact template. The independent builder's bytes matched the native descriptor-derived script and address in the actual run.

The builder checks actual curve membership and canonical compressed encodings. All four roles must use distinct keys. It also rejects opposite-parity encodings sharing the same x coordinate: knowledge of one corresponding private scalar gives the negated scalar as well. These checks establish structural separation of keys; they do not establish independent people, devices, or custody.

The public descriptor and output script contain keys and a delay. They do not themselves contain the private chain identity. The existing fork transaction and signature rules provide domain separation; the independent reviewer additionally pins the complete split manifest.

### Spending authority and membership

| Actor or input | Authority |
| --- | --- |
| Owner key | Can satisfy the immediate branch while the output is unspent, subject to the transaction's other validity conditions. |
| Any two precommitted recovery keys | Can satisfy the recovery branch once its relative lock is satisfied. The owner signature is unnecessary for that branch. |
| One recovery key, including the same partial signature supplied twice | Cannot satisfy the two-key threshold. |
| NAZA advisory reviewers | Authenticate advisory statements under their separately selected registry; they cannot satisfy the spending script through reviewer certificates. |
| Full nodes | Apply the existing script, transaction, block, and fork-domain rules. |

Recovery membership is fixed in the funded output. Changing an off-chain registry cannot replace those keys. A policy change requires an authorized spend into a new output with the new script; its relative-delay clock then starts from that new funding confirmation.

After maturity, both branches remain available. A recovery quorum can race the owner. The script does not detect lost keys, death, inactivity, or compromise, and it supplies no guaranteed cancellation period after a recovery transaction is proposed. It also contains no covenant restricting the recovery destination or fee; those choices must be reviewed by the people authorizing the spend.

## 3. Relative maturity and reorganization

For the supported block-based profile, if the funding output confirms at height `h` and the selected delay is `D`, the earliest recovery inclusion height is:

```text
earliest_recovery_block = h + D
```

Mempool admission considers the next candidate block. Therefore a transaction first includable at height 110 can become eligible at tip 109. The clock begins with funding confirmation in the active chain. It does not begin with a recovery request, certificate issuance, or a period of owner inactivity.

The canonical native run used `D = 6`:

| Active-chain state | Funding height | Candidate height | Recovery result |
| --- | ---: | ---: | --- |
| Original chain, tip 108 | 104 | 109 | Refused as `non-BIP68-final`. |
| Original chain, tip 109 | 104 | 110 | Accepted; the selected recovery spends were mined at 110. |
| Reorganized chain, tip 109 | 105 | 110 | Refused as immature again. |
| Reorganized chain, tip 110 | 105 | 111 | Accepted; recovery spends were mined at 111. |

The same funding transaction was reconfirmed one block later. Its transaction ID and script did not change, but its relative maturity moved from 110 to 111. A previously admitted pending recovery was evicted during this reorganization. Reindexing retained the final chain and all five spending cases.

The bounded proposal profile uses transaction version 2, locktime 0, owner sequence `0xfffffffd`, and recovery sequence exactly equal to the selected block delay. The native run separately observed CSV-specific refusal for version 1, too-short sequence, and the sequence disable flag. A time-type sequence variant failed the native relative-finality check. The independent inspector rejects time-based, reserved-bit, and otherwise non-exact sequence encodings for this profile.

## 4. Independent policy and proposal review

`recovery_policy.py` builds a public policy and inspects a narrow unsigned sweep: exactly one input and one positive-value output. The caller supplies independently selected expectations for the manifest digest, policy digest, input outpoint, destination script, requested branch, and maximum total fee.

The inspector checks those expectations against the actual container bytes. It also requires the exact precommitted witness script, matching previous-output script, version, locktime, and branch sequence. Known signatures, finalization fields, and MuSig2 nonce/partial-signature state are refused in the proposal. A declared sighash must be `SIGHASH_ALL`, and private v2 transaction-modifiable flags must be zero or absent.

A complete fee review requires the full previous transaction with a computed transaction ID matching the referenced outpoint. Witness-only value claims are insufficient for this complete-review profile. Conflicting supplied previous-output evidence causes refusal. Missing evidence produces an explicit incomplete result without claiming an absolute fee.

| Result | CLI exit | Meaning |
| --- | ---: | --- |
| `RECOVERY_PROPOSAL_REVIEWED` | 0 | The restricted offline byte/evidence checks and caller's fee limit passed. |
| `INCOMPLETE_RECOVERY_EVIDENCE` | 2 | Absolute-fee evidence is incomplete; approval is false. |
| Refusal | 1 | A parsing, trust, script, transaction-profile, or fee-cap condition failed. |

The review-subject digest binds the exact container subject and the caller's complete selection. These checks supply no owner or recovery-key authorization. They do not establish current unspent status, active funding height, maturity, signature validity, native script execution, final signed size, or future mempool acceptance.

### Requested branch versus executed branch

The final witness selects the `IF` branch. An unsigned transaction with sequence `D` permits the recovery branch but can also be spent through the owner branch. The inspector therefore reports `requested_branch` while leaving `executed_branch_verified` and `maturity_verified` false.

The native demonstration checked the actual finalized witnesses: owner witnesses had selector `01` and three items; recovery witnesses had an empty selector and five items. Both contained the exact policy script. The node then executed the scripts when evaluating the signed transactions.

### Accepted, incomplete, and rejected examples

| Situation | Layer and result |
| --- | --- |
| Owner signature and a valid owner-branch transaction before the recovery delay | Native acceptance; owner spends were mined in both private PSBT versions. |
| Two distinct recovery signatures, matching domain, and mature input | Native acceptance; recovery spends were mined in both versions. |
| One recovery signature or the same signer's partial supplied twice | Native finalization remains incomplete. |
| Fully signed recovery submitted before the age boundary | Native mempool refusal. |
| Wrong fork domain or received PSBT context | Existing domain/context checks refuse it. |
| Policy digest, outpoint, destination, witness script, or sequence differs from the selected expectations | Offline review refuses it. |
| Full previous-transaction evidence is missing | Offline review is incomplete and unapproved. |
| Conflicting previous-output claims or fee above the caller's cap | Offline review refuses it. |
| Missing, expired, or disagreeing advisory evidence | No change to script-defined spending validity or authority. Advisory acceptance remains its own procedure. |

## 5. NAZA's role in the recovery workflow

The existing advisory profile acknowledges an exact unsigned transaction intent under a separately selected manifest and reviewer registry. The recovery run authenticated the unsigned v2 recovery proposal and authenticated it again after recovery signatures were added. Those containers had different bytes but the same unsigned intent.

The advisory profile retains three of four configured reviewer identities, each requiring both Ed25519 and ML-DSA-65 signatures. These reviewer identities are separate from the two-of-three secp256k1 recovery spending keys. The demonstration generated keys locally; it did not establish independent human membership or custody.

The source payload is explicitly `SIMULATED`, while the hybrid signatures are real. The original NAZA model was not executed. Authentication does not establish model accuracy or a physical nonlocal effect.

An intent acknowledgement does not automatically attest the independent policy-review report, requested branch, destination-selection provenance, fee cap, or current maturity. In particular, an advisory can authenticate an immature recovery proposal while the node continues to enforce its delay.

A separate transaction committed the exact certificate-file hash using a zero-value `OP_RETURN` payload:

```text
NZAR || SHA256(exact certificate file bytes)
```

The native run checked the commitment, active-chain inclusion, and Merkle proof after reorganization and reindexing. The canonical recovery transaction was `56ab66edc932da400268c2db522ef80b81f5c7600824c2302965a26520ba83c4`; the separate commitment transaction was `c9b27fb9e390067c05cd066c762ad4c2f2fea43aeef6a7a72e4626100d5b498a`.

The exact certificate-file SHA-256 is `c6f5ea618213627006c48dad16a95a2fca66482fc6cf4ba143fee9c5f1a249a0`. Inclusion binds the available certificate bytes to the observed chain; it does not prove the truth of the certificate's statement.

## 6. Executed results and evidence limits

| Spending case | Initial inclusion height | Final inclusion after reorganization | Fee |
| --- | ---: | ---: | ---: |
| Owner, private v0 | 105 | 106 | 1,000 sat |
| Owner, private v2 | 105 | 106 | 1,000 sat |
| Recovery, private v0 | 110 | 111 | 1,000 sat |
| Recovery, private v2 | 110 | 111 | 1,000 sat |
| Additional recovery, private v2 | — | 111 | 1,000 sat |

A sixth owner-signed candidate competed for the same outpoint as a mature recovery candidate. `testmempoolaccept` accepted that alternative at the observed state. It was deliberately neither broadcast nor mined.

Current validation results:

- **227 standard-library Python tests passed:** 193 retained cases, 22 new policy-inspector cases, and 12 new controller cases.
- **29 native check entries passed**, including an aggregate marker and two advisory checks. The complete controller invocation took 9.573 seconds, including source verification.
- **19 private containers** were independently revalidated: six v0 and thirteen v2.
- **Six complete proposal reviews**, six unsigned/signed intent pairs, and three distinct-key partial-signature groups matched the run.
- **Six raw spending candidates** matched their recorded identities, base transaction bytes, witness selectors, scripts, and signature-byte correspondence.
- **Two actual hybrid advisory bindings** verified again at the recorded height 112.
- **89 public files** matched their originals and the export index exactly. The example README's proposal-review and advisory-verification commands also passed against the copied files.

The independent pass did not execute owner ECDSA signatures or Bitcoin scripts again, query a live node, establish current maturity/unspent status, or repeat the full Merkle proof verification. Those checks remain attributed to the native run. The counts above are different units, not one combined coverage score.

Two development attempts exposed integration-driver lifecycle issues: a manual-block call needed its framework wrapper, and the recipient wallet needed explicit reload after a node restart. Both were corrected in the new test driver. The subsequent direct run and canonical controller run passed. All owned nodes stopped; temporary node/wallet directories from failed attempts were removed after shutdown verification. Their logs remain available.

The earlier 30 cryptographic-state tests and 11 selected native CTest suites remain preserved phase-four results. They were not rerun or represented as new phase-five execution. No full upstream test-suite claim is made.

## 7. Source identity and reproduction

The upstream pin remains Bitcoin Core v32.1, commit `f0de87f040621468b956f01f526a43a010310501`. The four native patches and fee-stage lock retain their previous identities. The new recovery lock covers 12 runtime helpers and binds the exact previous fee lock.

The recovery source-lock SHA-256 is `498d7b9cc1541bcace41ae0bbdec6396b0c9c1acd02bc13b8b50118a57121103`. The native integration script SHA-256 is `b9c59eb2e19e1356528b669a757fd67b23039ed42513aafe957f4c1ee848ab66`. The canonical native report SHA-256 is `8fc507c6747fdc516cb5ad5bc5d85ae801626a8ff8376f1fbb6abb5d3ab93dd6`.

The controller checks source identities before and after execution, fixes native binary paths in the child environment, checks the build configuration's source/build paths, preserves existing report destinations, and compares executable hashes before and after the run. A source or artifact digest identifies bytes; it does not independently attest reproducible compilation or human review.

For a prepared source checkout with the inherited fee binaries and documented cryptographic environment:

```bash
python3 recoveryctl.py verify
python3 recoveryctl.py test \
  --report .state/recovery-run-001.json \
  --naza-python .work/security-env/bin/python
```

The source README documents the preceding fetch, patch, build, and dependency steps for a fresh extraction. The full upstream checkout, compiler tree, dependency environments, wallet databases, and private keys are excluded from the archive. A new demonstration generates new keys and transaction identities while checking the same invariants.

To independently recheck the shipped evidence without starting nodes:

```bash
.work/security-env/bin/python integration/verify_recovery_vectors.py \
  docs/native-recovery/integrated-report.json \
  recovery-independent-review.json \
  --vectors examples/recovery-wallet
```

The output must be a new path. The example README supplies exact pinned offline proposal-review and advisory-verification commands. The helper API and exit statuses are documented in `docs/RECOVERY_REVIEW_TOOL.md`.

## 8. Remaining protocol work and references

The implemented result is a private-regtest recovery workflow over explicitly opted-in outputs. Public activation choices, mainnet-history replay, independent human key custody, operational monitoring/key rotation, hardware and external signing, and broader network analysis remain separate work. The private context-bearing transaction containers require the project's tooling.

Both spending branches still use secp256k1 signatures. Hybrid advisory signatures do not replace those signatures or establish quantum-resistant spending. A post-quantum spending upgrade requires its own explicit consensus, encoding, resource-limit, migration, and failure-handling specification.

Primary references and implementation evidence:

- [BIP 68](https://bips.dev/68/): relative sequence locks and block-age semantics.
- [BIP 112](https://bips.dev/112/): CHECKSEQUENCEVERIFY conditions and funding-confirmation delay origin.
- [Bitcoin Core walletprocesspsbt RPC](https://bitcoincore.org/en/doc/32.0.0/rpc/wallet/walletprocesspsbt/): partial signing and finalization controls.
- [Bitcoin Core importdescriptors RPC](https://bitcoincore.org/en/doc/32.0.0/rpc/wallet/importdescriptors/): descriptor import semantics. Exact behavior was checked against the pinned local source and executed binaries.
- The source package contains `docs/RECOVERY_PROTOCOL.md`, `docs/RECOVERY_REVIEW.md`, `docs/VALIDATION.md`, `docs/native-recovery/`, and `examples/recovery-wallet/` for the project-specific decisions and observed evidence.
