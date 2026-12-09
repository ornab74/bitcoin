# NAZA Owner-Opt-In Recovery Lab

**Phase 5 implements and exercises owner-opt-in, delayed two-of-three recovery using the existing private Bitcoin fork.** The owner retains an immediate spending branch. A separately selected recovery quorum obtains a delayed spending right only for outputs explicitly funded to the selected script. The native scenario demonstrated both branches in private PSBT versions 0 and 2, exact maturity boundaries, a changed maturity after funding reconfirmation, and a separate NAZA intent commitment.

The source archive is `naza-recovery-lab.zip`, with root `naza-recovery-lab/`. It contains the project, four preserved native patches, source locks, the new policy inspector/controller/integration scenario, tests and public execution evidence. The full upstream checkout and compiler tree are reconstructed separately. Companion artifacts are `NAZA_Recovery_Protocol.md` and `NAZA_Recovery_Evidence.zip`. This phase uses the unchanged phase-4 native binaries and creates no replacement binary release.

Start with the [implementation brief](docs/RECOVERY_IMPLEMENTATION_BRIEF.md), [recovery protocol](docs/RECOVERY_PROTOCOL.md), [focused review](docs/RECOVERY_REVIEW.md), and [public examples](examples/recovery-wallet/README.md). Current results are in [VALIDATION.md](docs/VALIDATION.md) and [validation.json](validation.json).

## Spending conditions

```text
wsh(or_i(pk(OWNER),and_v(v:older(DELAY),multi(2,R1,R2,R3))))
```

The owner selects four valid compressed public keys and a delay of 1..65,535 blocks. Recovery-key order is explicit. Duplicate keys and opposite-parity versions of one key are refused by the policy builder; these structural checks do not prove independent custody. The exact Miniscript template compiles to CSV followed by `VERIFY`, and its script hash is compared with the actual funding output.

| Path | Spending right | Bounded proposal construction |
| --- | --- | --- |
| Owner | Owner signature can satisfy the immediate branch | Version 2, locktime 0, sequence `0xfffffffd` |
| Recovery | Two committed recovery signatures plus the relative-delay conditions | Version 2, locktime 0, sequence exactly the selected delay |

The first eligible recovery block is funding confirmation height plus the delay. For the demonstrated funding at height 104 with delay six, the next-block mempool boundary was tip 109 and inclusion height 110. Reconfirming the same funding transaction at height 105 shifted inclusion eligibility to 111.

**The delay starts at funding confirmation. It does not detect owner inactivity or key loss.** After maturity, both branches remain available and the recovery quorum can compete with the owner. There is no owner-priority rule, separate cancellation window, destination covenant or automatic key rotation. A quorum can sign any destination allowed by the actual script; an offline destination check is a review choice, not an on-chain destination restriction.

## The three protocol decisions

| Decision | Implemented result |
| --- | --- |
| Transaction/block validity | The existing H/F/C activation and replay-domain rules remain. Recovery uses existing P2WSH, CSV and relative-locktime validation; there is no new native patch or consensus rule. |
| Authority | Owner and recovery keys have the spending rights committed in each opted-in output. Full nodes validate those conditions. NAZA reviewers confer no spending, freezing, activation or recovery authority. |
| Chain mode | The same private regtest history-preserving split, retaining inherited genesis, UTXOs, monetary parameters and proof of work. No public launch parameters were selected. |

Funding a matching output is the opt-in. Existing inherited outputs are not rewritten, and a policy file or advisory certificate cannot add a recovery branch retroactively. The public policy and P2WSH address encode keys and delay; the existing fork transaction/signature domains supply chain separation.

[SPLIT_PROTOCOL.md](docs/SPLIT_PROTOCOL.md), [PSBT_PROTOCOL.md](docs/PSBT_PROTOCOL.md), and [FEE_PROTOCOL.md](docs/FEE_PROTOCOL.md) retain the prior activation, private `lpsb` v0/v2 and bounded fee-replacement rules. The private wire flag and container are project conventions, with no assumption of unchanged third-party wallet support. Historical ordinary Bitcoin behavior remains on its existing path.

## Independent policy and proposal review

`recovery_policy.py` constructs public policy data and reviews a bounded unsigned one-input/one-output sweep. The caller must independently select the expected manifest digest, policy digest, input outpoint, destination script, requested branch and maximum fee. The inspector checks the exact script commitment, version, locktime, sequence, output and fee evidence.

Complete fee evidence requires the full previous transaction to match the input txid. Missing or witness-only evidence produces `INCOMPLETE_RECOVERY_EVIDENCE`, approval false and no absolute fee. Conflicting evidence is refused. A complete result is `RECOVERY_PROPOSAL_REVIEWED`. Both results are offline byte/evidence judgments and confer no authority.

The unsigned proposal does not contain its final witness branch selector. The inspector therefore reports the requested branch and sequence compatibility while explicitly leaving executed branch, maturity, current unspent status and native admission unverified. The native test separately checks the final witness: true for owner spends, false for recovery spends.

## NAZA's role

The current native run generated a `SIMULATED` advisory payload and real Ed25519/ML-DSA-65 reviewer signatures. The certificate authenticated the same recovery transaction intent before and after recovery signatures were added. Its exact file hash was committed by a separate transaction and verified in the active chain after reindex.

The existing three-of-four advisory registry is separate from the two-of-three recovery-key set. Local fixture wallets and registries do not demonstrate independent human custody. An intent certificate does not automatically attest the requested branch, policy document, fee cap, owner loss or current maturity. The original NAZA model was not executed. Spending remains classical ECDSA for these P2WSH paths; advisory signatures do not provide post-quantum spending protection.

## Components and source preservation

| Component | Responsibility |
| --- | --- |
| `recovery_policy.py` | Public policy construction and bounded unsigned sweep review |
| `recoveryctl.py` | Verify helper/native identities and run the isolated native scenario with fixed source/build paths |
| `integration/feature_labsplit_recovery.py` | Actual descriptor import, partial signing, native admission, mining, reorganization and advisory commitment |
| `recovery.lock.json` | Bind 12 runtime helpers to the preserved fee-stage source lock |
| `feectl.py` and the earlier controllers | Reconstruct and verify the unchanged native source stages |
| `psbt_review.py` / `psbt_advisory.py` | Existing independent private-container inspection and intent-bound advisory verification |
| `fee_review.py` | Preserved same-inputs/one-change fee-replacement review |

The upstream pin remains Bitcoin Core v32.1, commit `f0de87f040621468b956f01f526a43a010310501`, tag object `94f59fa45ea443882655625f4a647608274453e2`. All four native patches and earlier source stages remain intact. The recovery controller checks source and executable identities before and after the run, fixes child binary paths, keeps caches outside the source tree and refuses existing report/companion destinations. It does not install dependencies, reset earlier worktrees or start public-network nodes.

## Reproduce

From the extracted source root, with Python, Git and the recorded native build dependencies installed:

```bash
python3 forkctl.py fetch
python3 forkctl.py patch
python3 forkctl.py build --jobs 2
python3 splitctl.py prepare
python3 psbtctl.py prepare
python3 feectl.py prepare
python3 feectl.py build --jobs 2
python3 recoveryctl.py verify
python3 recoveryctl.py test --report .state/recovery-run-001.json
python3 -m unittest discover -s tests -v
```

Existing verified source/build trees can be reused. The baseline daemon and fee-stage binaries must exist at the selected paths. Every new report path must be inside the project and unused. There is no fifth native patch or recovery-specific C++ build.

For the tested CPython 3.12/Linux x86-64 cryptographic environment:

```bash
python3 -m venv .work/security-env
.work/security-env/bin/python -m pip install --require-hashes -r requirements-security-linux-x86_64.lock
.work/security-env/bin/python naza_attest.py preflight
python3 recoveryctl.py test --report .state/recovery-naza-run-001.json --naza-python .work/security-env/bin/python
```

The dependency lock and prior build/runtime records remain in the package. Offline example commands are in [examples/recovery-wallet/README.md](examples/recovery-wallet/README.md). They inspect retained public files without sending a transaction.

## Validation and retained history

The current consolidated standard-library suite passed **227 tests**, including **22 new policy-inspector cases** and **12 controller cases**. The canonical controller-driven native run passed **29 check entries**, including the aggregate marker and two advisory checks, and stopped all owned nodes. It retained **19 private containers**, **six independent proposal reviews**, and **five spending cases confirmed after reindex**. A sixth owner-signed alternative was checked for eligibility after recovery maturity and deliberately not broadcast.

Independent post-run verification matched all 89 indexed public files, rechecked the 19 containers and six reviews, compared six unsigned/signed intent pairs, checked three partial-signature groups and six raw sweep witness shapes, and performed two real hybrid bindings. It did not repeat native script, current-chain/maturity or full Merkle validation. The new run exercises the actual recovery workflow on the unchanged fee-stage binaries. The prior **30 cryptographic unit/state tests** and **11 selected native CTest suites** remain historical phase-4 results; those full suites were not rerun in this increment. The current native run did perform fresh real hybrid advisory verification. Counts of tests, checks, vectors and transactions are different units and are not added into one coverage score. [VALIDATION.md](docs/VALIDATION.md) identifies the evidence and precise coverage.

The previous state is preserved in [PHASE4_README.md](docs/PHASE4_README.md), [PHASE4_VALIDATION.md](docs/PHASE4_VALIDATION.md), [PHASE4_DESIGN.md](docs/PHASE4_DESIGN.md), [PHASE4_REQUIREMENTS.md](docs/PHASE4_REQUIREMENTS.md), and [phase4-validation.json](phase4-validation.json). Earlier phase records and example bundles remain intact. The recording interpretation is in [REQUIREMENTS.md](docs/REQUIREMENTS.md), architecture in [DESIGN.md](docs/DESIGN.md), and upstream notices in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).

## Deployment boundaries

This is a private regtest implementation with local fixture keys and test coins. Hardware/external signing, public activation, mainnet-history replay, independent multi-custodian operation, production backup procedures, stronger recovery constructions, and post-quantum spending require separate work. The prior binary checkpoint is unsigned and dynamically linked; its recorded Debian 13/Linux x86-64 runtime checks do not establish compatibility with every host. No new binary package or public chain was produced in this phase.
