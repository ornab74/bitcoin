# Phase-3 validation record: private PSBT wallets and intent advisories

Recorded 2026-12-09. This report covers the private wallet increment built on the history-preserving regtest split of Bitcoin Core v32.1, commit `f0de87f040621468b956f01f526a43a010310501`. The native build, integrated wallet scenario, inherited consensus regression, ordinary PSBT compatibility test, ten selected unit suites and final consolidated Python suites passed. These are completed gates for the declared private pilot, with the coverage limits described below.

Phase-2 results remain unchanged in [PHASE2_VALIDATION.md](PHASE2_VALIDATION.md) and [phase2-validation.json](../phase2-validation.json). Phase-1 results remain in [BASELINE_VALIDATION.md](BASELINE_VALIDATION.md) and [baseline-validation.json](../baseline-validation.json). The earlier native runs are historical evidence, not new execution of the third patch.

## Observed results

| Check | Observed result | Evidence |
| --- | --- | --- |
| Private-wallet source review | First-class v0/v2 domain/context state, guarded RPCs, UTXO consistency, combine/join and finalization inspected; two automatic-send guard gaps corrected | [PSBT_REVIEW.md](PSBT_REVIEW.md) |
| Exact source state | **33 locked paths** verified; original baseline/split stages preserved | [psbt.lock.json](../psbt.lock.json), [build validation](native-psbt/build-validation.json) |
| Native complete build | Successful final exit code **0** | [build-validation.json](native-psbt/build-validation.json), [build.log](native-psbt/build.log) |
| Selected native unit suites | **10 passed**, no failures/skips; 12 `labsplit_tests` cases, 5 added in phase 3 | [unit-results.xml](native-psbt/unit-results.xml), [unit.log](native-psbt/unit.log) |
| Native wallet plus NAZA intent workflow | **24 true recorded checks**, success true | [integrated-report.json](native-psbt/integrated-report.json), [integrated.log](native-psbt/integrated.log) |
| Inherited activation/replay regression on the phase-3 executable | **20 true recorded checks**, success true | [phase2-regression-report.json](native-psbt/phase2-regression-report.json), [phase2-regression.log](native-psbt/phase2-regression.log) |
| Ordinary upstream `rpc_psbt.py` | Successful targeted functional test on unconfigured regtest | [upstream-rpc-psbt.log](native-psbt/upstream-rpc-psbt.log) |
| Native container vectors | **9** public vectors; native identity comparison and fresh independent reconstruction passed | [wallet bundle](../examples/psbt-wallet/), [vector report](native-psbt/independent-vector-validation.json) |
| Standard-library Python tests | **156 passed**, no failures/skips | [psbt-python-tests.log](psbt-python-tests.log) |
| Real cryptographic/state tests | **30 passed**, no failures/skips; actual Ed25519 and ML-DSA-65 signatures | [psbt-crypto-tests.log](psbt-crypto-tests.log) |
| Process cleanup | Both recorded native scenarios confirm all owned nodes stopped | Their `cleanup` objects |

The 24 and 20 values count recorded checks inside two partially overlapping scenarios. Both include an aggregate completion marker; several checks group multiple assertions. They are not 44 independent test cases. Nine container comparisons, a selected CTest suite, one upstream functional script and one Python unit case are different evidence units and must not be added into a misleading aggregate total.

The standard-library total includes the retained 113 phase-2 cases, 29 independent inspector cases and 14 PSBT-controller cases. The separate real-signature suite retains 24 certificate/state cases and adds six intent-advisory cases. Recorded unittest runtimes were 10.457 seconds and 0.490 seconds; process wall times were 10.632 and 0.605 seconds. No skipped test is counted as a pass.

## Source and build identity

The first two patches and the phase-2 source lock remain unchanged. The selected third patch is `patches/0003-fork-aware-psbt.patch`, SHA-256 `1afe70623987e15204d0290687a7e0f83a0e591a1e8705e9e55031ad4201c870`. Its export was replay-checked against the exact phase-2 state and changes ten source/test paths. The new 33-path PSBT source lock retains the earlier stage identities and adds the final wallet state; its SHA-256 is `cfab262dae661973dac83a7d0b162eeebbb71891c3aeefcdf4353d1c4caef8d5`.

The three working trees are separate: original baseline, two-patch history split, and three-patch PSBT wallet increment. The controller refuses unexpected identities, altered patch bytes, staged/unrelated changes and unsafe paths. It does not reset or clean the earlier trees. The reviewed build boundary keeps GUI and IPC disabled, with wallet and tests enabled. Existing dependencies must already be installed; the controllers do not install them.

The source changes add a node-backed chain-interface snapshot for wallet RPCs, avoiding direct wallet dependency on internal node implementation symbols. The snapshot returns configured H/F/C plus next-height eligibility and ancestry under the chain-state lock. It does not hold chain state fixed through the rest of a signing operation. The protocol and review describe that distinction explicitly.

Executable hashes, source-lock digest, exact commands, dependency checks and the successful build status are recorded in [build-validation.json](native-psbt/build-validation.json). The build used GCC 14.2.0, CMake 3.31.6, Boost 1.83.0, SQLite 3.46.1 and Python 3.12.16 on Linux x86_64/glibc 2.41. The final successful build took 512.825 seconds with three jobs. Its aggregate log retains earlier failed compiler/link attempts; missing RPC declarations and the wallet/node dependency boundary were corrected before successful validation.

The ordinary baseline executable was recovered byte-for-byte from the earlier checkpoint, rather than rebuilt in this turn, and its source stage was reverified. All phase-3 functional/unit tests used the original newly built executables. The companion binary archive contains stripped distribution copies with build RPATH/RUNPATH removed. All five copies passed loader/version/help checks; both packaged daemons passed isolated regtest startup, local RPC and shutdown checks with networking disabled, zero connections and wallets disabled. Those checks are not a second full functional-suite run. [The packaging record](native-psbt/packaging-validation.json) binds original/copy/archive hashes and states current-host runtime limits; shared libraries are not bundled. Source hashes are integrity records under the selected upstream trust boundary; independent local upstream-tag GPG verification, reproducible-build comparison and public release signing were not performed.

The ten selected suites were `mempool_tests`, `miner_tests`, `psbt_tests`, `psbt_wallet_tests`, `script_tests`, `serialize_tests`, `sighash_tests`, `labsplit_tests`, `transaction_tests` and `txvalidationcache_tests`. The twelve-case lab suite includes five newly added tests for private v0/v2 round trips and identity; context/magic/reserved namespace; atomic context checking before merge; full/witness funding-evidence consistency; and invalid final fields. All ten suite entries passed; this is not the full upstream test suite.

## Executed private wallet behavior

The integrated scenario starts from shared private regtest history and a manifest anchored at height 103, with activation at 104. It creates historical ordinary v0/v2 PSBTs before activation and checks that those remain recognizable. After the checkpoint is available, private creation chooses C from the configured node. Signing/finalization refuses a historical domain-less object and a node with the wrong checkpoint.

An inherited legacy output is signed through descriptor processing in a private v0 container, accepted by the native mempool and mined. The new wallet then funds and signs SegWit v0 and Taproot key-path private containers, combines available data, finalizes, submits and mines the resulting transactions. Domain-bearing raw transactions convert into either requested private version without losing C.

Two distinct local signer wallets each hold one key for 2-of-2 multisig. Each individual result remains incomplete; combining the signatures allows finalization and native admission for private v0 and v2. All signer wallets run on one local node. This demonstrates separate configured key ownership within the test, not distributed devices, independent administrators or hardware signers.

Negative checks exercise wrong H, F and C; removed context; a standard-magic downgrade; mixed-context combination; inconsistent full/witness UTXO metadata; signed or mixed-context joins; and a supplied invalid final script. Unsigned v0 joins retain the exact context. Active automatic `sendtoaddress` and `psbtbumpfee` paths refuse explicitly; other documented automatic-send and fee-bump guards were source-reviewed.

The scenario invalidates blocks through the activation boundary and confirms that private processing/finalization becomes ineligible. Restoring the branch recovers the intended tip. After `-reindex-chainstate`, all mined wallet transactions remain confirmed and both certificate inclusion proofs verify. The node's acceptance is separate from the inspector's structural and advisory checks.

## Historical compatibility and consensus regression

The pinned upstream `rpc_psbt.py` ran on ordinary unconfigured regtest and ended with `Tests successful`. Its log includes ordinary wallet funding, v0/v2 operations, unknown/proprietary metadata, descriptor processing, Taproot and MuSig2 metadata, incomplete-input behavior and script execution. This targeted compatibility run is not the complete upstream functional suite.

The inherited history-split scenario was also run against the phase-3 executable. It confirms the shared history/UTXO, preactivation domain rejection, activation mempool cleanup, postactivation mandatory domain, original-parser rejection of fork bytes, owner-signature domain separation, raw SegWit/Taproot wallet paths, wrong ancestry/checkpoint refusal, reorganization/reindex behavior and persistent startup tuple restrictions. Its old PSBT-refusal assertion was updated to require domain-preserving private conversion; the earlier two-patch test remains preserved separately. All 20 recorded checks passed and owned nodes stopped.

## Independent parser and public vectors

The public bundle contains nine binary `.lpsbt` objects, their base64 transports and JSON intent reviews, plus the actual manifest. They cover:

- Inherited legacy v0.
- Funded and signed SegWit v0.
- Funded and signed Taproot v2.
- Combined local multisig v0 and v2.
- Unsigned v0 join.
- Separate private v2 advisory-anchor spend.

The native workflow compared the inspector's reconstructed transaction identities with the native decoder/reconstruction. Source review also compared v2 locktime selection, default sequences, domain serialization and unique-ID normalization. The consolidated test log records 29 passing inspector cases. A separate [fresh vector check](native-psbt/independent-vector-validation.json) matched all nine retained reports, confirmed every binary/base64 pair, preserved unsigned intent across funded/signed pairs and reverified the real hybrid advisory over both Taproot forms.

That separate check used the recorded final height 105; it did not start fresh nodes, verify owner scripts or repeat full native Merkle validation. It did compare the proof header hash and recorded receipt/output identities. The native functional run performed the actual post-reindex active-chain and Merkle checks. The packaged raw reports retain original authoring paths verbatim; use the portable mappings in the build record and [wallet bundle](../examples/psbt-wallet/) when reproducing elsewhere.

The inspection profile is deliberately bounded to 8 MiB and validates only its implemented structure, context and metadata shapes. It is not a full native PSBT, signature or consensus validator. Unknown semantics remain opaque; a container can require native checks beyond the inspector's support. Full previous transactions bind supplied values to txids, but do not establish current-chain existence or unspent status. Witness-only amounts remain unverified, and a conditional fee is withheld unless every input has matching full previous-transaction evidence.

## Actual intent advisory and separate anchor

| Field | Recorded value |
| --- | --- |
| Activation height | `104` |
| Checkpoint at 103 | `1e6654f3b2d682d2ed4d382f858c0434cfd85b743b76bf0cd7eb512600bac04b` |
| Chain identity | `f205edcf54be20e86f6c303c9f061cd9cbd9fc04802910aa4658472d5c5522bd` |
| Reviewed Taproot transaction | `61b28a562d27770c4fde86739043d10f71461dcd6989976a56cf16f491da5bea` |
| Unsigned-intent digest | `de915850700b8cc0e489765e7f38113a145fdc292d43fd60cf1061aaae30f6b6` |
| Exact intent-certificate file SHA-256 | `63656a44f35d7e414f11ac41eee96e70ca90c326f0ff507ea4c7776fdfd968d6` |
| Separate anchor transaction | `63c8606736ef4dc9d7842bb629e1fff46130018e5fbe4d55baa96e9805aa0f6c` |
| Containing block/final tip at 105 | `5e04ca809a76e75d6f7957b6225045d01b5f8c6300a4da27545b59cc38b00a0d` |

The advisory demo uses the existing **SIMULATED** NAZA fixture. Four fresh reviewer key pairs are held in memory, three sign, and every counted signer supplies actual Ed25519 and ML-DSA-65 signatures. The manifest digest, complete context and trusted registry digest are required by verification. The original NAZA model is not executed; independent human reviewers and physical predictive capabilities are not established.

The certificate acknowledges the unsigned-intent digest. The same advisory authenticated after owner signatures changed the exact container hash, because the transaction's unsigned bytes remained unchanged. Changing actual inputs, outputs, sequences, locktime, version, domain or manifest would change that intent. PSBT v2's sequence-normalized combine ID is not used as this advisory identity.

The certificate hash is committed in a different private v2 transaction, avoiding a circular requirement for a transaction to contain the hash of its own intent certificate. The zero-value output carries `NZAR` plus the SHA-256 of the certificate's exact file bytes, including its newline. After reorganization/restoration and reindex, the scenario checks the matching output, current active-chain inclusion and native Merkle proof. The [intent anchor receipt](../examples/psbt-wallet/intent-advisory/anchor-receipt.json) identifies this particular authoring chain.

This binding path reports `AUTHENTICATED_INTENT_ADVISORY`, with spending authority, consensus authority, transaction-signature verification, chain-state verification and sequence consumption all false. Durable advisory acceptance uses the separate existing replay ledger. The integrated legacy certificate demo also exercises that ledger; its stateful acceptance result is not silently assigned to the new stateless intent verifier.

## Reproduction

Run from the extracted `naza-psbt-wallet-lab/` directory with the pinned upstream build dependencies already available:

```bash
python3 forkctl.py fetch
python3 forkctl.py patch
python3 forkctl.py build --jobs 2
python3 forkctl.py verify
python3 splitctl.py prepare
python3 splitctl.py verify
python3 psbtctl.py prepare
python3 psbtctl.py build --jobs 2
python3 psbtctl.py verify
python3 psbtctl.py test --report .state/psbt-native-validation-001.json
python3 -m unittest discover -s tests -v
```

The controller uses the fixed verified source/build paths and the original baseline daemon. There are no binary override flags. A report destination must be new and inside the project; omitting it creates a unique destination. The controller requires all expected workflow markers, independent parser comparison and owned-node cleanup. Requesting NAZA also requires its specific successful advisory markers and report.

For the tested CPython 3.12 / Linux x86_64 security wheels:

```bash
python3 -m venv .work/security-env
.work/security-env/bin/python -m pip install --require-hashes -r requirements-security-linux-x86_64.lock
.work/security-env/bin/python naza_attest.py preflight
.work/security-env/bin/python -m unittest discover -s security_tests -v
python3 psbtctl.py test --report .state/psbt-naza-validation-001.json --naza-python .work/security-env/bin/python
```

The pinned dependency versions are `cryptography==51.0.1`, `cffi==2.1.1` and `pycparser==3.12`. Other platforms need separately verified compatible wheels. The algorithms are real, but this application profile is not a FIPS module certification or a post-quantum transaction-signature replacement. Exact low-level native commands belong in the build validation artifact.

## Evidence boundaries

This is a private regtest pilot using test coins. No public chain was launched, mainnet history imported, public checkpoint selected, monetary policy changed or real-fund transaction performed. The third patch changes wallet/container behavior; it does not grant NAZA outputs consensus power or change inherited owner scripts.

The private transaction flag and `lpsb` dialect are project conventions. Standard hardware wallets and third-party PSBT applications are not claimed to support them. Private v2 join, external signing, active automatic send/fee replacement, GUI/IPC integration and external mining remain outside the supported workflow. Tapscript has phase-2 digest-level coverage; exhaustive private script-path wallet integration was not performed.

No full upstream suite, broad fuzz campaign, independent consensus audit, reproducible release build, cross-platform release validation, phone benchmark, large-network/partition campaign, original-model execution, independently operated reviewer exercise or physical nonlocal experiment was completed. The new context guard observes a chain snapshot and does not guarantee that the tip stays fixed afterward. Signature-free inherited spend paths retain their earlier replay limitation. Owner opt-in recovery and protection of advisory state against administrator/snapshot rollback remain future work.
