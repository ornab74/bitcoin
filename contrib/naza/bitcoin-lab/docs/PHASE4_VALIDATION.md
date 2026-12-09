# Phase-4 validation record: bounded private fee replacement

Recorded 2026-12-09. This report concerns the fourth increment over Bitcoin Core v32.1, commit `f0de87f040621468b956f01f526a43a010310501`: unsigned private fee proposals, an independent same-inputs/one-change comparison, and refreshed intent acknowledgements. The native fee workflow, ordinary fee compatibility run, updated private-PSBT regression and fresh independent vector comparisons passed. The complete native build and 11 selected CTest suites passed. Consolidated suites passed 193 standard-library tests and 30 real cryptographic/state tests. Separate distribution-copy checks also passed. Source review is complete; requirements are not counted as executed tests.

The previous overview and execution summary are preserved byte-for-byte in [PHASE3_README.md](PHASE3_README.md), [PHASE3_VALIDATION.md](PHASE3_VALIDATION.md) and [phase3-validation.json](../phase3-validation.json). Earlier split and baseline records remain historical. No previous successful run is relabeled as execution of the fourth patch.

## Current observations

| Layer | Current result | Evidence |
| --- | --- | --- |
| Native fee source review | Current domain, context, preservation, unsigned-state and stale-original checks inspected; no concrete bypass found in this focused pass | [FEE_REVIEW.md](FEE_REVIEW.md) |
| Independent comparison | 24 focused cases passed within the consolidated suite; exact selected-original/manifest/index/cap and incomplete-evidence behavior source-reviewed | [FEE_REVIEW_TOOL.md](FEE_REVIEW_TOOL.md), [Python log](fee-python-tests.log) |
| Fee controller | 13 focused cases passed within the consolidated suite | [Python log](fee-python-tests.log) |
| Complete native build | Final exit 0 after a test-only constant correction; functional binary hashes unchanged | [Build record](native-fee/build-validation.json), [build log](native-fee/build.log), [binary comparison](native-fee/functional-binaries-unchanged.json) |
| Selected native unit suites | **11 passed**, zero failed, 4.354 seconds | [JUnit report](native-fee/unit-results.xml), [log](native-fee/unit.log), [run result](native-fee/unit-result.json) |
| Native private replacement/advisory scenario | **22 true check entries**, exit 0, 2.988 seconds process wall time | [Report](native-fee/integrated-report.json), [log](native-fee/integrated.log), [run result](native-fee/integrated-result.json) |
| Ordinary fee RPC compatibility | Upstream `wallet_bumpfee.py` exited 0, 21.191 seconds | [Result](native-fee/upstream-wallet-bumpfee-result.json), [log](native-fee/upstream-wallet-bumpfee.log) |
| Updated phase-3 private-PSBT regression | **24 true check entries**, exit 0, 2.333 seconds | [Report](native-fee/psbt-regression-report.json), [log](native-fee/psbt-regression.log) |
| Fresh independent vector comparison | **16 vectors**, **three fee comparisons**, six funded/signed pairs and four hybrid bindings passed | [Independent report](native-fee/independent-vector-validation.json) |
| Consolidated Python suite | **193 passed**, no failures/skips | [fee-python-tests.log](fee-python-tests.log) |
| Real cryptographic/state suite | **30 passed**, no failures/skips | [fee-crypto-tests.log](fee-crypto-tests.log) |
| Binary distribution copies | Loader/version/help checks and **two isolated startup/RPC/shutdown checks passed**; originals unchanged | [Packaging record](native-fee/packaging-validation.json) |

The 193 Python cases comprise the retained 156 phase-3 cases plus 24 fee-inspector and 13 controller cases. The real-cryptography suite retains its 30 cases. Test runtimes were 20.767 seconds and 0.458 seconds; process wall times were 20.932 and 0.602 seconds. Commands are in [fee-python-suite-results.json](fee-python-suite-results.json).

Counts distinguish Python cases, CTest suite entries, native scenario check markers and retained artifact comparisons. These are not additive coverage units. Both native scenario totals include their aggregate completion marker; those markers are not additional independent behavioral tests. All owned nodes were stopped after the functional runs, and their temporary node directories were removed.

## Selected source and build boundary

The first three patches and the 33-path `psbt.lock.json` remain unchanged. A separately exported fourth patch, `patches/0004-private-psbt-fee-replacement.patch`, is applied after the exact private-PSBT stage in `.work/bitcoin-fee`. It changes or adds five native paths; the union lock covers 36 paths across upstream, baseline, split, PSBT and fee stages. All four patches replayed against the pinned commit in an isolated index, and controllers verified all four retained worktree stages. The completed [build record](native-fee/build-validation.json) and [patch export](native-fee/patch-export.json) retain those checks.

| Identity | Recorded value |
| --- | --- |
| Upstream commit | `f0de87f040621468b956f01f526a43a010310501` |
| Tag object | `94f59fa45ea443882655625f4a647608274453e2` |
| Fourth patch SHA-256, 42,341 bytes | `49a677350d09055ec6c610d3422163514e09fc91c2922e62aead54470c96fa0e` |
| `fee.lock.json` SHA-256 | `529004096313141fa9a9bee505c26e5dcfef545472e268a81a8cd97ffc6ace1f` |
| Preserved `psbt.lock.json` SHA-256 | `cfab262dae661973dac83a7d0b162eeebbb71891c3aeefcdf4353d1c4caef8d5` |

The new controller preserves `.work/bitcoin`, `.work/bitcoin-split` and `.work/bitcoin-psbt`. It checks exact tag/commit/patch/file identities, rejects staged/unrelated edits and unsafe paths, and refuses to reset or clean earlier work. GUI and IPC remain disabled; wallet and tests remain enabled. Build dependencies are supplied externally; the controller does not install them.

Native validation uses the fresh original fee binaries. The build environment was Linux x86_64, GCC 14.2.0, C++20, CMake 3.31.6, Boost 1.83.0 and SQLite 3.46.1. The selected dependency packages were checked against recorded exact hashes. The baseline comparison daemon was recovered byte-for-byte from a previously saved checkpoint, not rebuilt in this increment; its identity and source-stage verification are separate fields in the build record.

The distribution copies were stripped, and the fee daemon's authoring build RUNPATH was removed. Their loader/startup checks are not a repeated full functional run. Dependency hashes, commands and original/packaged executable identities are retained in the build and packaging records. No signed release, independent tag-signature verification or cross-platform reproducible-build claim is made.

The first complete-build attempt took 709.2 seconds and reached the new wallet unit tests, where it failed on two local `uint256` literals declared `const`. GCC 14 required `constexpr` for this constructor. The correction changed only those test declarations; the resumed build passed in 38.6 seconds, for 747.8 seconds combined compiler wall time. Production and functional-test source remained unchanged, and post-build hashes of `bitcoind`, `bitcoin-cli` and `bitcoin-util` exactly matched the binaries used for the successful scenarios. Both build attempts are retained.

The 11 selected native suites are `labsplit_tests`, `feebumper_tests`, `psbt_tests`, `psbt_wallet_tests`, `sighash_tests`, `transaction_tests`, `txvalidationcache_tests`, `serialize_tests`, `script_tests`, `mempool_tests` and `miner_tests`. They include 12 existing split cases and three fee-bumper cases, two of them new guards. The selected suites are not the complete upstream suite.

The binary checkpoint is `naza-fee-wallet-linux-x86_64.tar.gz`, 19,019,501 bytes, SHA-256 `823af9fe360b5a3127adeeadf9f2093cf923ddaa95dd8db3cf00ead2431aa68e`. Its 18 regular archive files and payload hashes were checked. Five packaged executables passed loader, version and help checks; both fee and recovered baseline daemons completed isolated regtest RPC startup/shutdown with networking and wallets disabled. All smoke nodes stopped and temporary data directories were removed. Original binaries were unchanged.

These copies are dynamically linked and were checked on the recorded Debian 13/glibc 2.41 x86_64 host, with `LD_LIBRARY_PATH` and `LD_PRELOAD` removed. Runtime libraries are not bundled, so this result does not establish execution on every Linux distribution. The [packaging record](native-fee/packaging-validation.json) has SHA-256 `41e464ab4dc4927a0adbdb70fed433cf9b92c4ff100407b97c46beda2928a035`; it pins the unchanged [native build record](native-fee/build-validation.json), SHA-256 `8a1eace022929bbb760da4407ea63e364bf5463893dc1e0d1f3bd71eea0f448d`.

## Observed native replacement behavior

The private RPC returns a fresh unsigned PSBT v0 or v2. It requires explicit fee rate and an original output index recognized by the wallet, current original mempool presence, exact matching transaction domain and eligible configured H/F/C. It refuses output overrides and `replaceable=false` in this private profile.

The proposed transaction preserves version, locktime, ordered inputs and actual sequences. It adds no inputs. The designated output is reduced at the same index or deleted exactly; every other amount/script remains unchanged and in relative order. A postcondition compares the constructed transaction before publication. Known signatures, final fields and nonce state are absent; automatic `bumpfee` signing/broadcast remains refused.

The targeted scenario demonstrated actual original mempool presence, owner signing of the new proposal, replacement admission, disappearance of the original and mining of all three replacements. Its negative cases include missing fee/index, incorrect context, ineligible state, insufficient/over-limit fee, non-owned fee source, output override, disallowed replacement flag, and stale/confirmed originals. The source does not claim all possible transactions are replaceable under every later node state.

| Case | Original fee | Replacement fee | Increase | Observed fee-source change |
| --- | ---: | ---: | ---: | --- |
| SegWit input, private v0 | 348 sat | 1,740 sat | 1,392 sat | Same script/index 1, amount reduced |
| Taproot input, private v2 | 328 sat | 1,640 sat | 1,312 sat | Same script/index 1, amount reduced |
| Two-input private v0 | 484 sat | 2,520 sat | 2,036 sat | Exactly index 1 removed |

The deletion case preserves input outpoints in vout order `[3, 2]`, sequences `[0xfffffffc, 0xfffffffd]`, and locktime 101. It separately refuses a fee request exceeding the designated output's capacity even though the wallet has other large confirmed outputs. This exercises the no-additional-input restriction rather than only a single-input example.

The recorded private chain activates at height 104 with checkpoint `53e498e55ea18f31c21b809ee6d0a543ad3f7e38ef02cb5ba65dd3b96384087e` and chain ID `0266ed9806cff3bf89edf1bfbd875684962fe0646315ce8e5a57d75635dad8d2`. Its replacement block/final tip is `71151d2272b9b639b4076617a6a444893b39d0ebf3e2b5135be51029bef19698` at height 105. These are local fixture values, not selected public launch parameters. Complete transaction identities and report bindings are in the native report and [public index](../examples/fee-wallet/index.json).

The updated phase-3 scenario re-executes the existing wallet/activation, context-refusal, multisig, advisory and reindex workflow on the fourth-stage daemon. Its historical blanket fee-proposal refusal assertion is updated to refusal when explicit fee/index options are missing. The upstream fee scenario runs without private split configuration to check ordinary `bumpfee`/`psbtbumpfee` compatibility.

Mempool replacement is separate from consensus. The pinned upstream policy uses full RBF and cluster-feerate criteria, while this wallet profile is intentionally narrower. Original/current-context guards are observations; later blocks, evictions or replacements can invalidate eligibility. The new RPC cannot reserve future admission.

## Independent fee comparison and evidence

The independent helper requires the caller's expected manifest digest, original unsigned-intent digest, permitted index, maximum additional fee and maximum total fee. It compares actual sequences and unsigned transaction bytes, not the sequence-normalized v2 combination identity. Retained output index or exact deletion is checked without heuristic change discovery.

The same-input output reduction determines a conditional additional fee. Complete absolute fee review requires matching full previous-transaction evidence in both containers. Conflicting supplied values/scripts reject even when one side is witness-only. Missing evidence yields `INCOMPLETE_FEE_EVIDENCE`; the policy result is false. Absolute and additional caps are checked separately.

The helper does not know whether a script belongs to the caller, whether an input is unspent, whether the original is in a mempool, or whether an owner signature is valid. Its `approved` field is explicitly limited to offline byte/evidence predicates. All spending, owner, consensus and broadcast authority flags remain false.

The public set retains 16 private vectors: 10 v0 and six v2. Exact native proposals are saved separately from the containers used for complete fee comparison. The raw native Taproot proposal contains witness-only UTXO evidence. The test adds the exact locally validated funding transaction as full previous-transaction evidence for the review/signing containers, asserting that unsigned intent remains identical. The two native v0 proposals already have full bound values. Complete offline fee results are not attributed to the untouched Taproot proposal.

The fresh independent pass reparsed binary and base64 forms, matched saved reviews, rechecked all three fee comparisons, and compared six funded/signed pairs for unchanged unsigned intent. It also performed four real hybrid intent-binding verifications at the native report's recorded height 105. That height is a retained observation, not a fresh RPC query. This pass does not rerun native nodes, owner-script checks, current UTXO/mempool eligibility or full Merkle-proof validation.

## Advisory refresh and its limits

A fee change produces a different unsigned-intent digest. The existing old certificate failed exact-intent binding on the Taproot replacement with `WRONG_CONTEXT`. A fresh certificate authenticated the candidate's intent and remained applicable after owner signing, with status `AUTHENTICATED_INTENT_ADVISORY`. It authenticates that intent identity; it does not automatically attest the separate comparison report, fee caps or historical fee-source designation.

The configured reviewer profile remains three distinct identities of four, with both Ed25519 and ML-DSA-65 per counted signer. The original and replacement demonstrations generate separate local registries; each certificate is checked under its explicitly supplied registry. The run does not establish continuing reviewer membership or a registry-rotation authorization. It uses a `SIMULATED` source payload with real review signatures and no saved private keys. The original NAZA model is not run. Local key generation is not independent human governance.

Clearing old signing/final/nonce state is part of the proposal workflow. The claim about the old certificate follows from the changed unsigned-intent identity; it is not a universal claim that every possible inherited owner sighash mode binds every changed output. Owners still authorize the replacement under its actual scripts.

Stateless advisory authentication does not consume durable sequence state. Existing replay/conflict acceptance remains a separate ledger. The native chain neither requires the acknowledgement nor interprets a score as a consensus condition. A prior certificate commitment remains evidence about its original bytes and does not automatically follow a replacement transaction.

The new certificate's exact file SHA-256 is `c20dd97729dd6c4dce1984edb5bf0fe941294f078c743b842ac6594b8d292c88`. A separate private transaction, `fe9071300e85e6a1a195bed13979c998415d914bc74c40871e3f78763727501c`, commits those bytes. The native scenario verifies the proof and active-chain anchor after activation-crossing reorganization/restoration and reindex. The independent pass verifies exact certificate bytes, one matching zero-value `NZAR` output and the recorded proof-header link; it does not repeat the full Merkle/native-chain verification. This separate anchor avoids a circular commitment inside the reviewed replacement.

## Reproduction

From the extracted `naza-fee-wallet-lab/` directory with the native dependencies installed:

```bash
python3 forkctl.py fetch
python3 forkctl.py patch
python3 forkctl.py build --jobs 2
python3 splitctl.py prepare
python3 psbtctl.py prepare
python3 feectl.py prepare
python3 feectl.py build --jobs 2
python3 feectl.py verify
python3 feectl.py test --report .state/fee-native-validation-001.json
python3 -m unittest discover -s tests -v
```

The controller has fixed verified source/build paths, including the original baseline daemon. Its new report destination must be inside the project. It requires named native checks, successful v0/v2 fee review with distinct intents, and shutdown of owned nodes. Requesting NAZA also requires old-certificate refusal and fresh signed-intent verification, linked to the same reviewed intent pair.

For the tested CPython 3.12/Linux x86_64 cryptographic dependencies:

```bash
python3 -m venv .work/security-env
.work/security-env/bin/python -m pip install --require-hashes -r requirements-security-linux-x86_64.lock
.work/security-env/bin/python naza_attest.py preflight
.work/security-env/bin/python -m unittest discover -s security_tests -v
python3 feectl.py test --report .state/fee-naza-validation-001.json --naza-python .work/security-env/bin/python
```

## Coverage boundaries

This is local private regtest development with test coins. Consensus and public monetary rules are unchanged by the fourth patch. Public launch, mainnet-history replay, hardware signing, automatic fee signing/broadcast, automatic sends, private v2 joins, GUI/IPC and external mining integration are outside this increment.

The focused review is not an independent public consensus audit. Complete upstream suites, broad fuzzing, public network/partition analysis, reproducible releases and cross-platform validation are not inferred from selected local gates. Owner recovery, post-quantum spending signatures, model accuracy, physical nonlocal effects and administrator-resistant advisory rollback protection remain separate work.
