# Phase-2 validation record: native history split and NAZA certificates

Recorded 2026-12-09. This report concerns the completed private history-preserving split built from Bitcoin Core v32.1, commit `f0de87f040621468b956f01f526a43a010310501`. It supersedes the phase-1 overview for current status; the original results remain unchanged in [BASELINE_VALIDATION.md](BASELINE_VALIDATION.md) and [baseline-validation.json](../baseline-validation.json).

## Observed results

| Check | Observed result | Evidence |
| --- | --- | --- |
| Source and patch identity | 27 locked source paths verified; ordered baseline and delta patches verified against pinned upstream; original baseline preserved | [split.lock.json](../split.lock.json), [build-validation.json](native-split/build-validation.json) |
| Native configure/build | Successful, final exit code **0** | [build-validation.json](native-split/build-validation.json), [build.log](native-split/build.log) |
| Selected CTest suites | **9 passed**, zero failures/skips; includes **7 new split cases** | [unit-results.xml](native-split/unit-results.xml), [unit.log](native-split/unit.log) |
| Native-only functional scenario | **18 recorded checks passed** | [functional-report.json](native-split/functional-report.json) |
| Native plus NAZA functional scenario | **20 recorded checks passed** | [integrated-report.json](native-split/integrated-report.json) |
| Standard-library Python tests | **113 passed**, zero failures/skips | [split-python-tests.log](split-python-tests.log) |
| Real cryptographic/state tests | **24 passed**, zero failures/skips | [split-crypto-tests.log](split-crypto-tests.log) |
| Process cleanup | All owned nodes stopped in both recorded native scenarios | Both functional reports |

The 18 and 20 counts refer to checks within two substantially overlapping scenarios and include their aggregate completion marker. They are not 38 independent test cases. The 113 standard-library checks include the original 65 baseline tests plus 15 NAZA adapter, 14 manifest, and 19 split-controller tests. The separate 24-test suite uses actual Ed25519 and ML-DSA-65 signatures; it is not a simulated-signature substitute. These totals do not establish exhaustive correctness.

## Native source and build

The exact patch sequence is:

| Patch | SHA-256 |
| --- | --- |
| `patches/0001-private-regtest-transport.patch` | `a0228095ff965778ce276d789e51c8423c68235fbe7539fc2674ffdda8802216` |
| `patches/0002-history-split-lab.patch` | `9c3e3452dfcdcdb130e193ad6b9674cbcfe546227154d8ce54f1ad66b2eccb50` |

The upstream tag object is `94f59fa45ea443882655625f4a647608274453e2`. The build-validation artifact records the 27-path split lock hash, successful sequential application in an isolated temporary index, exact native executable hashes, and preservation of the original patched baseline. `python3 splitctl.py verify` also passed on the completed source checkout.

The recorded build used Linux x86_64/glibc 2.41, GCC 14.2.0, CMake 3.31.6, Boost 1.83.0, SQLite 3.46.1, and Python 3.12.16. GUI and IPC were disabled; wallet support and tests were enabled. The authoring build used three jobs, `RelWithDebInfo`, and `-O2 -g0`; these exact commands are retained in the build JSON. The reusable controller defaults to two jobs. It checks source identity and invokes existing tools without installing dependencies.

The aggregate build log intentionally retains earlier failed compilation attempts and the final successful build. The implementation issues were corrected before the reported native tests. The final outcome is the explicit zero exit code in the validation artifact. This was not a reproducible-build comparison or independent tag-signing-key verification.

## Native test coverage

The nine selected suites were `mempool_tests`, `miner_tests`, `psbt_tests`, `script_tests`, `serialize_tests`, `sighash_tests`, `labsplit_tests`, `transaction_tests`, and `txvalidationcache_tests`. The new suite's seven cases cover base serialization and identity; null/unknown envelope rejection; ECDSA modes, caches and legacy SINGLE-one; Schnorr key/script digest modes; activation and anchor; domain PSBT refusal; and historical empty-input PSBT compatibility.

The functional scenario imported a shared regtest block prefix into the original and split nodes and compared an inherited UTXO's outpoint, amount and script. It then exercised the selected activation boundary, rejected a tagged transaction before activation, cleared incompatible old mempool entries, rejected untagged transactions after activation, and confirmed tagged coinbase and inherited-output spends.

Both replay directions were exercised against the actual native implementations: the original daemon rejected unchanged fork encoding, and required-signature checks rejected Bitcoin-signature domain injection and fork-signature envelope stripping. Raw wallet funding/signing succeeded for SegWit v0 and Taproot key paths. Wrong ancestry and a wrong configured checkpoint were rejected. Reorganization through activation revalidated mempool state, and `-reindex-chainstate` retained the valid split. Partial or changed startup tuples were rejected. Domain PSBT conversion and external `getblocktemplate` were explicitly refused.

Source review confirmed the 34-base-byte wallet extension accounting and avoidance of duplicated witness-marker overhead. It also confirmed that both manifest and native height bounds are `1..2147483646`. Digest-level Tapscript tests are not a claim of every script-path wallet spend or all possible cache/parser combinations. Detailed findings and limits are in [SPLIT_REVIEW.md](SPLIT_REVIEW.md).

## Actual integrated chain and certificate

| Field | Recorded value |
| --- | --- |
| Activation height | `104` |
| Parent checkpoint at 103 | `5669d46ab2e47b32047ce7f647d63be6b94d18ee00c8ebabf4b765c557486f43` |
| Derived chain identity | `54112534cad82a8b2b60a9372fffb639b8c2a3de2608af5815fbe7f068652f67` |
| Exact certificate-file SHA-256 | `bf0fa270450089a635707d207802e76463ae692eb259838ba5caec95ca8d77ba` |
| Inherited-output spend / anchor txid | `3f830595d5d1f59dac15f3e60cd2d27f19ae27a97d7fa8d7043bcf899a507922` |
| Containing block at 104 | `1d8b6114900b4388a812005a18c5c7210b74b6706c17f4010eca491ad14b3abf` |
| Final height | `105` |
| Final tip | `035acd4d13626a0179b63c39bae271ff0ba5decc2a020187d6b664b50e518e1f` |

The native workflow supplied its actual activation manifest to the NAZA certificate demo. Its source payload is explicitly `SIMULATED`; the original NAZA model did not run. Four reviewer key pairs were created in one process, with three distinct configured reviewers signing both algorithms. This demonstrates real cryptographic authentication, not independent human review or scientific truth. Private reviewer keys were not written into the public bundle.

The commitment hashes **exact certificate file bytes, including the final newline**. The transaction contains exactly one zero-value OP_RETURN with the 36-byte payload `NZAR` followed by that hash. The native workflow verified the exact output, active-chain membership and Merkle proof, and verified the proof after reorganization/restoration and reindex. The retained [native-anchor-receipt.json](../examples/naza-split/native-anchor-receipt.json) and [public bundle](../examples/naza-split/README.md) belong to this chain; a fresh execution creates another chain and receipt.

Advisory verification and chain inclusion are different checks. The crypto sub-demo does not establish checkpoint existence by itself. Its native caller supplied the independently observed context. Conversely, a chain commitment does not declare the committed certificate valid or reverse advisory conflict quarantine.

## Cryptographic and state validation

The tested application profile is `Ed25519+ML-DSA-65-BOTH/v1`, with `cryptography==51.0.1`, `cffi==2.1.1` and `pycparser==3.12`. The selected wheel hashes and their version-specific metadata checks are in [security-dependencies.json](../security-dependencies.json). The demonstrated signatures were 64 bytes for Ed25519 and 3309 bytes for ML-DSA-65. This is an experimental application profile using real algorithms, not a FIPS module certification or whole-chain post-quantum security claim.

The 24 tests cover both required signatures, trusted registry/epoch and context binding, quorum/signer constraints, malformed inputs, height intervals, repeated-body rejection, older sequences, persisted authenticated-conflict quarantine, failure-safe publication, and concurrent acceptance through two SQLite connections. The concurrency test required exactly one acceptance. The integrated demo additionally recorded rejection of each signature tamper, expiry and wrong-chain context, plus replay after restart and persistent quarantine.

Durability here covers normal local restarts and exercised concurrent connections. It does not establish power-loss recovery, protection against a restored old database, trusted hardware, independent operators, or uncompromised reviewer endpoints. Missing and conflicting evidence never changes native consensus or assigns spending authority.

## Reproduction commands

From the extracted project root, with the pinned upstream build dependencies already available:

```bash
python3 forkctl.py fetch
python3 forkctl.py patch
python3 forkctl.py build --jobs 2
python3 forkctl.py verify
python3 splitctl.py prepare
python3 splitctl.py build --jobs 2
python3 splitctl.py verify
python3 splitctl.py test --report .state/native-validation-001.json
```

The split controller selects the fixed built source paths; it does not accept `--bitcoind` or `--bitcoin-cli` overrides. Every report path must be new and inside the project. Omitting `--report` creates a unique destination. The exact low-level native test commands from the recorded runs are in [build-validation.json](native-split/build-validation.json).

Equivalent selected-suite and Python commands are:

```bash
ctest --test-dir .work/bitcoin-split/build --output-on-failure -j 2 -R '^(mempool_tests|miner_tests|psbt_tests|script_tests|serialize_tests|sighash_tests|labsplit_tests|transaction_tests|txvalidationcache_tests)$'
python3 -m unittest discover -s tests -v
```

For the tested CPython 3.12 / Linux x86_64 security wheels:

```bash
python3 -m venv .work/security-env
.work/security-env/bin/python -m pip install --require-hashes -r requirements-security-linux-x86_64.lock
.work/security-env/bin/python naza_attest.py preflight
.work/security-env/bin/python -m unittest discover -s security_tests -v
python3 splitctl.py test --report .state/integrated-validation-001.json --naza-python .work/security-env/bin/python
```

These are reproduction instructions. Refreshing this documentation did not rerun or extend the recorded tests.

## Evidence boundaries

This increment was tested on private regtest history and test coins only. No actual Bitcoin mainnet history, public checkpoint, public launch, new genesis, monetary change, public mining or real-fund operation was performed. The original phase-1 six native suites, four affected upstream functional tests, single-node anchor and three-node mesh remain baseline evidence; they are not relabeled as execution of the phase-2 consensus change.

The optional-data flag `0x02` and new serialization/digest are private conventions, not standardized Bitcoin extensions. Exact-byte and checked-signature replay separation do not protect inherited signature-free branches from independently permitted spends. Domain PSBT, hardware-wallet and external mining integration remain unsupported; IPC is disabled. No exhaustive upstream suite, independent consensus audit, fuzz campaign, cross-platform release validation, large-network performance test, phone benchmark, original NAZA model run, independent human reviewer exercise, or nonlocal physical experiment was completed. Owner opt-in recovery remains future work.
