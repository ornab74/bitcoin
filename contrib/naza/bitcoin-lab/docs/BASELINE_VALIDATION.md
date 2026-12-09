# Validation record

Recorded 2026-12-09. This report concerns the delivered private Bitcoin research prototype. Actual native executions are distinguished from offline tests and proposed future behavior.

## Executed results

| Check | Observed result | Evidence |
| --- | --- | --- |
| Recording retrieval | Original post resolved to its Space; full AAC recording downloaded, 2047.594667 seconds | `sources/recording-source.json` |
| Local transcription | 371 timestamped segments; 59 heuristic uncertainty flags; no human verification | `sources/recording.transcript.md`, `sources/recording.segments.json` |
| Official source | Complete v32.1 checkout at `f0de87f040621468b956f01f526a43a010310501`; exact expected patched state verified | `upstream.lock.json`, `native-build-validation.json` |
| Six-file patch | Exact fixture hashes, patch/reversal, and full-checkout verification succeeded | `tests/fixtures/upstream/`, source tests |
| Offline Python checks | **65 passed**, zero failures/skips | `docs/offline-tests.log`; breakdown below |
| Native configure/build | Full configured build exited **0** | `docs/native/native-build.log` |
| Targeted native unit suites | **6 of 6 passed**, zero failures/skips | `docs/native/native-unit.log`, `native-unit-results.xml` |
| Affected upstream functional tests | **4 of 4 passed**, zero failures/skips | `docs/native/native-functional.log`, `native-functional-results.csv` |
| Real wallet transfer | One test BTC delivered and confirmed; zero peers | `examples/native-anchor-validation.json` |
| Real record anchor | PSBT funded, signed, broadcast, mined, and inclusion verified at height 204 | `examples/anchor-receipt.json`, `native-anchor-validation.json` |
| Changed record/context | Altered record and wrong source/chain context rejected | `examples/native-anchor-validation.json` |
| Inactive block/restoration | Actual block invalidation caused verification failure; reconsideration restored successful verification | `examples/native-anchor-validation.json` |
| Final transaction chain guard | Final native transaction lookup reported active-chain membership | `examples/native-anchor-validation.json` |
| Three independent native nodes | Ring peers connected, three blocks relayed, all nodes agreed on height 3 and the same tip | `mesh-native-report.json` |
| Cleanup | Integration node stopped; all mesh processes stopped and mesh temporary directories removed | Both integration reports |
| Binary checkpoint copies | Three stripped copies passed version checks; stripped utility matched original chain parameters | `docs/native/native-checkpoint-validation.json` |

## Offline checks

The executed command was:

```bash
python3 -m unittest discover -s tests -v
```

The 65 tests comprise seven source-integrity/workflow checks, sixteen node-controller checks, eleven experiment-record checks, eleven anchor checks, thirteen mesh checks, and seven integration-cleanup checks. Controller tests use controlled subprocess/RPC substitutes; they are not counted as native executions.

They cover pinned source and patch integrity; refusal to overwrite unexpected work; task-owned state; symbolic links; loopback configuration; wrong-chain/peer rejection before mutation; initial cookie absence versus genuine authentication failure; descriptor-wallet requirements; bounded RPC calls; deterministic experiment replay; strict JSON/schema/provenance validation; external commitment mismatch; proof/block binding; exact zero-value output; active-chain and concurrent-reorganization rejection; mesh topology and ownership; and cleanup on failure.

Seven fault-injection tests were added after final review: timeout after an applied invalidation; restoration failure preserving the original error; failed shutdown with nonzero CLI exit; polling exhaustion; preexisting-node ownership; preservation of a primary test error; and confirmed shutdown after a lost stop response. The final complete offline suite passed in 0.215 seconds. Native application reports were recorded before these final cleanup-path changes; the successful application path was not rerun after that hardening.

## Native build and upstream tests

The build used Debian GNU/Linux 13 on x86_64, GCC 14.2.0, CMake 3.31.6, Boost 1.83.0 headers, SQLite 3.46.1, and glibc 2.41. CMake used `RelWithDebInfo`; GUI and IPC were disabled, and wallet support and tests were enabled. Compiler dependencies were provided locally. `native-build-validation.json` records package hashes and environment details. The build command was `python3 forkctl.py build --jobs 3`.

The selected native suites were **bip324_tests**, **blockencodings_tests**, **blockfilter_tests**, **flatfile_tests**, **net_tests**, and **serialize_tests**. All six passed with maximum parallelism two in 2.23 seconds wall time. The selected functional tests were **feature_loadblock.py**, **p2p_v2_transport.py**, **tool_utils.py**, and **tool_utxo_to_sqlite.py**. All four passed with maximum parallelism two in eight seconds wall time. Durations describe these runs only, not performance guarantees.

Equivalent selected-test commands after a normal source build are:

```bash
ctest --test-dir .work/bitcoin/build --output-on-failure -j 2 -R '^(bip324_tests|blockencodings_tests|blockfilter_tests|flatfile_tests|net_tests|serialize_tests)$'
python3 .work/bitcoin/build/test/functional/test_runner.py --jobs=2 feature_loadblock.py p2p_v2_transport.py tool_utils.py tool_utxo_to_sqlite.py
```

The original full source checkout was searched for affected magic-byte and port references; this was not a comprehensive audit of Bitcoin Core. Matching binary/text fixtures in the selected functional tests were exercised. Some generated upstream man pages and a generic configuration example still show the original P2P port; actual `bitcoin-util -regtest getchainparams` reports magic `b7c31de4` and default P2P port `28444`.

GitHub reported a valid signature on the annotated release tag. Independent local GPG verification with a separately trusted signing key was not performed. Commit/tag/object checks and file hashes establish the exact selected source under that trust boundary.

## Native application evidence

The final recorded application run started from an empty task-owned regtest chain. The transfer mined 101 maturity blocks and one confirmation, reaching height 102. The anchor then mined another 101 funding blocks and one confirmation, reaching height 204.

```text
Transfer txid:
863bcd1a5ccf0607859dc1e95040e4d9c4afddb80aab544b7a6b333efd6a0314

Record commitment:
5a73b945bc2bf45ef919224bdac5fb2918b60d0febfce322e05e722144656349

Anchor txid:
8cf6fc84decc7de22aec0633384f90972af17f6609e2dd4272a10a008541ef54

Anchor block:
1b78ae20711a076a451631168c49a242c65913761f53a9d92c683daa8f7e006b
```

Native verification checked the Merkle proof, proof header hash, exact output script/value, block height and active block hash. An additional final native verification exercised the transaction's `in_active_chain` guard. A different valid record was rejected against the receipt; a wrong context was rejected at record validation. The containing block was invalidated through local regtest RPC, causing `verifytxoutproof` to fail; after reconsideration the same receipt verified again. This tests active-chain behavior in one node, not network partition recovery or a new fork-choice rule.

The three-node mesh used fresh, separate node directories and explicit loopback connections. Each node reported the expected two peers and all converged to:

```text
Height: 3
Tip: 23c0972a9e08b3ab8e76ae2accf677293677b054761c7d079963013ad8fef1c5
```

The report retains the raw node/RPC observations with `IMPORTED` provenance and derived assessments with `DERIVED` provenance. Its 1.666-second elapsed time is one local run, not a throughput or scalability benchmark.

An earlier build-agent smoke harness completed start/status/demo/status/stop, then hit a transient RPC error in an immediate extra shutdown poll. That harness did not persist all in-memory command receipts. The limitation remains recorded in `docs/native/native-lab-smoke.json`. The later root integration report above separately preserves the complete successful transfer, anchor, invalidation/restoration, and stopped status. The earlier harness is not used as the sole evidence for these results.

## Binary checkpoint scope

The optional `bitcoin-innovation-lab-linux-x86_64.tar.gz` contains stripped copies of bitcoind, bitcoin-cli, and bitcoin-util plus license, build metadata, and checksums. Build-time RPATH/RUNPATH was removed from those copies. Original binaries used for native testing were unchanged. All copied binaries passed their version commands and the copied utility returned the same regtest parameters.

The checkpoint has no bundled shared runtime libraries and was tested only on the recorded host. The stripped daemon did not repeat the complete unit/functional/application suites after packaging; version startup and utility parameter checks were performed. It is an unsigned development build, not a reproducible signed release. Its archive hash and size are recorded in `docs/native/native-checkpoint-validation.json`.

## Not established by this work

The full upstream unit/functional suite, fuzz campaigns, hostile-network or multi-node partition/rejoin scenarios, cross-platform builds, mobile memory/performance targets, and a public-chain launch were not performed. No new public genesis, monetary policy, activation, replay protection, transaction authority, or consensus algorithm was implemented.

The experiment is a declared classical simulation. The chain commitment binds bytes and observed inclusion; it does not prove physical nonlocal access, private-key discovery, accurate predictions, producer identity, or post-quantum security. Existing Bitcoin Core regtest signature and consensus rules remain in force. These results support the tested local research workflow and no broader security claim.
