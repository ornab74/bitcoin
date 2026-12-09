# Bitcoin Innovation Lab — research fork prototype

**Status: built and exercised on real private regtest nodes.** The linked post was resolved to its recorded X Space, the complete 34-minute recording was downloaded, and a timestamped local machine transcript was produced. This package implements a concrete research increment based on its goals of inspectable code, independent nodes, mesh operation, defensive observation, and reproducible experiments.

The new functionality is an application and experiment layer around a narrowly patched Bitcoin Core node. Bitcoin transaction authorization, proof of work, monetary rules, and block validity remain the upstream regtest rules. The recording does not specify the replacement consensus and authorization protocol needed for its complete proposed redesign.

## What works

| Component | Implemented behavior |
| --- | --- |
| `forkctl.py` | Fetch, pin, verify, patch, and build official Bitcoin Core 32.1 source without resetting existing work |
| `labctl.py` | Start and stop an owned, isolated regtest node; create dedicated wallets; mine and confirm a test-coin transfer |
| `oraclelab.py` | Generate a deterministic, provenance-labeled null/physical/oracle experiment; validate its schema and replay its declared samples |
| `anchorctl.py` | Put an experiment commitment in a zero-value transaction output; verify its Merkle proof, exact output, and current active-chain membership |
| `meshctl.py` | Run three independent local nodes in a ring, mine blocks, observe tip convergence and loopback peers, then stop and remove its temporary nodes |
| `integration_check.py` | Exercise an actual transfer, record anchoring, altered-record/context rejection, and block invalidation/restoration |

**Executed:** 65 offline checks; real native build; six targeted native unit suites; four affected upstream functional tests; a confirmed transfer; a confirmed experiment anchor; real inactive-block rejection and restoration; a three-node mesh. See `docs/VALIDATION.md` and `docs/native/` for exact native unit results, commands, and remaining limitations.

## Source and requirements

- Original post: https://x.com/graylanj/status/2129783170790834206
- Resolved recording: https://x.com/i/spaces/1evZRBJpkedoBm
- Recording title: **Bitcoin an the future of cryptocurrency with Quantum**
- Source audio: **2047.594667 seconds**, SHA-256 `eae531e8a9f24bf46e8d7ad9f075f9cdebe273c5221d9991a1f987c8c92790a3`
- Local ASR: 371 timestamped segments; 59 heuristic uncertainty flags. This is an unedited machine transcript, not verified verbatim speech.

The `sources/` directory includes the transcript, structured segments, and retrieval provenance. The audio is supplied separately. `docs/REQUIREMENTS.md` maps recording timestamps to engineering choices. `docs/DESIGN.md` explains the architecture and what remains unspecified.

The CHSH example is an illustrative model selected using the Nonlocal Oracle Lab skill. It is not a mathematical construction supplied in the recording. The ordinary branches are labeled `SIMULATED`; the declared oracle branch is labeled `ASSUMED-IMPOSSIBLE`. An on-chain commitment establishes consistency of bytes and observed inclusion, not the truth of a physical claim, producer identity, predictive ability, or post-quantum security.

## Upstream pin and exact patch

```text
Repository: https://github.com/bitcoin/bitcoin.git
Release:    32.1
Tag:        v32.1
Tag object: 94f59fa45ea443882655625f4a647608274453e2
Commit:     f0de87f040621468b956f01f526a43a010310501
```

The [official release page](https://bitcoincore.org/en/releases/32.1/) and [annotated tag API](https://api.github.com/repos/bitcoin/bitcoin/git/tags/94f59fa45ea443882655625f4a647608274453e2) establish the selected baseline. GitHub reported a valid tag signature; independent local GPG verification was not performed. The tool verifies the tag object, commit, and original/patched file hashes.

| Setting | Upstream regtest | This development patch |
| --- | --- | --- |
| P2P message magic | `fa bf b5 da` | `b7 c3 1d e4` |
| Default P2P port | `18444` | `28444` |
| RPC port in the single-node controller | Upstream default `18443` | Explicit controller configuration `28443` |
| Genesis, subsidy, difficulty, address formats, transaction rules | Upstream regtest | Unchanged |

The six-file patch updates the matching Python P2P test magic, block-load fixture, `getchainparams` fixture, UTXO utility, and linearize example. The complete checkout was searched for affected magic/port references, and the affected functional tests were executed. Some generated upstream help/example text still describes the original default P2P port; the runtime and this README show the patched value.

These identifiers are provisional, not registered globally. The patch does not supply transaction replay protection or a new public-chain genesis. Always use fresh task-owned regtest data; changing magic also affects stored block metadata. The source package includes the patch and six unmodified test fixtures, rather than the complete upstream checkout or compiler object files.

## Offline quick start

Requirements: Python 3.10+ and Git; no third-party Python packages are needed for this prototype.

```bash
python3 forkctl.py doctor
python3 -m unittest discover -s tests -v
python3 oraclelab.py simulate --output experiment.json
python3 oraclelab.py verify --input experiment.json --expected-commitment 5a73b945bc2bf45ef919224bdac5fb2918b60d0febfce322e05e722144656349
```

The expected commitment above applies to the default example. For another scenario, retain the separately produced commitment for comparison. A digest recalculated only from an edited file is not independent authenticity evidence. The simulator uses seeded pseudorandomness for experiments, never for wallet keys. It refuses unknown fields, duplicate JSON keys, floats/NaN, invalid provenance, inconsistent counts, and samples that do not replay from the declared seed.

## Build the native node

Follow the pinned upstream [Unix build guide](https://github.com/bitcoin/bitcoin/blob/f0de87f040621468b956f01f526a43a010310501/doc/build-unix.md) and [dependencies](https://github.com/bitcoin/bitcoin/blob/f0de87f040621468b956f01f526a43a010310501/doc/dependencies.md). The verified baseline requires C++20 (GCC 12.1+ or Clang 17+), CMake 3.22+, Boost 1.74+, and SQLite development headers for the wallet. Suitable Debian/Ubuntu packages are `build-essential`, `cmake`, `python3`, `libboost-dev`, and `libsqlite3-dev`, subject to distribution versions.

```bash
python3 forkctl.py fetch
python3 forkctl.py patch
python3 forkctl.py build --jobs 2
python3 forkctl.py verify
```

Source is placed under `.work/bitcoin`; binaries are under `.work/bitcoin/build/bin`. The build disables GUI and IPC and enables tests. Fetching requires network access to the official repository. The tool refuses unexpected source revisions, altered patch bytes, staged changes, untracked files, and edits outside the exact patch. An interrupted initial fetch must be inspected and moved aside before retrying; it is never automatically deleted.

For an independent tag signature check with a separately verified developer key:

```bash
git -C .work/bitcoin verify-tag v32.1
```

The official [verification guide](https://bitcoincore.org/en/download/) explains checksums and signing-key trust. An optional Linux x86_64 binary checkpoint accompanies this source deliverable; its own README records host/runtime dependencies and development-build limitations. It is not a portable or signed public release.

## Use the optional Linux checkpoint

If the supplied binaries match your Linux runtime, extract their archive alongside this project. From this project directory, use explicit binary paths:

```bash
export LAB_BIN="$PWD/../bitcoin-innovation-lab-linux-x86_64/bin"
python3 integration_check.py --bitcoind "$LAB_BIN/bitcoind" --bitcoin-cli "$LAB_BIN/bitcoin-cli" --output-dir .state/checkpoint-run-001
python3 meshctl.py demo --bitcoind "$LAB_BIN/bitcoind" --bitcoin-cli "$LAB_BIN/bitcoin-cli" --output checkpoint-mesh-report.json
```

These commands select owned regtest data and local endpoints. A bare upstream `bitcoind` invocation still defaults to Bitcoin mainnet, because the patch changes only regtest. The checkpoint's `BUILD-METADATA.json` lists required runtime symbols and shared libraries; rebuild for another target when those requirements are unavailable.

## Run the single-node and anchor demonstration

```bash
export PATH="$PWD/.work/bitcoin/build/bin:$PATH"
python3 labctl.py prepare-config
python3 labctl.py start
python3 labctl.py demo
python3 anchorctl.py anchor --record experiment.json --receipt anchor-receipt.json
python3 anchorctl.py verify --record experiment.json --receipt anchor-receipt.json
python3 labctl.py stop
```

The controller uses `.state/node`, loopback RPC, cookie credentials, disabled automatic peers, and a chain/peer check before each demo mutation. Dedicated descriptor wallets are created locally. A fresh-chain fallback fee allows transactions before a fee-estimation history exists. `demo` mines 101 blocks, sends one test BTC to a second wallet, mines a confirmation, and verifies the recipient receipt. Re-running it creates additional blocks and a new transfer.

`anchor` similarly funds itself with test blocks, creates and signs a PSBT, and writes a 36-byte payload: ASCII `ORL1` followed by the 32-byte domain-separated record digest. The record stays off-chain. It mines one confirmation and obtains Core's transaction inclusion proof. Verification checks the record, proof header hash, native Merkle proof, active block hash/height, final transaction active-chain status, and exact zero-value output. It reports `physical_claim_verified: false` explicitly. Chain status is an observation at verification time; later reorganizations can change it.

To reproduce all real-node positive and negative checks in one command, choose a new output directory:

```bash
python3 integration_check.py --output-dir .state/integration-run-001
```

A project node started by this command is stopped afterward; an already running project node is left running. Block restoration is attempted in a `finally` block even if invalidation times out; failures are reported. Failure to confirm shutdown of a node started by this command makes the command fail. The public example receipt in `examples/` belongs to the authoring devnet; generate your own receipt before verifying against a fresh local chain.

## Run the mesh and passive checks

```bash
python3 meshctl.py demo --bitcoind "$PWD/.work/bitcoin/build/bin/bitcoind" --bitcoin-cli "$PWD/.work/bitcoin/build/bin/bitcoin-cli" --output mesh-report.json
```

This reserves six distinct loopback ports and creates three independent temporary nodes. Nodes connect in a directed ring; one mines three blocks and all must agree on height and tip. The report contains actual RPC snapshots plus derived checks for chain selection, peer endpoints, expected topology, and convergence. It rejects an existing report path before starting. All created nodes stop and temporary data is removed even when a check fails.

The report demonstrates local relay and independent validation. Its health check is bounded, passive, and deterministic. It is not an AI attack predictor, automatic patch deployment system, new Byzantine consensus protocol, or evidence of phone-scale/global-network performance.

## Native validation and further protocol work

The affected functional tests are `feature_loadblock.py`, `p2p_v2_transport.py`, `tool_utils.py`, and `tool_utxo_to_sqlite.py`; all ran successfully. Exact targeted native unit results are recorded in `docs/native/`. The entire upstream suite, fuzz campaigns, cross-platform builds, and public network operations were not performed.

Before changing spending authority or consensus, the proposed redesign needs an exact specification: messages, state transitions, validator authority, key-compromise handling, deterministic acceptance/rejection rules, activation, fork choice, availability assumptions, and tests. The current application receipts confer no spending authority. The verified NAZA repository reference is documented as a future adapter candidate; its installer, model weights, and risk-prediction functionality are not part of this prototype.

Upstream code and fixture material retain their copyright notices; see `THIRD_PARTY_NOTICES.txt`. Source integrity and test evidence are in `upstream.lock.json`, `MANIFEST.sha256`, `validation.json`, `docs/VALIDATION.md`, and the native reports.
