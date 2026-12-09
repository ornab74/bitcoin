# NAZA History Split Lab

**Implemented and exercised: a private history-preserving Bitcoin split with activation, transaction replay separation, and advisory NAZA certificates.** This phase extends the earlier Bitcoin Innovation Lab prototype with actual native transaction/block rules. It uses the same regtest history and inherited UTXOs before a fixed boundary, then requires a chain-specific transaction envelope and signature digest.

The integrated run activated at height **104**, spent an inherited output, rejected transactions from the wrong signing domain, anchored a real hybrid-signed certificate, and verified its transaction proof again after reorganization and reindex. Its NAZA-style input was **`SIMULATED`**; its cryptographic signatures, native node operations, and proof checks were real. No public chain was launched, no mainnet history was validated, and no original NAZA model was executed.

The source archive is `naza-history-split-lab.zip`, with project root `naza-history-split-lab/`. It contains project code, pinned patches, source-integrity locks and recorded evidence; it does not bundle the complete upstream checkout or compiler build tree. Start with the [implementation brief](docs/IMPLEMENTATION_BRIEF.md) for the decisions and demonstrated outcome. The preserved phase-1 overview and results are [BASELINE_README.md](docs/BASELINE_README.md), [BASELINE_VALIDATION.md](docs/BASELINE_VALIDATION.md), and [baseline-validation.json](baseline-validation.json). Their claims describe that earlier baseline, not the current split.

## The three protocol decisions

| Decision | Implemented behavior |
| --- | --- |
| What changes validity? | At and after configured height `H`, every transaction, including coinbase, must carry the exact nonzero chain identity. Its block must descend from the exact checkpoint at `H - 1`. Checked owner signatures use the fork digest. Before `H`, the domain is forbidden and historical behavior is retained. |
| What has authority? | Owners retain their script-defined spending authority. Full nodes enforce consensus and inherited proof-of-work fork choice. A three-of-four engineer-key quorum authenticates advisory evidence only; it cannot activate, freeze, recover, or spend coins. |
| What chain is created? | A history-preserving split of an actual private regtest history, with inherited UTXOs unchanged. No new genesis, premine, airdrop, public monetary schedule, or public activation parameters were selected. |

The mandatory extension uses optional-data flag **`0x02` as a private convention**. It is not a standardized or allocated Bitcoin protocol extension. The domain remains in base serialization and txid. The pinned original Bitcoin parser rejects unchanged fork bytes, while the post-activation fork rejects original-format transactions. A tagged outer digest binds the chain identity and signature version for legacy ECDSA, SegWit v0, Taproot and Tapscript, including the legacy SINGLE-one return path.

This protects exact-byte replay and reuse of checked owner signatures. It does not add ownership protection to inherited branches that allow spending without a checked signature. Existing ECDSA/Schnorr transaction signatures have not been replaced with post-quantum signatures. See [SPLIT_PROTOCOL.md](docs/SPLIT_PROTOCOL.md) for wire bytes, activation, accepted/rejected examples, authority, and limitations, and [SPLIT_REVIEW.md](docs/SPLIT_REVIEW.md) for the source review and observed coverage.

## Implemented components

| Component | Responsibility |
| --- | --- |
| `forkctl.py` | Fetch, verify, patch and build the pinned phase-1 Bitcoin Core baseline |
| `splitctl.py` | Prepare an isolated split checkout, verify exact source/patch state, build it, and run the native scenario against the original baseline daemon |
| `split_manifest.py` | Strict immutable regtest manifest; derive the chain identity from the checkpoint, height, nonce, pinned source and fixed rules |
| `patches/0002-history-split-lab.patch` | Native envelope, signature domains, activation/checkpoint enforcement, wallet/miner integration, mempool/reorg/reindex handling and focused tests |
| `naza_adapter.py` | Import exact export bytes under a separate schema, bind their context, preserve provenance and unknown producer/model information |
| `naza_attest.py` | Real Ed25519 **and** ML-DSA-65 signatures per reviewer, three-of-four threshold, externally trusted registry, scoped replay state and conflict quarantine |
| `examples/naza-split/` | Public evidence bundle, actual manifest/certificate, native inclusion receipt and cryptographic report from the integrated run |

The earlier `labctl.py`, `oraclelab.py`, `anchorctl.py`, `meshctl.py`, and `integration_check.py` remain baseline research tools. Their old PSBT-based anchor workflow is not the split's signing workflow. Use `splitctl.py test` for the implemented split scenario.

## Observed validation

| Layer | Result | Evidence |
| --- | --- | --- |
| Source integrity | Exact 27-path split lock and sequential patches verified; original baseline preserved | [split.lock.json](split.lock.json), [build-validation.json](docs/native-split/build-validation.json) |
| Native build | Completed, exit code zero | [build validation](docs/native-split/build-validation.json) |
| Selected native suites | **9 passed**, including **7 new split cases** | [unit-results.xml](docs/native-split/unit-results.xml) |
| Native-only scenario | **18 recorded checks passed** | [functional-report.json](docs/native-split/functional-report.json) |
| Native plus NAZA scenario | **20 recorded checks passed**; all owned nodes stopped | [integrated-report.json](docs/native-split/integrated-report.json) |
| Standard-library Python suite | **113 passed** | [split-python-tests.log](docs/split-python-tests.log) |
| Real hybrid cryptographic/state suite | **24 passed** | [split-crypto-tests.log](docs/split-crypto-tests.log) |

The functional scenarios overlap substantially; the counts are not 38 independent test cases. Their aggregate completion markers are included. Selected unit suites are not the full upstream suite. [VALIDATION.md](docs/VALIDATION.md) and [validation.json](validation.json) separate what was run, what it establishes, and what remains untested.

## Build and reproduce

Run commands from the extracted `naza-history-split-lab/` directory. Standard-library tools require Python 3.10+ and Git. Native compilation also requires the pinned upstream C++ toolchain, CMake, Boost, and SQLite wallet development dependencies; follow the [pinned Unix build guide](https://github.com/bitcoin/bitcoin/blob/f0de87f040621468b956f01f526a43a010310501/doc/build-unix.md). The recorded build used GCC 14.2.0, CMake 3.31.6, Boost 1.83.0, SQLite 3.46.1 and Python 3.12.16 on Linux x86_64. The controllers do not install dependencies.

```bash
python3 forkctl.py fetch
python3 forkctl.py patch
python3 forkctl.py build --jobs 2
python3 forkctl.py verify

python3 splitctl.py prepare
python3 splitctl.py build --jobs 2
python3 splitctl.py verify
python3 splitctl.py test --report .state/split-native-run-001.json
```

The baseline lives in `.work/bitcoin`; the split lives separately in `.work/bitcoin-split`. `prepare` uses the verified local baseline, applies the two locked patches in order, and refuses unexpected identity, patch bytes, staged edits, unrelated files or symlink paths. It never resets or cleans the baseline. Existing split source is accepted only in a documented exact stage. GUI and IPC are disabled; wallet support and tests are enabled.

`splitctl.py test` uses the built executables and test configuration at those fixed paths, including the original baseline daemon for replay comparison. It has no binary override flags. Choose a new report path inside the project, or omit `--report` to get a unique run directory. The wrapper requires a successful report and confirmed shutdown of its owned nodes. `build` additionally accepts `--cmake` and `--dependency-prefix` for an existing tool/dependency installation.

To run the standard-library checks:

```bash
python3 -m unittest discover -s tests -v
```

### Add the real hybrid certificate demonstration

The tested cryptographic environment pins `cryptography==51.0.1`, `cffi==2.1.1`, and `pycparser==3.12`. The hash lock below is for the tested CPython 3.12 / Linux x86_64 wheels. Other platforms need separately verified compatible wheels, as described in [NAZA_CERTIFICATES.md](docs/NAZA_CERTIFICATES.md).

```bash
python3 -m venv .work/security-env
.work/security-env/bin/python -m pip install --require-hashes -r requirements-security-linux-x86_64.lock
.work/security-env/bin/python naza_attest.py preflight
.work/security-env/bin/python -m unittest discover -s security_tests -v
python3 splitctl.py test --report .state/split-naza-run-001.json --naza-python .work/security-env/bin/python
```

The native workflow supplies its actual activation manifest to the certificate demo. Four fresh reviewer key pairs are generated in one local process; private keys are not written into the public bundle. The result demonstrates three distinct configured signer identities, not independent human governance. Required signature/provider failures do not silently downgrade the profile.

## What the native NAZA anchor proves

The integrated transaction contains a zero-value OP_RETURN with the **36-byte payload** `NZAR || SHA256(certificate.json exact file bytes)`. The file hash includes its final newline. It differs from the module's canonical body and record digests; reformatting the certificate file changes this on-chain commitment.

The recorded certificate hash is `bf0fa270450089a635707d207802e76463ae692eb259838ba5caec95ca8d77ba`. Its transaction is `3f830595d5d1f59dac15f3e60cd2d27f19ae27a97d7fa8d7043bcf899a507922`, included at private height 104. The workflow checked exactly one matching zero-value output, current active-chain membership, and Core's Merkle proof, then checked the proof again after reorganization/restoration and reindex. The [receipt](examples/naza-split/native-anchor-receipt.json) belongs to that authoring chain; a fresh run creates its own blocks and evidence.

Chain inclusion and advisory acceptance remain separate. A transaction may commit an invalid or disputed certificate because nodes do not interpret its contents. The advisory verifier checks context, threshold, registry and height; its local SQLite ledger rejects replay and quarantines authenticated same-sequence conflict. No certificate changes block validity or spending authority, and neither inclusion nor signatures prove a physical prediction. The local ledger does not independently protect against administrator compromise or restoring an old disk snapshot.

## Provenance and selected source

The original [post](https://x.com/graylanj/status/2129783170790834206) resolved to [Bitcoin an the future of cryptocurrency with Quantum](https://x.com/i/spaces/1evZRBJpkedoBm). Phase 1 recovered the 2047.594667-second recording and produced 371 local ASR segments with 59 heuristic uncertainty flags. Its SHA-256 is `eae531e8a9f24bf46e8d7ad9f075f9cdebe273c5221d9991a1f987c8c92790a3`. The transcript is not human-verified; see `sources/` and [REQUIREMENTS.md](docs/REQUIREMENTS.md).

The inspected NAZA implementation is pinned to [65914e1a5f950f8a6b43811bfd54c792ce8c4cd1](https://github.com/ornab74/naza/tree/65914e1a5f950f8a6b43811bfd54c792ce8c4cd1). An arbitrary export does not authenticate its producer or executed model revision. The independent adapter retains unknowns and copies no original NAZA runtime into the node. [NAZA_SOURCE_REVIEW.md](docs/NAZA_SOURCE_REVIEW.md) records the inspection.

```text
Bitcoin Core release: 32.1 / v32.1
Repository: https://github.com/bitcoin/bitcoin.git
Tag object: 94f59fa45ea443882655625f4a647608274453e2
Commit: f0de87f040621468b956f01f526a43a010310501
```

`upstream.lock.json` binds the six-file baseline transport patch. `split.lock.json` binds both patches and 27 source paths. The retained baseline uses provisional regtest message magic `b7c31de4` and default P2P port `28444`; the second patch supplies the new consensus behavior. Source hashes identify the selected code under the recorded trust boundary; independent local GPG verification of the upstream tag was not performed.

## Current boundaries

The split is **regtest-only**. No public height/checkpoint, public chain launch, mainnet-history import, new monetary policy, mining deployment, or real-fund use occurred. Flag `0x02`, the wire layout, tagged digest and hybrid certificate profile are experimental project conventions.

Raw wallet funding/signing was exercised for SegWit v0 and Taproot key paths, alongside an inherited legacy spend. Tapscript has digest-level unit coverage, not exhaustive script-path wallet integration. Domain-bearing PSBT conversion and external `getblocktemplate` use are explicitly refused. Hardware-wallet signing, external pool integration, full historical replay validation, broader network/reorg testing, independent consensus review, and cross-platform builds remain outside the completed pilot. Recovery is future owner opt-in work using precommitted conditions; engineer keys receive no inherited-coin authority.

The architecture and retained baseline research model are in [DESIGN.md](docs/DESIGN.md). Upstream materials retain their notices in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt). Package hashes are integrity records, not a signed public release or evidence of nonlocal physics.
