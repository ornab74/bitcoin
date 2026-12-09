# NAZA PSBT Wallet Lab

**Phase 3 implements and exercises a fork-aware wallet workflow for the private history-preserving Bitcoin split.** Private PSBT v0 and v2 preserve the mandatory transaction domain through funding, owner signing, combination and finalization. A separate inspector binds transaction intent to an independently selected split manifest, and hybrid NAZA certificates can acknowledge that intent without gaining spending authority. The native wallet scenario, inherited consensus regression, ordinary PSBT compatibility test, selected native suites and consolidated Python suites passed.

The phase-2 consensus rules remain unchanged: the same regtest history and inherited UTXOs continue until a fixed height/checkpoint, after which every transaction needs the chain-specific envelope and owner signatures use the fork digest. The new work supplies the wallet path that phase 2 deliberately refused. It does not replace ECDSA/Schnorr spending signatures, grant reviewer recovery powers, or execute the original NAZA model.

The source archive is `naza-psbt-wallet-lab.zip`, with project root `naza-psbt-wallet-lab/`. It contains project code, three pinned patches, source-integrity locks and recorded evidence; the complete upstream checkout and compiler build tree are not bundled. Start with the [implementation brief](docs/PSBT_IMPLEMENTATION_BRIEF.md), [PSBT_PROTOCOL.md](docs/PSBT_PROTOCOL.md), [PSBT_REVIEW.md](docs/PSBT_REVIEW.md), and the [advisory binding guide](docs/PSBT_ADVISORY.md). Current observations belong in [VALIDATION.md](docs/VALIDATION.md) and [validation.json](validation.json).

The companion `naza-psbt-wallet-linux-x86_64.tar.gz` contains an unsigned local binary checkpoint. The packaged copies passed loader/version checks and isolated regtest startup/RPC/shutdown checks, with networking and wallets disabled. Full native tests ran on the original fresh build; packaged-copy checks and current-host runtime limits are in [packaging-validation.json](docs/native-psbt/packaging-validation.json). Shared libraries are not bundled. `NAZA_PSBT_Wallet_Evidence.zip` provides the public run files and reports separately.

The phase-2 overview/results are preserved byte-for-byte in [PHASE2_README.md](docs/PHASE2_README.md), [PHASE2_VALIDATION.md](docs/PHASE2_VALIDATION.md), and [phase2-validation.json](phase2-validation.json). The earlier [implementation brief](docs/IMPLEMENTATION_BRIEF.md), split reports and `examples/naza-split/` still describe phase 2. The phase-1 records remain in [BASELINE_README.md](docs/BASELINE_README.md), [BASELINE_VALIDATION.md](docs/BASELINE_VALIDATION.md), and [baseline-validation.json](baseline-validation.json). None is relabeled as execution of the new wallet increment.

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
| `psbtctl.py` | Preserve the original split source, apply a separately locked third patch in another checkout, build and exercise the private PSBT workflow |
| `split_manifest.py` | Strict immutable regtest manifest; derive the chain identity from the checkpoint, height, nonce, pinned source and fixed rules |
| `patches/0002-history-split-lab.patch` | Native envelope, signature domains, activation/checkpoint enforcement, wallet/miner integration, mempool/reorg/reindex handling and focused tests |
| `patches/0003-fork-aware-psbt.patch` | Private PSBT v0/v2, mandatory launch context, guarded native wallet RPCs, combination/finalization and native workflow tests |
| `psbt_review.py` | Read-only bounded parser; independently compare H/F/C, reconstruct exact unsigned intent, identify supplied UTXO evidence and conditional fees |
| `psbt_advisory.py` | Bind existing hybrid advisory signatures to the independently reconstructed unsigned intent; no owner, consensus or durable-acceptance authority |
| `naza_adapter.py` | Import exact export bytes under a separate schema, bind their context, preserve provenance and unknown producer/model information |
| `naza_attest.py` | Real Ed25519 **and** ML-DSA-65 signatures per reviewer, three-of-four threshold, externally trusted registry, scoped replay state and conflict quarantine |
| `examples/naza-split/` | Public evidence bundle, actual manifest/certificate, native inclusion receipt and cryptographic report from the integrated run |

The earlier `labctl.py`, `oraclelab.py`, `anchorctl.py`, `meshctl.py`, and `integration_check.py` remain baseline research tools. Their ordinary PSBT anchor workflow belongs to the baseline. Use `psbtctl.py test` for this increment. The two-patch `splitctl.py test` remains available to reproduce the earlier phase in its own checkout.

## Private wallet format and authority

The container begins with **`lpsb\xff`**, deliberately different from Bitcoin's `psbt\xff`. This is a private PSBT-derived dialect, not a claim of standard wallet interoperability. Its mandatory global context is exactly 69 bytes: format version 1, activation height H, checkpoint F, and chain identity C. Private v0 embeds C in its unsigned transaction; private v2 reconstructs C from first-class context. Both retain it in final transaction bytes and signature digests.

Native creation/funding selects the context from the configured node. Processing and finalization require exact H/F/C equality, an eligible observed next-block height, and active checkpoint ancestry. Decode/analyze and structural combine/join do not grant current-chain authorization. Historical ordinary PSBTs remain decodable; a post-activation signing operation refuses a domain-less object.

Combination requires the same full context. Private joining supports unsigned v0 only and refuses existing signatures, final fields or MuSig2 nonce state. Private finalization verifies the resulting scripts rather than trusting the presence of a final field. Unsupported automatic sending, fee bumping and external-signer paths are refused explicitly. The detailed RPC matrix and limitations are in [PSBT_PROTOCOL.md](docs/PSBT_PROTOCOL.md).

The independent inspector uses a separately expected manifest digest. It reports an unsigned-intent digest covering actual transaction bytes, including sequences, and a different subject digest covering the exact container. Adding owner signatures can preserve the first while changing the second. A matching full previous transaction binds supplied amounts to a txid; witness-only values stay unverified. A conditional fee is reported only when every input has full txid-matching evidence. Inspection does not prove signatures, unspent status, recipient identity or chain acceptance.

The NAZA advisory profile signs the unsigned-intent identity. Its verifier recomputes that identity after signing and requires independently trusted reviewer-registry and context values. Reviewers still cannot spend, freeze, recover or change validity. To commit a certificate that reviews a transaction, a **separate transaction** anchors the certificate file hash, avoiding a circular dependency between the transaction and its own certificate. See [PSBT_ADVISORY.md](docs/PSBT_ADVISORY.md).

## Observed validation

| Layer | Result | Evidence |
| --- | --- | --- |
| Source integrity and build | **33 locked source paths**; third patch replay-verified; build exit **0** | [psbt.lock.json](psbt.lock.json), [build validation](docs/native-psbt/build-validation.json) |
| Native implementation review | Private v0/v2 reconstruction, context guards, joins, UTXO consistency and finalization inspected; two automatic-send guard gaps corrected | [PSBT_REVIEW.md](docs/PSBT_REVIEW.md) |
| Selected native unit suites | **10 passed**; `labsplit_tests` contains **12 cases**, including **5 added in phase 3** | [unit-results.xml](docs/native-psbt/unit-results.xml) |
| Native wallet plus NAZA workflow | **24 recorded checks passed**; all owned nodes stopped | [integrated-report.json](docs/native-psbt/integrated-report.json) |
| Inherited activation/replay regression | **20 recorded checks passed** on the phase-3 executable; all owned nodes stopped | [regression report](docs/native-psbt/phase2-regression-report.json) |
| Ordinary PSBT compatibility | Pinned upstream `rpc_psbt.py` passed on unconfigured regtest | [compatibility log](docs/native-psbt/upstream-rpc-psbt.log) |
| Independent reconstruction | **9 native-produced vectors** matched fresh parser reviews; advisory reverified over funded/signed forms | [vector validation](docs/native-psbt/independent-vector-validation.json) |
| Standard-library Python suite | **156 passed**, including **29 inspector** and **14 PSBT-controller** cases | [Python test log](docs/psbt-python-tests.log) |
| Real hybrid cryptographic/state suite | **30 passed**, including **6 intent-advisory** cases | [crypto test log](docs/psbt-crypto-tests.log) |

The earlier phase-2 totals remain in their preserved records. The 24 and 20 checks belong to partially overlapping scenarios and include aggregate completion markers; they are not 44 independent test cases. Suite counts, vector comparisons and Python cases are different evidence units. The selected tests do not establish exhaustive correctness. [VALIDATION.md](docs/VALIDATION.md) and [validation.json](validation.json) separate execution from design/source review.

## Build and reproduce

Run commands from the extracted `naza-psbt-wallet-lab/` directory. Standard-library tools require Python 3.10+ and Git. Native compilation also requires the pinned upstream C++ toolchain, CMake, Boost, and SQLite wallet development dependencies; follow the [pinned Unix build guide](https://github.com/bitcoin/bitcoin/blob/f0de87f040621468b956f01f526a43a010310501/doc/build-unix.md). The recorded build environment is identified in [build-validation.json](docs/native-psbt/build-validation.json). The controllers do not install dependencies.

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
python3 psbtctl.py test --report .state/psbt-native-run-001.json
```

The baseline lives in `.work/bitcoin`; the phase-2 split lives separately in `.work/bitcoin-split`; the new wallet checkout is `.work/bitcoin-psbt`. The PSBT controller requires the preserved split checkout in its verified two-patch state, then applies the three locked patches in order to its own checkout. It refuses unexpected identity, patch bytes, staged edits, unrelated files or symlink paths. It does not reset or clean the baseline or original split. GUI and IPC are disabled; wallet support and tests are enabled.

`psbtctl.py test` uses the built executables and test configuration at those fixed paths, including the original baseline daemon for compatibility comparison. It has no binary override flags. Choose a new report path inside the project, or omit `--report` to get a unique run directory. The wrapper requires the expected successful workflow markers, independent parser comparison and confirmed shutdown of its owned nodes; requesting NAZA adds mandatory advisory markers. `build` additionally accepts `--cmake` and `--dependency-prefix` for an existing tool/dependency installation.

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
python3 psbtctl.py test --report .state/psbt-naza-run-001.json --naza-python .work/security-env/bin/python
```

The native workflow supplies its actual activation manifest to the certificate demo. Four fresh reviewer key pairs are generated in one local process; private keys are not written into the public bundle. The result demonstrates three distinct configured signer identities, not independent human governance. Required signature/provider failures do not silently downgrade the profile.

## What a native NAZA anchor proves

The integrated transaction contains a zero-value OP_RETURN with the **36-byte payload** `NZAR || SHA256(certificate.json exact file bytes)`. The file hash includes its final newline. It differs from the module's canonical body and record digests; reformatting the certificate file changes this on-chain commitment.

Phase 2's [receipt](examples/naza-split/native-anchor-receipt.json) records one such inclusion under its own authoring chain. Phase 3's new wallet run has separate manifests, containers, certificates and receipts. A fresh run creates its own chain and evidence. An unsigned-intent advisory acknowledges the bound transaction statement; it is not a recommendation that recipients, prices or risks are acceptable.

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

`upstream.lock.json` binds the six-file baseline transport patch. The unchanged `split.lock.json` binds both historical patches and 27 source paths. The new `psbt.lock.json` binds the third patch and its final source state while retaining all earlier identities. The baseline uses provisional regtest message magic `b7c31de4` and default P2P port `28444`; the second patch supplies consensus behavior and the third supplies the private wallet workflow. Source hashes identify selected code under the recorded trust boundary; independent local GPG verification of the upstream tag was not performed.

## Current boundaries

The split is **regtest-only**. No public height/checkpoint, public chain launch, mainnet-history import, new monetary policy, mining deployment, or real-fund use occurred. Flag `0x02`, the wire layout, tagged digest and hybrid certificate profile are experimental project conventions.

The supported private PSBT profile is v0/v2; historical standard PSBT behavior remains separate. Private v2 joining, external/hardware signing, active-split automatic `send`/`sendall`/`sendtoaddress`/`sendmany`, and `bumpfee`/`psbtbumpfee` are outside this increment. External `getblocktemplate` remains refused. Tapscript has phase-2 digest-level coverage, not exhaustive script-path wallet integration. Complete historical replay validation, broader network/reorg testing, independent consensus review and cross-platform release builds remain future work. Recovery is future owner opt-in work using precommitted conditions; engineer keys receive no inherited-coin authority.

The architecture and retained baseline research model are in [DESIGN.md](docs/DESIGN.md). Upstream materials retain their notices in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt). Package hashes are integrity records, not a signed public release or evidence of nonlocal physics.
