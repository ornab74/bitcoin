# NAZA Private Fee Replacement Wallet Lab

**Phase 4 adds working, bounded fee-replacement proposals to the history-preserving private Bitcoin split.** The native implementation returns an unsigned fork-aware PSBT, preserving the original transaction except for one caller-designated wallet output used to pay the higher fee. Native validation exercised owner signing, actual replacement admission and mining. An independent comparison checks the selected original intent, transaction invariants and separate total/additional fee caps. The complete build, selected native unit suites and documented functional scenarios passed.

The source archive is `naza-fee-wallet-lab.zip`, with root `naza-fee-wallet-lab/`. It contains project code, four sequential native patches, source-integrity locks, tests, detailed protocols and recorded evidence. The complete upstream checkout and compiler tree are reconstructed separately. The companion artifacts are `NAZA_Fee_Replacement_Protocol.md`, `NAZA_Fee_Replacement_Evidence.zip`, and the optional unsigned local checkpoint `naza-fee-wallet-linux-x86_64.tar.gz`.

Start with the [implementation brief](docs/FEE_IMPLEMENTATION_BRIEF.md), [FEE_PROTOCOL.md](docs/FEE_PROTOCOL.md), [FEE_REVIEW.md](docs/FEE_REVIEW.md), and the [independent fee-review guide](docs/FEE_REVIEW_TOOL.md). Current execution belongs in [VALIDATION.md](docs/VALIDATION.md) and [validation.json](validation.json).

## What the fee proposal may change

| Preserved exactly | Permitted fee change |
| --- | --- |
| H/F/C context and transaction domain | Reduce the amount of the explicitly selected original wallet output at the same index, or remove precisely that output |
| Transaction version and locktime | No other transaction-body mutation |
| Ordered input outpoints and actual sequences | No added or removed inputs |
| Every other output's script, amount and relative order | No recipient override or automatic change inference |

Private `psbtbumpfee` requires explicit `fee_rate` and `original_change_index`. The selected output must be recognized by the wallet; its designation is the caller's choice, not proof of historical change intent. The original must be observed in the current mempool under the eligible configured context. The proposal has no copied owner signatures, final fields or MuSig2 nonce state. Owners review and sign it through the existing private PSBT workflow, then explicitly submit it for native validation.

The native operation checks the original/context before construction and again before returning. State can still change afterward. A proposal does not reserve a mempool position or guarantee mining. The current upstream node uses full-RBF policy; the private wallet restrictions above do not become consensus rules, and absence of an opt-in signal does not make a transaction irrevocable.

## The existing protocol decisions remain in force

| Decision | Implemented foundation |
| --- | --- |
| Validity | Before H, historical encoding applies. At/after H, every transaction including coinbase needs C, and the branch must contain exact checkpoint F at H−1. Checked owner signatures use the chain-bound digest. |
| Authority | Owners authorize spending. Full nodes enforce consensus and inherited proof-of-work fork choice. Reviewer certificates are advisory and confer no spending, freezing, recovery or activation power. |
| Chain mode | An actual private regtest history-preserving split, with inherited genesis, UTXOs, monetary parameters and proof-of-work rules. Public activation/economics were not selected. |

The transaction flag `0x02` and `lpsb` private container are experimental project conventions. Encoding and required-signature replay separation do not add ownership protection to inherited signature-free paths. Bitcoin spending signatures remain ECDSA/Schnorr. [SPLIT_PROTOCOL.md](docs/SPLIT_PROTOCOL.md) defines the phase-2 consensus rules; [PSBT_PROTOCOL.md](docs/PSBT_PROTOCOL.md) defines the phase-3 container and wallet boundary. Its blanket private `psbtbumpfee` refusal describes phase 3. [FEE_PROTOCOL.md](docs/FEE_PROTOCOL.md) supersedes that one refusal with the explicit bounded proposal in phase 4. Automatic private `bumpfee` signing/broadcast and the other exclusions remain refused.

## Independent comparison and NAZA acknowledgement

`fee_review.py` requires an independently selected complete-manifest digest, original unsigned-intent digest, fee-source index and two fee caps. It compares actual sequences and transaction bytes rather than PSBT v2's sequence-normalized combination identity. Retained change stays at the same index; exact deletion shifts later outputs by one. Supplied claims for the same previous output must agree across both containers.

Full previous transactions can bind input values to txids. Witness-only amounts remain unverified. Missing complete value evidence returns `INCOMPLETE_FEE_EVIDENCE`, with the selected review-policy result false. Complete offline review still does not establish output ownership, valid owner signatures, current unspent state, native fee-rate policy or admission.

The retained examples include the exact native RPC proposals separately from review containers enriched with a known local funding transaction. The untouched Taproot proposal has witness-only input evidence; enrichment supplies full txid-bound values without changing its unsigned intent. The complete three-case fee comparisons use those full-evidence containers.

A changed fee changes the unsigned-intent digest. The old NAZA acknowledgement therefore fails the existing exact-intent binding. A new certificate can acknowledge the replacement intent and remain applicable when owner signatures are added without changing that intent. It authenticates the candidate's identity; it does not automatically attest the separate fee-review report or caller's caps. Cleared signing state and fresh owner authorization are workflow rules, not a claim that every possible inherited sighash signature cryptographically binds every output.

The advisory profile retains three of four configured reviewer identities, each providing both Ed25519 and ML-DSA-65 signatures. The original and replacement demonstrations generate separate local registries; they do not establish continuing independent reviewer membership. The model payload is explicitly `SIMULATED`, while signatures are real. The original NAZA model and independent human governance are not demonstrated. Stateless authentication and durable advisory acceptance/replay quarantine remain separate.

## Components

| Component | Responsibility |
| --- | --- |
| `forkctl.py` | Fetch, verify, patch and build the pinned original baseline |
| `splitctl.py` / `psbtctl.py` | Reconstruct and verify the preserved two-/three-patch stages |
| `feectl.py` | Prepare a separate four-patch checkout, verify source identity, build and require the native fee-workflow evidence |
| `patches/0004-private-psbt-fee-replacement.patch` | Native bounded private fee proposals and focused native validation |
| `fee_review.py` | Independent same-inputs/one-change comparison with explicit trust inputs and fee caps |
| `psbt_review.py` | Unchanged bounded private-container parser and unsigned-intent reconstruction |
| `psbt_advisory.py` / `naza_attest.py` | Existing intent-bound hybrid advisory authentication and separate optional replay ledger |

The source pin remains Bitcoin Core v32.1, commit `f0de87f040621468b956f01f526a43a010310501`, tag object `94f59fa45ea443882655625f4a647608274453e2`. `fee.lock.json` extends the preserved `psbt.lock.json` through a fifth exact source stage and covers 36 paths. The fourth patch changes or adds five paths. Controllers refuse unexpected source/patch identities, staged or unrelated edits and unsafe paths; they do not reset or clean earlier worktrees.

## Build and reproduce

From the extracted `naza-fee-wallet-lab/` root, with Python, Git and the pinned upstream C++/CMake/Boost/SQLite build dependencies installed:

```bash
python3 forkctl.py fetch
python3 forkctl.py patch
python3 forkctl.py build --jobs 2
python3 splitctl.py prepare
python3 psbtctl.py prepare
python3 feectl.py prepare
python3 feectl.py build --jobs 2
python3 feectl.py verify
python3 feectl.py test --report .state/fee-run-001.json
python3 -m unittest discover -s tests -v
```

The fixed source trees are `.work/bitcoin`, `.work/bitcoin-split`, `.work/bitcoin-psbt` and `.work/bitcoin-fee`. The baseline daemon is needed for the native scenario; preceding split/PSBT sources must be in their verified stages. Build/test dependencies are not installed by the controllers. Each report path must be new and inside the project. `build` accepts `--cmake` and `--dependency-prefix` for an existing toolchain/dependency prefix. There are no arbitrary binary overrides.

For the tested CPython 3.12 / Linux x86_64 cryptographic profile:

```bash
python3 -m venv .work/security-env
.work/security-env/bin/python -m pip install --require-hashes -r requirements-security-linux-x86_64.lock
.work/security-env/bin/python naza_attest.py preflight
.work/security-env/bin/python -m unittest discover -s security_tests -v
python3 feectl.py test --report .state/fee-naza-run-001.json --naza-python .work/security-env/bin/python
```

The lock pins `cryptography==51.0.1`, `cffi==2.1.1` and `pycparser==3.12` with selected wheel hashes. Other environments need separately verified compatible dependencies. GUI and IPC are disabled; wallet support and tests are enabled. The optional binary checkpoint is local and unsigned, with separately recorded copy/startup checks; it is not a cross-platform or reproducible-release claim.

## Validation and preserved history

The final consolidated suites passed **193 standard-library tests** and **30 real cryptographic/state tests**. The standard-library total includes 24 new independent fee-inspector cases and 13 fee-controller cases. The fresh native fee scenario passed **22 check entries**, the updated phase-3 wallet regression passed **24 check entries**, and the ordinary upstream `wallet_bumpfee.py` compatibility run passed. Both scenario counts include their aggregate completion marker. All owned nodes stopped.

Fresh independent inspection passed for **16 retained vectors** (10 v0, 6 v2), **three fee comparisons**, six funded/signed intent-preservation pairs and four real hybrid intent-binding verifications. The observed fees were 348→1,740 sat for SegWit v0, 328→1,640 sat for Taproot v2, and 484→2,520 sat for an actual two-input change-deletion case. The old advisory failed against the replacement; a fresh advisory survived signing, and a separate certificate anchor was verified natively after reindex.

The complete compiler build and **11 selected native CTest suites passed**, including three fee-bumper cases, two of them new private guards. A test-only `constexpr` correction resolved the initial compilation failure; the functional binaries remained byte-identical. Distribution copies passed loader, version/help and two isolated RPC/startup/shutdown checks. Full functional/unit validation belongs to the original build. The copies are dynamically linked Linux x86_64 binaries checked on the recorded Debian 13 host; runtime libraries are not bundled. [VALIDATION.md](docs/VALIDATION.md) identifies the exact source/build and packaging evidence. Scenario check entries, unit cases, suite counts and retained vectors are different units and are not combined into one coverage score.

The phase-3 overview/results are preserved byte-for-byte in [PHASE3_README.md](docs/PHASE3_README.md), [PHASE3_VALIDATION.md](docs/PHASE3_VALIDATION.md) and [phase3-validation.json](phase3-validation.json). Its patch/lock/native evidence and public [PSBT examples](examples/psbt-wallet/README.md) retain their original meaning. Earlier records remain in [PHASE2_VALIDATION.md](docs/PHASE2_VALIDATION.md) and [BASELINE_VALIDATION.md](docs/BASELINE_VALIDATION.md). Old test success is not relabeled as execution of the fee increment.

The recording provenance and engineering interpretation are in [REQUIREMENTS.md](docs/REQUIREMENTS.md). [DESIGN.md](docs/DESIGN.md) records authority and architecture. Upstream code retains its notices in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).

## Current boundaries

This is a private regtest development increment. Automatic private `bumpfee` signing/broadcast, automatic sends, private v2 joins, hardware/external signing, GUI/IPC and external `getblocktemplate` integration remain outside its workflow. Fee proposals do not create recovery powers, change monetary rules or replace owner signatures. Public deployment requires selected activation parameters, historical validation, broader network/reorganization testing, independent consensus review and release engineering.

The private fee profile refuses output redesign, extra input selection and ambiguous inferred change. Missing complete fee evidence is incomplete rather than approved. Fresh advisory authentication remains separate from the fee comparison, owner authorization, durable replay state and native admission. The source and execution records state those limits explicitly.
