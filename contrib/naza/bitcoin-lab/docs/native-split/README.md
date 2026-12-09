# Native history-split validation

This directory records an actual compiled and exercised private regtest history split. The source is Bitcoin Core v32.1 at commit `f0de87f040621468b956f01f526a43a010310501`, with the ordered patches in `split.lock.json`. The original transport-only checkout and its binaries were preserved. The second patch is a delta applied **after** `0001-private-regtest-transport.patch`.

## Evidence

| File | What it records |
| --- | --- |
| `build-validation.json` | Source identities, exact patch hashes, compiler/configuration, build commands, original binary identity, built binary hashes, and test results |
| `build.log` | Aggregate native compilation output, including development errors subsequently fixed and the final successful complete build |
| `unit.log`, `unit-results.xml` | Nine selected CTest suites passed, including seven new native split cases |
| `functional-report.json`, `functional.log` | Successful native scenario without the optional cryptographic advisory integration |
| `integrated-report.json`, `integrated.log` | Successful native scenario with a real hybrid-signed synthetic advisory certificate committed into a fork transaction |

Both reports are unmodified copies of actual test outputs. Their absolute paths record the execution workspace. The portable public advisory bundle and receipt are packaged separately in `examples/naza-split/`; no node datadirs or wallet secrets belong in the evidence package. All owned test nodes stopped, and both successful functional runs cleaned their test directories.

## What the native tests demonstrated

The functional scenario creates a shared local regtest history with an original transport-only Bitcoin binary. The split node imports that history, retains a mature inherited UTXO, and activates at height 104 only after the exact configured height-103 ancestor. Every transaction at and after activation, including coinbase, carries the configured domain in base serialization. Old transactions are removed from the mempool when their eligibility changes at activation.

The tests exercised rejection before activation, rejection of untagged transactions after activation, an original Bitcoin signature with an injected domain, and a newly signed fork transaction with its domain stripped. The original pre-split executable rejected the new wire envelope. A fork transaction spent an inherited output, then native wallet funding and signing spent its SegWit-v0 and Taproot outputs. The pilot explicitly refused domain PSBT conversion and `getblocktemplate`.

The scenario also exercised an alternative height-103 ancestor, an incorrect anchor configuration, reorganization below and back across activation, mempool eligibility after that reorganization, chainstate reindex, and restart refusal after activation parameters change or become incomplete. These are local regtest observations, not claims that public Bitcoin history was imported.

The C++ cases cover base/witness serialization and weight, mutable/immutable copies, malformed envelope rejection, every standard ECDSA sighash mode for legacy and SegWit v0, cache-hit and legacy `SIGHASH_SINGLE` exceptional returns, every standard Schnorr sighash mode for key and script paths, anchor/domain predicates, domain PSBT refusal, and legacy zero-input PSBT round trips. A fixed independently derived byte-order vector checks the tagged digest. The nine suites are selected regression coverage; the entire upstream test suite was not rerun for this extension.

## Integrated advisory commitment

The integrated run used activation height **104**, ancestor
`5669d46ab2e47b32047ce7f647d63be6b94d18ee00c8ebabf4b765c557486f43`, and chain ID
`54112534cad82a8b2b60a9372fffb639b8c2a3de2608af5815fbe7f068652f67`.

The advisory record is explicitly **SIMULATED**. Three configured review key pairs produced actual Ed25519 and ML-DSA-65 signatures. These signatures authenticate the test certificate; they do not establish physical claims, independent human reviewers, execution of the original NAZA model, or spending authority.

The native scenario hashes the exact `certificate.json` bytes, including the final newline. Its SHA256 is
`bf0fa270450089a635707d207802e76463ae692eb259838ba5caec95ca8d77ba`.
The transaction commits `NZAR` followed by that 32-byte digest in an `OP_RETURN` output. Native RPCs verified the mined output and transaction Merkle proof, then verified the proof again after the reorganization, chainstate reindex, and restart. The certificate and its interpretation remain outside consensus.

The first fork block was
`1d8b6114900b4388a812005a18c5c7210b74b6706c17f4010eca491ad14b3abf`.
The commitment transaction was
`3f830595d5d1f59dac15f3e60cd2d27f19ae27a97d7fa8d7043bcf899a507922`.

## Reproduction and limits

Use `splitctl.py verify`, then the documented `splitctl.py build` and `splitctl.py test` interfaces. `build-validation.json` also preserves the exact commands and dependency locations used here. A fresh run creates a new regtest ancestor, manifest-derived chain ID, randomized signatures and transaction identifiers; it should reproduce the acceptance and rejection results rather than these incidental hashes.

This is an opt-in, regtest-only consensus experiment. Public-network activation is refused. Raw transaction funding and signing are the supported wallet path; domain PSBTs, external pool templates and IPC integration are unsupported. The domain prevents the tested byte-level and signature-based replays; inherited signature-free or upgradeable spending paths still require a separate semantic replay analysis. Selected tests and source review do not constitute a production consensus audit.
