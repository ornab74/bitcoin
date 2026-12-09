# Native wallet validation evidence

These files record the completed third increment: native private PSBT v0/v2
wallet support for the existing history-preserving regtest split. They are
execution records from the pinned source and the locally built binaries.

| Evidence | Result and interpretation |
| --- | --- |
| [build-validation.json](build-validation.json) | Source identities, all three patches, 33 locked source paths, build environment, dependencies, original executable hashes and observed validation |
| [build.log](build.log) | The initial unsuccessful compile/link attempt and the final successful complete build; corrected source was used for all reported successful tests |
| [unit-results.xml](unit-results.xml), [unit.log](unit.log) | All 10 selected CTest suites passed; the split suite contains 12 cases, including five added for private PSBTs |
| [integrated-report.json](integrated-report.json), [integrated.log](integrated.log) | The new native PSBT/NAZA scenario passed all 24 recorded check entries, including the aggregate completion marker |
| [upstream-rpc-psbt.log](upstream-rpc-psbt.log) | The ordinary upstream `rpc_psbt.py` scenario passed on an unconfigured regtest node |
| [phase2-regression-report.json](phase2-regression-report.json), [phase2-regression.log](phase2-regression.log) | The inherited activation/replay workflow passed all 20 check entries, including its aggregate marker, on the new binary |
| [independent-vector-validation.json](independent-vector-validation.json) | All nine retained private containers independently reconstructed and matched their native identities; funded/signed intent and real hybrid signatures rechecked |
| [patch-export.json](patch-export.json) | The third patch applies after the exact two-patch state and reproduces its ten changed/new native paths |
| [packaging-validation.json](packaging-validation.json) | Original and packaged binary identities, packaging operations and checks of the unsigned local checkpoint copies |

The consolidated Python logs are [psbt-python-tests.log](../psbt-python-tests.log)
(156 passed) and [psbt-crypto-tests.log](../psbt-crypto-tests.log) (30 passed).
Their commands and timings are in [psbt-test-results.json](../psbt-test-results.json).
Suite counts, case counts, scenario check entries and vector counts measure
different things and should not be added into one purported coverage number.

## Portable public artifacts

The raw JSON reports preserve their original execution paths byte-for-byte.
Those `.state/` paths identify the run; they are not paths expected to exist in
an extracted archive. Use these packaged equivalents:

| Original run artifact | Packaged location |
| --- | --- |
| `report-attempt-1-vectors/` | [examples/psbt-wallet/](../../examples/psbt-wallet/README.md) |
| `report-attempt-1-vectors/intent-advisory/` | `examples/psbt-wallet/intent-advisory/` |
| `report-attempt-1-naza/` | `examples/psbt-wallet/activation-advisory/` |

Certificates, records, registries and container bytes are copied without
reformatting. The exact certificate-file hash includes its final newline. The
public evidence index hashes all 45 copied run files. Node datadirs, wallet
databases, test caches, private keys and the replay-ledger database are excluded.

## What was and was not exercised

The integrated scenario actually funded, signed, finalized, admitted and mined
private transactions, including an inherited legacy output, SegWit v0, Taproot
key path, two separately signed two-of-two multisig spends, and a separate
certificate-anchor transaction. It exercised activation-crossing reorganization
and chainstate reindex, then checked the anchor output and native inclusion proof.
All owned nodes shut down successfully.

The NAZA payload is explicitly `SIMULATED`; the Ed25519 and ML-DSA-65 signatures
are real. The original NAZA model was not executed. Separate signer wallets and
reviewer keys were generated locally; independent humans or hardware devices
were not demonstrated. The independent Python report does not itself validate
scripts, current unspent status or a full native inclusion proof.

Full native tests ran on the fresh original build executables. The baseline
comparison daemon was a byte-verified copy of the previous saved checkpoint.
Packaged binaries receive the separate checks described in their packaging
record. No public chain, public monetary policy, production deployment,
cross-platform release, complete upstream test run or exhaustive consensus
review is claimed.
