# Native fee replacement validation records

These files record the fourth increment: bounded private PSBT fee proposals and
independent review, with owner signing and native replacement admission on the
existing private history-preserving regtest split. The fourth patch changes
wallet policy and construction; it changes no transaction/block consensus rule.

| File | Purpose |
| --- | --- |
| [build-validation.json](build-validation.json) | Final pinned source/patch/lock identities, build environment, executable hashes and validation scope |
| [build.log](build.log) | Both compiler attempts, including a corrected test-only constexpr declaration error |
| [unit-results.xml](unit-results.xml), [unit.log](unit.log) | Selected native suite outcomes |
| [integrated-report.json](integrated-report.json), [integrated.log](integrated.log) | Actual private fee workflow, 22 true check entries including its aggregate marker, confirmed node cleanup |
| [upstream-wallet-bumpfee-result.json](upstream-wallet-bumpfee-result.json), [upstream-wallet-bumpfee.log](upstream-wallet-bumpfee.log) | Ordinary upstream wallet fee-bump compatibility scenario |
| [psbt-regression-report.json](psbt-regression-report.json), [psbt-regression.log](psbt-regression.log) | Earlier private PSBT workflow on the new binary, 24 true check entries including aggregate |
| [independent-vector-validation.json](independent-vector-validation.json) | Sixteen independently reconstructed containers, three fee comparisons and scoped actual signature checks |
| [patch-export.json](patch-export.json) | Four-patch replay against the exact upstream pin and preserved earlier patch identities |
| [packaging-validation.json](packaging-validation.json) | Original and packaged binary identities, copy transformations and isolated startup checks |

The consolidated Python evidence is [fee-python-tests.log](../fee-python-tests.log)
(193 passed), [fee-crypto-tests.log](../fee-crypto-tests.log) (30 passed), and
[fee-python-suite-results.json](../fee-python-suite-results.json). Counts of
scenarios, check entries, suites, cases and vectors are distinct and must not be
combined into one coverage number.

## Public files and replay limits

[examples/fee-wallet](../../examples/fee-wallet/README.md) contains the exact
native proposals and separately enriched review containers, all public advisory
files and the new certificate receipt. Raw reports preserve original execution
paths verbatim. Their report-attempt-1-vectors directory maps to that public
bundle; their report-attempt-1-naza directory maps to its activation-advisory
subdirectory. Temporary nodes, wallets, RPC cookies, caches, private keys and
local replay-ledger databases are excluded.

The native Taproot proposal is witness-only for independent fee evidence. Its
review copy includes the full locally validated funding transaction without
changing unsigned intent. Old and fresh intent advisories use separately
generated local demo registries. Payloads remain SIMULATED; the review signatures
are real. Original NAZA model execution, independent human reviewers and
post-quantum spending signatures are not claimed.

The independent recheck used the recorded height 105. It did not rerun native
nodes, owner script validation or full Merkle-proof verification. The native
scenario performed the actual chain checks. Packaged distribution copies receive
separate startup checks; full functional/unit validation belongs to the original
fresh build. The baseline comparison daemon was recovered byte-exactly from the
previous saved checkpoint. All source/binary releases remain local and unsigned.
