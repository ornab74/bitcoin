# Native owner-recovery validation records

The canonical run is [integrated-report.json](integrated-report.json). It was
executed through the new recovery controller using the unchanged phase-four fee
binary and the preserved original baseline binary. The controller and native
workflow succeeded; all owned nodes stopped and their temporary directories were
removed. No new native consensus code or compiled binary was introduced.

## Canonical records

| Record | Purpose |
| --- | --- |
| [Integrated report](integrated-report.json) | Public policy, exact transaction identities, branch witnesses, refusal observations, maturity/reorganization results, advisory verification and cleanup |
| [Controller receipt](integrated-controller.json) | Fixed source/configuration checks and executable identities before and after the run |
| [Invocation](integrated-command.json), [execution result](integrated-result.json), and [log](integrated.log) | Actual controller command, successful exit and 9.573-second wall time |
| [Manifest](integrated-report-manifest.json) | Exact activation height, checkpoint and chain identity used in the run |
| [Python result](python-suite-result.json) and [test log](python-tests.log) | Current 227-test standard-library suite, all passed |
| [Source verification](source-verification.json) | Locked source identities, preserved executable bytes and phase-four snapshots |
| [Phase-four preservation](phase4-preservation.json) | Exact earlier README, design, requirements and validation snapshot identities |
| [Public export record](public-export.json) | Exact copied public files and native record byte checks |
| [Independent vector verification](independent-vector-validation.json) | All 19 containers, six proposal reviews, six unsigned/signed pairs, three partial-signature groups, six final witness shapes, two actual hybrid bindings, and all 89 copied-file identities |
| [Example-command validation](examples-command-validation.json) | Two documented offline commands executed successfully without nodes, signing or broadcast |

The [public examples](../../examples/recovery-wallet/README.md) include 89 exact
run files, 19 private containers, six proposal reviews, the funding and spending
transactions, and public advisory bundles. Their [index](../../examples/recovery-wallet/index.json)
records each copied file's source path, size and SHA-256. The containers comprise
six v0 and thirteen v2 examples.

## Observed behavior

The native report contains 29 true check entries, including one aggregate marker,
two advisory checks and an additional mature-owner alternative. These entries
are distinct from Python test cases and should not be added into a coverage score.

Both private PSBT versions exercised immediate owner spending and delayed
two-of-three recovery. The one-signature and duplicated-one-signature cases
remained incomplete. The final owner witness selected the owner branch; each
final recovery witness selected the delayed branch. All five intended spending
cases were mined and observed confirmed after reindex.

With the original funding at height 104 and a six-block delay, candidate block
109 was too early and candidate block 110 was eligible. A reorganization moved
the same funding transaction to height 105, evicted a pending recovery, and moved
its first eligible inclusion to block 111. The final chain reached height 112.
The separately signed mature-owner alternative remained eligible, but was never
broadcast or mined.

At an otherwise eligible height, version 1, short sequence and disabled sequence
variants produced the native CSV-specific locktime failure. The time-based
sequence variant was refused by BIP68 eligibility. Wrong chain domain and a
mismatched private-container context were also refused. These negative checks
are recorded in the report with the observed tip height and exact native reason.

The advisory payload was `SIMULATED`; Ed25519 and ML-DSA-65 signatures were real.
The same recovery-intent acknowledgement verified before and after spending
signatures were added. Its separate zero-value `NZAR` commitment and inclusion
proof were verified after reorganization and reindex. Reviewer certificates do
not supply recovery or spending authority and do not automatically attest the
separate policy, selected branch, fee cap or current maturity.

## Development attempts

The `development/` directory preserves commands, logs and result receipts from
three earlier direct integration attempts. They are development history and use
different generated keys and transaction identities from the canonical run.
Their transaction bundles are not part of the canonical public export.

The first attempt reached reorganization and then encountered a missing native
test-framework wrapper argument for `generateblock`. The second reached reindex
and then queried a wallet that had not yet been reloaded. Both fixes were confined
to the new integration harness. The third direct attempt succeeded. The canonical
controller run subsequently exercised the final script unchanged.

Inherited test-framework failure logs contain a generic message about leaving
nodes running. This integration's shutdown override had already stopped every
owned node. The explicit [cleanup record](development/failed-attempt-cleanup.json)
confirms shutdown and removal of the first two attempts' temporary directories.
Their ephemeral wallet files are excluded from all deliverables.

## Scope and path mapping

Raw logs and JSON retain original authoring paths. Map the recorded
`integrated-report-vectors/` directory to `examples/recovery-wallet/` in the source
package and `integrated-report-naza/` to its `activation-advisory/` subdirectory.
The controller source record was copied from `integrated-report-controller.json`
to the portable name `integrated-controller.json` without changing its bytes.

The offline example commands recompute selected review and advisory checks at a
recorded height. They do not start native nodes, establish a fresh chain state,
or rerun native script/chain validation. Current source and binary identity
checks do not imply a newly repeated complete upstream unit suite. The earlier
native build and selected-suite results remain in the preserved phase-four
records.

The independent verifier checks the retained public bytes and actual hybrid
signatures. Its final-witness inspection identifies the supplied selector and
script shape; native spending-signature, script-execution and chain-inclusion
validation remain attributed to the canonical native run.
