# Private fee replacement: focused review

## Review status

Design, baseline source inspection and focused review of the native and
independent-inspector edits are complete. No concrete bypass was identified in
that focused pass. The native fee workflow, ordinary fee compatibility run,
updated private-PSBT regression and fresh independent vector comparisons have
passed. Their reports and source were inspected for the claims below. The
complete compiler build and 11 selected native unit suites also passed. They
remain distinct evidence gates in [VALIDATION.md](VALIDATION.md).

This review concerns the isolated fourth increment over the pinned three-patch
private PSBT source. Earlier source, patches and reports remain separate.

## Baseline findings that shaped the profile

The exact Bitcoin Core pin is
`f0de87f040621468b956f01f526a43a010310501` (v32.1). The existing private source
at phase 3 refuses active `bumpfee` and `psbtbumpfee` at the wallet RPC boundary.
The fourth patch replaces only the unsigned private `psbtbumpfee` refusal with
the bounded operation specified in [FEE_PROTOCOL.md](FEE_PROTOCOL.md).

Simply deleting that refusal would be incorrect: the historical fee-bump engine
copies coin control and creates a new transaction, but does not independently
populate the original private domain. The construction path must preserve or
explicitly reject the domain and then use the full active H/F/C context in the
new private container.

The existing upstream RPC already supports `psbt_version` 0 and 2, defaulting to
2. Its ordinary behavior must remain compatible. The private extension therefore
does not need a new version-selection API.

The general upstream fee constructor can infer change, accept output overrides,
add confirmed inputs, reconstruct sequences and choose anti-fee-sniping locktime.
Those are broader powers than the selected private fee-only proposal. The
private profile instead fixes the original version, locktime, ordered inputs
and sequences, forbids new inputs/output overrides and restricts funding to one
caller-designated wallet output. The designation is a caller choice; wallet
recognition does not prove historical change intent.

The original transaction's serialized domain is C. H/F come from trusted node
configuration and are not authenticated by an on-chain H/F field. A new received
file cannot supply that trust input.

The upstream PSBT path creates an unsigned container and does not run its
automatic commit/mark-replaced path. A separate `sendrawtransaction` replacement
therefore must not rely exclusively on a wallet `replaced_by` marker to decide
whether an old transaction is still current. The existing chain interface has
an `isInMempool(txid)` method. The private profile checks current original
presence and checks it again before returning, while documenting state races.

## Consensus, wallet and mempool boundary

The pinned replacement-policy document specifies full RBF and cluster-feerate
conditions. Its first two historical numbered restrictions are removed.
By contrast, the historical wallet fee constructor still conservatively selects
only confirmed additional inputs and rejects descendants. The new private
profile is narrower again: it selects no additional inputs at all.

These are different layers. The private wallet restrictions do not become new
consensus rules, and `replaceable=false` is not a general promise that a
transaction cannot be replaced by current nodes.

Active-context helpers observe a guarded chain snapshot. Separate mempool
queries observe mempool state. Rechecking before return reduces stale proposals
but does not keep either state fixed through later signing or broadcast. No
atomic reservation or signature-expiry property is claimed.

## Independent comparison and advisory boundary

The separate inspector must match a caller-selected manifest digest and original
unsigned-intent digest. The PSBT v2 unique ID deliberately normalizes sequences
and cannot substitute for the complete actual-sequence intent.

The proposed fee source and both fee caps are explicit policy inputs. A parser
cannot prove that a designated script belongs to the caller. It can verify the
allowed byte relation and provided amount evidence. Missing complete previous
transactions must remain incomplete, and supplied claims for the same outpoint
must not disagree across containers.

Known owner signatures, final fields and MuSig2 nonce/signature state are not
appropriate in an unsigned fee proposal. A new intent requires a new advisory;
the old certificate must fail the existing exact-intent binding. Generating a
fresh acknowledgement still grants neither owner-signing nor consensus powers.

## Reviewed native and independent implementation

The native fee engine checks equality of original and requested domains before
building a proposal. Private construction uses the original transaction version,
locktime, selected-input order and exact sequences, disables additional inputs,
and selects the explicit owned fee-source output. The completed unsigned result
is then compared against the original: every input outpoint/sequence and every
non-designated output must match, with only same-index amount reduction or exact
deletion permitted. The fee must increase. Original mempool presence is checked
before and after construction.

The RPC obtains the active context after wallet synchronization, retains the
automatic-signing refusal, constructs a fresh context-aware PSBT, fills it with
signing/finalization disabled for the private path, and checks the active context
and original mempool presence again. Known signatures and MuSig2 public nonce
state are refused before serialization. Version selection remains inherited
v0/v2 with default v2.

The independent `fee_review.py` reads each container through the existing bounded
parser, matches the separately expected manifest and original intent, and
compares actual transaction fields. Its output logic uses exact index retention
or exact deletion rather than heuristic change matching. It checks agreement of
same-outpoint supplied evidence across containers even if one amount is only a
witness assertion. Complete fees require full txid-bound evidence in both
containers; missing evidence returns `INCOMPLETE_FEE_EVIDENCE` with its policy
result false. Additional-fee and total-fee caps are distinct.

The inspector's `approved` compatibility field is explicitly limited to its
offline byte/evidence predicates; `passes_selected_review_policy` conveys the
same limited result. Every spending, owner, consensus and broadcast authority
flag is false. It neither authenticates an advisory nor decides live native
replacement eligibility.

This pass also checked that the native script extraction preserves raw scripts
through `CNoDestination`, and that reselecting inputs in the original order
preserves the intended ordering. A single-output self-payment uses the full
input value as the subtract-fee recipient base so that the existing fee is not
charged twice. This is source-review evidence; the recorded functional scenarios
exercise their stated cases rather than every possible output arrangement.

## Inspected execution evidence

| Gate | Observed result | Evidence |
| --- | --- | --- |
| Native build and selected units | Final compiler exit 0; all 11 CTest suites passed, including three fee-bumper cases with two new private guards | [Build record](native-fee/build-validation.json), [unit log](native-fee/unit.log), [JUnit report](native-fee/unit-results.xml) |
| Integrated private fee workflow | 22 true check entries, including aggregate completion; owner-signed replacements admitted and mined | [Native report](native-fee/integrated-report.json), [log](native-fee/integrated.log) |
| Exact construction | SegWit v0 and Taproot v2 retain chosen change; two-input v0 deletes exactly index 1 while preserving input order, distinct sequences and locktime | Native report and retained [public vectors](../examples/fee-wallet/index.json) |
| Ordinary upstream fee compatibility | `wallet_bumpfee.py` exited 0 | [Result](native-fee/upstream-wallet-bumpfee-result.json), [log](native-fee/upstream-wallet-bumpfee.log) |
| Private-PSBT regression on the new source | 24 true check entries including aggregate completion; current fee option refusal replaces the historical blanket refusal assertion | [Regression report](native-fee/psbt-regression-report.json), [log](native-fee/psbt-regression.log) |
| Independent public-byte recheck | 16 vectors, three complete fee comparisons, six funded/signed pairs and four real hybrid bindings passed | [Independent report](native-fee/independent-vector-validation.json) |
| Consolidated Python suites | 193 standard-library cases and 30 real cryptographic/state cases passed | [Suite results](fee-python-suite-results.json) |

The native fee run exercises missing fee/index, non-owned fee source, output
overrides, disallowed replacement flag, insufficient or over-limit fee, unchanged
protected fields, unsigned state, stale/confirmed originals and wrong/inactive
context. It separately observes actual replacement admission and mining, then
checks the resulting chain after reindex. All owned nodes were stopped. The two
new native unit cases address domain mismatch, missing private options and absent
original mempool presence. Both passed inside the three-case fee-bumper suite.
The two local test literals were corrected from `const` to `constexpr` after the
first build attempt failed; only test declarations changed, and hashes of the
daemon, CLI and utility used by the functionals remained identical afterward.

The three observed fee changes are 348→1,740 sat, 328→1,640 sat and 484→2,520 sat.
The last case uses original input vouts in order `[3, 2]`, sequences
`[0xfffffffc, 0xfffffffd]` and locktime 101. Its higher-fee request also refuses
insufficient designated change even when the wallet has other confirmed outputs.

The exact native RPC proposals are saved independently. The raw Taproot proposal
has witness-only input values; complete offline fee comparisons use containers
enriched with the known local funding transaction. The enrichment changes its
container bytes but preserves unsigned intent. The other native proposals
already have complete txid-bound input values. The offline recheck neither reruns
nodes nor independently establishes current UTXO state, owner-script validity or
the full Merkle proof.

The old intent advisory fails against the changed Taproot intent. The fresh
certificate verifies before and after owner signing, and a separate transaction
commits its exact bytes. The native scenario verifies the anchor's proof and
active-chain placement after reindex; the independent pass checks exact bytes,
one matching `NZAR` output and the recorded proof-header link. The original and
fresh certificates use separate generated demo registries. This does not prove
persistent independent human membership, model execution or any physical claim.

Fresh advisory authentication binds the replacement's unsigned-intent digest;
it does not automatically attest the independent fee-comparison report or caps.
The default ALL/DEFAULT owner-signature failures exercised by the native scenario
must not be generalized to all inherited sighash modes. No public-chain or
wallet-recovery authority follows from any of these observations.

This is a focused local source/design review, not a public security audit. The
execution record distinguishes reviewed requirements, native observations and
offline evidence and keeps remaining coverage gaps explicit.
