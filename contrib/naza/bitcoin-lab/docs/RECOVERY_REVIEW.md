# Owner-opt-in recovery: review record

## Review status

Focused read-only review of the public policy inspector, controller and native
integration scenario is complete. The canonical controller-driven native run
passed, as did 227 standard-library tests and the independent retained-vector
verification. No unresolved actionable defect was identified within this review
scope. The result is attributed to the exact recorded sources and local evidence,
not a broader public consensus or custody audit.

The project retains the four existing native patches and the fee-stage source
lock. The recovery increment consists of an independent bounded policy inspector, an
isolated native integration scenario and a source/run controller.
No new opcode or consensus patch is required for the selected existing-script
profile.

## Selected profile and rationale

The public descriptor is:

```text
wsh(or_i(pk(OWNER),and_v(v:older(DELAY),multi(2,R1,R2,R3))))
```

It provides one immediate owner path and a two-of-three delayed recovery path.
The small fixed profile makes key roles, threshold, delay, script construction and
proposal comparison inspectable. P2WSH avoids introducing another signing
algorithm or an implicit Taproot internal-key path into this increment. The
existing native Miniscript implementation recognizes these fragments and the
pinned wallet tests exercise their import, signing and satisfaction components.

The native compiler emits CSV followed by `VERIFY` for `v:older`, so the
independent constructor must match those exact bytes. A script using `DROP` can
have similar spending semantics but has a different hash and is outside this
exact profile.

## Required authority distinctions

1. Funding the matching P2WSH output grants the committed recovery quorum a real
   delayed spending right. A policy declaration alone does not change coins.
2. Advisory reviewer membership and recovery-key membership are independent.
3. Distinct public keys do not prove distinct people or independent custody.
4. A destination and fee limit selected in a reviewer are not covenants in this
   script. A valid recovery quorum can sign other destinations under the actual
   script's conditions.
5. The owner retains the immediate branch after maturity, while the recovery
   quorum also gains a usable branch. There is no priority or new cancellation
   period for the owner.
6. The timelock measures confirmation age, not inactivity, loss, alert time or
   model output. Funding height `h` and block delay `D` give candidate height
   `h + D`; mempool eligibility is checked for the next block.

These facts should be stated next to any user-facing recovery claim. Calling the
profile a vault, a post-quantum wallet, or automatic lost-key recovery would imply
properties it does not provide.

## Implementation inspection

The following areas were reviewed in the implemented sources and observed
records. The table identifies the conditions inspected; [VALIDATION.md](VALIDATION.md)
separates offline checks from native execution and historical gates.

| Area | Reviewed condition |
| --- | --- |
| Policy parser | Exact schema, bounded types, no booleans accepted as integers, valid distinct compressed points, explicit recovery order, delay 1..65,535 |
| Deterministic identity | Stable canonical policy representation; independent manifest/policy expectations; descriptor/script derivation agree |
| Script consistency | Native generated script, independent generated script and actual funding script match |
| Proposal trust | Expected original outpoint, destination, branch and fee cap are independently supplied |
| Transaction profile | Private context, version, locktime, exact input/output count and branch-specific sequence checked |
| Evidence | Full parent txid binds selected amount/script; missing evidence stays incomplete; contradictory claims are refused |
| Signing state | An unsigned review does not silently approve existing signatures, final witness fields or opaque signing-state substitutions |
| Branch meaning | Requested branch is distinguished from the actual final witness selector |
| Native signing | Each test wallet contains only its own selected private signing key; partials combine without changing intent/context |
| Maturity | Before-boundary refusal and first-eligible-candidate acceptance use native mempool/block validation |
| Reorganization | Losing sufficient active-chain age removes eligibility; restoration and reindex are attributed to the exact run |
| Advisory | Certificate binds its actual unsigned intent; no assertion that it also attests policy, branch, age or fee cap |
| Authority flags | Offline reports supply no spending, freezing, consensus or native admission authority |
| Reproducibility | Existing native source lock/binary identity preserved; new harness/controller identities verified |
| Evidence publication | Public data only; no retained operational key material, cookies or wallet databases in the run bundle |

## Negative cases that matter

The core negative cases are unavailable quorum, early recovery, wrong sequence
flags or delay, substituted policy/manifest/outpoint/destination, conflicting
funding evidence, insufficient fee evidence, and actual maturity loss after a
local chain change. A test that merely changes a policy field and compares its
hash is not a substitute for proving native script or relative-lock refusal.

A one-key partial PSBT can legitimately contain a valid partial signature while
remaining incomplete. The test should distinguish that state from invalid
signature data. Conversely, finalization alone is not proof of maturity: it can
assemble a valid script satisfaction before the referenced output has reached
its required age. Native admission supplies the separate temporal check.

After the threshold is met, the final witness must be examined to establish that
the demonstrated transaction actually used the delayed branch. Merely setting a
relative sequence or asking the reviewer for `recovery` does not select that
branch on-chain.

## Execution and findings

The implemented helper uses the exact selected Miniscript script bytes, including
CSV followed by `VERIFY`; rejects invalid/duplicate/opposite-parity key roles;
requires explicit expected policy and manifest digests; and preserves the caller's
ordered keys. It requires exact outpoint, output script, branch-specific sequence,
version and locktime, with full-parent evidence for conditional fee approval.
Missing evidence stays incomplete and conflicting evidence is refused. Known
signature/final/nonce state is refused; opaque metadata remains explicitly
unverified. The CLI shares these trust inputs and refuses existing outputs.

The controller checks the exact 12-helper lock and preserved fee-stage source,
fixes native build/binary paths, refuses existing report companions, and compares
source and executable identities before/after the run. Its final result gate
requires six named reviews with matching policy, version and branch metadata,
false authority/maturity claims, exact observed maturity arithmetic, node cleanup,
and the requested advisory-to-recovery-intent binding.

The native harness demonstrated true owner and false recovery witness selectors,
incomplete single/duplicate partials, two different recovery signatures, refusal
before the candidate-height boundary, admission/mining at the boundary, and a
moved boundary after funding reconfirmation. Native version-one, short and
disabled-sequence variants reached CSV locktime refusal. The time-type variant
was refused at the earlier BIP68 gate; this is not claimed as observed CSV
type-check coverage. The owner's mature alternative was checked but not broadcast.

The canonical run recorded 29 true check entries and five spending cases
confirmed after reindex. The 227-test standard-library suite includes 22 policy
and 12 controller cases. Independent post-run inspection matched all 89 indexed
public files to the original run and rechecked 19 containers, six proposal
reviews, six unsigned/signed intent pairs, three partial-signature groups, six
raw sweep witness shapes and two real hybrid advisory bindings.

That post-run inspection checked the exact certificate hash, one matching
zero-value `NZAR` output and the recorded proof-header hash. It did not repeat
ECDSA script execution, active-chain/maturity checks or full Merkle verification;
those belong to the native run. Source paths and method are retained in
[native-recovery/independent-vector-validation.json](native-recovery/independent-vector-validation.json).

Early harness development corrected its framework mining call and explicit
wallet reload after restart. These corrections changed no native code. The final
controller run used the sealed helper lock and unchanged phase-4 binaries. Earlier
30 cryptographic unit/state tests and 11 native suites remain historical phase-4
results, with fresh hybrid verification performed in the current workflows.

## Review limits

This is focused engineering review of a private development profile. It is not a
public consensus audit, independent multi-custodian operation, hardware-wallet
interoperability result or proof of cryptographic-module certification. Native
ECDSA spending, hybrid advisory authentication, offline byte comparison and live
chain admission establish different facts and must remain separately attributed.

See [RECOVERY_PROTOCOL.md](RECOVERY_PROTOCOL.md) for the exact selected semantics
and links to primary specifications and the pinned implementation.
