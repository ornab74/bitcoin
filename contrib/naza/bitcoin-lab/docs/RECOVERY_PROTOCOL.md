# Owner-opt-in recovery protocol

## Status and scope

This phase adds an explicit owner-opt-in recovery profile to the existing private
history-preserving regtest split. It uses the already deployed SegWit v0,
Miniscript, `CHECKSEQUENCEVERIFY` and relative-locktime rules in the pinned
Bitcoin Core source. It introduces no fifth native patch, new opcode, new block
validity rule, genesis, monetary rule or reviewer privilege.

The profile, inspector and controller are implemented. The canonical native run
passed with 29 true check entries, and the current standard-library suite passed
227 tests. Independent post-run inspection rechecked 19 retained containers and
six proposal reviews. [VALIDATION.md](VALIDATION.md) identifies the actual records
and distinguishes current execution from preserved historical test results.

Earlier phase-specific protocols remain applicable: [SPLIT_PROTOCOL.md](SPLIT_PROTOCOL.md)
defines activation and replay separation; [PSBT_PROTOCOL.md](PSBT_PROTOCOL.md)
defines the private transaction containers; [FEE_PROTOCOL.md](FEE_PROTOCOL.md)
defines the separately bounded fee-replacement workflow.

## 1. The output that the owner chooses

The owner selects one immediate spending key `O`, three ordered recovery keys
`R1`, `R2`, `R3`, and a block delay `D`. The exact public descriptor profile is:

```text
wsh(or_i(pk(O),and_v(v:older(D),multi(2,R1,R2,R3))))
```

All four keys must be distinct, valid compressed secp256k1 public keys. Opposite
SEC parities of the same x coordinate also cannot occupy different roles: knowing
one of those private scalars supplies the other. This structural check still
cannot prove independent custody or rule out other related-key knowledge. The
ordering of the three recovery keys is explicit and preserved; the profile does
not silently sort them. `D` is an integer from 1 through 65,535, measured in
blocks. Time-based encodings, disabled relative locks, zero delay, extended keys,
wildcard derivation, arbitrary threshold values and arbitrary scripts are outside
this deliberately small profile.

The descriptor commits to a native P2WSH witness script with the following
operations. `VERIFY` is intentional: this is the script emitted by this exact
Miniscript expression, rather than a different equivalent template using `DROP`.

```text
IF
    <O> CHECKSIG
ELSE
    <D> CHECKSEQUENCEVERIFY VERIFY
    2 <R1> <R2> <R3> 3 CHECKMULTISIG
ENDIF
```

The script hash and scriptPubKey can be independently derived from these public
parameters and compared with the funding output. The policy document derives a
stable policy digest without embedding a chain identity. The review separately
requires the independently selected manifest and policy digests. Those digests
are application identities. The witness script and its address encode the keys
and delay; they do not themselves encode the fork identity or policy-document
digest. Existing fork transaction and signature domains supply chain separation.

### Opt-in is an on-chain funding decision

The conditions govern only outputs that actually pay the selected witness-script
hash. Funding such an output is the owner's deliberate opt-in. An advisory
certificate, policy JSON file, imported descriptor or new software version cannot
retroactively add this recovery branch to another output. Existing inherited
coins keep their actual spending scripts until a valid owner-authorized
transaction moves them.

Two of the three recovery keys gain a real delayed spending right over the opted-in
output. Merely calling them recovery keys does not prove who holds them, how they
were generated or whether their custody is independent. Distinct public keys are
not evidence of distinct people.

## 2. Exact spending paths

### Immediate owner path

The owner can spend by supplying a valid signature under `O` and selecting the
first branch. This branch contains no relative timelock. The bounded proposal
profile uses transaction version 2, locktime zero and input sequence
`0xfffffffd` for this path. These exact construction choices are application
restrictions; other transactions can satisfy the actual script under the
inherited consensus rules.

The final witness for this template has the owner signature, a minimal true
selector and the exact witness script. Native validation determines whether the
signature and complete transaction satisfy the current chain rules.

### Delayed recovery path

The delayed path requires valid signatures corresponding to two distinct keys
from the committed recovery set, the false branch selector, and satisfaction of
both CSV and the transaction's relative locktime. The `CHECKMULTISIG` dummy stack
element must be empty under the inherited rules. The bounded proposal uses
version 2, locktime zero and sequence exactly `D` on its one input.

For an output confirmed at height `h`, the first candidate block satisfying this
block-based delay is:

```text
first_eligible_block_height = h + D
```

The mempool evaluates a transaction for the next candidate block. Thus at tip
height `h + D - 1`, the transaction can satisfy this particular relative-lock
condition for next-block inclusion. Other script, consensus and node-policy
conditions must still pass. Counting confirmations without stating the candidate
block height invites an off-by-one error.

The clock starts with the output's confirmation in the active chain. It does not
start when an owner loses a key, a NAZA result changes, a recovery request is
published, or an operator notices an incident. A block delay has no exact
wall-clock duration. An unconfirmed funding transaction does not establish a
past confirmation height.

### No owner-loss detector or cancellation window

After maturity, the recovery quorum may spend even if the owner still controls
`O`. Both branches remain available. This design does not give the owner priority,
require recovery-key holders to prove loss, or create a separate challenge period
after a recovery attempt begins. Conflicting owner and recovery transactions
spend the same outpoint; native admission, mining and the selected chain determine
the outcome under the existing rules.

Before the recovery path matures, a valid owner spend can move the coin to new
conditions. Doing so requires an actual accepted transaction; local cancellation,
descriptor deletion or certificate revocation does not revoke an already funded
script. A new output receives its own confirmation age. Neither key rotation nor
renewal happens automatically.

## 3. Authority and authenticated inputs

| Actor or input | Authority in this profile |
| --- | --- |
| Owner key `O` | Immediate spending right for the opted-in output |
| Any two committed recovery keys | Delayed spending right once the script and relative-lock conditions are satisfied |
| Full nodes | Enforce the existing fork rules and inherited script/transaction conditions |
| Miners | Propose blocks under the inherited proof-of-work rules |
| Policy author or inspector | Describe and compare selected public parameters and transaction bytes |
| NAZA producer or advisory reviewer | Authenticate or discuss a scoped advisory statement under separately selected advisory keys |
| Imported descriptor | Inform wallet recognition and signing; importing it does not authorize a spend |

Recovery keys and advisory-reviewer keys have separate roles. A reviewer obtains
no recovery right merely by belonging to an advisory registry. Anyone appointed
to both roles has only the rights independently granted to each selected key.

The owner or reviewing application must select the expected manifest and policy
digest independently of the incoming proposal. Otherwise, an incoming package
could simply replace both the declared policy and the transaction. For a bounded
spend comparison, the expected outpoint, path, destination and maximum fee must
likewise be selected outside the proposal.

Missing owner or recovery signatures never acquire authority from a review
result. Missing advisory evidence has no transaction-validity effect. An invalid,
expired or conflicting advisory can be refused by its existing application
verifier without freezing the output or altering either spending branch.

### Recovery-key membership and disagreement

Membership is the ordered set of three keys committed in the funded script. There
is no dynamic registry lookup, remote membership API or emergency engineer
override during consensus validation. Two keys can authorize a valid mature
recovery spend; one key cannot. A disagreement that prevents a quorum leaves
that branch unsatisfied. The owner branch retains its existing condition.

Changing the recovery membership or delay requires spending the output to a new
script using a currently valid branch. There is no separate administrative
recovery power over an output whose actual branches cannot be satisfied.

## 4. Private PSBT workflow and branch interpretation

The profile uses the existing `lpsb` private-container dialect in versions 0 and
2. The configured manifest context, fork signing domain and native eligibility
checks remain applicable. An ordinary PSBT reader or unchanged hardware signer
is not assumed to understand that dialect.

The native workflow imports the same public descriptor into a watch-only wallet
and matching partially private descriptors into the separate local signer
wallets. Each signer wallet receives only its own selected signing key for this
demonstration. The descriptor is fixed and imported inactive; there is no ranged
address-generation policy in this increment.

Native partial signing, combination and finalization are separate steps. The
recovery demonstration must use recovery-key signatures without supplying an
owner signature and must inspect the final witness selector. The owner example
must likewise inspect its actual selector. A native finalizer may choose the
smaller satisfiable owner branch when enough signing data for multiple branches
is present.

An unsigned transaction does not contain its final witness branch selector.
Consequently, an offline request labeled `recovery` is a selected construction
policy; it does not establish which branch will later appear in the final
witness. Sequence `D` is also compatible with an owner-branch spend after the
transaction-level relative lock matures. Actual witness interpretation and
signature validation belong to the native completed transaction.

### Advisory binding remains an exact-intent statement

The existing NAZA advisory verifier binds an unsigned transaction intent under a
selected manifest and reviewer registry. That digest includes the actual
sequence, inputs and outputs, but it is not a signature over every accompanying
policy document, branch request, current-chain observation or fee-review report.

Owner/recovery signatures can be added without changing unsigned intent. The
existing advisory can then remain bound to that same intent. A changed
destination, fee or sequence changes the intent and requires its own matching
acknowledgement if the application wants one. An intent acknowledgement does not
prove the recovery path is mature, that an owner has lost access, or that a final
witness used the requested branch.

The demonstration's advisory payload must retain its actual provenance label.
Real hybrid reviewer signatures over `SIMULATED` data authenticate a scoped
test statement; they do not establish original-model execution, prediction
accuracy or physical nonlocal effects.

## 5. Evidence and deterministic refusal

The implemented offline inspector is a bounded parser and policy comparison tool.
Its proposal profile is a one-input, one-output sweep with transaction version 2,
locktime zero, the exact sequence for the selected branch, and a positive output
amount at the independently selected destination script. It requires the exact
policy witness script and refuses a redeem script, known signature/final fields,
MuSig2 nonce state, nonzero v2 transaction-modifiable flags, and a declared
sighash other than `SIGHASH_ALL`. An absent sighash declaration remains permitted.
Opaque metadata is retained and explicitly unverified.

A full
funding transaction whose computed transaction ID matches the selected outpoint
can establish the referenced script and amount as a byte-level relationship.
It does not establish active-chain inclusion, current unspent status or a funding
height. Witness-only UTXO assertions do not supply that same full-parent binding.

The inspector requires complete funding evidence for an approval. Missing full
parent data or witness-only value evidence produces `INCOMPLETE_RECOVERY_EVIDENCE`
with approval false and absolute fee unavailable. Contradictory full parent and
witness-output claims are refused. A complete review computes the conditional fee
and compares it with the independently selected positive integer maximum. It
does not estimate a fee rate or enforce native relay policy.

| Review result | CLI exit | Meaning |
| --- | ---: | --- |
| `RECOVERY_PROPOSAL_REVIEWED` | 0 | The restricted offline byte/evidence predicates passed |
| `INCOMPLETE_RECOVERY_EVIDENCE` | 2 | Required absolute-fee evidence is missing; approval is false |
| Refused policy or proposal | 1 | A parsing, trust, profile, script or fee-cap condition failed |

No result is a consensus approval or a signature. The report explicitly leaves
executed branch and maturity unverified, sets earliest recovery height to unknown,
and confers no spending, consensus, owner-authorization or broadcast authority.
It does not accept an unauthenticated claimed funding height and relabel it as
verified maturity.

### Public helper interface

`recovery_policy.py` exposes `make_policy(owner_pubkey_hex,
recovery_pubkeys_hex, delay_blocks)`, `digest(policy)` and
`verify_policy(policy, expected_policy_digest)`. Public policy serialization is
strict and canonical for hashing. The generated descriptor has no checksum;
native descriptor tooling adds its checksum before import. No private key is
generated or used by the helper.

`review_binary` and `review_base64` receive the container, manifest and policy,
plus mandatory keyword arguments `expected_manifest_digest`,
`expected_policy_digest`, `expected_outpoint`, `destination_script_hex`,
`requested_branch` and `maximum_fee_sats`. The review subject binds the exact
underlying container review and all these selected predicates. The unsigned-intent
digest remains separately available for the existing advisory workflow.

The command-line `build` operation writes a new policy file from four public keys
and the selected delay. `review` requires those same explicit trust choices and
supports binary or canonical base64 containers. Output files are newly created;
existing files and symlink paths are refused by the existing file helpers.

| Case | Required outcome |
| --- | --- |
| Expected policy, outpoint, destination and fee limits match a structurally valid proposal | Report only the bounded predicates actually checked |
| Supplied policy or manifest differs from the independently selected digest | Refuse |
| Duplicate or invalid public key, unsupported delay, threshold or descriptor | Refuse the bounded policy |
| Funding output script differs from the derived P2WSH script | Refuse |
| Proposal changes selected input, destination or fee beyond its cap | Refuse |
| Missing required full funding transaction | Explicit incomplete evidence; no complete approval |
| Conflicting previous-output data | Refuse |
| Requested recovery sequence has disable/type flags, differs from `D`, or uses an unsupported transaction version | Refuse the bounded proposal |
| One recovery signature | Cannot satisfy the two-key native recovery branch |
| Valid recovery signatures before candidate height `h + D` | Native relative-lock rejection |
| Valid recovery signatures at or after candidate height `h + D` | Eligible for this timelock condition; other native checks still apply |
| No NAZA certificate | No change to script validity |
| A NAZA certificate with missing spending signatures | No spending authority is supplied |
| Owner and recovery parties propose conflicting spends after maturity | No administrative tie-break or owner-priority rule; existing node/chain rules apply |

## 6. Reorganizations and retained evidence

Maturity is a property of the observed active chain. A reorganization can move or
remove the funding confirmation, invalidate a spending block, or lower the
candidate height enough to make a formerly eligible recovery transaction
premature. The witness and advisory bytes do not change that fact.

The native test exercised rejection before maturity, admission at the boundary,
and loss/recovery of eligibility across a controlled local chain rollback. It
reconfirmed the same funding transaction at a later height, observed the new
boundary, and checked all five spending cases after reindex. These are observed
script/chain results in the private test, rather than a claim about any real-world
owner losing access.

Recorded heights, proofs and transaction IDs belong to the demonstration chain
at the observed moments. Offline revalidation of those files cannot establish
the current state of a running node. Raw run evidence and independent recomputed
reports should remain separate and retain their provenance.

## 7. Deliberate limits

This profile adds no post-quantum spending signature. Both the immediate and
delayed branches use inherited secp256k1 signing conditions. The separate
Ed25519/ML-DSA advisory profile does not replace those conditions or establish
whole-chain quantum resistance.

The profile also supplies no covenant restricting where a valid recovery quorum
may send coins, no automatic vault, no alert service, no owner-loss detector, no
independent-human custody guarantee, and no guaranteed cancellation period after
maturity. Destination restrictions in an offline reviewer are application
choices; the committed script itself permits any destination allowed by a valid
spending transaction and its signatures.

The executed environment remains private regtest. Public deployment, independent
custodian operations, hardware/external signing, mainnet-history replay, and
production backup/recovery procedures need separate specifications and evidence.

## 8. Observed implementation results

The canonical controller-driven run used the unchanged fee-stage binaries.
It funded five outputs at height 104 with delay six. Owner v0/v2 spends initially
confirmed at 105. Recovery v0/v2 spends failed for candidate height 109, passed
for 110 and were mined there. One signer and a duplicate of the same partial
remained insufficient; two different committed recovery signers completed the
recovery witnesses. Only one of the three possible two-key combinations was
exercised natively.

A pending third recovery spend left the mempool when the funding block was
invalidated. The same funding transaction reconfirmed at 105, moving recovery
eligibility to 111. All five spending cases were confirmed after reindex at final
height 112. A competing owner-signed alternative remained eligible after recovery
maturity but was not broadcast. Every exercised sweep paid 1,000 sat; that fixture
amount is not a recommended fee for another transaction or chain.

The public evidence retains 19 containers (six v0 and thirteen v2), six complete
proposal comparisons, and the separate intent certificate/commitment. Independent
post-run inspection rechecked six unsigned/signed intent pairs, three partial-key
combination groups, six raw sweep witness shapes and two actual hybrid advisory
bindings. It did not repeat native owner-script execution, current maturity or
full Merkle-proof verification; those results are attributed to the native run.

The 227 standard-library tests include 22 new policy and 12 controller cases.
Earlier 30 cryptographic unit/state tests and 11 native CTest suites remain
historical phase-4 results and were not rerun here. Fresh hybrid authentication
was exercised in the current native and independent post-run workflows. Exact
source/run identities and local proof receipts are in
[native-recovery/](native-recovery/), with portable examples under
[examples/recovery-wallet/](../examples/recovery-wallet/).

## Primary technical references

- [BIP68](https://bips.dev/68/): block-based relative locktime and candidate-height calculation.
- [BIP112](https://bips.dev/112/): CSV checks and confirmation-relative spending paths.
- [Pinned Miniscript implementation](https://github.com/bitcoin/bitcoin/blob/f0de87f040621468b956f01f526a43a010310501/src/script/miniscript.h): exact script construction and satisfaction.
- [Pinned wallet Miniscript tests](https://github.com/bitcoin/bitcoin/blob/f0de87f040621468b956f01f526a43a010310501/test/functional/wallet_miniscript.py): imported descriptors, partial signing and finalization.
- [Bitcoin Core `importdescriptors`](https://bitcoincore.org/en/doc/32.0.0/rpc/wallet/importdescriptors/): native descriptor import interface.
- [Bitcoin Core `walletprocesspsbt`](https://bitcoincore.org/en/doc/32.0.0/rpc/wallet/walletprocesspsbt/): separate update/sign/finalize controls.

