# Private PSBT fee replacement protocol

## Purpose and scope

This increment supplies an explicit fee-increase proposal for the existing
history-preserving private regtest split. The selected operation returns a fresh
unsigned private PSBT. Owners inspect and sign the new transaction separately,
and normal native validation decides whether it can replace the original in the
current mempool. The original split's transaction/block rules and the private
PSBT wire format remain unchanged.

The specification below describes the selected bounded profile. It supersedes
the blanket private `psbtbumpfee` refusal in the historical phase-3
[PSBT_PROTOCOL.md](PSBT_PROTOCOL.md); automatic private `bumpfee` remains refused.
Execution status and the concrete source review are tracked separately in
[FEE_REVIEW.md](FEE_REVIEW.md) and [VALIDATION.md](VALIDATION.md). A written
requirement is not evidence that its test has passed.

The four distinct decisions are:

| Layer | Decision |
| --- | --- |
| Consensus | The existing owner scripts, transaction domain, activation/checkpoint and monetary rules determine validity. |
| Local replacement policy | The native node decides whether to remove an existing mempool transaction and accept a conflicting candidate. |
| Private wallet proposal policy | Construct only the narrowly permitted fee change described here, from an eligible original transaction. |
| Owner/advisory review | Inspect the new unsigned intent; owners authorize spending, while NAZA review signatures authenticate advisory statements only. |

Mempool replacement is not a consensus rule that instructs every node to choose
one unconfirmed transaction. Admission at one observation does not guarantee
relay, continued mempool presence, or mining. The current pinned upstream policy
uses full RBF and cluster/feerate-diagram checks. A transaction's lack of an
opt-in signal does not make it irrevocable. The private wallet restrictions here
are deliberately separate from that general node policy.

## 1. Trusted inputs

The native operation starts with an original transaction ID selected by the
caller. The transaction must be known to the wallet, unconfirmed and currently
in the node's mempool under the private profile. Existing descendant, conflicting
chain-spend and already-replaced checks remain applicable.

The native chain context comes from the operator's configured tuple:

- H: activation height;
- F: exact checkpoint at H−1;
- C: chain identity.

The native node must currently establish the required active ancestry and an
eligible next-block height. The original transaction's on-chain domain must
equal C. The original transaction stores C, not the complete H/F pair; the new
PSBT obtains its full context from the trusted node configuration. A received
file or advisory does not choose that configuration.

The caller explicitly selects an original output index to fund the fee increase.
The native wallet must recognize that output as its own. This is an explicit
choice of fee source, not proof that the output was historically intended as
change. A wallet can know a script without possessing every key needed to spend
it. The eventual owner signatures remain necessary.

For independent inspection, the caller separately supplies:

- the expected complete-manifest digest;
- the expected original unsigned-intent digest;
- the original output index permitted to fund the fee;
- a maximum additional fee in satoshis;
- a maximum total fee in satoshis.

The verifier must compare these independent expectations with the supplied
original and proposed containers. Merely computing a digest from an untrusted
original does not select a trustworthy original. The fee-source index and caps
are also caller policy inputs; the parser cannot infer the owner's preferences.

## 2. Native proposal contract

The supported operation is private `psbtbumpfee`, with private PSBT version 0 or
2 and the inherited default of 2. The private call requires explicit
`fee_rate` and `original_change_index`. It rejects an `outputs` override and
`replaceable=false` under this bounded profile. Ordinary unconfigured historical
RPC behavior remains separate.

The proposed transaction must preserve:

| Element | Required behavior |
| --- | --- |
| Chain domain and private context | Exact configured C and H/F/C context |
| Transaction version | Equal to the selected original |
| Locktime | Equal to the selected original |
| Inputs | Same count, outpoints and order |
| Input sequences | Equal to the selected original's actual sequences |
| Non-designated outputs | Same script bytes, amounts and relative order |
| Designated fee-source output | Same script and index if retained; amount reduced, or that exact output removed |
| Total fee | Strictly larger, within applicable native limits |
| Signature state | Fresh unsigned proposal; no copied owner signatures, final fields or signing-session nonce state |

No additional inputs are selected. The operation cannot redirect a recipient or
fund the increase from another output. Insufficient value in the designated
output is an error; this profile does not silently broaden coin selection.

The native fee estimator must account for the fork domain's base-serialization
weight. Fee rates are in satoshis per virtual byte, while the returned `origfee`
and `fee` fields retain the RPC's Bitcoin-denominated amount convention. Any
conversion must be exact decimal/integer arithmetic.

If a designated output would become dust under the relevant native policy, its
removal may absorb its remaining value into the fee. The actual resulting fee,
including any such absorbed value, remains subject to native limits and the
independent reviewer's additional-fee and total-fee caps. A requested fee rate is
not itself a universal cap on absolute cost.

The replacement must still satisfy the node's current fee and replacement
policy. Constructing an unsigned candidate does not reserve a mempool slot or
guarantee the later signed form will be accepted.

### Signature and state handling

The operation constructs a new private container from the permitted unsigned
transaction and fills available solving/previous-output data without signing.
Old partial or final signatures, Taproot signatures and MuSig2 nonce/session
material are not transported into the proposal. A caller must collect owner
signatures through the existing guarded private PSBT workflow.

This is a workflow rule. Some general sighash modes deliberately leave portions
of a transaction uncommitted; the project does not claim that every possible old
signature is mathematically unusable for every possible changed transaction.
The supported proposal does not reuse them, and its changed unsigned intent
requires a fresh advisory acknowledgement.

The private constructor does not sign, broadcast, mark the original as replaced,
or grant a reviewer authority to do those things. `bumpfee` automatic
signing/broadcast remains outside this private path.

### State observations and reorganization

The wallet synchronizes with the node before checking the original and active
context. The selected original must be observed in the current mempool. The
context and original's mempool presence are checked again before the private
proposal is returned.

These are observed-state guards. They do not hold chain/mempool state fixed
through later inspection, owner signing or broadcast. A block, eviction,
replacement, restart or reorganization can change eligibility immediately after
the operation. The owner workflow must use current native validation before
broadcast; the independent parser cannot supply that live state.

Requiring current mempool presence distinguishes this private operation from a
generic reconstruction of an evicted or never-broadcast wallet transaction.
It also avoids relying solely on wallet replacement metadata when a replacement
was broadcast separately through a raw-transaction RPC.

## 3. Independent proposal inspection

The independent inspector compares the original and candidate private containers
under the selected manifest. It uses reconstructed unsigned transaction bytes
with actual sequences, not the PSBT v2 combination identity that normalizes
sequences.

It establishes the structural relation between the two transactions, verifies
the expected original intent, and checks that only the permitted fee-source
output changed. If retained, the output must remain at the same index with the
same script. If removed, deleting precisely the designated original index must
produce the candidate's output list exactly. No output relocation or heuristic
change matching is supported. Duplicate output content does not authorize a
different index; the caller's exact index controls the comparison.

The candidate must be unsigned. Known partial/final signature fields, Taproot
signature fields and MuSig2 public nonce/partial-signature fields are refused.
Rejecting known signing state is not a promise that opaque proprietary metadata
cannot contain arbitrary bytes. Such metadata has no authorization role.

### Fee evidence

The same ordered inputs permit the arithmetic difference between output totals
to describe the additional fee, conditional on those inputs being valid. Absolute
fees require evidence for the input amounts.

A supplied complete previous transaction is parsed and hashed; its non-witness
transaction identity must match the referenced outpoint, retaining any private
domain in base serialization. The output index must exist, and any supplied
witness-UTXO amount/script must agree. Supplied claims for the same outpoint must
also agree across the two containers.

For a complete fee-review result, every input value in both containers must be
backed by matching complete previous-transaction evidence in the supported
inspection profile.
Witness-only amounts remain unverified. Missing evidence produces an incomplete
fee result instead of approval based on asserted values. The actual total fee
and additional fee must each satisfy the caller's separate caps.

Even complete byte evidence does not prove a previous output is unspent or
valid in the current chain. It establishes the amount's binding to a named
transaction, conditional on chain and script validity. The inspection result
does not verify owner signatures, address ownership, checkpoint existence,
current mempool contents or consensus acceptance.

## 4. NAZA acknowledgements bind each new intent

A fee change alters unsigned transaction bytes and therefore the independent
unsigned-intent digest. The old intent certificate cannot authenticate the new
proposal under the existing advisory-binding verifier. Reusing the same H/F/C,
registry or recipient set does not preserve the old intent identity.

The workflow is:

1. Verify the selected original intent and inspect the fee proposal.
2. Create a fresh advisory context naming the candidate's unsigned-intent digest.
3. Authenticate a new hybrid certificate under an independently trusted registry.
4. Obtain owner transaction signatures and recheck the same candidate intent.
5. Apply current native admission checks and broadcast explicitly.

The fresh certificate authenticates the candidate's unsigned-intent identity.
It does not automatically attest the separate fee-comparison report, fee caps
or fee-source designation; those remain explicit independent review inputs.

The reviewer profile remains three of four distinct configured identities, each
using both Ed25519 and ML-DSA-65. The demonstration uses a clearly labeled
synthetic NAZA payload and real cryptographic signatures. Neither the old nor
new certificate grants spending, fee-selection, freezing, recovery or consensus
authority. The recorded original/replacement demonstration uses separately
generated local registries. It demonstrates the binding rules under each
supplied registry, not continuing membership of independent human reviewers.

Missing or conflicting advisory evidence has no effect on native transaction
validity. Stateless acknowledgement verification does not consume durable replay
state. Stateful acceptance, sequence reuse and authenticated conflict quarantine
belong to the existing separate advisory ledger.

An old certificate commitment can remain in chain history even after the
acknowledged transaction is replaced. That commitment still identifies its exact
certificate bytes; it does not automatically follow the replacement transaction.
A new certificate about the replacement requires its own separately identified
commitment if on-chain anchoring is desired. A transaction must not contain a
certificate hash that circularly commits to that same transaction's final bytes.

## 5. Deterministic outcomes

| Condition | Outcome under the selected private profile |
| --- | --- |
| Correct current original, eligible exact context, sufficient designated change and supported fee rate | Return a fresh unsigned private v0/v2 proposal; owner signing remains separate. |
| Original not in the wallet or not currently in the mempool | Refuse the private proposal. |
| Original is confirmed, chain-conflicted, already replaced or has a prohibited descendant | Refuse under the applicable native checks. |
| Original's C differs or required ancestry is unavailable | Refuse; do not attach a new trusted context to the old transaction. |
| `fee_rate` or `original_change_index` missing | Refuse the bounded private operation. |
| Fee-source index out of range or output not wallet-owned | Refuse. |
| Output override or unsupported replacement flag | Refuse. |
| Designated value cannot pay the increase within limits | Refuse without adding inputs or reducing another output. |
| Recipient script/amount/order, input, sequence, version, locktime or context changed outside the profile | Independent comparison rejects. |
| Candidate carries known signature/final/nonce state | Independent unsigned-proposal comparison rejects. |
| Caller-expected original intent or manifest digest differs | Independent comparison rejects. |
| Missing complete input-value evidence | Independent comparison reports incomplete fee evidence; no approval based on witness-only claims. |
| Additional or total fee exceeds the caller's cap | Independent review refuses the proposal under that cap. |
| Old NAZA certificate is applied to the new intent | Advisory binding fails. |
| Fresh certificate names the new intent and owner signatures are added without changing it | The acknowledgement remains bound to that intent. |
| Mempool or chain changes after the proposal | Re-evaluate current native eligibility; a previous proposal is not a reservation. |

## 6. Required execution evidence and current limits

The native scenario must demonstrate the original in the mempool, an unsigned
private proposal, explicit owner re-signing, removal of the original by actual
replacement admission, and mining of the replacement. It must cover private v0
and v2, exact H/F/C persistence, preservation of protected transaction fields,
and the rejection cases claimed by the implementation.

The cryptographic demonstration must show the old certificate failing against
the changed intent, a fresh certificate authenticating the proposal, and the
fresh acknowledgement surviving owner signing of that same intent. Reports
must distinguish real signatures from simulated source payloads and must not
claim independent human reviewers from local key generation.

Original ordinary `bumpfee`/`psbtbumpfee` behavior requires a separate compatibility
scenario on an unconfigured node. Earlier split/PSBT tests remain relevant
regressions, but their previous success does not count as new fee-workflow
execution.

The recorded phase-4 run exercised private v0 and v2 replacements, plus actual
two-input change deletion, and recorded 22 true check entries including the
aggregate marker. The updated phase-3 regression and ordinary upstream
`wallet_bumpfee.py` also passed on the new native source. Fresh offline inspection
rechecked 16 retained vectors and all three fee comparisons. The exact native
Taproot proposal remains separately available: it needs full previous-transaction
enrichment for complete offline fee review, and that enrichment preserves intent.
The complete build and 11 selected native suites also passed. The validation
record identifies the exact source, execution and packaging boundaries.

This remains a private regtest increment. It does not change consensus, enable
public deployment, add owner recovery, replace ECDSA/Schnorr spending signatures,
or supply hardware/external-signer support. An offline review can accept a
structurally valid zero-valued retained fee-source output while native dust or
other policy requires a different result; offline success is not admission.
Complete-input fee review, local
advisory authentication and native mempool admission are different evidence
boundaries.

## Primary references

- [Pinned Bitcoin Core fee-bump implementation](https://github.com/bitcoin/bitcoin/blob/f0de87f040621468b956f01f526a43a010310501/src/wallet/feebumper.cpp): local source was inspected at this exact commit.
- [Pinned wallet RPC implementation](https://github.com/bitcoin/bitcoin/blob/f0de87f040621468b956f01f526a43a010310501/src/wallet/rpc/spend.cpp): historical RPC options, result fields and unsigned-construction workflow.
- [Bitcoin Core 32.0 `psbtbumpfee` reference](https://bitcoincore.org/en/doc/32.0.0/rpc/wallet/psbtbumpfee/): public documentation of the upstream RPC; exact fork behavior is specified above and validated separately.
- [Pinned replacement-policy document](https://github.com/bitcoin/bitcoin/blob/f0de87f040621468b956f01f526a43a010310501/doc/policy/mempool-replacements.md): local pinned source distinguishes node policy from wallet construction restrictions.
- [Current upstream replacement-policy document](https://github.com/bitcoin/bitcoin/blob/master/doc/policy/mempool-replacements.md): primary web reference checked alongside the pinned local document.
- [BIP370](https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki): version-2 transaction fields and unique identification; the actual-sequence intent remains distinct.
