# Independent private-PSBT fee replacement review

`fee_review.py` compares an independently selected original private PSBT with an
unsigned replacement proposal. It reuses the unchanged bounded
[`psbt_review.py` inspector](PSBT_REVIEW_TOOL.md), then applies the narrower
`same-inputs-one-change/v1` comparison profile.

The helper is read-only. It never creates a transaction, selects coins, generates
keys, signs, contacts a node, executes scripts, broadcasts or executes NAZA. A
complete result means that the selected offline byte/evidence predicates passed.
It is not owner authorization or a claim of native mempool acceptance.

## Explicit trust inputs

The caller must independently select all of the following:

| Input | Purpose |
| --- | --- |
| Complete-manifest digest | Selects the intended H/F/C context and launch rules |
| Original unsigned-intent digest | Prevents a proposal sender from substituting both the original and replacement transaction being compared |
| Original change index | Identifies the one original output allowed to fund the fee increase |
| Maximum additional fee, in satoshis | Bounds the decrease in that selected output |
| Maximum total replacement fee, in satoshis | Separately bounds the new absolute fee when it is supported by supplied previous transactions |

The helper cannot authenticate how those values were chosen. In particular,
script shape, a PSBT derivation field, a matching address or an output's position
does not establish change ownership. The native wallet has its own ownership
check, while this offline tool records `change_ownership_verified: false`.
Selecting the wrong original change index is a caller trust error; the helper
must not guess a different one from a received proposal.

The original input is a private PSBT, which may already contain owner signature
or final fields. A signed raw network transaction is not a supported original
input to this helper. Its unsigned intent is reconstructed from the private
container rather than inferred from a raw transaction without its input evidence.

## The accepted comparison profile

Both containers must pass the underlying private v0/v2 inspector using the same
independently expected manifest digest. Their full H/F/C contexts must match.
An original v0 container and a replacement v2 container, or the reverse, are
eligible when their reconstructed transactions meet the remaining rules.

The comparison requires:

1. The original unsigned-intent digest equals the separately expected value.
2. Transaction version, actual locktime and chain identity remain unchanged.
3. Input outpoints, order and actual sequences remain exact. Adding, dropping or
   reordering inputs is outside this review profile.
4. The selected original change output is reduced at its **same index**, keeping
   its script exact, or is removed entirely.
5. Every other output keeps its amount and script. Positions stay exact when
   change remains; removal shifts later outputs down by one, preserving the
   recipients' relative order and multiplicities.
6. The output reduction is strictly positive and within the additional-fee cap.
7. The proposal has no known partial signatures, final script fields, Taproot
   signatures, MuSig2 public nonces or MuSig2 partial signatures.
8. The reconstructed replacement intent differs from the original intent.

There is no heuristic change matching. Equal script/value pairs at different
indexes do not permit changing an undeclared output. Retained change relocation,
output overrides, new recipients and coin selection that adds another input are
refused by this profile, even if a broader native transaction construction could
be valid.

Input/output counts must be nonempty for this comparison. The underlying parser
also rejects malformed encoding, wrong context, duplicate inputs, inconsistent
supplied previous transactions and out-of-range monetary amounts. It retains its
existing 8 MiB container bound and narrower structure limits; the helper does not
remove or expand those limits.

## Fee evidence and deterministic outcomes

For exactly the same inputs, the output reduction is the arithmetic additional
fee, conditional on the transactions being valid. It can be calculated without
knowing the absolute input values:

```text
additional_fee = original_output_total - replacement_output_total
               = original_selected_change - replacement_selected_change
```

The helper separately treats absolute fee values. A complete supplied previous
transaction is hashed by the independent parser and must match the input txid
and referenced output. Witness-only values remain unverified. Conflicting
previous-output claims in the two containers are rejected, including when one
or both claims are witness-only.

For a complete result, **each container** must carry full txid-bound input-value
evidence for every input. This profile does not silently borrow a full previous
transaction from the other container or join two partially supplied sets of
evidence. Missing evidence remains explicit even when a different application
could obtain the missing transactions from its own validated node.

| Outcome | Meaning | CLI exit |
| --- | --- | --- |
| `FEE_REPLACEMENT_REVIEWED` | Structure, selected comparison and both fee caps pass; each container has complete txid-bound input values | `0` |
| `INCOMPLETE_FEE_EVIDENCE` | The restricted comparison and additional-fee cap pass, but at least one container lacks a complete set of bound input values | `2` |
| `FeeReviewError` / refusal | Malformed context, substituted original, changed recipients/inputs, conflicting evidence, retained signing state, cap violation or another out-of-profile proposal | `1` |

An incomplete report has `passes_selected_review_policy: false` and
`approved: false`. Any unavailable absolute fee remains `null`; a total-fee cap
check remains `null` when the replacement's fee is unavailable. A known
replacement fee exceeding the cap is refused even if original evidence is
incomplete.

In a complete report, `approved: true` is explicitly scoped to these offline
predicates. Spending, consensus, owner-authorization and broadcast authority all
remain false. The computed absolute fees are conditional on chain and spend
validity. The inspector does not calculate a final signed virtual size, fee rate,
dust decision, incremental relay requirement or current replacement eligibility.
A zero-valued retained change output can satisfy the byte comparison while
native dust policy rejects it; native admission remains a separate requirement.

## API

```python
from pathlib import Path
import fee_review
import split_manifest

manifest = split_manifest.load_manifest(Path("manifest.json"))
result = fee_review.review_binary(
    Path("original.lpsbt").read_bytes(),
    Path("replacement.lpsbt").read_bytes(),
    manifest,
    expected_manifest_digest=trusted_manifest_digest,
    expected_original_intent_digest=trusted_original_intent,
    original_change_index=selected_change_index,
    maximum_additional_fee_sats=selected_additional_cap,
    maximum_total_fee_sats=selected_total_cap,
)
```

`review_base64` has the same arguments and accepts canonical single-line base64
strings or bytes, with at most one final LF or CRLF. Both forms produce the same
report for the same decoded containers. Fee caps must be actual positive
integers within the inherited money range; booleans, floats and strings are not
accepted as integer trust inputs.

The report includes original/replacement container identities, unsigned-intent
digests, unsigned transaction IDs, PSBT combination IDs, change details, fees,
checks, limitations and authority flags. Version-2 combination IDs normalize
input sequences in the inherited format and are not used as the original-intent
trust pin. Actual sequences participate in this comparison and the intent digest.

## Command-line use

From the project root, with independently selected values substituted for the
uppercase placeholders:

```bash
python3 fee_review.py \
  --original original.lpsbt \
  --replacement replacement.lpsbt \
  --encoding binary \
  --manifest manifest.json \
  --expected-manifest-digest TRUSTED_MANIFEST_DIGEST \
  --expected-original-intent-digest TRUSTED_ORIGINAL_INTENT \
  --original-change-index 1 \
  --max-additional-fee-sats 10000 \
  --max-total-fee-sats 20000 \
  --output fee-review.json \
  --human
```

The amounts and index above are illustrative inputs, not recommended fee
settings. `--output` writes JSON even with `--human`; standard output becomes a
short human-readable summary. An incomplete review still produces its explicit
report, then exits with code 2. Existing output files and symlinked input/output
path components are refused. Publication uses the inspector's exclusive atomic
file creation and mode `0600`. Neither input file is modified.

## Report identity and NAZA acknowledgement

The fee-review subject digest binds the exact original/replacement review
subjects and the selected policy, including both caps and the change index:

```text
SHA256(
  "BitcoinInnovationLab/LPSBT/FeeReview/v1\0" ||
  canonical_json({
    "original_review_subject": original_exact_container_review_subject,
    "replacement_review_subject": replacement_exact_container_review_subject,
    "policy": selected_policy
  })
)
```

The canonical JSON rules are UTF-8, sorted keys, compact separators and no
nonfinite numbers. This digest records what was compared and under which limits;
it does not itself authenticate a reviewer or an owner.

A genuine fee change changes the unsigned intent. A NAZA acknowledgement bound
to the selected original intent therefore does not apply to the replacement
intent. The report makes that relationship explicit but does not authenticate
any certificate. A fresh acknowledgement must pass the separate
[`psbt_advisory.py` binding verifier](PSBT_ADVISORY.md) for the replacement intent.

The proposal profile removes or refuses existing signing state and uses a fresh
owner signing workflow. This is not a claim that every old Bitcoin signature
becomes cryptographically invalid: a signature's coverage still depends on its
actual sighash mode and spending conditions. The review creates no owner
signature, recovery key or replacement permission.

## Validation scope

The focused helper suite contains 24 tests covering v0/v2 representations,
trusted-original substitution, exact input/output preservation, duplicate output
indexes, removal, separate fee caps, full/partial/missing/conflicting input
evidence, unsigned proposal state, advisory-intent change, canonical base64 and
exclusive CLI behavior. These tests passed locally. Native integration and
retained-vector validation results are recorded separately in the current
milestone's execution evidence; this document does not infer them from the
helper's unit tests.

The successful native run retained 16 containers: ten v0 and six v2. A separate
pass freshly reconstructed every binary/base64 container and matched the saved
review, reran the three fee comparisons using their recorded original-intent
pins and caps, and checked six funded/signed intent pairs. The observed
conditional fees were 348 to 1,740 satoshis for the SegWit case, 328 to 1,640 for
Taproot, and 484 to 2,520 for the two-input change-removal case.

The exact native Taproot proposal lacked complete full-transaction evidence for
the offline fee calculation. Adding the validated funding-transaction bytes to
the separately retained review container changed its exact hash and preserved
its unsigned intent. The two native v0 proposals already carried complete input
evidence. This distinction is recorded rather than attributing the enriched
container's evidence to every native RPC response.

That independent pass also verified four real hybrid bindings, rejected the
original certificate for the changed replacement intent, and checked the exact
certificate-file hash, anchor output and proof-header linkage at the recorded
height 105. Current chain state, owner-script execution and the full Merkle proof
were not rerun by the offline pass; those checks belong to the native scenario.
See [independent vector validation](native-fee/independent-vector-validation.json)
for exact source hashes and the complete evidence boundary.
