# Owner recovery policy builder and independent proposal review

`recovery_policy.py` constructs public policy data and reviews an unsigned private
PSBT against explicit caller selections. It uses the existing bounded parser in
`psbt_review.py`; that parser is unchanged. Python's standard library is sufficient.
The helper does not create private keys, sign, finalize, broadcast, query a node,
run NAZA or execute Bitcoin scripts.

## Supported policy

The fixed descriptor profile is:

```text
wsh(or_i(pk(OWNER),and_v(v:older(DELAY),multi(2,RECOVERY_1,RECOVERY_2,RECOVERY_3))))
```

It has one immediate owner branch and a delayed two-of-three recovery branch.
The owner must choose and fund this script explicitly. The helper changes no
existing UTXO and cannot grant authority over another output.

The public policy contains exactly these fields:

| Field | Required value or interpretation |
| --- | --- |
| `schema` | `bitcoin-innovation-lab/owner-recovery-policy/v1` |
| `profile` | `p2wsh-owner-or-delayed-2of3/v1` |
| `owner_pubkey_hex` | One compressed, lowercase SEC-encoded secp256k1 public key |
| `recovery_pubkeys_hex` | Exactly three public keys, preserving the caller's order |
| `recovery_threshold` | Integer `2` |
| `delay_blocks` | Integer from `1` through `65535` |
| `descriptor` | Exact derived descriptor, without a checksum |
| `witness_script_hex` | Exact minimally encoded script |
| `script_pubkey_hex` | Witness-v0 P2WSH commitment to that script |

The builder checks curve membership and canonical compressed encoding. Repeated
keys are refused, including opposite-parity compressed representations with the
same x coordinate: knowledge of one private scalar also gives its negation.
These structural checks do not establish independent key holders, unrelated key
generation, private-key possession or secure storage.

The exact script is:

```text
OP_IF
  <OWNER> OP_CHECKSIG
OP_ELSE
  <DELAY> OP_CHECKSEQUENCEVERIFY OP_VERIFY
  OP_2 <RECOVERY_1> <RECOVERY_2> <RECOVERY_3> OP_3 OP_CHECKMULTISIG
OP_ENDIF
```

`OP_VERIFY` matches the pinned native Miniscript compilation of `v:older`.
The delay uses minimal script-number encoding, including the dedicated opcodes
for values 1 through 16 and a sign-padding byte where required.

The policy digest is:

```text
SHA256(
  "BitcoinInnovationLab/OwnerRecovery/Policy/v1\0"
  || canonical_complete_policy_JSON
)
```

Canonical JSON uses sorted keys, compact separators, UTF-8 and no nonfinite
numbers. No self-digest field is embedded in the policy. Validation reconstructs
the descriptor and scripts from the keys and delay and refuses inconsistent,
missing or unknown fields. A native descriptor tool can add a descriptor checksum.

The policy script and P2WSH address do not include a chain identifier. The private
transaction context and existing fork-aware signature digest provide replay
separation. Each proposal review independently pins the full split manifest.

## Build a public policy

Supply public keys from the intended owner and recovery participants:

```bash
python3 recovery_policy.py build \
  --owner-pubkey "$OWNER_PUBKEY" \
  --recovery-pubkey "$RECOVERY_1_PUBKEY" \
  --recovery-pubkey "$RECOVERY_2_PUBKEY" \
  --recovery-pubkey "$RECOVERY_3_PUBKEY" \
  --delay-blocks 144 \
  --output owner-recovery-policy.json
```

The variables are placeholders for independently selected public keys. The
144-block delay illustrates the interface; it is not a recommended value for
another deployment. The output path must be new, and symlink paths are refused.
The file contains the policy. Standard output contains its digest, descriptor,
script commitment and output path.

Before funding, participants must check the exact script, key roles, threshold
and delay. Merely receiving a matching policy and digest from the same untrusted
sender does not establish that they are the owner's intended policy.

## Review an unsigned sweep

The review profile intentionally handles exactly one input and one positive-value
output, with no change output. The caller supplies the original outpoint, the
destination script and a maximum fee independently of the incoming proposal.

The required transaction fields are:

| Property | Constraint |
| --- | --- |
| Container | Private LPSBT v0 or v2, with full matching laboratory context |
| Transaction version | Exactly `2` |
| Locktime | Exactly `0` |
| Inputs | Exactly the caller-selected outpoint |
| Outputs | Exactly one positive-value output to the caller-selected script |
| Owner-profile sequence | Exactly `0xfffffffd` |
| Recovery-profile sequence | Exactly the policy's block delay |
| Witness script | Exact policy script, present in input metadata |
| Redeem script | Absent; this profile uses native P2WSH |
| Signing state | No known signatures, final fields or MuSig2 nonce/partial-signature state |
| Declared sighash | Absent or `SIGHASH_ALL` |
| PSBT v2 modifiable flags | Zero or absent |

Exact sequence matching refuses the relative-lock disable flag, the time-based
type flag, reserved high bits and alternate delay values in the recovery profile.
The helper does not impose these restrictions on other consensus-valid spending
workflows; they define this bounded proposal review.

```bash
python3 recovery_policy.py review \
  --input recovery-proposal.base64.txt \
  --manifest split-manifest.json \
  --expected-manifest-digest "$EXPECTED_MANIFEST_DIGEST" \
  --policy owner-recovery-policy.json \
  --expected-policy-digest "$EXPECTED_POLICY_DIGEST" \
  --expected-txid "$EXPECTED_FUNDING_TXID" \
  --expected-vout 0 \
  --destination-script "$EXPECTED_DESTINATION_SCRIPT_HEX" \
  --branch recovery \
  --max-fee-sats 2000 \
  --output recovery-review.json \
  --human
```

Every expected value is a caller selection. The sample output index and fee cap
must be replaced for the actual proposed spend. For raw private PSBT bytes, add
`--encoding binary`. The default accepts canonical single-line base64 and permits
one final LF or CRLF. A report output path must be new.

The helper API is:

```python
policy = recovery_policy.make_policy(owner_pubkey_hex, recovery_pubkeys_hex, delay_blocks)
policy_digest = recovery_policy.digest(policy)
recovery_policy.verify_policy(policy, independently_expected_policy_digest)

report = recovery_policy.review_binary(
    private_psbt_bytes,
    manifest,
    policy,
    expected_manifest_digest=independently_expected_manifest_digest,
    expected_policy_digest=independently_expected_policy_digest,
    expected_outpoint={"txid": selected_txid, "vout": selected_vout},
    destination_script_hex=selected_destination_script,
    requested_branch="recovery",
    maximum_fee_sats=selected_fee_cap,
)
```

`review_base64` accepts the same arguments with a string or bytes encoding in
place of raw PSBT bytes. Malformed or out-of-profile proposals raise
`RecoveryPolicyError`, a subclass of the existing parser's `ReviewError`.

## Missing and conflicting evidence

A full previous transaction must calculate to the selected input transaction ID,
contain the selected output and commit to the policy's P2WSH script. Its value
then supports a conditional fee calculation:

```text
conditional_fee = selected_previous_output_value - sweep_output_value
```

The fee must be nonnegative and no greater than the selected cap. The transaction
parser rejects an output total greater than the supplied full input value.

Witness-only previous-output metadata can be checked for consistency with the
policy script, but it does not independently bind the amount to the input's
transaction ID. The helper therefore never promotes that amount into a complete
fee review. A missing previous output also remains incomplete. The exact witness
script is required in all reviewed proposals.

| Situation | Result | CLI exit |
| --- | --- | ---: |
| Complete txid-bound previous output and all selected predicates pass | `RECOVERY_PROPOSAL_REVIEWED`; `approved=true` | `0` |
| Missing full previous transaction; supplied claims otherwise satisfy the profile | `INCOMPLETE_RECOVERY_EVIDENCE`; `approved=false`; absolute fee unavailable | `2` |
| Wrong trust pin, outpoint, script, destination, sequence, field shape or excessive fee | Refusal | `1` |
| Witness and full previous-output claims disagree | Refusal | `1` |

The review-subject digest binds the exact incoming container review subject and
all caller selections: manifest, policy, outpoint, destination, requested branch
and fee cap. Changing metadata or a selected cap changes that digest. The report
also retains the existing unsigned-intent digest, which stays unchanged when
only signing or other metadata changes.

Uninterpreted metadata is identified by the underlying parser and remains
unverified. Every exact container byte is bound to the review subject; metadata
is not treated as an additional spending condition or authority.

## Branch, maturity and authority limits

The requested branch is a review input. The unsigned transaction does not carry
the final witness selector. In particular, sequence `DELAY` permits both the
delayed recovery path and the immediate owner path. The final witness and native
script evaluation determine the executed path. This helper explicitly reports
`executed_branch_verified=false`.

The block-relative delay starts at the funding output's confirmation in the
currently active chain. It is not a waiting period that starts when a recovery
request or NAZA alert appears. After maturity, the committed recovery threshold
can spend even if the owner remains available; the owner and recovery group can
race to spend the same output. A reorganization can alter confirmation and
maturity. This offline helper has no authenticated chain observation and reports
no earliest recovery height or maturity determination.

`approved=true` means only that the restricted offline byte/evidence predicates
passed. It supplies no owner signature, recipient identity, unspent proof,
consensus authorization, mempool acceptance or broadcast permission.

The helper neither requires nor authenticates NAZA evidence. The existing NAZA
intent acknowledgement does not automatically cover this separate comparison's
branch selection or fee cap. Reviewer signatures cannot satisfy either spending
branch. Both branches use existing secp256k1 spending signatures; this policy
does not establish post-quantum spending security.

The native execution evidence and protocol specification document the separate
script, maturity and fork-context checks. This helper must not be used as their
substitute.
