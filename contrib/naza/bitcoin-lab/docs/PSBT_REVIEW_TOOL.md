# Independent private-PSBT intent inspection

`psbt_review.py` is an independent Python standard-library inspector for the
laboratory's private **LPSBT** dialect. It consumes bytes without changing them,
reconstructs the unsigned transaction, and checks the supplied activation context
against a separately expected manifest digest. It supports private versions 0
and 2.

The tool never signs, finalizes, broadcasts, creates keys, queries a node, or
executes a NAZA model. A successful report is an intent/context inspection. It
does not establish full native PSBT validity, valid signatures, live chain state,
input availability, recipient identity, or spending authority.

## Format and trust input

The required magic is `6c707362ff` (`lpsb` followed by `ff`). An ordinary Bitcoin
`psbt` container is refused; this tool does not upgrade it or attach a new domain.
The format uses the map structures described in [BIP174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki)
and [BIP370](https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki), with the
project's separately specified private magic, mandatory context, and fork
transaction serialization. It is not an interoperability claim for unchanged
Bitcoin wallets or signing devices.

The mandatory global proprietary key is:

```text
fc 14 <ASCII BitcoinInnovationLab> 01
```

Its 69-byte value is:

```text
profile_version_u8(1) || activation_height_u32le || anchor_uint256_wire || chain_id_uint256_wire
```

The inspector requires an expected manifest digest as a separate argument. It
validates the manifest through `split_manifest.py`, checks that digest, and
compares the complete height/anchor/chain tuple. This makes the caller's trust
choice explicit; the tool does not know whether that expected digest came from
a trusted operator. A manifest hashing correctly does not prove its checkpoint
exists or belongs to the active chain.

For version 0, the unsigned-transaction field must contain the exact private
domain-only base serialization, with empty scriptSigs and no script witnesses.
The transaction domain must match the global context. Version-2 global/input/
output fields are forbidden in version 0.

For version 2, the unsigned transaction is reconstructed from required global,
input and output fields, with the domain taken from the mandatory context. The
inspector independently implements required-locktime selection, default input
sequences, and the version-2 unique-ID sequence normalization. The ordinary
unsigned-transaction global field is forbidden in version 2. The reported
`unsigned_txid` and `psbt_unique_id` are distinct concepts: the version-2 unique
ID uses zero input sequences, whereas the transaction ID uses actual sequences.

## API

```python
from pathlib import Path
import psbt_review
import split_manifest

manifest = split_manifest.load_manifest(Path("manifest.json"))
report = psbt_review.review_base64(
    Path("candidate.lpsbt").read_bytes(),
    manifest,
    expected_manifest_digest=independently_selected_digest,
)
```

`review_binary(raw: bytes, manifest: dict, *, expected_manifest_digest: str)`
accepts the decoded binary container. `review_base64` accepts bytes or an ASCII
string. Base64 must be a canonical single line, optionally followed by one LF or
CRLF. Embedded whitespace, repeated line endings, noncanonical padding, and
ordinary PSBT magic are refused.

Both functions return the same JSON-serializable report for the same binary
container. Their failure type is `ReviewError`. Neither function writes files or
changes the supplied transaction.

## Command-line use

For base64 output from the native RPC workflow:

```bash
python3 psbt_review.py \
  --input candidate.lpsbt \
  --manifest manifest.json \
  --expected-manifest-digest <independently-trusted-manifest-digest> \
  --output review.json \
  --human
```

Use `--encoding binary` for decoded container bytes. Without `--human`, standard
output contains the complete JSON report. `--output` always writes JSON and
requires a new filename; it refuses existing outputs. Inputs and output path
components may not be symlinks. Output publication uses an exclusive atomic link,
with permissions `0600`, and does not alter input bytes. These checks are local
file-handling safeguards, not a general guarantee against a hostile administrator
or filesystem.

## What the report contains

| Field | Meaning |
| --- | --- |
| `context` | Profile version, activation height, exact parent anchor, chain identity and verified expected manifest hash |
| `container` | Private format/version, exact binary byte count and ordinary SHA-256 |
| `transaction.unsigned_base_hex` | Reconstructed unsigned fork transaction bytes with the domain retained |
| `transaction.unsigned_txid` | Double-SHA256 transaction identity in normal displayed byte order |
| `transaction.psbt_unique_id` | The version-specific PSBT combination identity, including zeroed sequences for version 2 |
| `transaction.inputs` | Outpoints, sequences, declared sighash fields and supplied previous-output value provenance |
| `transaction.outputs` | Exact amounts in satoshis, decimal BTC strings and script bytes; script-type hints confer no ownership meaning |
| `amounts` | Output total, sum of transaction-ID-bound supplied input amounts, and a conditional fee only when every input qualifies |
| `signing_metadata` | Counts of signature/final fields and version-2 modifiable flags; signatures remain unverified |
| `opaque_metadata` | Scope, type, key/value hashes and size for fields outside transaction-intent interpretation |
| `authority` | Explicitly false consensus, spending and NAZA-spending authority |
| `not_verified` | Remaining trust, signature, script, chain-state and metadata checks |

The `source_provenance` label is `IMPORTED`: the tool ingests the supplied
container. It does not authenticate who created the bytes, independently measure
their meaning, or classify a synthetic fixture as real-world evidence. The unit
fixtures are deliberately constructed test inputs.

Known signing fields receive bounded shape checks where implemented: lengths,
DER structure, Taproot signature length/type, derivation layout, and hash-preimage
consistency. Those checks do not perform public-key curve validation, signature
verification, Taproot path validation, or script execution. Other metadata is
retained in the source bytes and identified by hashes in the report, rather than
treated as an authenticated instruction. Native decoding and signing remain
separate checks.

## Fee provenance

For a supplied complete `non_witness_utxo`, the inspector parses the prior
transaction and recomputes its **non-witness transaction ID**, retaining any fork
domain in base serialization. The recomputed ID must match the input's referenced
transaction, the requested output index must exist, and a nonzero parent domain
must equal the current fork domain. Historical domain-less parents remain
eligible for this byte-consistency check.

If a `witness_utxo` is also supplied, its amount and script must exactly match
that referenced output. A contradiction is rejected. A standalone witness UTXO
has no complete transaction hash proof, so its amount is labeled
`UNVERIFIED_WITNESS_UTXO`. It cannot make a fee available.

Only when **every input value** is bound to a matching supplied previous
transaction does `fee_from_txid_bound_prevouts_sats` become an integer. Even then
it is conditional on chain and spend validity: a fabricated or already-spent
outpoint can have perfectly consistent transaction bytes. Otherwise the fee is
`null`; the tool does not turn a caller's witness-value assertion into an
authenticated fee. Empty drafts also have no fee result.

Amounts and aggregate output/input totals are bounded by the inherited money
range. Duplicate inputs, coinbase inputs in a wallet review, missing referenced
outputs, wrong-domain parents, inconsistent UTXOs, and negative fully derived
fees are rejected.

## Two distinct review digests

`subject_digest` binds the **exact binary container** and expected manifest hash:

```text
SHA256(
  "BitcoinInnovationLab/LPSBT/ReviewSubject/v1\0" ||
  bytes.fromhex(expected_manifest_digest) || exact_binary_container
)
```

Adding signatures, changing auxiliary metadata, or reordering map entries
changes this digest. It identifies the complete bytes inspected at that step.

`unsigned_intent_digest` binds the **stable unsigned transaction intent**:

```text
SHA256(
  "BitcoinInnovationLab/LPSBT/UnsignedIntent/v1\0" ||
  canonical_json({
    "manifest_hash": expected_manifest_digest,
    "unsigned_base_hex": reconstructed_unsigned_transaction.hex()
  })
)
```

Canonical JSON uses UTF-8, sorted keys, compact separators, and no nonfinite
values. The validated complete manifest hash binds height, checkpoint, chain
identity and the other manifest fields. Equivalent private v0/v2 representations
have the same unsigned-intent digest when their reconstructed transactions
match. Added owner signatures leave this digest unchanged.

An advisory certificate may use `unsigned_intent_digest` as its subject when it
is meant to survive signing. Such a certificate is scoped to the unsigned
transaction; it does not endorse every auxiliary field, key path, script branch,
or signature that may later appear. Use the exact-container subject when that
stronger byte binding is required. Neither digest is a signature or an authority
grant, and NAZA review never substitutes for owner authorization.

## Resource and validation scope

The independent inspection limits are intentionally smaller than a general
native PSBT implementation: 8 MiB per binary container, 4 MiB per map value or
embedded transaction, 10,000 bytes per key/script, 4096 inputs or outputs, 4096
entries per map, and 20,000 total map entries. They are application resource
limits, not new transaction consensus rules.

Every CompactSize encoding is checked for minimal form. Duplicate map keys,
unexpected singleton key data, unsupported private-context forms, reserved
namespace variants, missing separators/counts, truncated values and trailing
bytes are refused. Version-2 required locktime conflicts and unsupported
modifiable flag bits are refused. The inspector recognizes only versions 0 and
2. Reserved laboratory context keys appearing outside the global map are also
refused by this narrower inspection profile.

The focused test suite is:

```bash
python3 -m unittest discover -s tests -p 'test_psbt_review.py' -v
```

The focused run passed **29 tests**. They cover independent v0/v2 reconstruction,
identity and digest separation, fee provenance, previous-transaction domain and
witness stripping, malformed structures/context/version fields, locktime
selection, bounds, duplicate inputs, metadata limits, base64 canonicality and
exclusive CLI output.

A subsequent successful native workflow produced **nine actual vectors: five
private v0 and four private v2 containers**. During that run, every inspector
transaction ID and PSBT unique ID matched the native `decodepsbt` RPC result.
A separate pass re-read all nine binary/base64 pairs, checked their recorded
hashes, and reproduced every saved review exactly. Both funded/signed SegWit
and Taproot pairs retained their unsigned-intent digest while changing their
exact-container digest. Actual hybrid certificate verification also succeeded
against the funded and signed Taproot containers under the same expected
manifest, registry and advisory context.

The separate certificate commitment was checked against the exact certificate
file bytes, the receipt, and the zero-value `NZAR` output in the corresponding
native vector. The receipt's proof header hash matched its claimed block.
The native run had already checked full Merkle inclusion and active-chain
membership after reindexing; the independent re-read did not rerun nodes or
repeat full Merkle-proof verification. These boundaries and the exact hashes
are recorded in `independent-vector-validation.json` with the phase-3 native
evidence. The constructed unit fixtures and native vector observations remain
distinct kinds of evidence.
