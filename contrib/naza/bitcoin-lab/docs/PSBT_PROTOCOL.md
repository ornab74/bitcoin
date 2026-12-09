# Fork-aware partially signed transaction protocol

## Status and purpose

This document specifies the implemented wallet-workflow increment for the private history split. Its integrated private-wallet scenario, inherited activation/replay regression, ordinary upstream PSBT compatibility test, ten selected native unit suites and consolidated Python suites passed. Phase-2 execution reports remain historical evidence; current observations and coverage limits are recorded in [PSBT_REVIEW.md](PSBT_REVIEW.md) and [VALIDATION.md](VALIDATION.md).

The profile carries the existing fork transaction domain through creation, updating, signing, combination, finalization and extraction. It adds no new spending authority and does not change the phase-2 block/transaction consensus rules. NAZA records remain advisory. The workflow is restricted to the configured private regtest split.

The format is a **private PSBT-derived dialect**, named Lab PSBT here. It deliberately uses different magic bytes from Bitcoin PSBT. Standard hardware wallets and third-party PSBT applications are not claimed to support it. Normal historical Bitcoin PSBT v0/v2 continues to use its existing format.

## Why an optional metadata field is insufficient

[BIP174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki) defines PSBT's maps and roles, requires old non-witness encoding for its v0 unsigned transaction, and requires unknown fields to pass through. [BIP370](https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki) defines v2 transaction reconstruction from separate fields. Neither mechanism assigns a mandatory fork domain to an unaware signer. [BIP371](https://github.com/bitcoin/bips/blob/master/bip-0371.mediawiki) supplies the Taproot field definitions reused by this profile.

For this project, the phase-2 domain affects base transaction identity and the signing digest. Treating that domain as optional information would allow an unaware implementation to reconstruct the wrong transaction. Distinct magic makes the different interpretation explicit and allows ordinary tools to refuse the file before signing.

## 1. Wire identity

The five magic bytes are:

```text
Lab PSBT:       6c 70 73 62 ff       ASCII "lpsb" followed by ff
Bitcoin PSBT:   70 73 62 74 ff       ASCII "psbt" followed by ff
```

Lab PSBT otherwise uses length-prefixed global, input and output maps derived from the upstream implementation. Binary files should use a distinct `.lpsbt` extension. RPC values may still be returned under a `psbt` key, but their decoded magic distinguishes the dialect. Base64 is a transport representation, not an authentication mechanism.

A standard-magic object must not contain this profile's recognized context field or a domain-bearing v0 unsigned transaction. A private-magic object must contain the exact required context, and its unsigned transaction must resolve to that nonzero domain. Replacing magic alone never converts either format into the other.

## 2. Mandatory global context

The context uses global proprietary type `0xFC`, with exactly:

| Key component | Encoding |
| --- | --- |
| Proprietary type | CompactSize `0xFC` |
| Identifier length | CompactSize `20`, encoded `0x14` |
| Identifier | The 20 ASCII bytes `BitcoinInnovationLab` |
| Subtype | CompactSize `1` |
| Additional key data | Empty |

The complete key, excluding its outer CompactSize length, is 23 bytes:

```text
fc14426974636f696e496e6e6f766174696f6e4c616201
```

The value is exactly 69 bytes:

| Offset | Length | Meaning |
| --- | --- | --- |
| 0 | 1 | Context format version, exactly `1` |
| 1 | 4 | Activation height H, unsigned little-endian |
| 5 | 32 | Checkpoint F at height H−1, Core uint256 wire order |
| 37 | 32 | Chain identity C, Core uint256 wire order |

H must be in `1..2147483646`; F and C must be nonzero. The 32 wire bytes are the reverse of the usual displayed hexadecimal bytes. Implementations must use a nonuniform-byte test vector so that a mistaken reversal cannot pass unnoticed.

Malformed lengths, a different context version, duplicate keys, extra key data for the recognized subtype, and unsupported values are rejected. A global proprietary field using this exact identifier with another subtype is also rejected. This namespace is private; its use is not a registered Bitcoin protocol assignment. Context fields are recognized protocol data, so conflict handling must never arbitrarily choose one value during a merge.

Other unknown fields retain the inherited pass-through semantics unless separately rejected by the profile's validation. A NAZA-related unknown field cannot create a valid context or authorize signing.

## 3. Context is a claim until matched to a trust source

The file identifies H, F and C. It does not prove that the checkpoint exists, that ancestry was validated, or that C was derived from the advertised full manifest. The private context does not contain the full manifest or an independent producer signature.

An offline inspector should compare the tuple to an independently selected manifest and derive C using `split_manifest.py`. A node-backed wallet compares the tuple to the operator's configured `-labsplitheight`, `-labsplitanchor` and `-labsplitchainid` values. Those configuration values are the native node's trust input; the node does not learn a new trusted chain from a received Lab PSBT.

The manifest convention binds the public meaning of C to the launch description, but a caller supplying arbitrary native configuration can reuse a chain ID incorrectly. The profile therefore compares all three tuple values instead of treating equal C alone as proof of equal launch context.

## 4. Unsigned transaction reconstruction

The native `PartiallySignedTransaction` object reconstructs transactions from its stored input/output data, including for v0. It must therefore retain the split context as first-class state. Storing a raw v0 transaction only during deserialization is insufficient.

For private v0:

- The global unsigned transaction uses the phase-2 base encoding and retains C.
- All input scriptSigs and witnesses are empty.
- The unsigned transaction's C must equal the required context's C.
- Malformed private encoding is not retried as historical encoding.

The selected profile also supports private v2:

- The version-2 global and per-input/per-output requirements remain enforced.
- The required split context supplies C when constructing the unsigned transaction.
- C participates in the reconstructed transaction identity used by combination.
- Creation or raw-transaction conversion into either supported version retains the complete context and domain.

Private v2 must never emit a standard-magic or domain-less substitute. Historical standard v0/v2 reconstruction and empty-input construction objects must remain compatible with their prior behavior. The supported-version selection is a protocol requirement; execution status is recorded separately in the review.

Copying, funding, signature precomputation, unique-ID generation, finalization and final extraction all use the same reconstructed C. The final network transaction uses the existing phase-2 encoding and signature digest; Lab PSBT adds no extra on-chain context field.

## 5. Native wallet policy and chain state

Pure parsing and decoding establish structure and displayed contents. They do not establish spending validity or current-chain eligibility. A workflow that holds signing keys must additionally check its trusted context before creating signatures.

For the selected native policy, private funding/signing/finalization requires:

1. A configured private regtest split.
2. Exact equality between the file's H/F/C and that configured tuple.
3. A next candidate block height at or after H.
4. Established active ancestry containing F at H−1.
5. The applicable inherited PSBT checks and output authorization conditions.

A node before the required ancestry is available cannot infer it from the file. Reorganization below the activation boundary or onto different checkpoint ancestry removes current eligibility until the required context is restored. The check is against the chain state observed at the operation's guard; it is not an atomic guarantee that the tip will remain unchanged through later funding, signing or broadcast. This wallet policy does not make a signature expire cryptographically; consensus admission and current-chain checks still govern broadcast.

Ordinary historical PSBTs remain decodable after activation. A split-configured signing workflow must not automatically sign a domain-less transaction for a post-activation next block. Automatic funding/creation must choose an explicit profile consistent with the intended current chain; a domain must not be silently added to an already signed transaction.

Read-only updater, analyzer or decoder results must be described separately from native signing authorization. The exact RPC coverage and any refused operations are recorded in the implementation review.

The implemented RPC division is:

| Operation | Context policy |
| --- | --- |
| `createpsbt`, `walletcreatefundedpsbt` | Select the private domain/context only when the configured next block is eligible; retain ordinary behavior before activation |
| `converttopsbt` | Raw transaction domain must match the currently eligible configured tuple; requested v0/v2 retains that context. Ordinary raw conversion after activation is refused |
| `walletprocesspsbt`, `descriptorprocesspsbt` | Check the configured tuple and current eligibility before processing, including requests with signing disabled |
| `utxoupdatepsbt` | Uses the same node-context guard as descriptor processing, even though the operation does not sign |
| `finalizepsbt` | Check the applicable native context before finalization/extraction |
| `decodepsbt`, `analyzepsbt` | Structural/read-only interpretation; do not claim current-chain authorization |
| `combinepsbt`, `joinpsbts` | Structural operation; exact context equality required before mutation, with no new authority learned from a file |
| `send`, `sendall`, `sendtoaddress`, `sendmany` | Explicitly refused when the private split is active; construct, fund and process a private PSBT instead |
| `bumpfee`, `psbtbumpfee` | Explicitly refused when the private split is active; automatic replacement construction is outside this increment |

There is no standalone `convertpsbtversion` RPC in the pinned implementation. Version selection for the supported creation/conversion operations is distinct from converting an already signed object to another protocol. Automatic-send refusals occur before funding or coin locking; a second guard remains at transaction completion. Private `walletprocesspsbt` signing through an external-signer wallet is explicitly refused. No hardware-wallet, GUI or generic wallet-interface compatibility is claimed. The phase-2 manual raw-transaction signing workflow remains separate; these new PSBT guards do not extend its policy surface.

## 6. Input evidence and fee interpretation

Legacy inputs require the full non-witness previous transaction for signing, with transaction ID and output-index checks. An inherited previous transaction can be domain-less. A supplied domain-bearing previous transaction must retain its domain when its txid is computed and must match C for this chain context. A standard-magic PSBT cannot carry such a domain-bearing previous transaction.

Witness outputs carry their value and script. If full previous-transaction and witness-output forms are both supplied, the referenced output must agree. Redeem-script and witness-script commitments must be checked. Taproot fields retain the appropriate upstream key, leaf and control-block constraints.

Partial signatures are checked against the transaction reconstructed with C. A valid signature over a different domain or altered output is not a valid Lab PSBT signature for the received transaction. An object with no available authentic UTXO data cannot establish a reliable fee or authorize a legacy signature. Offline data does not by itself prove that the coin is currently unspent; the validated node supplies that separate fact at admission.

The on-chain size and fee accounting remain the phase-2 accounting. Lab PSBT's own maps and 69-byte context are off-chain data, while the mandatory transaction domain remains part of base transaction weight.

## 7. Combination, joining and conversion

Combination merges information for the same transaction. It requires matching dialect, version where required by the upstream operation, reconstructed unsigned identity, and full split context. A difference in H or F must fail even if a caller improperly reused C and the unsigned transaction bytes happen to match. Perform these checks before changing either object.

The inherited v2 combine identity zeroes input sequences. It is therefore not a substitute for equality of the complete unsigned intent. Review the merged result's actual sequences and reconstructed bytes; an advisory bound to the earlier intent remains applicable only if the independently recomputed intent digest is unchanged.

Joining constructs a different transaction from multiple transactions. The selected implementation accepts only unsigned private v0 objects with exactly shared context. It refuses any input containing legacy partial signatures, final scriptSig or witness, Taproot key/script signatures, or MuSig2 public nonces/partial signatures. Version-2 joining remains refused by the inherited RPC. No join may take the first context and discard a conflicting second one. Recipient and input selection for the resulting new transaction require fresh review.

The supported raw-transaction conversion preserves the entire context and domain in either requested version. It follows the inherited conversion rules for signed input data; it is not a signed-PSBT version converter. Conversion to ordinary Bitcoin PSBT is not a display operation: it would change the signing/transaction meaning and must not occur implicitly.

Signing or finalizing a previously completed input is still subject to the profile's context checks. Existing final script fields are not a bypass around the intended wallet chain policy. For private objects, `FinalizePSBT` additionally verifies every resulting input against its supplied previous output after assembly; merely supplying a nonempty final field does not establish completeness. This script/signature verification does not establish that the previous output is currently unspent, that all transaction/block consensus conditions hold, or that the mempool will accept the result.

## 8. NAZA integration and authority

NAZA can review the exact funded transaction intent or the public Lab PSBT bytes under the existing certificate schema. Such a review must identify which bytes/digest it covers. Adding inputs, changing outputs, funding change, converting representations, or adding signatures can alter a file hash; evidence about a previous representation must not be relabeled as evidence about the new one.

The reviewer registry and hybrid certificates remain separate from transaction owner keys. A certificate, prediction, score or missing report cannot substitute for a required owner signature. The existing `NZAR` commitment remains an ordinary zero-value transaction output when used. Inclusion of its digest does not make its assessment a consensus rule.

## 9. Independent intent inspection

`psbt_review.py` is a separate, read-only parser for private v0/v2 intent. It requires an independently expected manifest digest, verifies that manifest's canonical chain-ID derivation, and compares the file's context to it. It reconstructs the unsigned base bytes, preserving real input sequences and C. Its `unsigned_intent_digest` binds those bytes and the canonical manifest hash. Its separate `subject_digest` binds the exact container bytes and manifest hash, so adding signatures changes the container subject even when the unsigned intent stays fixed. The PSBT v2 unique ID, which deliberately zeroes sequences, is reported separately and is not used as the unsigned intent identity.

The inspection profile limits an entire object to 8 MiB, each value to 4 MiB, interpreted scripts and keys to 10,000 bytes, inputs/outputs to 4,096 each, entries to 4,096 per map and 20,000 overall, and witness stacks to 10,000 items. It requires canonical CompactSize and base64 encodings. These are inspection limits, not new consensus rules or a claim that the native parser has identical resource limits. It also rejects the reserved laboratory namespace in input/output maps, where it cannot serve as a global context.

A full previous transaction establishes the amount/script's binding to the referenced txid, conditional on the transaction actually being valid and available in the intended chain. A witness-UTXO value alone is labeled unverified. The inspector computes a conditional fee only when every input has a matching full previous transaction. It does not infer a trustworthy fee from partial or witness-only data.

Success means the implemented, bounded structure and context checks passed. It does not mean that every PSBT field is semantically valid. Uninterpreted signing metadata is identified by type, size and hashes; signatures, public-key curve membership, scripts, ancestry, unspent status, consensus admission, recipient identity and ownership remain unverified. The tool has no signing, finalization, broadcast or consensus authority.

## 10. Required verification boundary

Before claiming a working workflow, exercise creation/funding, parsing, updating, signing, combination where supported, finalization, extraction, and actual native mempool/block acceptance. Include an inherited legacy output, SegWit v0 and Taproot key path, with scope stated separately for script-path support.

Negative cases must cover wrong magic/profile, missing or mismatched context, wrong expected chain, premature activation, conflicting tuple, malformed lengths, incorrect prior-transaction identity, inconsistent UTXO forms, and attempted standard-format conversion. Normal historical v0/v2 behavior must remain exercised. The review tracks observed tests without counting a written specification as execution.

The next public compatibility milestone still requires an independently reviewed format and signing-device implementation. This private profile creates an explicit, testable wallet boundary for the existing regtest fork.
