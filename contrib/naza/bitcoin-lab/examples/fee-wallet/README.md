# Public private-PSBT fee replacement evidence

This directory contains 16 private containers (ten v0, six v2), canonical base64
encodings, independent intent reviews, three fee-comparison reports, the actual
activation manifest, public advisory bundles and the fresh certificate receipt.
The [index](index.json) hashes 77 exact copied run files. This guide and the index
are covered by the containing archive's own manifest.

## What the run demonstrated

| Case | Original fee | Replacement fee | Change behavior |
| --- | ---: | ---: | --- |
| SegWit private v0 | 348 sat | 1,740 sat | Reduced at the original index |
| Taproot private v2 | 328 sat | 1,640 sat | Reduced at the original index |
| Two-input private v0 | 484 sat | 2,520 sat | Selected output removed |

Recipients were preserved. The two-input case preserved ordered vouts `[3,2]`,
sequences `[0xfffffffc,0xfffffffd]`, and locktime 101. The originals left the
mempool when their signed replacements were admitted. The replacements and a
separate fresh-advisory commitment were mined in the private chain.

Activation height was 104; final height was 105. The chain identity is
`0266ed9806cff3bf89edf1bfbd875684962fe0646315ce8e5a57d75635dad8d2`. The complete-manifest digest is
`72821cd36ad6d3baa6ddbc370581782e1f579893e72f9fac929e3a0ccb1935d5`. These values select this archived demonstration; a new run creates
its own history and manifest.

## Exact native bytes and enriched review evidence

For each of `segwit-v0`, `taproot-v2`, and `change-removal-v0`, the bundle retains:

- `*-original-funded` and `*-original-signed`;
- `*-native-proposal`, copied exactly from the native fee RPC;
- `*-replacement-unsigned` and `*-replacement-signed`.

Each has `.lpsbt`, `.base64.txt`, and `.review.json` files. The additional vector
`replacement-advisory-anchor-v2` records the separate certificate commitment
workflow. A retained vector is a specific workflow stage; it is not necessarily
complete or independently broadcastable.

The reviewed original/replacement containers were explicitly enriched with the
exact full funding transaction from the local validated chain. That transaction
binds each supplied input value to its referenced transaction ID. The native
Taproot proposal has only witness UTXO evidence; its independent absolute fee is
unavailable until full previous-transaction evidence is supplied. The raw native
proposal and enriched copy have the same unsigned intent. The v0 native proposals
already provide complete input evidence in these cases.

The inspector does not infer ownership, query current chain state, prove that an
input remains available, or evaluate native mempool replacement policy.

## Inspect a complete recorded fee proposal

From the extracted source project's root:

```bash
python3 fee_review.py \
  --original examples/fee-wallet/taproot-v2-original-funded.lpsbt \
  --replacement examples/fee-wallet/taproot-v2-replacement-unsigned.lpsbt \
  --encoding binary \
  --manifest examples/fee-wallet/manifest.json \
  --expected-manifest-digest 72821cd36ad6d3baa6ddbc370581782e1f579893e72f9fac929e3a0ccb1935d5 \
  --expected-original-intent-digest 2a01294fc15a86b89e474e7ea29a6a8d7cd95ca5f2e539eb6173931a6941f326 \
  --original-change-index 1 \
  --max-additional-fee-sats 100000 \
  --max-total-fee-sats 200000 \
  --human
```

The expected result is `FEE_REPLACEMENT_REVIEWED`, with additional fee 1,312 sat
and conditional replacement fee 1,640 sat. The displayed pins and caps are the
explicit choices of this recorded test; select independent values for a real
workflow. `approved` means the restricted offline review predicates passed, and
supplies no owner authorization.

Replacing the replacement path above with
`examples/fee-wallet/taproot-v2-native-proposal.lpsbt` demonstrates missing full
fee evidence: the result is `INCOMPLETE_FEE_EVIDENCE`, with `approved: false` and
CLI exit 2. The helper preserves the known same-input change reduction but does
not assert an absolute replacement fee. Refused proposals exit 1; complete
reviews exit 0. It never signs or broadcasts.

## Advisory refresh and separate certificate commitment

`original-intent-advisory/` acknowledges the old Taproot intent. Its
`replacement-refusal.json` records `WRONG_CONTEXT` when it is applied to the new
intent using the correct original trusted registry.

`replacement-intent-advisory/` acknowledges the new intent and includes verification
after owner signing. Its exact certificate SHA-256, including the final newline,
is `c20dd97729dd6c4dce1984edb5bf0fe941294f078c743b842ac6594b8d292c88`. The separate commitment
transaction is `fe9071300e85e6a1a195bed13979c998415d914bc74c40871e3f78763727501c`. Its
[receipt](replacement-intent-advisory/anchor-receipt.json) records the output and
inclusion proof verified by the native run after reorganization/reindex.

The original and fresh certificates use **separately generated local demo
registries**. They do not demonstrate persistent committee membership or
independent human reviewers. Both payloads are `SIMULATED`; hybrid signatures
are real. No original NAZA model was executed and no private reviewer keys are
included. `activation-advisory/` retains the separate initial readiness demo used
by setup; it is not the refreshed transaction-intent certificate.

A changed unsigned intent invalidates the old intent acknowledgement. The fee
proposal is returned unsigned for explicit owner authorization. This does not
claim universal mathematical invalidation of every old Bitcoin signature,
because signature coverage depends on its inherited sighash mode.

## Evidence boundary

[Native execution](../../docs/native-fee/integrated-report.json) established
actual admission, mining, reorganization/reindex behavior and the native proof.
[Independent revalidation](../../docs/native-fee/independent-vector-validation.json)
recomputed all 16 containers and three fee reviews, verified four actual hybrid
bindings at the recorded height, rejected the old binding for the replacement,
and checked exact certificate/output/proof-header linkage. It did not run fresh
nodes, execute owner scripts or repeat full Merkle verification.

The raw reports preserve their original authoring paths. For portable copies,
map `report-attempt-1-vectors/` to this directory and
`report-attempt-1-naza/` to `activation-advisory/`.
