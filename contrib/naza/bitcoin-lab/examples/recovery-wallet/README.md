# Public owner-recovery wallet evidence

These are exact public files from the canonical native controller run. [index.json](index.json) records each copied file's original project path, byte length and SHA-256. The index covers **89 exact run files**, including **19 private transaction containers** (6 v0 and 13 v2), six complete unsigned-proposal reviews, raw transactions and two public advisory bundles.

Read the [native report](../../docs/native-recovery/integrated-report.json), [controller identity record](../../docs/native-recovery/integrated-controller.json), [recovery protocol](../../docs/RECOVERY_PROTOCOL.md) and [offline review guide](../../docs/RECOVERY_REVIEW_TOOL.md) alongside these files.

## What the files demonstrate

The [public policy](policy.json) describes an owner branch or a six-block-relative-delay two-of-three recovery branch. The native descriptor-derived script matched the independent builder. Five explicit funding outputs opted into that script. Owner and recovery proposals preserve the selected single outpoint, one destination, transaction version 2 and locktime 0, and include the full funding transaction and exact witness script. Each mined sweep pays 1,000 satoshis.

`*-unsigned.lpsbt` files contain proposals before signing. `*-partial-a` and `*-partial-b` each contain exactly one recovery participant's partial signature; neither is sufficient alone. `*-signed` files combine the required signatures but may remain unfinalized containers. The corresponding `.rawtx.hex` files contain the finalized transactions and actual witness branch selectors. Each private container also has a canonical base64 representation and an independent general parser review.

`mature-owner-alternative-v2` is an accepted, **unbroadcast** candidate that spends the same outpoint as the main v2 recovery transaction. It demonstrates that the owner branch remains available after recovery maturity. It was not mined and must not be counted as a sixth mined spend.

## Actual heights and transaction identities

The funding transaction first confirmed at height 104. Recovery was refused for candidate height 109 and accepted for candidate height 110. A controlled reorganization reconfirmed the same funding transaction at height 105, moving recovery's first eligible inclusion to 111. Both owner transactions were mined before recovery maturity on each branch. All five spending cases were observed confirmed after reindex. The final recorded tip was height 112.

| Case | Initial inclusion | Final inclusion after reorganization | Fee (sat) | Transaction ID |
| --- | ---: | ---: | ---: | --- |
| owner-v0 | 105 | 106 | 1000 | `e4ba418b9cd198635dab18763603b4038e8c3432ad941d3e50ae1053fd11431b` |
| owner-v2 | 105 | 106 | 1000 | `c3a19b651b6f917d59e02230f07c3e7af59822054fcfeb69493df3da0e7581e5` |
| recovery-v0 | 110 | 111 | 1000 | `d75a2fffc533be211243059a7dec48ce9cae727e9ce3414977041cc27a998867` |
| recovery-v2 | 110 | 111 | 1000 | `56ab66edc932da400268c2db522ef80b81f5c7600824c2302965a26520ba83c4` |
| reorg-recovery-v2 | — | 111 | 1000 | `5ac1e1c4e8c29120244d219a054386d8673cbeebb560fdd1041fde74fee58612` |

Funding transaction: `e212cd5d54ae067e34dc80d342ce9a6f138cad21c1a2fe5b35c4f2232ceff179`.

Final recorded block: `1c38c7ff72919a52fef055aaa1f6a1bf0c65bd9de3cae42fe8f6d77a408c8ecf`.

The final height and proofs describe this completed local run. Offline inspection does not query a live node or establish a present network state.

## Re-run the bounded proposal review

Run this command from the extracted **source package root**. It uses Python's standard library and produces a review on standard output without signing or contacting a node:

```bash
python3 recovery_policy.py review \
  --input examples/recovery-wallet/recovery-v2-unsigned.base64.txt \
  --manifest examples/recovery-wallet/manifest.json \
  --expected-manifest-digest 67fe4609eb9b1f740e0a14e80baddd02688b4bf7f15a8dd1fe361dae4d362b80 \
  --policy examples/recovery-wallet/policy.json \
  --expected-policy-digest 3d755ad3f50ad4fb5cf9ac2bfb5afe5f02ca0b0d49f370b21adb38d93ee2044a \
  --expected-txid e212cd5d54ae067e34dc80d342ce9a6f138cad21c1a2fe5b35c4f2232ceff179 \
  --expected-vout 3 \
  --destination-script 00148939a58abdb5a475ca4247d46cc56b90f8efa5aa \
  --branch recovery \
  --max-fee-sats 1000 \
  --human
```

Expected result: `RECOVERY_PROPOSAL_REVIEWED`, exit code 0. These literal trust pins and the destination are for this retained example. For a new spend, the owner must select them independently; computing every expected value from the same incoming proposal would not establish its intended identity.

The full previous transaction binds the supplied output value to the referenced transaction ID. The review still does not verify current UTXO status, chain ancestry, maturity or spending signatures. The requested recovery branch is a review selection; final witness inspection identifies which branch actually executes.

## Re-check the advisory binding

`recovery-intent-advisory/` holds the actual hybrid certificate and public registry for the v2 recovery intent. With the pinned cryptographic environment installed as described in the source README, run from the source package root:

```bash
.work/security-env/bin/python psbt_advisory.py verify \
  --input examples/recovery-wallet/recovery-v2-signed.base64.txt \
  --encoding base64 \
  --manifest examples/recovery-wallet/manifest.json \
  --expected-manifest-digest 67fe4609eb9b1f740e0a14e80baddd02688b4bf7f15a8dd1fe361dae4d362b80 \
  --height 112 \
  --trusted-registry-digest 9c279cd9a48c3c89ac811c4206916598aa39c1274023d4aad6ee723619b9ba8c \
  --certificate examples/recovery-wallet/recovery-intent-advisory/certificate.json \
  --record examples/recovery-wallet/recovery-intent-advisory/record.json \
  --registry examples/recovery-wallet/recovery-intent-advisory/registry.json \
  --context examples/recovery-wallet/recovery-intent-advisory/context.json
```

Expected result: `AUTHENTICATED_INTENT_ADVISORY`, exit code 0. The supplied height is the recorded final height, not a live-chain observation. The hybrid signatures authenticate an acknowledgement of the transaction intent. They do not automatically attest the separate recovery policy, selected branch, fee cap or current maturity, and they convey no spending or consensus authority.

The separate certificate commitment transaction was `c9b27fb9e390067c05cd066c762ad4c2f2fea43aeef6a7a72e4626100d5b498a`. Its exact certificate-file SHA-256 was `c6f5ea618213627006c48dad16a95a2fca66482fc6cf4ba143fee9c5f1a249a0`. The [anchor receipt](recovery-intent-advisory/anchor-receipt.json) contains the native inclusion proof verified after reindex.

`activation-advisory/` preserves the six public readiness-demo files generated by the inherited bootstrap. That is a distinct local registry and statement from the recovery-intent acknowledgement; its certificate was not the recovery commitment and is not asserted to have been separately anchored by this scenario.

## Provenance and boundaries

Advisory payloads are `SIMULATED`; Ed25519 and ML-DSA-65 signatures are real. The original NAZA model was not executed. All spending and reviewer keys were generated locally for this test, so the run does not demonstrate independent human custody. Private keys, wallet databases, node datadirs, cookies and replay-ledger databases are excluded.

The spending script uses classical ECDSA. Its delay starts at funding confirmation and does not detect owner inactivity. Once the delay matures, the recovery threshold can compete with the owner. The offline review has no authority to reserve, recover or spend a UTXO.

Raw JSON retains original authored paths. Map the recorded `integrated-report-vectors/` path to this directory and `integrated-report-naza/` to `activation-advisory/`. Portable links in this README refer to the copied package files.
