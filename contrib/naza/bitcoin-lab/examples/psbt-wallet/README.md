# Public private-PSBT wallet evidence

This directory contains the exact public outputs of the successful native wallet
scenario, plus this guide and an integrity index. It includes nine private
containers (five v0, four v2), their canonical base64 encodings, independent JSON
reviews, the actual activation manifest, two public advisory bundles and receipts.

The chain is a local history-preserving **regtest** split. These artifacts are
test evidence, not real-fund transactions, production reviewer credentials or
instructions to trust a new chain.

## Run identity

| Field | Recorded value |
| --- | --- |
| Activation height | `104` |
| Checkpoint at height 103 | `1e6654f3b2d682d2ed4d382f858c0434cfd85b743b76bf0cd7eb512600bac04b` |
| Chain identity | `f205edcf54be20e86f6c303c9f061cd9cbd9fc04802910aa4658472d5c5522bd` |
| Complete-manifest digest | `34fe6968dce1d2cdb7d072a4db5577cf4fcb9d733e038ddb2d99726f802aa7de` |
| Recorded final height | `105` |
| Final block | `5e04ca809a76e75d6f7957b6225045d01b5f8c6300a4da27545b59cc38b00a0d` |

## Containers

Each row has `.lpsbt`, `.base64.txt` and `.review.json` files.

| Basename | Version | Role |
| --- | --- | --- |
| `inherited-legacy-v0` | 0 | Inherited legacy-output wallet workflow |
| `funded-segwit-v0` | 0 | Funded single-owner SegWit intent |
| `signed-segwit-v0` | 0 | The same intent after owner signing |
| `funded-taproot-v2` | 2 | Funded Taproot intent acknowledged by the new advisory |
| `signed-taproot-v2` | 2 | The same intent after owner signing |
| `multisig-v0-combined` | 0 | Combined signatures from separate local two-of-two wallets |
| `multisig-v2-combined` | 2 | The corresponding private v2 workflow |
| `joined-unsigned-v0` | 0 | Unsigned join with one exact shared context |
| `intent-advisory-anchor-v2` | 2 | Separate transaction committing the intent certificate hash |

These are retained stages of the workflows; the presence of a vector is not a
claim that every vector is a fully signed or broadcastable transaction. The
unsigned join is a construction example. The native report identifies the
transactions actually finalized and mined.

## Inspect a recorded container

From the extracted source project's root:

```bash
python3 psbt_review.py \
  --input examples/psbt-wallet/funded-taproot-v2.lpsbt \
  --encoding binary \
  --manifest examples/psbt-wallet/manifest.json \
  --expected-manifest-digest 34fe6968dce1d2cdb7d072a4db5577cf4fcb9d733e038ddb2d99726f802aa7de \
  --human
```

The digest above selects this archived demonstration. A real deployment must
select its expected manifest independently. The inspector derives actual
unsigned bytes and amounts; it does not authenticate recipients, verify owner
signatures, contact a node or establish current unspent status. Witness-only
input values remain unverified, and the reported fee is absent unless every
input has a matching complete previous transaction.

## Verify the recorded intent advisory

The `intent-advisory/` bundle acknowledges this unsigned intent:

```text
de915850700b8cc0e489765e7f38113a145fdc292d43fd60cf1061aaae30f6b6
```

Its exact certificate-file SHA-256 is:

```text
63656a44f35d7e414f11ac41eee96e70ca90c326f0ff507ea4c7776fdfd968d6
```

With the project's hash-pinned cryptographic environment installed:

```bash
.work/security-env/bin/python psbt_advisory.py verify \
  --input examples/psbt-wallet/signed-taproot-v2.lpsbt \
  --encoding binary \
  --manifest examples/psbt-wallet/manifest.json \
  --expected-manifest-digest 34fe6968dce1d2cdb7d072a4db5577cf4fcb9d733e038ddb2d99726f802aa7de \
  --certificate examples/psbt-wallet/intent-advisory/certificate.json \
  --record examples/psbt-wallet/intent-advisory/record.json \
  --registry examples/psbt-wallet/intent-advisory/registry.json \
  --context examples/psbt-wallet/intent-advisory/context.json \
  --trusted-registry-digest 6ac9e22164a8bc41e9fe885bedce9b133479b2d6a01e7fab74ab7993783c016c \
  --height 105
```

This replays verification at the recorded demonstration height. It does not
query a current chain or consume durable replay state. The expected result is
`AUTHENTICATED_INTENT_ADVISORY`, with spending/consensus authority false. The
registry digest explicitly selects locally generated demonstration keys; it is
not a general trust root for other evidence.

The original funded and signed containers have different exact hashes and
different review-subject digests. Their reconstructed unsigned intent is equal.
Changing that intent requires a new acknowledgement. Version-2 combination IDs
normalize sequences and must not replace the actual unsigned-intent digest.

## Separate on-chain certificate anchor

The reviewed transaction is
`61b28a562d27770c4fde86739043d10f71461dcd6989976a56cf16f491da5bea`.
The certificate was committed by the separate transaction
`63c8606736ef4dc9d7842bb629e1fff46130018e5fbe4d55baa96e9805aa0f6c`.
Separating them avoids asking a transaction to commit to a certificate that
already commits to that same transaction's bytes.

`intent-advisory/anchor-receipt.json` records the exact output, transaction and
inclusion proof. `activation-advisory/` and `naza-anchor-receipt.json` retain the
separate readiness advisory used in the inherited scenario. Both payloads are
`SIMULATED`, with real hybrid review signatures and no saved private keys.

The native workflow verified the output and Merkle proof after reorganization
and reindex. A hash commitment proves linkage to bytes only when the matching
file is available. Neither inclusion nor signatures establish model accuracy,
physical effects, coin recovery powers or permission to spend.

See [the current validation report](../../docs/VALIDATION.md),
[native execution evidence](../../docs/native-psbt/README.md), and
[independent vector validation](../../docs/native-psbt/independent-vector-validation.json).
The [index](index.json) lists the 45 exact copied run files; this guide and the
index are covered by the source/evidence archive manifests instead.
