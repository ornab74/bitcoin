# Public NAZA / native history-split evidence

This is the exact public bundle from the integrated local run on 2026-12-09.
The NAZA-style input is SIMULATED; the Ed25519 + ML-DSA-65 signatures and
native fork transaction/proof checks were actually executed. No original NAZA
model, independent human reviewer group, or physical nonlocal capability was
validated. Private signing keys were generated in memory and are not included.

The native split used height 104 and inherited its parent regtest history.
See manifest.json for the exact height-103 anchor and derived chain identity.
The evidence belongs to that authoring chain; a newly created regtest chain will
have different blocks. Reproduce it using splitctl.py test in the source package.

certificate.json is hashed as exact bytes INCLUDING the final newline:
bf0fa270450089a635707d207802e76463ae692eb259838ba5caec95ca8d77ba

The native transaction is:
3f830595d5d1f59dac15f3e60cd2d27f19ae27a97d7fa8d7043bcf899a507922

The block at height 104 is:
1d8b6114900b4388a812005a18c5c7210b74b6706c17f4010eca491ad14b3abf

native-anchor-receipt.json records its zero-value NZAR output and native Merkle
proof. The signed record, configured public reviewer registry, and context are
provided for separate cryptographic verification. report.json records actual
crypto checks, including deliberately injected conflicts in a disposable ledger.
An on-chain commitment does not undo advisory quarantine or prove a model claim.

The demo registry digest is:
9d5f45a829a18d18b09b07ffe8c7a6477c73937b68a3aed7b43b86b5b67d9680

This identifies the demonstration key set. In a real deployment, choose trusted
reviewer keys and their registry digest independently; a supplied registry cannot
authorize itself. Three signatures mean three configured key pairs, not proof
of three independent people.

The source archive contains the verification tools and pinned dependencies.
The complete native reports and source identities are under docs/native-split/.
The bundle contains public records only. index.json lists file integrity hashes;
it is not an independent publisher signature.
