# NAZA advisory binding to a private PSBT intent

## Purpose and authority

`psbt_advisory.py` connects the independent Lab PSBT inspector to the existing
hybrid advisory certificate implementation. A certificate acknowledges the
identity of an unsigned transaction under a separately selected split manifest.
It does not sign that transaction, approve recipients, validate balances, or
grant spending authority. The node's consensus rules do not consult it.

The demonstration uses the existing synthetic NAZA export fixture, explicitly
labeled `SIMULATED`. Actual Ed25519 and ML-DSA-65 review signatures are generated
with four fresh key pairs held in memory; three reviewers sign the body. This
does not execute the original NAZA model or establish independent human review.
The road-risk label in the fixture has no calibrated Bitcoin-security meaning.

## Two identities with different purposes

The independent inspector returns two domain-separated digests:

| Identity | Commits to | Behavior when a signature is added |
| --- | --- | --- |
| `subject_digest` | Exact private container bytes plus expected manifest digest | Changes when the container changes |
| `unsigned_intent_digest` | Canonical object containing expected complete-manifest digest and reconstructed unsigned base transaction bytes | Remains unchanged when the unsigned transaction is unchanged |

This binding profile uses **`unsigned_intent_digest`** as the NAZA context's
`subject_digest`. This intentional field mapping allows a certificate to remain
applicable after a signer adds a partial or final signature to the same intent.
Changing a recipient script, amount, input, sequence, locktime, transaction
version, chain identity, or manifest changes the intent digest. Equivalent
private v0 and v2 representations can have the same unsigned intent.

The separate review report retains the exact original container identity.
Opaque metadata is not approved by an unsigned-intent acknowledgement. Neither
digest authenticates the producer or proves the chosen manifest trustworthy.

## Verification contract

`verify_binding` requires the received private container, manifest, independently
expected manifest digest, certificate, record, registry, independently trusted
registry digest, complete expected context, and current height. It:

1. Parses the private container using the bounded independent inspector.
2. Matches H/F/C to the selected manifest and checks the expected full digest.
3. Reconstructs the unsigned transaction and derives its stable intent digest.
4. Requires the expected advisory context to name exactly that intent, manifest,
   activation height, anchor, chain identity, and `research` purpose.
5. Calls the existing hybrid verifier for both signatures, threshold, registry,
   epoch, context, and inclusive height interval.

Success is `AUTHENTICATED_INTENT_ADVISORY`. It explicitly reports false for
spending authority, consensus authority, transaction-signature verification,
chain-state verification, and sequence consumption. This is stateless
authentication. Applications needing durable acceptance must separately use the
existing advisory replay ledger with externally protected state; this command
does not silently create or reset that state.

The supplied height is an input. A node-backed workflow should obtain it from
its own validated chain. An offline supplied previous transaction may establish
a value's txid binding, but does not prove that the output is currently unspent.
The inspector's fee and signature limits remain in effect; see
[PSBT_REVIEW_TOOL.md](PSBT_REVIEW_TOOL.md).

## Public demonstration output

The `demo` command writes a new, exclusive output directory containing:

- `manifest.json`, `context.json`, and `review.json`;
- `record.json`, `registry.json`, and `certificate.json`;
- `binding.json` and `report.json`.

The certificate includes only public reviewer identities and signatures. Private
keys are not written. The output directory and files are not overwritten. A
success report is written only after the public artifact writes succeed; on an
error, any public partial files are retained and a false-success report is
attempted without masking the original error.

For a binary private container and a separately selected manifest digest:

```bash
.work/security-env/bin/python psbt_advisory.py demo \
  --input funded.lpsbt --encoding binary \
  --manifest manifest.json --expected-manifest-digest EXPECTED_MANIFEST_DIGEST \
  --height 104 --expires-height 248 --output-dir .state/intent-advisory-001
```

Verification after another signer adds transaction signatures:

```bash
.work/security-env/bin/python psbt_advisory.py verify \
  --input signed.lpsbt --encoding binary \
  --manifest manifest.json --expected-manifest-digest EXPECTED_MANIFEST_DIGEST \
  --certificate .state/intent-advisory-001/certificate.json \
  --record .state/intent-advisory-001/record.json \
  --registry .state/intent-advisory-001/registry.json \
  --context .state/intent-advisory-001/context.json \
  --trusted-registry-digest TRUSTED_REGISTRY_DIGEST --height 104
```

The uppercase values are required inputs, not literal hashes. A generated demo
registry identifies its local test keys; a production application must select
trusted keys independently.

## On-chain commitment and circularity

An advisory can be committed using the existing `NZAR` payload followed by the
SHA-256 of the exact certificate file bytes, including its newline. The full
certificate remains off-chain.

For a certificate reviewing a particular transaction, use a **separate
transaction** to carry that certificate commitment. Requiring a transaction to
contain the hash of a certificate that itself commits to the same transaction
would create circular dependence. The new native functional workflow reviews a
funded private v2 transaction, verifies the advisory after owner signing, and
uses another private v2 spend to anchor the certificate. Execution results belong
in the current validation report rather than being inferred from this design.

Native chain inclusion and advisory authentication remain independent. A chain
can include a commitment to an invalid or disputed certificate. Proof of
inclusion neither upgrades the NAZA payload's provenance nor overrides reviewer
quarantine or the owner's spending conditions.
