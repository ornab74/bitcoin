# NAZA source review for a Bitcoin split research adapter

Reviewed 2026-12-09. Source inspection only: no installer, model, LLM, device collector, simulator, or original CLI was run.

## Exact source identity

- Public repository: https://github.com/ornab74/naza
- Pinned commit: `65914e1a5f950f8a6b43811bfd54c792ce8c4cd1`
- Tree: `8eeb4159f714e50ecf56fc125fc9893634eee570`
- Commit date returned by GitHub: 2026-11-02T07:25:14Z
- GitHub signature status: unsigned (`verified: false`, reason `unsigned`).
- Main implementation: https://github.com/ornab74/naza/blob/65914e1a5f950f8a6b43811bfd54c792ce8c4cd1/main.py
- Main implementation blob: `7f906ace983ae0ee63aa15cc8a587b3ee52f3b2e`

Six selected reference files were fetched through the GitHub connector. Their Git blob identities were independently recomputed from fetched bytes and matched. The packaged [reference manifest](../sources/naza-reference-manifest.json) lists paths, exact blob IDs, SHA-256 values, sizes and primary URLs. The selected original source files were retained in the separate review workspace; they are not bundled into this project's runtime or source archive. These identities are evidence about inspected source code; they are not proof that a particular export was produced by that revision.

This review informed the subsequently implemented independent adapter, hybrid review certificates, and native anchoring workflow. See [NAZA_CERTIFICATES.md](NAZA_CERTIFICATES.md) and [SPLIT_PROTOCOL.md](SPLIT_PROTOCOL.md) for their implemented behavior and [VALIDATION.md](VALIDATION.md) for observed results. The proposed contract language below records the source-review rationale, rather than an outstanding claim that the adapter has yet to be built.

## Actual integration points

| Source area | Observed behavior | Implication for this project |
| --- | --- | --- |
| `road_scanner_flow`, JSON export | Emits `input`, `prompt`, `result`, and `timestamp`. Input contains six free-text scene fields; result is Low/Medium/High. | A clean adapter can consume this exact JSON shape as an advisory statement. The road-risk label has no defined Bitcoin network/security semantics. |
| Label normalization | First checks the first generated token; then substring checks; defaults to Medium when no recognized label appears. | An exported Medium does not prove confident classification. Do not assign it a consensus meaning or infer calibrated probability. |
| `collect_system_metrics` | Reads live CPU, memory, load, process count, temperature; missing temperature becomes zero. Core metric failure terminates. | Values differ by machine and time. The exported prompt contains rounded metric text, not a complete authenticated measurement record. |
| `_classical_entropic_score` | Quantizes RGB into a seed and uses a private `random.Random` instance with bounded added noise. | Repeatable for fixed inputs and implementation, but those inputs are live/local and floating-point. It is not secret-key randomness or remote sensing. |
| `pennylane_entropic_score` | Uses `default.qubit`, two wires, finite shots (default 256), no explicit seed; catches backend failures and falls back to the classical score. | The backend selection and stochastic output must be recorded externally if used in a reproducibility study. Rerunning this function is not a deterministic consensus check. |
| LLM loading/generation | Model SHA-256 constant is checked after decryption. Llama initialization and generation do not supply an explicit seed; nonzero temperature is used. | Source pinning alone does not make inference deterministic. The existing export does not identify model bytes, seed, backend or all generation settings. |
| `aes_encrypt` / `aes_decrypt` | AES-256-GCM, random 12-byte nonce, with `None` additional authenticated data. | Provides symmetric ciphertext authentication under the key; no chain, fork, subject or producer identity is bound by the existing envelope. |
| Key management | Random key or salt plus passphrase-derived key saved locally; PBKDF2-HMAC-SHA256 uses 200,000 iterations. | Do not reuse these local encryption keys as Bitcoin signing keys. No public producer signature or threshold authority is supplied. |
| Model and history storage | Plaintext temporary model/database files exist during operations and are subsequently encrypted/deleted. | README's broad plaintext wording should not be interpreted as zero plaintext exposure. The adapter does not open or reuse these files. |
| Requirements | Package versions pinned, no hash-locked resolution in the reviewed requirements file. | Dependency version pinning is useful but not complete artifact verification or reproducible execution. |

The README includes stronger interpretations and usage advice than these mechanics establish. This review uses the actual source behavior, not those interpretations, as the integration contract.

## Minimal adapter contract

The first adapter should accept a bounded UTF-8 JSON file whose exact top-level keys are `input`, `prompt`, `result`, and `timestamp`. Require exactly the six known input strings: `location`, `road_type`, `weather`, `traffic`, `obstacles`, `sensor_notes`. Require result to be exactly Low, Medium, or High. Reject duplicate keys, non-finite values, other structures, oversized fields, unknown keys and malformed timestamps rather than coercing them.

The upstream timestamp is a local wall-clock string without timezone. Preserve it as supplied, with timezone `UNKNOWN`; never silently relabel it UTC or use it as an activation clock. Digest the exact original export bytes, in addition to any canonical normalized representation, so the import remains attributable to an exact file.

A wrapper should include:

- Schema/version and purpose `advisory-evidence`.
- Expected chain ID, activation-manifest hash, fork checkpoint and subject digest.
- Observed/valid-until block heights with explicit bounds. These are adapter context, not fields asserted by the original NAZA export.
- Exact export SHA-256; input and prompt hashes where retaining plaintext is unnecessary.
- Result label with `IMPORTED` provenance and semantics `unvalidated road-scanner label`.
- Reviewed repository and source commit, distinctly named `adapter_reviewed_source_commit`.
- Actual producer identity, executed revision, model identity, seed and backend set to `UNKNOWN` unless separately supplied and authenticated. A code review pin must not be presented as proof of actual execution.
- Explicit `consensus_authority: false`, `spending_authority: false`, `physical_claim_verified: false`.

If the lab generates an example JSON payload, its origin must be labeled `SIMULATED` or `SYNTHETIC_FIXTURE`; it must not be passed off as actual NAZA model output. Parsing an arbitrary external file does not authenticate its producer. A future signature can authenticate who attests to bytes/context, but still cannot authenticate the truth of its assessment.

## Deterministic handling of missing or conflicting evidence

For ordinary Bitcoin-derived transaction/block validity, NAZA evidence is advisory and optional. Missing, stale, malformed, conflicting, or unknown-producer evidence cannot create or remove spending authority. Nodes do not invoke the model or device collector while validating blocks.

An application review workflow may deterministically report `unavailable`, `invalid`, `stale`, `conflict`, or `available`. Sorting complete evidence digests and preserving all signed statements avoids last-writer ambiguity. A conflict can request local human review; it is not a fork-choice, blacklist, confiscation or recovery rule. Independent engineers may sign a precisely versioned release manifest under a defined separate governance policy; that action has distinct semantics from a model label.

## Advanced mechanisms that belong outside the reviewed NAZA runtime

A stronger evidence envelope can bind chain ID, activation manifest, subject, producer, expiry and algorithm suite into a signature transcript and authenticated-encryption associated data. Such binding would be newly implemented by this project; existing NAZA AES envelopes do not provide it. Encryption alone is not transaction replay protection, and post-quantum encryption/KEMs do not replace transaction signatures.

For a history-preserving Bitcoin split, replay resistance must be enforced by deterministic transaction/consensus rules and signing domains after activation, including unsigned/anyone-can-spend cases. It cannot depend on NAZA returning Low/Medium/High, on device metrics, or on subjective quorum interpretation of a prompt. NAZA's useful role here is producing explicit contextual claims and retaining their provenance for engineering review.

## Scope and licensing

The reviewed source includes GNU GPL version 3 license text at https://github.com/ornab74/naza/blob/65914e1a5f950f8a6b43811bfd54c792ce8c4cd1/LICENSE . Original source copies in the separate review workspace retain that file. This project's independently written JSON adapter does not import or bundle the NAZA application runtime, model dependencies, installers or local key handling. The source manifest and this review identify the original project and its license; they do not relicense that project.

The repository also contains an explicitly simulated bingo module; it is unrelated to Bitcoin validity or real prediction. It was inspected only to clarify that the pinned revision's latest commit concerns that offline module. No bingo functionality is needed in this fork integration.
