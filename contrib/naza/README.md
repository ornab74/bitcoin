# NAZA Bitcoin research consolidation

**Experimental, private-regtest research. Not a public Bitcoin activation or a production wallet.**

This collection preserves the five Bitcoin research phases and the related security prototypes at their verified source identities. Review the components separately before running them.

| Folder | Contents |
| --- | --- |
| [bitcoin-lab](bitcoin-lab/README.md) | Complete 440-file owner-controlled recovery checkpoint, including four native Bitcoin Core 32.1 patches, history-split and replay rules, fork-aware PSBT v0/v2, bounded fee replacement, owner-opt-in recovery, oracle experiments, mesh lab, NAZA adapter/attestation, tests, source locks and public evidence. |
| [openssh](openssh/README.md) | PQ OpenSSH source patch, pinned upstream release, build/validation records, helper and example server configuration. |
| [palette-pq](palette-pq/README.md) | ML-KEM-1024 / AES-256-GCM encrypted booklets, mandatory dual PQ signature families, replay ledger, model-proposal boundary, colorized offline surface and tests. |
| [rotation](rotation/README.md) | Daily HMAC-derived simulation policy, staged and recoverable SSH user-identity rotation, examples and tests. |
| [naza-reference](naza-reference/REVIEW.md) | Pinned original NAZA source and Bingo simulator reference, independently licensed. |

## Review and reproduce

Start in `bitcoin-lab/`. Verify its preserved archive manifest using `sha256sum -c MANIFEST.sha256`, then run `python3 -m unittest discover -s tests -v`. Follow its README to reconstruct the pinned native source and run private-regtest integration tests. The archived native test results are historical. In this consolidation turn, the original archive manifest and 227 offline tests were rerun locally; the copied file bytes were checked against Git blob identities. No new native build or public deployment was performed.

The original phase-five archive SHA-256 is `2ed5f8e276440a377bb47e12befcef5468f01f352e692fa015f5e88a022c76e9`. The native base is Bitcoin Core v32.1 at `f0de87f040621468b956f01f526a43a010310501`. Each separately sourced component has its own IMPORT manifest(s) and preserved license. This directory does not change the root project's license or link the GPL-licensed programs into Bitcoin Core.

## Boundaries

* Consensus is deterministic and owner spending authority remains with the committed scripts. NAZA simulations and advisory signatures do not spend, freeze or recover coins or decide block validity.
* The recovery branch is owner-opt-in and matures from funding confirmation; it is not a key-theft detector. A daily random HIGH signal is a policy trigger for the separate SSH rotation controller, not a measured probability of theft.
* The hybrid certificates and PQ SSH/booklet schemes do not replace the classical ECDSA/Schnorr transaction spending signatures. No claim of whole-chain quantum resistance, physical nonlocal oracle capability or stronger-than-standard primitives is established.
* Do not enable production services, use real funds or initiate public-chain operation as part of reviewing this private prototype. No secrets or wallet databases are intentionally included. Public research transcript and disposable test fixtures are preserved; audio, compiled binaries and model weights are not committed.
