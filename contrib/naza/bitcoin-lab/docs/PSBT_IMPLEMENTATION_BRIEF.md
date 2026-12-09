# NAZA Bitcoin fork: native wallet and intent-advisory milestone

**Implemented and exercised: private fork-aware PSBT v0/v2 wallet workflows for
the history-preserving Bitcoin regtest split.** The new code carries the fork's
chain identity through funding, owner signing, multisignature combination,
finalization, transaction admission and mining. An independent parser binds the
unsigned transaction intent to a selected activation manifest. Real hybrid
review signatures can acknowledge that intent, and a separate transaction can
commit the resulting certificate on the private chain.

The complete deliverable is `naza-psbt-wallet-lab.zip`, whose extracted root is
`naza-psbt-wallet-lab/`. It contains the three native patches, source locks,
controllers, advisory implementation, tests, current and historical protocol
documents, public examples, and execution evidence. It reconstructs a pinned
upstream checkout; the full Bitcoin repository and compiler build tree are not
inside the source archive. The optional local binary checkpoint is
`naza-psbt-wallet-linux-x86_64.tar.gz`. `NAZA_PSBT_Wallet_Evidence.zip` contains the
public examples and their validation records without wallet databases or keys.

## 1. The three protocol decisions are concrete

### Transaction and block validity

This milestone retains the previous split's native consensus rules. Both
branches share the original regtest genesis, history and inherited UTXOs until
activation height **H**. A fixed checkpoint **F** identifies block H−1, and a
fixed nonzero 32-byte identity **C** identifies the selected split.

Before H, historical transaction encoding and signature behavior remain valid;
fork-domain transactions are forbidden. At and after H, every transaction,
including coinbase, carries C. The candidate branch must have F as its ancestor
at H−1. Checked owner signatures use the chain-bound digest. Blocks on a
different checkpoint ancestry are invalid under that manifest even if they
accumulate more work. Within the permitted ancestry, the inherited proof-of-work
fork-choice rule applies.

The transaction extension uses private optional-data flag `0x02`. C remains in
base serialization and transaction identity. The pinned Bitcoin parser refuses
unchanged fork bytes, and the activated fork refuses ordinary domain-less
transactions. A tagged outer signature digest additionally binds C and the
signature version around the upstream signing digest for legacy ECDSA,
SegWit v0, Taproot and Tapscript. This includes the legacy out-of-range
`SIGHASH_SINGLE` return path.

The replay claim has a precise boundary: unchanged transaction bytes and
required owner signatures are separated between the branches. Inherited script
branches that succeed without checking an owner signature retain that behavior.
An envelope cannot create ownership protection for an anyone-can-spend path.
This implementation does not reassign such coins or introduce emergency owners.

The new private PSBT workflow is off-chain wallet machinery for those existing
rules. It adds no extra consensus authority to a PSBT context or NAZA report.

### Authority and disagreement

| Participant or input | Authority |
| --- | --- |
| Owner's transaction keys and script | Authorize spending under the inherited conditions and applicable chain-specific signature digest |
| Full node | Enforces fixed consensus rules, checkpoint ancestry and current chain validity |
| Miner | Proposes a block; cannot waive transaction or monetary rules |
| Engineer/reviewer registry | Identifies advisory signers under an independently selected registry digest and epoch |
| Three-of-four reviewer quorum | Authenticates an advisory statement using both required signature algorithms for each counted reviewer |
| NAZA payload, score or prediction | Supplies identified evidence for review; has no spending, freezing, activation or recovery power |
| Local operator | Can pause a local workflow or investigate evidence; cannot change another node's consensus by doing so |

The advisory profile is `Ed25519+ML-DSA-65-BOTH/v1`. It requires three distinct
reviewers from four configured public-key pairs. Both signatures must verify for
each counted reviewer. Missing providers or failed verification do not fall back
to a weaker profile. A sender-provided registry is not automatically trusted:
the caller must independently select the expected registry digest and context.

Malformed, insufficient, expired or wrong-context evidence is refused by the
advisory verifier. Stateless authentication does not consume a review sequence.
The existing optional SQLite replay ledger separately rejects already consumed
bodies and stale sequences. Authenticated same-sequence conflict quarantines the
registry epoch; subsequent acceptance in that scope is refused pending explicit
out-of-band resolution. Invalid unauthenticated material does not receive
authority to trigger an authenticated decision.

Missing or conflicting NAZA evidence does **not** alter block or transaction
validity. A node does not call a live model, ask reviewers to approve blocks, or
use a prediction as a substitute for owner signatures. Owner recovery remains a
future opt-in design requiring explicit precommitted spending conditions.

### Chain identity and economics

This is an actual **private regtest history-preserving split**, not a new-genesis
distribution. The inherited UTXO set, regtest proof of work and monetary rules
continue unchanged. No public activation height, mainnet checkpoint, public
monetary schedule, premine or airdrop was selected. Actual Bitcoin mainnet history
was not imported or replayed in this milestone.

## 2. Fork-aware partially signed transactions

The container begins with `6c707362ff`, meaning `lpsb` followed by `ff`. Ordinary
Bitcoin PSBT begins with `70736274ff`. The private format deliberately requires
software that understands the fork. It does not claim compatibility with
unchanged hardware wallets or third-party PSBT services.

The maps derive from PSBT v0/v2, with a mandatory global proprietary key:

```text
fc14426974636f696e496e6e6f766174696f6e4c616201
```

This encodes proprietary type `0xFC`, the identifier `BitcoinInnovationLab`, and
subtype 1 with no additional key data. Its value is exactly 69 bytes:

| Bytes | Interpretation |
| --- | --- |
| 1 | Profile version, exactly 1 |
| 4 | Activation height H, unsigned little-endian |
| 32 | Checkpoint F in Core uint256 wire order |
| 32 | Chain identity C in Core uint256 wire order |

H is bounded to 1 through 2,147,483,646. F and C are nonzero. Core's displayed
hexadecimal hashes and their wire order are reversed; explicit nonuniform-byte
vectors cover that distinction. The profile rejects missing context, duplicate
keys, malformed lengths, unsupported context versions and conflicting context.
Replacing the magic does not convert the private object into a standard one.

Private v0 includes C in its unsigned base transaction. Private v2 reconstructs
the transaction from the separated fields while retaining C as first-class
context. Creation, funding, copying, signature calculations, combination,
finalization and extraction preserve the domain.

Native funding and processing compare **all of H/F/C** to the node's configured
values. They require an eligible observed next-block height and established
active ancestry containing F. A received container cannot teach the wallet to
trust a different checkpoint. Historical standard PSBTs remain decodable, but an
active-fork signing operation refuses a domain-less transaction intended for the
post-activation next block.

The state check occurs at the operation's guard. A later reorganization can
change admission eligibility; the guard does not cryptographically expire an
existing signature or freeze chain state until broadcast.

### Accepted and rejected examples

| Input or situation | Deterministic result |
| --- | --- |
| Correct private v0/v2, matching H/F/C, established eligible ancestry and valid owner signatures | Supported native processing; final admission still checks current UTXOs, scripts and consensus |
| Context absent or inconsistent with reconstructed transaction | Reject the private container |
| Correct C but different H or F | Reject the context match and combination |
| Node has not established F at H−1 | Refuse private signing/finalization under the current observed state |
| Ordinary PSBT requested for signing after the split is active | Refuse the incompatible signing context |
| Complete previous transaction and witness UTXO disagree | Reject contradictory input evidence |
| Partial signatures from separate local wallets over the same supported transaction and context | Combine, then verify during finalization |
| Supplied final script fields are present but invalid | Do not return a complete extractable private transaction |
| Unsigned private v0 objects with exactly shared context | Join supported; the new resulting intent requires fresh review |
| Signed private join, conflicting contexts, or private v2 join | Refuse |
| NAZA certificate absent, expired, malformed or disputed | No consensus effect; advisory authentication/acceptance does not succeed |

The native RPCs include creation, funding, updating, processing, decoding,
analysis, supported combination/joining and finalization. Active-fork automatic
`send`, `sendall`, `sendtoaddress`, `sendmany`, `bumpfee` and `psbtbumpfee` paths
are explicitly refused where context-preserving construction is not implemented.
Private external-signer delegation is also refused. The supported path is
explicit private PSBT construction, owner signing and finalization.

## 3. Stable intent and the separate NAZA commitment

An exact container hash changes when a signer adds a signature. It therefore
cannot alone identify the same transaction throughout a signing workflow.
`psbt_review.py` independently reconstructs two different identities:

| Identity | Bound data | Behavior after owner signing |
| --- | --- | --- |
| Exact review subject | Expected manifest digest and all original container bytes | Changes when the container changes |
| Unsigned intent | Expected complete-manifest digest and reconstructed unsigned base transaction bytes | Remains equal if the intended transaction remains equal |

The unsigned intent includes actual input sequences, transaction version,
outpoints, output amounts/scripts, locktime and chain domain. The BIP370-style
combination identity normalizes input sequences, so it is not used as a
substitute for this intent identity. After combination, inspect the actual
result again.

`psbt_advisory.py` places the independently reconstructed unsigned-intent digest
in the advisory context. Its verifier requires the expected manifest, trusted
reviewer registry, full context and applicable height. Adding valid owner
signatures can preserve the acknowledgement; changing the transaction's intent
requires a new acknowledgement. Auxiliary metadata is not approved merely
because the unsigned intent remains unchanged.

The independent parser is bounded and read-only. It checks byte structure,
context, reconstructed identities and supplied previous-output consistency. A
matching full previous transaction binds an amount to a transaction ID. A
witness-only amount remains unverified. A conditional fee is reported only if
every input has complete matching previous-transaction evidence. Inspection does
not establish recipient identity, valid owner signatures, live ancestry,
unspent status or consensus acceptance.

The certificate hash is committed using a zero-value `OP_RETURN` with the
36-byte payload `NZAR || SHA256(certificate exact file bytes)`. The hash includes
the file's final newline. Reformatting the certificate changes this commitment.

For a certificate that reviews a transaction, a **separate transaction** carries
that certificate hash. Otherwise the reviewed transaction would need to contain
the hash of a certificate that already contains a digest of the same transaction,
creating circular dependence. The implemented workflow reviewed a funded Taproot
transaction, verified the same acknowledgement after owner signing, and funded
another private v2 transaction to anchor the certificate.

Inclusion does not establish that a report is correct or accepted by the
advisory ledger. A chain can contain a commitment to an invalid or disputed
certificate because consensus does not interpret its contents.

## 4. What actually ran

The source is pinned to Bitcoin Core **v32.1**, commit
`f0de87f040621468b956f01f526a43a010310501`, and tag object
`94f59fa45ea443882655625f4a647608274453e2`.

The third patch, `patches/0003-fork-aware-psbt.patch`, changes or adds ten native
paths. Its SHA-256 is
`1afe70623987e15204d0290687a7e0f83a0e591a1e8705e9e55031ad4201c870`.
`psbt.lock.json` preserves the two earlier patches and binds 33 source paths
across the upstream, baseline, split and private-PSBT stages. Its SHA-256 is
`cfab262dae661973dac83a7d0b162eeebbb71891c3aeefcdf4353d1c4caef8d5`.

The fresh native build succeeded using GCC 14.2.0, CMake 3.31.6, Boost 1.83.0 and
SQLite 3.46.1 on Linux x86_64. Wallet support and tests were enabled; GUI and IPC
were disabled. Exact commands, dependency package hashes, logs and executable
hashes are in `docs/native-psbt/build-validation.json` and adjacent records.

| Validation | Observed result |
| --- | --- |
| Consolidated standard-library Python suite | **156 passed** |
| Separate real-cryptography suite | **30 passed** |
| Selected native CTest suites | **10 of 10 passed** |
| Split native suite within that selection | **12 cases**, including five new private-PSBT cases |
| New native wallet/NAZA workflow | **24 true check entries**, including one aggregate marker |
| Ordinary upstream `rpc_psbt.py` compatibility | **Passed** on unconfigured regtest |
| Inherited activation/replay regression on new binary | **20 true check entries**, including one aggregate marker |
| Independently retained container vectors | **Nine passed**, five v0 and four v2 |

These counts describe different kinds of evidence; they are not a combined
coverage score. The full upstream suite and exhaustive consensus validation were
not run.

The integrated scenario actually finalized, admitted and mined an inherited
legacy spend, single-owner SegWit and Taproot spends, two separately signed
two-of-two multisignature transactions, and the separate intent-certificate
anchor. It exercised context and metadata refusals, invalid-final-script
refusal, activation-crossing reorganization and chainstate reindex. The anchor
output and native Merkle proof were verified after that reorganization/reindex.
All owned nodes stopped successfully.

The recorded activation height was **104**, and the final height was **105**.
The reviewed Taproot transaction was
`61b28a562d27770c4fde86739043d10f71461dcd6989976a56cf16f491da5bea`.
The separate certificate-anchor transaction was
`63c8606736ef4dc9d7842bb629e1fff46130018e5fbe4d55baa96e9805aa0f6c`.
The intent digest remained
`de915850700b8cc0e489765e7f38113a145fdc292d43fd60cf1061aaae30f6b6`
before and after owner signing.

The NAZA source payload was **SIMULATED**, while the hybrid review signatures
were real. The original NAZA model was not executed. Four reviewer key pairs
were generated in one local process; separate owner signer wallets were on one
local node. Independent human governance and independent signing devices were
not demonstrated. Public bundles contain no saved private keys.

## 5. Reproduce or inspect

From the extracted source root, with the upstream native build dependencies
installed:

```bash
python3 forkctl.py fetch
python3 forkctl.py patch
python3 forkctl.py build --jobs 2
python3 splitctl.py prepare
python3 psbtctl.py prepare
python3 psbtctl.py build --jobs 2
python3 psbtctl.py verify
python3 psbtctl.py test --report .state/psbt-run-001.json
```

The original two-patch source and the new three-patch source live in separate
checkouts. Controllers verify exact source identities and refuse unexpected
edits; they do not reset or clean a user's source tree. The native test uses its
fixed built paths and the original baseline daemon, not an arbitrary executable
override. Choose a new report path for each run.

To enable the actual hybrid certificate demonstration on the tested
CPython 3.12/Linux x86_64 dependency profile:

```bash
python3 -m venv .work/security-env
.work/security-env/bin/python -m pip install --require-hashes -r requirements-security-linux-x86_64.lock
.work/security-env/bin/python naza_attest.py preflight
python3 psbtctl.py test --report .state/psbt-naza-run-001.json --naza-python .work/security-env/bin/python
```

For inspection without starting a node, follow
`examples/psbt-wallet/README.md`. Its commands inspect the retained private
Taproot container and verify its advisory at the recorded height using explicit
demonstration manifest and registry digests. They do not assert a fresh live
chain state.

The binary checkpoint is an unsigned local Linux x86_64 convenience artifact.
Full validation ran on the fresh original native build. Packaging checks for
stripped copies and runtime dependencies are recorded separately. Rebuild from
the pinned source for another environment; no cross-platform portability or
deterministic reproducible-binary claim is made.

## 6. Remaining engineering boundaries

The implemented result is a working local fork wallet and advisory workflow.
Public deployment would require independently reviewed activation parameters,
historical replay validation, broader adversarial network/reorganization tests,
wallet interoperability, release engineering and consensus review. No public
launch or real funds were involved here.

Private v2 joining, automatic sending and fee bumping, hardware/external signing,
GUI/IPC integration and external `getblocktemplate` mining integration remain
outside this milestone. Tapscript has inherited signature-digest coverage;
exhaustive script-path wallet integration is not claimed.

The hybrid advisory profile does not replace Bitcoin's ECDSA/Schnorr spending
signatures. Whole-chain quantum resistance, a recovery mechanism for inherited
coins, model accuracy and nonlocal physical effects are not established by this
work. The documented trust and authority boundaries are part of the protocol.

## Primary technical references

- [BIP174: Partially Signed Bitcoin Transaction Format](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki): map structure, roles, unknown/proprietary fields and signer requirements.
- [BIP370: PSBT Version 2](https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki): separate transaction reconstruction fields, modifiability and combination identity.
- [BIP371: Taproot Fields for PSBTs](https://github.com/bitcoin/bips/blob/master/bip-0371.mediawiki): Taproot metadata used by the upstream wallet implementation.
- [BIP144: Segregated Witness peer services](https://github.com/bitcoin/bips/blob/master/bip-0144.mediawiki): upstream transaction serialization and transaction/witness identities.
- [BIP342: Validation of Taproot Scripts](https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki): Tapscript validation and upgrade mechanisms relevant to the replay boundary.
- [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final): the ML-DSA standard; use of an algorithm is distinct from certification of this application or module.
- [cryptography 51.0.1 ML-DSA API](https://cryptography.io/en/51.0.1/hazmat/primitives/asymmetric/mldsa/): the provider API exercised by the advisory tests.

The source archive's `docs/PSBT_PROTOCOL.md`, `docs/PSBT_REVIEW.md`,
`docs/PSBT_REVIEW_TOOL.md`, `docs/PSBT_ADVISORY.md`, `docs/VALIDATION.md` and raw
native reports provide the detailed project-specific specification and evidence.
