# NAZA Bitcoin fork: bounded fee replacement milestone

**Implemented and tested:** the private history-preserving Bitcoin split now
supports unsigned fee-replacement proposals through native `psbtbumpfee`, in
private PSBT versions 0 and 2. The proposal preserves the original transaction's
inputs, sequences, version, locktime and recipient outputs. It pays the fee
increase from one explicitly designated change output. Owners then authorize
the replacement through the existing fork-aware signing workflow.

An independent reviewer compares the proposal with a separately pinned original
intent and caller-selected fee limits. The native demonstration rejected the old
NAZA acknowledgement for the changed intent, verified a fresh acknowledgement
after owner signing, and committed that new certificate in a separate mined
transaction. The complete build, 11 selected native unit suites, three native
functional scenarios, 193 Python tests and 30 cryptographic tests passed.

## Deliverables and scope

`naza-fee-wallet-lab.zip` contains the complete development package under
`naza-fee-wallet-lab/`: four native patches, five-stage source verification,
controllers, inspection/advisory tools, tests, protocol documents and public
execution evidence. The full upstream checkout and compiler build tree are
reconstructed separately. The earlier split and wallet increments retain their
own patches, locks and historical records.

`naza-fee-wallet-linux-x86_64.tar.gz` contains the unsigned local binary checkpoint.
`NAZA_Fee_Replacement_Evidence.zip` provides the public run files and reports
separately. This document is a standalone implementation and verification brief.

The supported chain remains **private regtest**. This fourth increment changes
wallet construction and review policy; it adds no new transaction/block validity
rule, monetary rule, genesis, activation mechanism or NAZA consensus authority.

## 1. The exact fee-only policy

The original transaction must belong to the selected wallet, carry the configured
fork domain and be present in the node's mempool at the observed checks. The
wallet must have established the configured activation context and checkpoint
ancestry. Confirmed, replaced, evicted or otherwise absent originals do not
qualify for this private proposal path.

The caller supplies an explicit fee rate in sat/vB and the zero-based index of
the original output whose value may pay the additional fee. That selected output
must belong to the wallet. Wallet ownership and caller designation are distinct:
ownership does not prove that an arbitrary self-payment was originally intended
as change. The caller must make and review that selection independently.

| Property | Required behavior |
| --- | --- |
| Chain context | Preserve and compare the complete activation height H, checkpoint F and chain identity C |
| Transaction version and locktime | Preserve exactly |
| Inputs | Preserve every original outpoint, its order and its actual sequence |
| Additional inputs | Refuse; other wallet funds cannot silently supplement the designated change |
| Recipient outputs | Preserve all scripts, amounts, positions/order and multiplicities, apart from the index shift caused by deleting change |
| Retained change | Reuse the original script at its original index with a smaller amount |
| Removed change | Delete only that selected output; preserve the remaining output order |
| Output overrides | Refuse |
| `replaceable=false` | Refuse for this bounded private profile because it requests sequence rewriting |
| Signing state | Return a fresh unsigned proposal without signatures, final fields or MuSig2 nonce state |
| Sending | Return the proposal; owner signing and broadcast are separate operations |

The native fee engine enforces the domain and preservation conditions itself.
The RPC supplies the active context and rechecks it after filling the PSBT. The
original transaction's current-mempool presence is also checked before returning.
The normal upstream fee and descendant checks remain applicable.

Automatic private `bumpfee` remains refused. Historical ordinary domain-less
Bitcoin fee behavior remains on its original upstream path. Private versions 0
and 2 use the already implemented `lpsb` dialect with mandatory context; unchanged
third-party wallets and hardware signers are outside this interoperability scope.

### Examples of deterministic outcomes

| Request or evidence | Result |
| --- | --- |
| Eligible original, explicit rate and owned change, sufficient change, valid context | Return a private unsigned fee proposal |
| Missing rate or change index | Refuse before constructing a private proposal |
| Selected output belongs to another recipient wallet | Refuse |
| Change is too small but other wallet funds exist | Refuse; do not add inputs |
| Recipient amount/script or input order would change | Refuse the bounded profile |
| Original is confirmed, already replaced or absent from current mempool | Refuse under the observed state |
| Wrong chain domain or unestablished checkpoint ancestry | Refuse |
| Caller supplies custom outputs or asks for sequence rewriting | Refuse |
| Independent total-fee or additional-fee cap is exceeded | Refuse the offline review |
| Absolute-fee evidence is missing | Return an explicitly incomplete offline review |
| Old NAZA intent acknowledgement is applied to the changed transaction | Reject the binding as `WRONG_CONTEXT` |

## 2. Replacement policy is separate from consensus

A node's mempool replacement policy decides whether it will replace one
unconfirmed entry with another. The resulting transaction must still satisfy
all applicable consensus and node policy rules. The private fee-only profile is
an additional wallet construction restriction; it does not change Bitcoin's
consensus rules or control another node's mempool policy.

The pinned Core source uses full replace-by-fee and cluster-aware replacement
policy. Signaling choices alone are not a guarantee that a transaction cannot
be replaced. The native wallet also retains conservative construction checks,
such as refusing fee bumps with descendants, which must not be confused with a
universal consensus rule.

All chain/mempool checks observe state at particular points. A block, eviction,
reorganization or another replacement can arrive after the proposal is returned.
The guards do not reserve the original, freeze a tip or guarantee later admission.
The owner must review the returned transaction, and the node checks current
conditions again when the signed transaction is submitted.

## 3. Independent fee review and trusted inputs

`fee_review.py` is a bounded, read-only comparison tool built on the existing
independent private-PSBT parser. Its caller must supply:

1. The independently expected complete-manifest digest.
2. The independently expected original unsigned-intent digest.
3. The original change-output index the caller authorizes for fee reduction.
4. A maximum additional fee, in integer satoshis.
5. A maximum total replacement fee, in integer satoshis.

Pinning the original intent prevents a sender from substituting both the
original and replacement inputs to the comparison. The tool does not know
whether those trust choices came from a trustworthy person or application; it
requires them explicitly instead of inferring them from an incoming file.

The comparison checks exact context, version, locktime, ordered inputs and
sequences. It checks every recipient amount and script, including duplicates.
It accepts one change reduction at the original index or removal of that output.
It rejects known signing, finalization and MuSig2 nonce/partial-signature state
in the proposed replacement. Contradictory previous-output claims across the
two containers are refused even if one is only a witness-UTXO assertion.

For the same input set, the output reduction gives the conditional additional
fee:

```text
additional_fee = original_selected_change - replacement_selected_change
```

A removed change output has replacement value zero for this calculation. The
tool requires a strictly positive increase and enforces the selected additional
fee cap. It reports absolute fees only from complete previous transactions whose
computed transaction IDs match the referenced input outpoints. Both containers
must provide that full evidence for a complete review in this deliberately
restricted profile.

| Review result | CLI exit | Meaning |
| --- | ---: | --- |
| `FEE_REPLACEMENT_REVIEWED` | 0 | The restricted offline byte/evidence predicates and fee caps passed |
| `INCOMPLETE_FEE_EVIDENCE` | 2 | The comparison is structurally within the profile but absolute-fee evidence is incomplete; `approved` is false |
| Refused input or proposal | 1 | A parsing, trust, preservation or cap condition failed |

The `approved` field supplies no owner authorization. The tool does not establish
change ownership, recipient identity, valid signatures, current unspent status,
active ancestry, final signed size, fee rate or native replacement acceptance.
Its review-subject digest binds both exact container subjects and the explicitly
selected policy, while its original/replacement intent digests identify the
transactions independently of added signing metadata.

### Taproot evidence distinction

The exact native Taproot proposal in the run contained witness-only UTXO data.
The independent reviewer correctly kept its absolute fee unavailable. A separate
review copy was enriched with the full, exact funding transaction obtained from
the local validated chain. Its unsigned intent remained unchanged, and the full
data enabled the conditional absolute-fee calculation.

The bundle preserves both versions. It does not imply that the native Taproot
RPC automatically supplies complete previous transactions. The two native v0
proposals already contained full input evidence in the exercised cases.

## 4. NAZA acknowledgement refresh and authority

The existing advisory profile acknowledges an unsigned transaction intent under
a separately selected manifest and reviewer registry. A fee change alters an
output amount or removes an output, so the unsigned-intent digest changes.
The old acknowledgement therefore cannot be relabeled as an acknowledgement of
the new transaction.

The native run generated an acknowledgement for the original Taproot intent,
then deliberately presented it for the replacement with the correct old registry.
Verification refused it with `WRONG_CONTEXT`. A fresh acknowledgement bound to
the replacement remained valid after owner signatures were added to that same
replacement intent.

That certificate acknowledges the replacement intent. It does not automatically
attest the separate original-to-replacement comparison report or the caller's
selected fee caps; those remain independently checked review inputs.

The advisory profile requires three of four configured reviewer identities,
with both Ed25519 and ML-DSA-65 signatures valid for each counted reviewer. The
original and fresh demonstration certificates use **separately generated local
registries**. This demonstrates refreshed intent binding, not persistent
committee membership or independent human review. Each verifier receives the
appropriate independently selected demonstration registry digest.

Both source payloads are `SIMULATED`; the cryptographic signatures are real.
The original NAZA model was not executed, and private reviewer keys were not
saved into the public evidence. Advisory authentication does not prove model
accuracy or a physical effect.

The proposal is returned unsigned for explicit owner authorization. The normal
ALL/DEFAULT signature tests reject old signatures for the changed outputs.
There is no claim that changing an output invalidates every possible inherited
Bitcoin signature: its coverage depends on the selected sighash mode. No new
sighash restriction or ownership rule was introduced.

Owners retain spending authority. Nodes enforce the existing consensus rules.
NAZA reports and reviewer certificates cannot spend, freeze, recover, activate
or change coin ownership. Advisory absence, expiry, disagreement and the
existing replay-ledger quarantine have no consensus effect.

### Separate on-chain commitment

The fresh certificate is committed through another private transaction using a
zero-value `OP_RETURN` payload:

```text
NZAR || SHA256(exact certificate file bytes)
```

The file hash includes its final newline. Keeping this transaction separate
avoids circular dependence between a transaction and a certificate that already
commits to that transaction's intent. The native run verified the commitment
output and inclusion proof after reorganization and reindexing. Inclusion proves
linkage to the available bytes, not the truth or acceptance of their statement.

## 5. Actual execution evidence

| Workflow | Original fee | Replacement fee | Increase |
| --- | ---: | ---: | ---: |
| SegWit private v0 | 348 sat | 1,740 sat | 1,392 sat |
| Taproot private v2 | 328 sat | 1,640 sat | 1,312 sat |
| Two-input private v0 with change deletion | 484 sat | 2,520 sat | 2,036 sat |

The first two requests selected 10 sat/vB. The two-input case preserved outpoint
order `[3,2]`, sequences `[0xfffffffc,0xfffffffd]`, and locktime 101. It also
demonstrated refusal when the selected change was insufficient despite other
wallet funds being available. Signed replacements were admitted, displaced the
original mempool entries and were mined. Activation occurred at height 104 and
the final height was 105.

The reviewed Taproot replacement was
`27b59a01c9ab563b744e00ccfd5d4d74b8d3923958ce9b808f0c6f164f22700b`.
The separate fresh-certificate anchor was
`fe9071300e85e6a1a195bed13979c998415d914bc74c40871e3f78763727501c`.
Its exact certificate-file SHA-256 was
`c20dd97729dd6c4dce1984edb5bf0fe941294f078c743b842ac6594b8d292c88`.

| Validation layer | Result |
| --- | --- |
| Consolidated standard-library Python tests | **193 passed** |
| Separate real-cryptography tests | **30 passed** |
| Selected native CTest suites | **11 of 11 passed** |
| Fee-bumper suite within that selection | Three cases, including two new private-domain/parameter/state cases |
| Inherited split suite | 12 cases retained |
| New native fee/advisory scenario | 22 true check entries, including an aggregate marker |
| Ordinary upstream `wallet_bumpfee.py` | Passed |
| Earlier private-wallet scenario on the new binary | 24 true check entries, including an aggregate marker |
| Retained private containers | 16 independently revalidated: ten v0, six v2 |
| Independent fee comparisons | Three passed |
| Independent actual hybrid bindings | Four passed; old-to-replacement binding refused |

These counts describe different units and are not one combined coverage score.
The independent recheck used the recorded height; it did not rerun nodes, owner
scripts or full Merkle verification. Those checks belong to the native workflow.
All owned nodes shut down successfully.

The complete build initially reached the new unit fixtures and rejected two
`const uint256` declarations under the compiler's constant-expression rules.
Changing those test-only declarations to `constexpr uint256` corrected the build.
Production and functional-test source remained unchanged. The final daemon,
CLI and utility hashes exactly match the executables used for the successful
functionals. Both build attempts and the successful unit results are retained.

## 6. Source and binary identity

The upstream pin remains Bitcoin Core v32.1, commit
`f0de87f040621468b956f01f526a43a010310501`, tag object
`94f59fa45ea443882655625f4a647608274453e2`.

The fourth patch changes five native paths and is 42,341 bytes. Its SHA-256 is
`49a677350d09055ec6c610d3422163514e09fc91c2922e62aead54470c96fa0e`.
The final fee source lock binds 36 paths across five exact stages; its SHA-256 is
`529004096313141fa9a9bee505c26e5dcfef545472e268a81a8cd97ffc6ace1f`.
Applying all four patches to the pin reproduced the final source state. The
baseline, original split and preceding PSBT source were separately reverified.

The build used GCC 14.2.0, CMake 3.31.6, Boost 1.83.0 and SQLite 3.46.1, with
wallets/tests enabled and GUI/IPC disabled. Exact commands, dependency hashes,
source identities and executable hashes are in `docs/native-fee/`.

The binary checkpoint is locally built and unsigned. Stripped copies have no
build RPATH/RUNPATH. All five binaries passed loader/version/help checks, and
both packaged daemons passed isolated startup, local RPC and shutdown with
networking disabled, zero connections and wallets disabled. Full suites ran on
the original fresh binaries and were not repeated on the transformed copies.
Shared libraries are not bundled; runtime compatibility was checked on the
current Debian 13/x86_64/glibc 2.41 host.

## 7. Reproduce and use the review tools

From the extracted source root, with the native dependencies installed:

```bash
python3 forkctl.py fetch
python3 forkctl.py patch
python3 forkctl.py build --jobs 2
python3 splitctl.py prepare
python3 psbtctl.py prepare
python3 feectl.py prepare
python3 feectl.py build --jobs 2
python3 feectl.py verify
python3 feectl.py test --report .state/fee-run-001.json
```

To include real hybrid signatures with the tested CPython 3.12/Linux x86_64 lock:

```bash
python3 -m venv .work/security-env
.work/security-env/bin/python -m pip install --require-hashes -r requirements-security-linux-x86_64.lock
.work/security-env/bin/python naza_attest.py preflight
python3 feectl.py test --report .state/fee-naza-run-001.json --naza-python .work/security-env/bin/python
```

The controllers preserve prior source stages and refuse unexpected identities,
patch bytes, edits and symlink paths. Reports require new paths inside the
project. Test caches remain outside source. Dependencies are supplied explicitly;
the controllers do not install them or connect a node to a public network.

For an already configured eligible private wallet, the native proposal request is:

```bash
bitcoin-cli -regtest -rpcwallet=OWNER_WALLET psbtbumpfee ORIGINAL_TXID \
  '{"fee_rate":10,"original_change_index":1,"psbt_version":2}'
```

The uppercase values are placeholders. The rate and change index must be chosen
for the actual transaction; the example values are not a recommendation for
another chain or payment. Review the returned private PSBT and provide owner
signatures before finalization and any explicit broadcast.

`examples/fee-wallet/README.md` provides runnable offline commands using the
retained manifest, original-intent pin and fee caps. It includes both the complete
enriched Taproot review and the incomplete exact-native-proposal result. The
helper API and exit semantics are in `docs/FEE_REVIEW_TOOL.md`.

## 8. Remaining boundaries and primary references

The supported result is a private-regtest wallet increment. Public deployment,
mainnet-history replay validation, hardware/external signing, broader replacement
construction, automatic sending, external mining integration and independent
consensus review remain separate work. Owner-opt-in recovery and post-quantum
spending conditions would require their own explicit specifications. The hybrid
advisory profile does not replace Bitcoin's spending signatures or establish
whole-chain quantum resistance.

Primary technical references:

- [Bitcoin Core 32.0 psbtbumpfee RPC](https://bitcoincore.org/en/doc/32.0.0/rpc/wallet/psbtbumpfee/): upstream API and option definitions; exact implementation behavior was checked in the pinned v32.1 local source.
- [Pinned Core mempool replacement policy](https://github.com/bitcoin/bitcoin/blob/f0de87f040621468b956f01f526a43a010310501/doc/policy/mempool-replacements.md): policy versus consensus, full RBF and cluster-aware replacement.
- [BIP174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki) and [BIP370](https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki): standard PSBT roles and version-2 reconstruction; this project uses a deliberately private context-bearing dialect.
- [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final): ML-DSA standard. Algorithm use does not certify this application or its cryptographic module.

Project-specific rules and evidence are in `docs/FEE_PROTOCOL.md`,
`docs/FEE_REVIEW.md`, `docs/VALIDATION.md`, `docs/native-fee/` and the public
`examples/fee-wallet/` bundle.
