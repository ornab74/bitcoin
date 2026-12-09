#!/usr/bin/env python3
"""Offline revalidation of a completed native recovery run's public evidence."""
from pathlib import Path
import argparse
import base64
import hashlib
import json
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
if not __debug__:
    raise SystemExit("This verification program requires Python assertions enabled; do not use -O")
sys.path.insert(0, str(ROOT))
import naza_attest
import psbt_advisory
import psbt_review
import recovery_policy
import split_manifest


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path):
    return json.loads(path.read_text())


def fields(raw):
    reader = psbt_review.Reader(raw)
    assert reader.take(5) == psbt_review.MAGIC
    budget = [0]
    psbt_review._map(reader, budget, "global")
    return psbt_review._map(reader, budget, "input")


def witness_stack(raw):
    reader = psbt_review.Reader(raw)
    assert reader.uint(4) == 2
    assert reader.compact() == 0
    assert reader.uint(1) == 3
    assert reader.compact() == 1
    reader.take(32)
    reader.take(4)
    assert reader.vector(10000) == b""
    reader.take(4)
    assert reader.compact() == 1
    reader.take(8)
    reader.vector(10000)
    stack = [reader.vector(10000) for _ in range(reader.compact(20))]
    reader.take(32)
    assert reader.uint(4) == 0
    reader.finish()
    return stack


def run(report_path, output_path, public_vector_copy=None, vector_directory=None):
    report_path = psbt_review._safe_path(Path(report_path))
    output_path = psbt_review._safe_path(Path(output_path))
    assert not output_path.exists()
    native = load(report_path)
    assert native["success"] and all(native["checks"].values())
    authoring_vectors = Path(native["vector_directory"])
    vectors = psbt_review._safe_path(authoring_vectors if vector_directory is None else Path(vector_directory))
    assert vectors.resolve().is_relative_to(ROOT)
    before = {name: sha(ROOT / name) for name in
              ("psbt_review.py", "recovery_policy.py", "psbt_advisory.py", "naza_attest.py")}
    manifest = load(vectors / "manifest.json")
    manifest_digest = split_manifest.digest(manifest)
    policy = load(vectors / "policy.json")
    assert policy == native["policy"]
    policy_digest = native["policy_digest"]
    recovery_policy.verify_policy(policy, policy_digest)
    assert native["public_descriptor_with_checksum"].split("#")[0] == policy["descriptor"]
    assert native["funding"]["vault_outputs"] == 5

    results, by_name = [], {}
    for vector in native["vectors"]:
        name = vector["name"]
        assert re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name)
        path = vectors / (name + ".lpsbt")
        assert Path(vector["path"]) == authoring_vectors / (name + ".lpsbt")
        assert not path.is_symlink()
        raw = path.read_bytes()
        assert len(raw) == vector["bytes"]
        assert hashlib.sha256(raw).hexdigest() == vector["sha256"]
        encoded = (vectors / (name + ".base64.txt")).read_bytes()
        assert encoded == base64.b64encode(raw) + b"\n"
        reviewed = psbt_review.review_binary(raw, manifest, expected_manifest_digest=manifest_digest)
        assert reviewed == load(vectors / (name + ".review.json"))
        assert reviewed == psbt_review.review_base64(encoded, manifest, expected_manifest_digest=manifest_digest)
        by_name[name] = reviewed
        results.append({"name": name, "bytes": len(raw), "sha256": vector["sha256"],
                        "psbt_version": reviewed["container"]["psbt_version"],
                        "unsigned_intent_digest": reviewed["unsigned_intent_digest"],
                        "exact_binary_base64_and_fresh_review_match": True})
    assert len(results) == 19
    assert {path.stem for path in vectors.glob("*.lpsbt")} == set(by_name)

    funding_raw = bytes.fromhex((vectors / "funding.rawtx.hex").read_text().strip())
    funding = psbt_review._parse_transaction(funding_raw, unsigned=False)
    assert psbt_review._txid(psbt_review._serialize_base(funding)) == native["funding"]["txid"]
    for index in range(5):
        assert funding["outputs"][index]["script_pubkey"].hex() == policy["script_pubkey_hex"]
        assert funding["outputs"][index]["amount_sats"] == native["funding"]["vault_output_value_sats"]

    reviews, pairs, partial_groups, raw_cases = [], [], [], []
    native_cases = {case["label"]: case for case in native["cases"]}
    for entry in native["recovery_reviews"]:
        label, branch = entry["label"], entry["requested_branch"]
        assert label + "-unsigned" in by_name and label + "-signed" in by_name
        recorded = entry["review"]
        selection = recorded["selection"]
        assert selection["expected_manifest_digest"] == manifest_digest
        assert selection["expected_policy_digest"] == policy_digest
        assert selection["requested_branch"] == branch
        raw = (vectors / (label + "-unsigned.lpsbt")).read_bytes()
        fresh = recovery_policy.review_binary(raw, manifest, policy,
                    expected_manifest_digest=manifest_digest, expected_policy_digest=policy_digest,
                    expected_outpoint=selection["expected_outpoint"],
                    destination_script_hex=selection["destination_script_hex"],
                    requested_branch=branch, maximum_fee_sats=selection["maximum_fee_sats"])
        assert fresh == recorded == load(vectors / (label + "-recovery-review.json"))
        assert fresh["passes_selected_review_policy"] and fresh["fees"]["conditional_fee_sats"] == 1000
        assert fresh["fees"]["maximum_fee_sats"] == 1000
        assert not any(fresh["authority"].values())
        assert not fresh["branch"]["maturity_verified"]
        if label in native_cases:
            case = native_cases[label]
            assert selection["expected_outpoint"] == case["outpoint"]
            assert selection["destination_script_hex"] == case["destination_script_hex"]
            assert branch == case["requested_branch"]
            assert fresh["transaction"]["unsigned_txid"] == case["txid"]
        else:
            assert label == "mature-owner-alternative-v2"
            assert selection["expected_outpoint"] == native["mature_owner_alternative"]["outpoint"]
        reviews.append({"label": label, "requested_branch": branch,
                        "subject_digest": fresh["subject_digest"],
                        "unsigned_intent_digest": fresh["unsigned_intent_digest"],
                        "conditional_fee_sats": 1000, "fresh_complete_review_matches": True})

        unsigned, signed = by_name[label + "-unsigned"], by_name[label + "-signed"]
        assert unsigned["unsigned_intent_digest"] == signed["unsigned_intent_digest"]
        assert unsigned["subject_digest"] != signed["subject_digest"]
        assert unsigned["signing_metadata"]["signature_entries"] == 0
        signed_fields = fields((vectors / (label + "-signed.lpsbt")).read_bytes())
        signatures = {key[1:].hex(): value for key, value in signed_fields.items() if key[0] == 2}
        assert len(signatures) == (1 if branch == "owner" else 2)
        if branch == "owner":
            assert set(signatures) == {policy["owner_pubkey_hex"]}
        else:
            assert set(signatures).issubset(set(policy["recovery_pubkeys_hex"]))
            partials = []
            for suffix in ("partial-a", "partial-b"):
                partial = by_name[label + "-" + suffix]
                assert partial["unsigned_intent_digest"] == unsigned["unsigned_intent_digest"]
                assert partial["signing_metadata"]["signature_entries"] == 1
                partial_fields = fields((vectors / (label + "-" + suffix + ".lpsbt")).read_bytes())
                partial_signatures = {key[1:].hex(): value for key, value in partial_fields.items() if key[0] == 2}
                assert len(partial_signatures) == 1
                partials.append(partial_signatures)
            assert set(partials[0]).isdisjoint(partials[1])
            assert {**partials[0], **partials[1]} == signatures
            partial_groups.append({"label": label, "two_distinct_policy_key_entries": True,
                                   "partial_signatures_exactly_preserved_in_combination": True,
                                   "signature_validity_reverified": False})
        pairs.append({"label": label, "unsigned_and_signed_intent_match": True,
                      "exact_container_subjects_differ": True,
                      "partial_signature_entries": len(signatures)})

        raw_tx = bytes.fromhex((vectors / (label + ".rawtx.hex")).read_text().strip())
        parsed_tx = psbt_review._parse_transaction(raw_tx, unsigned=False)
        assert psbt_review._serialize_base(parsed_tx).hex() == unsigned["transaction"]["unsigned_base_hex"]
        transaction_id = psbt_review._txid(psbt_review._serialize_base(parsed_tx))
        stack = witness_stack(raw_tx)
        assert stack[-1].hex() == policy["witness_script_hex"]
        expected_selector = b"\x01" if branch == "owner" else b""
        assert stack[-2] == expected_selector
        if branch == "owner":
            assert len(stack) == 3 and stack[0] == signatures[policy["owner_pubkey_hex"]]
        else:
            ordered_sigs = [signatures[key] for key in policy["recovery_pubkeys_hex"] if key in signatures]
            assert len(stack) == 5 and stack[0] == b"" and stack[1:3] == ordered_sigs
        for value in signatures.values():
            psbt_review._der_shape(value)
            assert value[-1] == 1
        if label in native_cases:
            assert transaction_id == native_cases[label]["txid"]
            assert stack[-2].hex() == native_cases[label]["witness_selector_hex"]
            assert len(stack) == native_cases[label]["witness_items"]
        else:
            assert transaction_id == native["mature_owner_alternative"]["txid"]
        raw_cases.append({"label": label, "txid": transaction_id,
                          "final_witness_selector_hex": stack[-2].hex(),
                          "witness_items": len(stack),
                          "script_and_signature_bytes_match_public_container": True,
                          "same_unsigned_base_bytes": True,
                          "owner_signatures_and_script_execution_reverified": False})
    assert len(reviews) == len(pairs) == len(raw_cases) == 6 and len(partial_groups) == 3

    advisory = vectors / "recovery-intent-advisory"
    certificate = load(advisory / "certificate.json")
    record = load(advisory / "record.json")
    registry = load(advisory / "registry.json")
    context = load(advisory / "context.json")
    trusted = native["recovery_advisory"]["report"]["trusted_registry_digest"]
    assert naza_attest.registry_digest(registry) == trusted
    assert load(advisory / "manifest.json") == manifest
    hybrid = []
    for stage in ("unsigned", "signed"):
        raw = (vectors / ("recovery-v2-" + stage + ".lpsbt")).read_bytes()
        actual = psbt_advisory.verify_binding(raw, manifest, encoding="binary",
                    expected_manifest_digest=manifest_digest, certificate=certificate,
                    record=record, registry=registry, trusted_registry_digest=trusted,
                    expected_context=context, current_height=native["final_height"])
        assert actual == load(advisory / (stage + "-verification.json"))
        assert actual == native["recovery_advisory"][stage + "_verification"]
        assert actual["status"] == "AUTHENTICATED_INTENT_ADVISORY"
        assert actual["certificate_verification"]["provenance"] == "SIMULATED"
        assert not actual["spending_authority"] and not actual["consensus_authority"]
        hybrid.append({"stage": stage, "result": actual})

    receipt = load(advisory / "anchor-receipt.json")
    cert_hash = sha(advisory / "certificate.json")
    assert cert_hash == receipt["certificate_sha256"] == native["recovery_advisory"]["certificate_sha256"]
    anchor = by_name["recovery-advisory-anchor-v2"]
    assert anchor["transaction"]["unsigned_txid"] == receipt["anchor_txid"]
    assert receipt["acknowledged_txid"] == by_name["recovery-v2-unsigned"]["transaction"]["unsigned_txid"]
    payload = (b"\x6a\x24NZAR" + bytes.fromhex(cert_hash)).hex()
    outputs = anchor["transaction"]["outputs"]
    matched = [out for out in outputs if out["script_pubkey_hex"] == payload]
    assert len(matched) == 1 and matched[0]["amount_sats"] == 0
    assert receipt["script_pubkey"] == payload
    proof = bytes.fromhex(receipt["txoutproof"])
    assert len(proof) > 80
    assert psbt_review._txid(proof[:80]) == receipt["blockhash"] == native["final_tip"]
    assert receipt["height"] == native["final_height"]

    after = {name: sha(ROOT / name) for name in before}
    assert before == after
    assert all(not path.is_symlink() for path in vectors.rglob("*"))
    file_entries = [{"relative_path": str(path.relative_to(vectors)), "bytes": path.stat().st_size,
                     "sha256": sha(path)} for path in sorted(vectors.rglob("*")) if path.is_file()]
    public_copy_report = None
    if public_vector_copy is not None:
        public_copy = psbt_review._safe_path(Path(public_vector_copy))
        assert public_copy.is_relative_to(ROOT)
        for entry in file_entries:
            copied = public_copy / entry["relative_path"]
            assert not copied.is_symlink()
            assert copied.stat().st_size == entry["bytes"]
            assert sha(copied) == entry["sha256"]
        index = load(public_copy / "index.json")
        assert index["canonical_native_report_sha256"] == sha(report_path)
        assert index["manifest_digest"] == manifest_digest and index["policy_digest"] == policy_digest
        expected_sources = {entry["relative_path"]: vectors / entry["relative_path"] for entry in file_entries}
        activation_bundle = psbt_review._safe_path(Path(native["naza"]["public_bundle"]))
        assert activation_bundle.is_relative_to(ROOT)
        activation_files = [path for path in activation_bundle.rglob("*") if path.is_file()]
        assert len(activation_files) == 6
        assert all(not path.is_symlink() for path in activation_files)
        for path in activation_files:
            expected_sources["activation-advisory/" + str(path.relative_to(activation_bundle))] = path
        assert {entry["path"] for entry in index["files"]} == set(expected_sources)
        assert index["file_count"] == len(index["files"]) == len(expected_sources) == 89
        for entry in index["files"]:
            original = expected_sources[entry["path"]]
            assert ROOT / entry["original_project_path"] == original
            copied = psbt_review._safe_path(public_copy / entry["path"])
            assert copied.stat().st_size == original.stat().st_size == entry["bytes"]
            assert sha(copied) == sha(original) == entry["sha256"]
        public_copy_report = {"directory": str(public_copy), "matched_original_vector_files": len(file_entries),
                              "matched_activation_advisory_files": 6, "all_indexed_files": 89,
                              "index_sha256": sha(public_copy / "index.json"),
                              "all_original_public_bytes_match": True}
    result = {
        "schema": "bitcoin-innovation-lab/recovery-independent-revalidation/v1",
        "success": True,
        "source_report": str(report_path), "source_report_sha256": sha(report_path),
        "vector_directory": str(vectors), "recorded_verification_height": native["final_height"],
        "manifest_digest": manifest_digest, "policy_digest": policy_digest,
        "verification_method_sha256": sha(Path(__file__)),
        "source_module_sha256": before, "source_modules_unchanged": True,
        "summary": {"containers": 19, "private_v0": sum(x["psbt_version"] == 0 for x in results),
                    "private_v2": sum(x["psbt_version"] == 2 for x in results),
                    "complete_recovery_reviews": 6, "unsigned_signed_pairs": 6,
                    "two_key_partial_groups": 3, "raw_sweep_witness_shapes": 6,
                    "actual_hybrid_bindings": 2, "public_files": len(file_entries)},
        "containers": results, "recovery_reviews": reviews, "unsigned_signed_pairs": pairs,
        "partial_signature_metadata_groups": partial_groups, "raw_sweep_transactions": raw_cases,
        "hybrid_bindings": hybrid,
        "certificate_commitment": {"certificate_exact_file_sha256": cert_hash,
                    "anchor_txid": receipt["anchor_txid"], "blockhash": receipt["blockhash"],
                    "exact_zero_value_NZAR_output": True, "proof_header_hash_matches": True,
                    "full_merkle_proof_reverified": False, "current_chain_membership_queried": False},
        "public_files": file_entries, "public_copy_verification": public_copy_report,
        "limits": ["Replays the explicit selections recorded by the local native run; does not establish their external trust origin",
                   "No node RPC, chain replay, live maturity, unspent query or full Merkle verification",
                   "Raw witness shapes and signature bytes were checked; owner ECDSA signatures and scripts were not executed again",
                   "Hybrid advisory signatures were actually verified using recorded trusted registry/context and height",
                   "NAZA source is SIMULATED; the original model was not executed",
                   "No spending, consensus or broadcast authority is conferred"],
    }
    with output_path.open("x", encoding="utf-8") as handle:
        handle.write(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"report": str(output_path), "sha256": sha(output_path), "summary": result["summary"]}, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_report", type=Path)
    parser.add_argument("output", type=Path, help="New offline verification report path")
    parser.add_argument("--public-vector-copy", type=Path)
    parser.add_argument("--vectors", type=Path, help="Explicit relocated public vector directory")
    args = parser.parse_args()
    run(args.source_report, args.output, args.public_vector_copy, args.vectors)
