// Copyright (c) 2026 The Bitcoin Innovation Lab contributors
// Distributed under the MIT software license, see the accompanying COPYING.
#include <consensus/labsplit.h>
#include <consensus/validation.h>
#include <hash.h>
#include <psbt.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <boost/test/unit_test.hpp>

namespace {
const uint256 DOMAIN{"72ac0cbf6254aa893347d27393edeb10af28b14fc4184ae874be032192ac7850"};
CMutableTransaction ExampleTx()
{
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0}, CScript{}, 0xfffffffe);
    tx.vout.emplace_back(1000, CScript{} << OP_TRUE);
    return tx;
}
uint256 ExpectedDomain(const uint256& base, SigVersion version)
{
    return (TaggedHash("BitcoinInnovationLab/HistorySplit/Sig/v1") << DOMAIN << static_cast<uint8_t>(version) << base).GetSHA256();
}
}

BOOST_FIXTURE_TEST_SUITE(labsplit_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(base_serialization_and_identity)
{
    CMutableTransaction plain = ExampleTx();
    CMutableTransaction domain = plain;
    domain.split_domain = DOMAIN;
    for (const auto params : {TX_NO_WITNESS, TX_WITH_WITNESS}) {
        DataStream stream;
        stream << params(domain);
        CMutableTransaction decoded;
        stream >> params(decoded);
        BOOST_CHECK(stream.empty());
        BOOST_CHECK(decoded.split_domain == DOMAIN);
        BOOST_CHECK(CTransaction(decoded).Equals(CTransaction(domain)));
    }
    const CTransaction immutable{domain};
    BOOST_CHECK(immutable.GetHash() != CTransaction(plain).GetHash());
    BOOST_CHECK(immutable.GetWitnessHash() != CTransaction(plain).GetWitnessHash());
    BOOST_CHECK(CMutableTransaction(immutable).split_domain == DOMAIN);
    BOOST_CHECK_EQUAL(GetTransactionWeight(immutable) - GetTransactionWeight(CTransaction(plain)), 34 * 4);
    BOOST_CHECK(!immutable.Equals(CTransaction(plain)));
}

BOOST_AUTO_TEST_CASE(reject_null_and_unknown_envelopes)
{
    auto tx = ExampleTx();
    tx.split_domain = DOMAIN;
    DataStream encoded;
    encoded << TX_WITH_WITNESS(tx);
    std::vector<std::byte> bytes(encoded.begin(), encoded.end());
    std::fill(bytes.end() - 36, bytes.end() - 4, std::byte{0});
    SpanReader null_reader{bytes};
    CMutableTransaction decoded;
    BOOST_CHECK_THROW(null_reader >> TX_WITH_WITNESS(decoded), std::ios_base::failure);
    bytes[5] = std::byte{4};
    SpanReader unknown_reader{bytes};
    BOOST_CHECK_THROW(unknown_reader >> TX_WITH_WITNESS(decoded), std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(ecdsa_modes_cache_and_single_one)
{
    const CScript script{CScript{} << OP_TRUE};
    const auto plain = ExampleTx();
    auto domain = plain;
    domain.split_domain = DOMAIN;
    for (const auto version : {SigVersion::BASE, SigVersion::WITNESS_V0}) {
        for (const int hash_type : std::array<int, 6>{SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE,
                                   SIGHASH_ALL | SIGHASH_ANYONECANPAY,
                                   SIGHASH_NONE | SIGHASH_ANYONECANPAY,
                                   SIGHASH_SINGLE | SIGHASH_ANYONECANPAY}) {
            const auto base = SignatureHash(script, plain, 0, hash_type, 2000, version);
            SigHashCache cache;
            const auto fork = SignatureHash(script, domain, 0, hash_type, 2000, version, nullptr, &cache);
            BOOST_CHECK(fork == ExpectedDomain(base, version));
            BOOST_CHECK(fork != base);
            BOOST_CHECK(SignatureHash(script, domain, 0, hash_type, 2000, version, nullptr, &cache) == fork);
        }
    }
    auto no_output = plain;
    no_output.vout.clear();
    BOOST_CHECK(SignatureHash(script, no_output, 0, SIGHASH_SINGLE, 2000, SigVersion::BASE) == uint256::ONE);
    no_output.split_domain = DOMAIN;
    BOOST_CHECK_EQUAL(ExpectedDomain(uint256::ONE, SigVersion::BASE).GetHex(), "052f7b1edee575264327bb20e2b5dc97018665362006f36266c0d429762ac791");
    BOOST_CHECK(SignatureHash(script, no_output, 0, SIGHASH_SINGLE, 2000, SigVersion::BASE) == ExpectedDomain(uint256::ONE, SigVersion::BASE));
}

BOOST_AUTO_TEST_CASE(schnorr_key_and_script_modes)
{
    const auto plain = ExampleTx();
    auto domain = plain;
    domain.split_domain = DOMAIN;
    PrecomputedTransactionData base_cache, domain_cache;
    base_cache.Init(plain, {CTxOut{2000, CScript{} << OP_TRUE}}, true);
    domain_cache.Init(domain, {CTxOut{2000, CScript{} << OP_TRUE}}, true);
    for (const auto version : {SigVersion::TAPROOT, SigVersion::TAPSCRIPT}) {
        for (const uint8_t hash_type : {0, 1, 2, 3, 0x81, 0x82, 0x83}) {
            ScriptExecutionData execution;
            execution.m_annex_init = true;
            execution.m_annex_present = false;
            execution.m_tapleaf_hash_init = true;
            execution.m_tapleaf_hash = uint256::ONE;
            execution.m_codeseparator_pos_init = true;
            execution.m_codeseparator_pos = 0xffffffff;
            uint256 base, fork;
            BOOST_REQUIRE(SignatureHashSchnorr(base, execution, plain, 0, hash_type, version, base_cache, MissingDataBehavior::FAIL));
            BOOST_REQUIRE(SignatureHashSchnorr(fork, execution, domain, 0, hash_type, version, domain_cache, MissingDataBehavior::FAIL));
            BOOST_CHECK(fork == ExpectedDomain(base, version));
            BOOST_CHECK(fork != base);
        }
    }
}

BOOST_AUTO_TEST_CASE(activation_and_anchor)
{
    auto plain = ExampleTx();
    auto domain = plain;
    domain.split_domain = DOMAIN;
    Consensus::Params params{};
    params.lab_split = Consensus::LabSplitParams{2, uint256::ONE, DOMAIN};
    BOOST_CHECK(LabSplitDomainValid(CTransaction(plain), params, 1));
    BOOST_CHECK(!LabSplitDomainValid(CTransaction(domain), params, 1));
    BOOST_CHECK(!LabSplitDomainValid(CTransaction(plain), params, 2));
    BOOST_CHECK(LabSplitDomainValid(CTransaction(domain), params, 2));
    uint256 hash = uint256::ONE;
    CBlockIndex anchor;
    anchor.nHeight = 1;
    anchor.phashBlock = &hash;
    BOOST_CHECK(LabSplitAncestorValid(params, &anchor));
    hash = DOMAIN;
    BOOST_CHECK(!LabSplitAncestorValid(params, &anchor));
    anchor.nHeight = 0;
    BOOST_CHECK(LabSplitAncestorValid(params, &anchor));
}

BOOST_AUTO_TEST_CASE(reject_domain_psbt_without_context)
{
    auto tx = ExampleTx();
    tx.split_domain = DOMAIN;
    BOOST_CHECK_THROW(PartiallySignedTransaction(tx, 0), std::ios_base::failure);
    BOOST_CHECK_THROW(PartiallySignedTransaction(tx, 2), std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(private_psbt_versions_roundtrip_and_identity)
{
    const LabSplitPSBTContext context{1, 104, uint256::ONE, DOMAIN};
    auto tx = ExampleTx();
    tx.split_domain = DOMAIN;
    for (const uint32_t version : {0, 2}) {
        PartiallySignedTransaction original(tx, version, context);
        DataStream stream;
        stream << original;
        BOOST_CHECK_EQUAL(std::to_integer<unsigned char>(stream[0]), 'l');
        BOOST_CHECK_EQUAL(std::to_integer<unsigned char>(stream[4]), 0xff);
        PartiallySignedTransaction decoded(deserialize, stream);
        BOOST_CHECK(stream.empty());
        BOOST_REQUIRE(decoded.m_lab_split == context);
        BOOST_REQUIRE(decoded.GetUnsignedTx());
        BOOST_CHECK(CTransaction(*decoded.GetUnsignedTx()).Equals(CTransaction(tx)));
        BOOST_CHECK(decoded.GetUniqueID() == original.GetUniqueID());
        PartiallySignedTransaction copied = decoded;
        BOOST_CHECK(copied.m_lab_split == context);
        auto changed = copied;
        changed.m_lab_split->chain_id = uint256::ONE;
        BOOST_CHECK(changed.GetUniqueID() != original.GetUniqueID());
    }
    DataStream context_bytes;
    context_bytes << context;
    BOOST_CHECK_EQUAL(context_bytes.size(), 69);
    BOOST_CHECK_EQUAL(std::to_integer<unsigned char>(context_bytes[1]), 104);
    BOOST_CHECK_EQUAL(std::to_integer<unsigned char>(context_bytes[5]), 1);
}

BOOST_AUTO_TEST_CASE(private_psbt_magic_context_and_reserved_namespace)
{
    const LabSplitPSBTContext context{1, 104, uint256::ONE, DOMAIN};
    auto tx = ExampleTx();
    tx.split_domain = DOMAIN;
    for (const uint32_t version : {0, 2}) {
        PartiallySignedTransaction original(tx, version, context);
        DataStream encoded;
        encoded << original;
        std::vector<std::byte> bytes(encoded.begin(), encoded.end());
        for (size_t i = 0; i < 5; ++i) bytes[i] = std::byte{PSBT_MAGIC_BYTES[i]};
        SpanReader downgraded{bytes};
        BOOST_CHECK_THROW(PartiallySignedTransaction(deserialize, downgraded), std::ios_base::failure);

        DataStream context_field;
        context_field << LAB_PSBT_CONTEXT_KEY;
        SerializeToVector(context_field, context);
        bytes.assign(encoded.begin(), encoded.end());
        const auto location = std::search(bytes.begin(), bytes.end(), context_field.begin(), context_field.end());
        BOOST_REQUIRE(location != bytes.end());
        bytes.erase(location, location + context_field.size());
        SpanReader missing_context{bytes};
        BOOST_CHECK_THROW(PartiallySignedTransaction(deserialize, missing_context), std::ios_base::failure);

        bytes.assign(encoded.begin(), encoded.end());
        auto key_location = std::search(bytes.begin(), bytes.end(), context_field.begin(), context_field.begin() + 24);
        BOOST_REQUIRE(key_location != bytes.end());
        *(key_location + 23) = std::byte{2}; // Unknown subtype in the reserved namespace.
        SpanReader unknown_subtype{bytes};
        BOOST_CHECK_THROW(PartiallySignedTransaction(deserialize, unknown_subtype), std::ios_base::failure);

        bytes.assign(encoded.begin(), encoded.end());
        auto value_location = std::search(bytes.begin(), bytes.end(), context_field.begin(), context_field.end());
        *(value_location + 25) = std::byte{2}; // Unsupported context version.
        SpanReader bad_version{bytes};
        BOOST_CHECK_THROW(PartiallySignedTransaction(deserialize, bad_version), std::ios_base::failure);
    }
    auto bad_context = context;
    bad_context.activation_height = 2147483647U;
    BOOST_CHECK_THROW(PartiallySignedTransaction(tx, 0, bad_context), std::ios_base::failure);
    bad_context = context;
    bad_context.anchor.SetNull();
    BOOST_CHECK_THROW(PartiallySignedTransaction(tx, 2, bad_context), std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(private_psbt_merge_context_is_atomic)
{
    const LabSplitPSBTContext context{1, 104, uint256::ONE, DOMAIN};
    auto tx = ExampleTx();
    tx.split_domain = DOMAIN;
    for (const uint32_t version : {0, 2}) {
        PartiallySignedTransaction original(tx, version, context);
        PartiallySignedTransaction other = original;
        other.unknown.emplace(std::vector<unsigned char>{0x70}, std::vector<unsigned char>{1});
        other.m_lab_split->activation_height++;
        BOOST_CHECK(original.GetUniqueID() == other.GetUniqueID());
        BOOST_CHECK(!original.Merge(other));
        BOOST_CHECK(original.unknown.empty());
        BOOST_CHECK(original.m_lab_split == context);
        other.m_lab_split = context;
        other.m_lab_split->anchor = DOMAIN;
        BOOST_CHECK(!original.Merge(other));
        BOOST_CHECK(original.unknown.empty());
        other.m_lab_split = context;
        BOOST_CHECK(original.Merge(other));
        BOOST_CHECK_EQUAL(original.unknown.size(), 1);
    }
}

BOOST_AUTO_TEST_CASE(private_psbt_funding_evidence_consistency)
{
    const LabSplitPSBTContext context{1, 104, uint256::ONE, DOMAIN};
    auto funding = ExampleTx();
    auto tx = ExampleTx();
    tx.split_domain = DOMAIN;
    tx.vin[0].prevout = COutPoint{funding.GetHash(), 0};
    for (const uint32_t version : {0, 2}) {
        PartiallySignedTransaction psbt(tx, version, context);
        psbt.inputs[0].non_witness_utxo = MakeTransactionRef(funding);
        psbt.inputs[0].witness_utxo = funding.vout[0];
        BOOST_CHECK(psbt.CheckLabSplitConsistency());
        psbt.inputs[0].witness_utxo.nValue++;
        BOOST_CHECK(!psbt.CheckLabSplitConsistency());
        BOOST_CHECK(!psbt.GetUnsignedTx());
        psbt.inputs[0].witness_utxo = funding.vout[0];
        psbt.inputs[0].prev_out++;
        BOOST_CHECK(!psbt.CheckLabSplitConsistency());
        psbt.inputs[0].prev_out = 0;
        auto foreign_funding = funding;
        foreign_funding.split_domain = uint256::ONE;
        psbt.inputs[0].prev_txid = foreign_funding.GetHash();
        psbt.inputs[0].non_witness_utxo = MakeTransactionRef(foreign_funding);
        BOOST_CHECK(!psbt.CheckLabSplitConsistency());
        foreign_funding.split_domain = DOMAIN;
        psbt.inputs[0].prev_txid = foreign_funding.GetHash();
        psbt.inputs[0].non_witness_utxo = MakeTransactionRef(foreign_funding);
        BOOST_CHECK(psbt.CheckLabSplitConsistency());
    }
}

BOOST_AUTO_TEST_CASE(private_psbt_invalid_final_script_is_not_complete)
{
    const LabSplitPSBTContext context{1, 104, uint256::ONE, DOMAIN};
    auto funding = ExampleTx();
    funding.vout[0].scriptPubKey = CScript{} << OP_FALSE;
    auto tx = ExampleTx();
    tx.split_domain = DOMAIN;
    tx.vin[0].prevout = COutPoint{funding.GetHash(), 0};
    for (const uint32_t version : {0, 2}) {
        PartiallySignedTransaction psbt(tx, version, context);
        psbt.inputs[0].non_witness_utxo = MakeTransactionRef(funding);
        psbt.inputs[0].final_script_sig = CScript{} << OP_TRUE;
        CMutableTransaction result;
        BOOST_CHECK(!FinalizeAndExtractPSBT(psbt, result));
    }
}

BOOST_AUTO_TEST_CASE(legacy_empty_input_psbt_roundtrip)
{
    for (const uint32_t version : {0, 2}) {
        CMutableTransaction tx;
        tx.vout.emplace_back(1000, CScript{} << OP_TRUE);
        tx.vout.emplace_back(2000, CScript{} << OP_TRUE);
        PartiallySignedTransaction original(tx, version);
        DataStream stream;
        stream << original;
        PartiallySignedTransaction decoded(deserialize, stream);
        BOOST_CHECK(stream.empty());
        const auto restored = decoded.GetUnsignedTx();
        BOOST_REQUIRE(restored.has_value());
        BOOST_CHECK(CTransaction(*restored).Equals(CTransaction(tx)));
        BOOST_CHECK(restored->split_domain.IsNull());
    }
}

BOOST_AUTO_TEST_SUITE_END()
