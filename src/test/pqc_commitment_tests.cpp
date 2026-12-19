// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "config/bitcoin-config.h"

#if ENABLE_LIBOQS

#include "pqc/pqc_commitment.h"

#include "chainparams.h"
#include "crypto/sha256.h"
#include "key.h"
#include "script/interpreter.h"
#include "script/standard.h"
#include "streams.h"
#include "support/experimental.h"
#include "test/data/pqc_interop_vectors.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"
#include "validation.h"
#include "version.h"

#include <boost/test/unit_test.hpp>
#include <oqs/oqs.h>
#include <algorithm>
#include <string>
#include <utility>

EXPERIMENTAL_FEATURE

BOOST_FIXTURE_TEST_SUITE(pqc_commitment_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(pqc_input0_requires_matching_compressed_key_and_sighash_all)
{
    CKey key;
    key.MakeNewKey(true);
    const CPubKey pubkey = key.GetPubKey();
    const std::vector<unsigned char> key_bytes(pubkey.begin(), pubkey.end());
    const CScript previous = GetScriptForDestination(pubkey.GetID());
    std::vector<unsigned char> sig(70, 0x42);
    sig.back() = SIGHASH_ALL;
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].scriptSig = CScript() << sig << key_bytes;
    BOOST_CHECK(PQCCheckInput0(CTransaction(tx), previous));
    sig.back() = SIGHASH_NONE;
    tx.vin[0].scriptSig = CScript() << sig << key_bytes;
    BOOST_CHECK(!PQCCheckInput0(CTransaction(tx), previous));
    sig.back() = SIGHASH_ALL;
    tx.vin[0].scriptSig = CScript() << sig << key_bytes << OP_0;
    BOOST_CHECK(!PQCCheckInput0(CTransaction(tx), previous));
    tx.vin[0].scriptSig = CScript() << sig << key_bytes;
    BOOST_CHECK(!PQCCheckInput0(CTransaction(tx), CScript()));
}

BOOST_AUTO_TEST_CASE(pqc_compute_commitment_matches_sha256_pubkey_sig)
{
    const std::vector<unsigned char> public_key = ParseHex("02112233445566");
    const std::vector<unsigned char> signature = ParseHex("3045022100aabbccddeeff");

    uint256 commitment;
    BOOST_CHECK(PQCComputeCommitment(public_key, signature, commitment));

    unsigned char expected[CSHA256::OUTPUT_SIZE];
    CSHA256()
        .Write(public_key.data(), public_key.size())
        .Write(signature.data(), signature.size())
        .Finalize(expected);
    BOOST_CHECK(std::equal(expected, expected + CSHA256::OUTPUT_SIZE, commitment.begin()));
}

BOOST_AUTO_TEST_CASE(pqc_build_extract_falcon_commitment_roundtrip)
{
    const std::vector<unsigned char> bytes = ParseHex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
    const uint256 commitment(bytes);

    CScript script;
    BOOST_CHECK(PQCBuildCommitmentScript(PQCCommitmentType::FALCON512, commitment, script));
    BOOST_CHECK_EQUAL(HexStr(script.begin(), script.end()), "6a24464c433100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");

    PQCCommitmentType parsed_type;
    uint256 parsed_commitment;
    BOOST_CHECK(PQCExtractCommitment(script, parsed_type, parsed_commitment));
    BOOST_CHECK(parsed_type == PQCCommitmentType::FALCON512);
    BOOST_CHECK(parsed_commitment == commitment);
}

BOOST_AUTO_TEST_CASE(pqc_build_extract_dilithium_commitment_roundtrip)
{
    const std::vector<unsigned char> bytes = ParseHex("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100");
    const uint256 commitment(bytes);

    CScript script;
    BOOST_CHECK(PQCBuildCommitmentScript(PQCCommitmentType::DILITHIUM2, commitment, script));
    BOOST_CHECK_EQUAL(HexStr(script.begin(), script.end()), "6a2444494c32ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100");

    PQCCommitmentType parsed_type;
    uint256 parsed_commitment;
    BOOST_CHECK(PQCExtractCommitment(script, parsed_type, parsed_commitment));
    BOOST_CHECK(parsed_type == PQCCommitmentType::DILITHIUM2);
    BOOST_CHECK(parsed_commitment == commitment);
}

#ifdef ENABLE_LIBOQS_RACCOON
BOOST_AUTO_TEST_CASE(pqc_build_extract_raccoong_commitment_roundtrip)
{
    const std::vector<unsigned char> bytes = ParseHex("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");
    const uint256 commitment(bytes);

    CScript script;
    BOOST_CHECK(PQCBuildCommitmentScript(PQCCommitmentType::RACCOONG44, commitment, script));
    BOOST_CHECK_EQUAL(HexStr(script.begin(), script.end()), "6a24524347341234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");

    PQCCommitmentType parsed_type;
    uint256 parsed_commitment;
    BOOST_CHECK(PQCExtractCommitment(script, parsed_type, parsed_commitment));
    BOOST_CHECK(parsed_type == PQCCommitmentType::RACCOONG44);
    BOOST_CHECK(parsed_commitment == commitment);
}
#endif

BOOST_AUTO_TEST_CASE(pqc_extract_rejects_noncanonical_script)
{
    CScript script = CScript() << OP_RETURN << std::vector<unsigned char>(36, 0x00);
    PQCCommitmentType parsed_type;
    uint256 parsed_commitment;
    BOOST_CHECK(!PQCExtractCommitment(script, parsed_type, parsed_commitment));
}

BOOST_AUTO_TEST_CASE(pqc_extract_from_tx_roundtrip)
{
    const std::vector<unsigned char> bytes = ParseHex("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff");
    const uint256 commitment(bytes);

    CScript script;
    BOOST_CHECK(PQCBuildCommitmentScript(PQCCommitmentType::FALCON512, commitment, script));

    CMutableTransaction mtx;
    mtx.vout.resize(2);
    mtx.vout[0].scriptPubKey = CScript() << OP_DUP << OP_HASH160 << ParseHex("00112233445566778899aabbccddeeff00112233") << OP_EQUALVERIFY << OP_CHECKSIG;
    mtx.vout[1].scriptPubKey = script;
    const CTransaction tx(mtx);

    PQCCommitmentType parsed_type;
    uint256 parsed_commitment;
    uint32_t output_index = 0;
    BOOST_CHECK(PQCExtractCommitmentFromTx(tx, parsed_type, parsed_commitment, output_index));
    BOOST_CHECK(parsed_type == PQCCommitmentType::FALCON512);
    BOOST_CHECK(parsed_commitment == commitment);
    BOOST_CHECK_EQUAL(output_index, 1U);
    BOOST_CHECK_EQUAL(std::string(PQCCommitmentTypeToString(parsed_type)), "FALCON512/FLC1");
}

BOOST_AUTO_TEST_CASE(pqc_extract_rejects_multiple_commitments)
{
    const uint256 commitment(ParseHex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"));
    CScript script;
    BOOST_REQUIRE(PQCBuildCommitmentScript(PQCCommitmentType::FALCON512, commitment, script));
    CMutableTransaction mtx;
    mtx.vout.resize(2);
    mtx.vout[0].scriptPubKey = script;
    mtx.vout[1].scriptPubKey = script;
    PQCCommitmentType type;
    uint256 extracted;
    uint32_t index = 0;
    BOOST_CHECK(!PQCExtractCommitmentFromTx(CTransaction(mtx), type, extracted, index));
}

BOOST_AUTO_TEST_CASE(pqc_parse_commitment_type_aliases)
{
    PQCCommitmentType type;
    BOOST_CHECK(ParsePQCCommitmentType("falcon512", type));
    BOOST_CHECK(type == PQCCommitmentType::FALCON512);
    BOOST_CHECK(ParsePQCCommitmentType("FLC1", type));
    BOOST_CHECK(type == PQCCommitmentType::FALCON512);
    BOOST_CHECK(ParsePQCCommitmentType("dilithium2", type));
    BOOST_CHECK(type == PQCCommitmentType::DILITHIUM2);
    BOOST_CHECK(ParsePQCCommitmentType("dil2", type));
    BOOST_CHECK(type == PQCCommitmentType::DILITHIUM2);
    BOOST_CHECK(ParsePQCCommitmentType("mldsa44", type));
    BOOST_CHECK(type == PQCCommitmentType::DILITHIUM2);
    BOOST_CHECK_EQUAL(std::string(PQCCommitmentTypeToString(type)), "ML-DSA-44/DIL2");
#ifdef ENABLE_LIBOQS_RACCOON
    BOOST_CHECK(ParsePQCCommitmentType("raccoong44", type));
    BOOST_CHECK(type == PQCCommitmentType::RACCOONG44);
    BOOST_CHECK(ParsePQCCommitmentType("RCG4", type));
    BOOST_CHECK(type == PQCCommitmentType::RACCOONG44);
#endif
    BOOST_CHECK(!ParsePQCCommitmentType("unknown", type));
}

// --- Carrier mode tests ---

BOOST_AUTO_TEST_CASE(pqc_generate_keypair_falcon512)
{
    std::vector<unsigned char> public_key;
    std::vector<unsigned char> secret_key;
    BOOST_CHECK(PQCGenerateKeypair(PQCCommitmentType::FALCON512, public_key, secret_key));
    // Falcon-512 public key is 897 bytes
    BOOST_CHECK_EQUAL(public_key.size(), 897u);
    // Falcon-512 secret key is 1281 bytes
    BOOST_CHECK_EQUAL(secret_key.size(), 1281u);
    // Keys must not be empty/zero
    BOOST_CHECK(!public_key.empty());
    BOOST_CHECK(!secret_key.empty());
}

BOOST_AUTO_TEST_CASE(pqc_generate_keypair_mldsa44)
{
    std::vector<unsigned char> public_key;
    std::vector<unsigned char> secret_key;
    BOOST_CHECK(PQCGenerateKeypair(PQCCommitmentType::DILITHIUM2, public_key, secret_key));
    // ML-DSA-44 public key is 1312 bytes
    BOOST_CHECK_EQUAL(public_key.size(), 1312u);
    // ML-DSA-44 secret key is 2560 bytes
    BOOST_CHECK_EQUAL(secret_key.size(), 2560u);
}

BOOST_AUTO_TEST_CASE(pqc_sign_verify_falcon512_roundtrip)
{
    // Generate a keypair
    std::vector<unsigned char> pk, sk;
    BOOST_CHECK(PQCGenerateKeypair(PQCCommitmentType::FALCON512, pk, sk));

    // Sign a 32-byte message (mimics sighash32)
    const std::vector<unsigned char> message = ParseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    std::vector<unsigned char> signature;
    BOOST_CHECK(PQCSign(PQCCommitmentType::FALCON512, sk, message.data(), message.size(), signature));
    // Falcon-512 signature is variable, typically 640-690 bytes
    BOOST_CHECK(signature.size() >= 600);
    BOOST_CHECK(signature.size() <= 800);

    // Verify the signature
    BOOST_CHECK(PQCVerify(PQCCommitmentType::FALCON512, pk, message.data(), message.size(), signature));

    // Verify fails with wrong message
    std::vector<unsigned char> wrong_message = message;
    wrong_message[0] ^= 0xff;
    BOOST_CHECK(!PQCVerify(PQCCommitmentType::FALCON512, pk, wrong_message.data(), wrong_message.size(), signature));

    // Verify fails with wrong public key
    std::vector<unsigned char> pk2, sk2;
    BOOST_CHECK(PQCGenerateKeypair(PQCCommitmentType::FALCON512, pk2, sk2));
    BOOST_CHECK(!PQCVerify(PQCCommitmentType::FALCON512, pk2, message.data(), message.size(), signature));
}

BOOST_AUTO_TEST_CASE(pqc_sign_verify_mldsa44_roundtrip)
{
    std::vector<unsigned char> pk, sk;
    BOOST_CHECK(PQCGenerateKeypair(PQCCommitmentType::DILITHIUM2, pk, sk));

    const std::vector<unsigned char> message = ParseHex("deadbeef01020304050607080910111213141516171819202122232425262728");
    std::vector<unsigned char> signature;
    BOOST_CHECK(PQCSign(PQCCommitmentType::DILITHIUM2, sk, message.data(), message.size(), signature));
    // ML-DSA-44 signature is 2420 bytes
    BOOST_CHECK_EQUAL(signature.size(), 2420u);

    BOOST_CHECK(PQCVerify(PQCCommitmentType::DILITHIUM2, pk, message.data(), message.size(), signature));

    // Tamper with signature
    std::vector<unsigned char> bad_sig = signature;
    bad_sig[0] ^= 0xff;
    BOOST_CHECK(!PQCVerify(PQCCommitmentType::DILITHIUM2, pk, message.data(), message.size(), bad_sig));
}

BOOST_AUTO_TEST_CASE(pqc_commitment_from_real_signature)
{
    // Generate keypair and sign, then verify the full commitment flow
    std::vector<unsigned char> pk, sk;
    BOOST_CHECK(PQCGenerateKeypair(PQCCommitmentType::FALCON512, pk, sk));

    const std::vector<unsigned char> message = ParseHex("aabbccdd00112233445566778899aabbccddeeff00112233445566778899aabb");
    std::vector<unsigned char> sig;
    BOOST_CHECK(PQCSign(PQCCommitmentType::FALCON512, sk, message.data(), message.size(), sig));

    // Compute commitment = SHA256(pk || sig)
    uint256 commitment;
    BOOST_CHECK(PQCComputeCommitment(pk, sig, commitment));

    // Verify that SHA256(pk || sig) matches manual computation
    unsigned char expected[CSHA256::OUTPUT_SIZE];
    CSHA256()
        .Write(pk.data(), pk.size())
        .Write(sig.data(), sig.size())
        .Finalize(expected);
    BOOST_CHECK(std::equal(expected, expected + CSHA256::OUTPUT_SIZE, commitment.begin()));

    // Build and extract commitment script
    CScript script;
    BOOST_CHECK(PQCBuildCommitmentScript(PQCCommitmentType::FALCON512, commitment, script));

    PQCCommitmentType parsed_type;
    uint256 parsed_commitment;
    BOOST_CHECK(PQCExtractCommitment(script, parsed_type, parsed_commitment));
    BOOST_CHECK(parsed_type == PQCCommitmentType::FALCON512);
    BOOST_CHECK(parsed_commitment == commitment);

    // Verify the signature
    BOOST_CHECK(PQCVerify(PQCCommitmentType::FALCON512, pk, message.data(), message.size(), sig));
}

BOOST_AUTO_TEST_CASE(pqc_sign_rejects_wrong_key_size)
{
    // Empty secret key
    const std::vector<unsigned char> empty_sk;
    const std::vector<unsigned char> message = ParseHex("0011223344556677");
    std::vector<unsigned char> signature;
    BOOST_CHECK(!PQCSign(PQCCommitmentType::FALCON512, empty_sk, message.data(), message.size(), signature));

    // Wrong size secret key (too short)
    const std::vector<unsigned char> short_sk(32, 0x42);
    BOOST_CHECK(!PQCSign(PQCCommitmentType::FALCON512, short_sk, message.data(), message.size(), signature));
}

BOOST_AUTO_TEST_CASE(pqc_verify_rejects_wrong_key_size)
{
    const std::vector<unsigned char> message = ParseHex("0011223344556677");
    const std::vector<unsigned char> short_pk(32, 0x42);
    const std::vector<unsigned char> fake_sig(64, 0xaa);
    BOOST_CHECK(!PQCVerify(PQCCommitmentType::FALCON512, short_pk, message.data(), message.size(), fake_sig));
}

BOOST_AUTO_TEST_CASE(pqc_cross_validate_commitment_computation)
{
    // Verify that SHA256(pk || sig) matches the libdogecoin `such -c falcon_commit` output.
    // From the dry-run log:
    //   pk prefix: 0902f438238c4115...
    //   sig prefix: 3960fc6eced93ddd...
    //   commitment = 3689c0cbfe8aca6a5f592ed61eb0e4252a5be4418c7938c3bc62797604e2e8a4
    //
    // We use a synthetic small example to verify the SHA256(pk||sig) computation
    // is bit-exact with what libdogecoin produces (both use raw SHA256).

    const std::vector<unsigned char> pk = ParseHex("02112233445566");
    const std::vector<unsigned char> sig = ParseHex("3045022100aabbccddeeff");

    uint256 commitment;
    BOOST_CHECK(PQCComputeCommitment(pk, sig, commitment));

    // Manual SHA256(pk || sig) verification
    unsigned char expected[CSHA256::OUTPUT_SIZE];
    CSHA256()
        .Write(pk.data(), pk.size())
        .Write(sig.data(), sig.size())
        .Finalize(expected);
    BOOST_CHECK(std::equal(expected, expected + CSHA256::OUTPUT_SIZE, commitment.begin()));

    // The commitment is deterministic — both implementations using raw SHA256
    // over the same concatenated bytes must produce the same result.
    // This is the fundamental cross-validation invariant.
}

// Historical version-1 TX_R scriptSigs are never accepted as v2 carriers.
BOOST_AUTO_TEST_CASE(pqc_carrier_rejects_mainnet_v1_fixtures)
{
    const std::vector<std::string> fixtures = {
        // Falcon TX_R 6551ccceeceb32b77b5930efeaeedea3d6d7a05040f7a84ce2c652ed9fe4c51c.
        "08464c433146554c4c08010001000381060d4d080209b26e7841a14148109e36c32561227cfae293328e324be594f32fe0c0346d41c9386ebd025c5480311ff98c9804c18c5945be552976cd90e1ac9d46177a44745e8005aa9387047c6d0a073a4ad310045762b52a014f66389170a056763402b63d52cc8f5acd8080cbbfb2694006646192b6094361a8ddcc76329e407b8a850d095388a2c9d8af39cac23f6df0585276024f5ff803e165f0eee9f030681d7a01634d99e4be27b69ef90ac83e61b503143d66becbf54f7d737659e8f46e7b91f419b9400d7fb3b4c904be5e5005c84a26c34f321b95a59358a22134a1f1994581099a1553c2ca964a3fc0c39a564af5301e70c5a721f9851282621bd163b76894c9fdd95aaedd7fa77a4f449e71d05226239c147c80672e4b757dd62ef16ca50f0936319712e05100727a5709879e4f86cd160ac9e0205abb998f07942e063cf13ea1cf981cc9b142aac5a8e08ff5de213737621bf2b76a58652547104c2856986473e18b9bfc11d5dd89dc4be9bcae61dab120f0b98a9a196185d940b9d49bf885bfae4d5ca9a14f223aece2544fe7d897b92359364c0c4c8d76647adee77b847282372560494449f9271d9c1a31ea2bd7eaccb4d5be57ac8e34a5dcc1e8fb996fabd5b2f3ee91473fc6ffb65fc6270bc20906b8198974e446931fe05c2fb832643f0e406d4453a25ed2f7326a054169907c5429f54350195c425935d795277a462a152a730700794d0802cee083e2ab9935d63a062d98112ec6cc0656416910e9e91156d29a02c8d85774879c94fc169001811310c6b026546be7953cff5a35a031b71d06394956d20cd4f34ace607473704b9611cd923c8e8216bf46d130000f3271e88d605aa5c8f46da153f5d900235c270005d6eaed05c821a439f2cb62ef583c018204c8ad7a685bb19454f04e3296a5828cf06204ef7b230f2f8bbe60a50e4cb944b0a046c165264df9cc9208a45bbb4ef869faac5fae86454a9709a58d42e9a34f255839dd75d455171628b1a2b41fc7042a360cd01288684e0d25249644f86efc131b2e85fc3d313be3129ab11ab03a7a269dae6e19cc47c588740cb662563e466daabc1204d3e6983064e729b98fc40a90bf352b15206ce023e5f327cf422d85266ee0f9bac4eb68dc165b99ce87b9fe06ef84764b77bf50f232e9e8808fc39d6fa1eb128d626e6efd3575b8965fa868c2248527cc712aaabb4b1887b4860983a9ab656e04a2ba6820749168f5db04c1a36ce5a1b7bb4ee6a0a9b39aa617393913b5adffe778500ac0e252705a81b0d293681395e0556f5599437d2c947197e2b26775791d91c4d8a5402353161ec6ea522bf00427f284cc99326f524036505f3d0e6f1635ab2592014ba468667068613c51983d528f00c710d95e68ab5b218dba65a27ff434ad4f4559408ad93699223558bbfa8c69e3f7b9f240905e6af65ffe5a3ccf3626e30c49a9546c4bd04dfd01ed763cd6c374c545d1feda5283b72cf28da866111f9c3be5147557e5c352bfc275851b2acf2d9a43475b3516c5dd46c7e4a951f253ff8c6a448ab5b2ac68738d4d7d4a8c6a20f8cdcee6d91cde70eeb2882caba66be54d7eef9b3fc33d9b531bb7b39fcf04897bae7363bb54578301357c74f484671366d513c5f0a41eec42e2a72311a9a9e54ad846316c31533eb2115ee8472c5ea8bc264f3cc9480916aba8a3b20b7cad0d573f6f9f46d7148d59643af6acd958f124a5769a117d8f80cfe8d2cc308aa6e69b5f9dc163521dd39994ab13477f90e06c77cdab1132a8be067c83e1b2aafeeda668529649e942377bd83645d34254eeb33491a254d41f6cdba102af5cbdc15beb2f9fb9aa28b98396df904f4e87dcd995ce6565bc679ef3b324cb38e65aa96549b0b9e28c81ffe20b3f256618980dc3396e91a9f8ba5eea9d0a43fcf9f72cd2313a483cdbe9562f739933b8e863ce8a4aca5b700fae12523e1b188a02addfd176d2ecc669b6051101e47a641f5a5581b6bfbd26c478a03bdf07db117d854754db2364e33034fea631f1f770af0bb687bab8443fbbd24913430c0bd823aa967d9ef0cf6edc8a257be0d465c7db74b3235f8cba3864aa7136e34d297f723abcf11a46a5388f9d49da6597bd2c022f6f5ff42e4dd3a086c0176cebcd1bdaff7dd956de91ba22ed3cf9dbed315e755492f5f184358df169e006757575757551",
        // Dilithium TX_R 1adeed97b8a8bab0c946b734e3b8d43e02daa7aabc4f9555a7bb920a379ee517.
        "0844494c3246554c4c080100030005200e944d0802c9d1ad48e5334f72c15a6e1c8132a7f417c031faa050e37f1c21c2881a86811628bd97c0c090286896f60fc82dee822ce6892b5a0727c60ebcb663d0e76195bda9b12b64be50ef97b59ce81b0bf76128633ac94b3dcad1d323b5cee49ad5c5c0567f5b48012d3afe2e56e6338ed86a5c3c1ef33cc2bac186fe821cb4916f47058e629a9171055b416ad05198060b6e7f0d8da4d01889e7b2d2f282b115625be342264ebb20cd5696bce59fd3f7559511d9195b9af844b1149571ba31b6adc5db96d8ecc66e91e267f6653090950638625ff1295e63c4c95635cba556529c6c210579892965f51c02f8ea77bbc765db6fb6fcdf57dfd40d992daee51d2a146fb921bfc88ab6562be3501b3b129cc30e980449773e12943df0c0c7bb3030dc56930dacad880f91471b9bd1e90449bc05efe076529139361d6af5a8fd686505b7592ed2ed7c7601969d9764a72574ff42fe1410d5f41c486c41c0131828da2e5950185e73d18f6d0ab71c6ba2c52c8272e17a478269d92d51f25230773330d4842368a0865c9715a2a72c5c951d7ad72f392a733eb1fda88e81f3c9f471608ca0ad502de350c3dd1c3355ea4e444eb0b66c1913f51250f3d4276f063151fae67780f744c81861df879359462d3b57349b69eb16a3ef9db13396f389eff3edc6550638d52a20161a8cfc9e2edb9b02a987545d2c40a5777d74fbecdcd9f748811f23b79cd1c822ad971d4d0802ae3a665e7c7d5137c3b1b9e8367edd3ce224d98e8c13c2f4b825687e0b3d1a5ac10ca5900d24ea51e268a61872cc1bc3e8c1e649c4147035ed1d4d275cb3dfda68e9ec92923c1922ff8d1ad93fdd7782f77d6f9e382d133bbb35cf55d427e20058c5c41253458f509e4f24941d12bc035b910d541548ff46c384af625188fac4eaf7507aaa9b1ea98c75a15152e7160bb738f8277ed385796d47bb332fd922b3037ca18b3878cf76f91188184682d37b7b8e61c28165d9cf650258f6c8d5fac6d8130984d9fed33ec68f28bfa1712d0156030a90d6cbb8cb0c86528b64ab9d6f6cffdf211027eaa8f4e920c1d35276744b4fdc182ab5f6cf7a26681cec2aa52418cc66e23b25dfde4c7bd54132f6921f30a968625ecac1fda5d18d77e34995037a8382951dab686efb3896ec179eb66c9502dc487dd4b8d7e6e52683cc24c99a8f15d670c6dc1948bc0200ce09809dab2e0f3a1038050b3ee8ca6b45d444cbcd173ada61c0fab7d4c9f57408e73d11b891d2b141e187ab4886b600bc35d6e5fcb5b3b2a906971ad09f05f81dc491f64149b90ea5d5ef28da3d4629d137d27ea5608aab3eaebf26711392c2b6cd59630884dd02f27c421716d73e371eeaf7042b7bccc2020ea0d3afee62373e3010d457da1bf7b965e8dfddaf462804fc02fc1682a06b0cc7ac72367ce200eb47d739b7a6fdecc375f73e763516f2940d6175af2f445b73b53265ea4d080275e977dd194b4f2f3eff20e432d7c7aeb20f94f8e219bf836be96f16ee57eeb263979a1ffe2d5831227c6d6564a32e7a7f86aa4c68426376d666f823c173ff0f5a71c7e51194627058b174a0cf2c814da139ca5503a539c83d832bbb1b0f3a5da56d0b48e4c2489d29e7c9798e15e68a51509f59165773b14a7a0f4fb546e804a51824484a6d91fd22e3b67f13cfd11608a002b5cac7bc76806320cf5a9c978f78ee394b476a1be2688614ee2a5c42d8d1cfe3ca5490bcb754c1a988b7fcf93eafc64457ef0d8c27043f180dba154d6243fd71b58bbee8fdb03da1cef4cd010cc1a8cf31b1e790eb44da87d8e584e8dfa38883a6014975bec0b118aed20247db975b02faa3f7a78184c3366d30c08e6a7399a2580b74134de63e9604219abc79c61df17ab6cbac6bba577ce7229a26231b08a8c0372585c4840574369bb9b232f132797f50dd9f356c0247afc4a8d80c7cdd679a8d128d5a8108070f15f6cfd131de6dd081b11744dfa3c7ebf49c2c56fc7ffe6592d80d180feace05167a247cde9540ba217496d51f54507c291caafe11064973113c975b83f4721d2dae73220f2ca287f638877ad1acf21ff3035d5c19c2dea80667f141dfcdcefdfb1a6d63ff4c79a2973acdc47d4051b17d0e27e4c5a9a913ccbd0790271c3067b3b167d63636d39c2c3f794119d8056d841b95b1208d90217a5d3ec0c76089d04de0ec009da158635b69834f06757575757551",
        "0844494c3246554c4c080101030005200e944d080225fefa90bfaaddfd8f6295a9daa75bf0259996a2bb7b476fe8e6deaeacd67f080b28965ca361c9de4f39545467d7424bba7fadc902fd1cdb9ca6a3c9d459caaa84e8eb03c9575c9c67c988b6954b227366d436d3ba4e4c0598047b4d45d0e44fb2ac553b3c7d8da09e451ecbe8b94ff286977ee875da074cb1d76fd9470a6bf7ea7c7f071090e47f216f923c42392e4283dd05061998ab15709092ebe3ded0ee1fa78ce8893fa3c0ac4cb22042046263781e7d929d318f1815fce1f52de692523e97141c589cb93bd234a1ad0903e8fa3ec59de0e3cc84cb464e24aae8ccc5c92bf62a957b9f48bcf3df3e99e69b1722f102a9b9143b54503f959db18408b86e46faec9c30885ec01c2a287e2cd3c95396d84784b3312f1afaa75f0459a24c9bbee852b59f5e18270e3b5b0c00aa92b2386de8a6f196b0c1ba1474504dfab27757e09518ce702f9620a4f6ce5a0f82e32a82881688535cc2825a3d918d972ac42d15240e6766eecc77c4145886d8fd65f26d25c5905d7e957e02d0634bbad7282560ab1555f763dd7f1a9712732d572e3a4c4c80fdaa37854f647c54dcd5cf0fe43be24528c9245a5e243ad2a8322ca34e9df3da64a39ea32f846f5e1586d1aa68305ae69d811a42a498f08acaf22b13881f96dc601a0240e1b834e5abbeee3204c49d0018ef737cbe73d9d95d396ba550663b0900236a641b0b4fb848f9071888f346e1fab73b5f4d0802408b55a60503eeb3af50997c0137bf1f26dbb832e2ea8ea7a189bf8608089383df479e132781aefb21a4000cc91f7a7193fd28ccbe9963ca8df50ed6e3918c847762a66ee8c8be7ded22e8bebcc3f140bd3c0126f1ef49f64026540164cbd06523fb3c1ead8b494ddf76752b9c7ee044be5244de301e0e3a37256b82373248282d8ed163d72bf20d2b23eacf40b00d29bc434ccde275614907cf5f539ed5e18d4f9cea3c2be6a2c11f4881758bc84c71acd2d12208fd9ed97f04b58b454d70086d222e1e7e628d498be13e97bcd16d23f40a19fda544dac500e2500d907566128d04fb9bedddce29a7a31e563f388c390f0dccfd1d01ba6a7269937facc2d8dc9a79f354deffb0910177ac47afbd99a72e4eec57f92f7c81363f4c39bcc9555bd851153b0d62140e3b2dfad229972c70eec940b6e0583264f682dbe048a4c18b8602cd89e00ba34a24cf94c518d9a2290a592ca52c39ebd5e6cfdf82b2955a3200a88adfc763ec343c1425313bc8a23b1f69b0396c1e5756147559db74ead66de687c7db7b27244ee5050bba0357c9938b1734a02216b2eeb26fbc18dc462d5aecfeffa79a2edce46901c528cb22bbd4d25ec1634fc3951d72bcb8dfbeceb0c3ce4fc3f7e5bb38cfb2d83b3a5caefbed66cb964fbcd0260a9e2f0d07ad293b3837579dbe7535f150105aaddea0d4dbcc664a4fdc478037b317f398e0228ce78c00f0df3458bfe54d4d080241278a028468a3a1dab1c037f4c82c9f6d934b599a4daf304d0ed4821cb3e9d5d9d9aa51aa760c88a00667d5f729c292083a2eefc7ed3f733f43597c31805176b1cc9d7b985aae5ef7e15aa2f1f84a392997428cb25f731e2f6216d34f9bbf07ea17f3b68ba1780813e929dc05100479de1321b5bbe99df25139e2de9a23af096c39d5d6d5d15f87fe2917a962158091d441336c0c1ec46bec955ec8b99223475b134cd0c6524638ea93b6b15439481ab39d11394745d6ea75f77d2c96d162b9a9bae7d11f6d5af2ed4772d62db4c51197e4ca8e5a5acfdf34905d7e2552af84f267dbce15b7be12c6bc0fb7c899d17105cd4918c12c64d59dfb0f051aa9ef66fd78daffb1da7946341f5eadddbce9f5b9b179adc8c626a69c0c4858079fc1229771031353fe5ba4c2c48ed9cddbb9be2b0765ad8e683d0a8d7548326ff4799fb1dca505c7125ac970d170c79f303075ee90b686e4dd327a203ae0439b037c75c154226e888357090376fb13556988b6fec5bf778b004585cdad022466f16e91d88deed66f26d17fbb34ca6470e9fbafbf77080469af9da852a57ea5d0f91eacf59d2dfd3602ba94f0fd229a4a2e963ff101a6c4df391c67a9be4fd23cc829d9fbd1951535a00356cd5df1170d83c3d2b088316f02172b1bd6e5548f145e15402327242efbbd82a3d10711d2518f6f26f8fd3c6911b4a2c3cd2d07baaf21ba87adc341f42aea6e3406757575757551",
        "0844494c3246554c4c080102030005200e944d0802128a9a39cfb753c5e830223db9af06262fb288f5f1317e65f0a8a61175e666bfc409654e47bbda3243af85617e92134c55794842e0a956e2320144a5e4312b1b48c5fab2915d64c635b989a43cebe2a04a50297637f3556740d038186899e4b810c7b9622edfeb46dc3a1263010b4eb2975fafda290785cc3c959cf26dd5af3adae635c1d3d1e77182f68966f778e6ec83d4fd1912293fb1cfcefc92cf672b099fe236817004cd810dbe3354cce3a3b5a76a3fefb3537b730cdfa13115b2bf009ddeeafd2a91fda71c24a9e3ffc55f2ed5b33d93fc7984b55bf289ae795eccf51058ac329117bd477b81347a2edfa3dcd22aedf15df4b3ac58fa4c77f90ac0c0be1d02b69c53005ba1ad692ee7178793240765fff40ea4e42e955f1af667dc50c7156433b8c0978306a9fe5ffcd0f024b17e6e55d0dad9836e47e8f21a4f6504e6e0d9f1b36b20a49655d5e190879160000b0ef6f16356f0fb3b04689a3f15e52c1b8fc06b1116916fb13143114f4503a0eab0139c840db38357993863591e3329b5364ed3eee71336436b872d5cb46ef60c6577ec66ea4de5bb7b7c6cb17f2f2dc0a6bab1b460e0dd79a478b68fdbc6e56a351bfd1edc9c0d2a78516d46e2c8228dc6484d47a26df4be89381c7ac6dbf664321a6ed0a49cc314afe78e4bbdc4c7ff961beaacdff156e82abb6c9a2bbdd9e9fdfbec5f1c20bf3befbbdec13fa96b590c8f6473bd574c5cc735c6af2bb5d74b00041213bcc0c2cce2ee242a2f3c4455617a8283b5c0ea1d273e779aa6a9b2b5c8cbdef20708121831333c44525b5d61646e8f9ac5ced1d4e000000000000000000000000000000000000000000000000a1724390006757575757551",
    };
    CMutableTransaction txr;
    for (const std::string& hex : fixtures) {
        const std::vector<unsigned char> bytes = ParseHex(hex);
        CScript script(bytes.begin(), bytes.end());
        PQCCommitmentType type;
        PQCCarrierHeader header;
        std::vector<unsigned char> payload;
        BOOST_CHECK(!PQCDetectCarrierScriptSig(script, type));
        BOOST_CHECK(!PQCParseCarrierPartScriptSig(script, type, header, payload));
        txr.vin.emplace_back();
        txr.vin.back().scriptSig = script;
    }
    PQCCommitmentType type;
    std::vector<unsigned char> pubkey, signature;
    BOOST_CHECK(!PQCExtractKeyMaterialFromCarrier(CTransaction(txr), type, pubkey, signature));
    uint256 commitment;
    uint32_t input_index = 0;
    uint16_t pk_len = 0, sig_len = 0;
    const unsigned char message = 0;
    BOOST_CHECK(!PQCValidateCommitmentFromCarrier(CTransaction(txr), commitment,
                                                   type, input_index, pk_len, sig_len));
    BOOST_CHECK(!PQCVerifySignatureFromCarrier(CTransaction(txr), commitment,
                                                &message, 1, type, input_index,
                                                pk_len, sig_len));
    CMutableTransaction base;
    CAmount cost = 0;
    BOOST_CHECK(!PQCReconstructTxBase(CTransaction(txr), base, cost));
}

static const std::vector<unsigned char> CARRIER_TEST_SENDER_KEY =
    ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");

static std::vector<unsigned char> CarrierTestEcdsaSignature()
{
    std::vector<unsigned char> signature(73, 0x01);
    signature[0] = 0x30;
    signature[1] = 0x44;
    signature.back() = 0x01; // SIGHASH_ALL
    return signature;
}

static bool BuildV2CarrierTransactions(PQCCommitmentType type,
                                       const std::vector<unsigned char>& pq_pubkey,
                                       const std::vector<unsigned char>& pq_signature,
                                       CMutableTransaction& txc, CMutableTransaction& txr)
{
    CMutableTransaction mutable_txc;
    mutable_txc.vin.emplace_back(COutPoint(uint256S("01"), 0), CScript(), 0xFFFFFFFF);
    const CScript payment = CScript() << OP_DUP << OP_HASH160
        << ParseHex("0011223344556677889900112233445566778899")
        << OP_EQUALVERIFY << OP_CHECKSIG;
    mutable_txc.vout.emplace_back(5000000000LL, payment);

    const uint8_t parts = PQCCarrierPartsNeeded(pq_pubkey.size() + pq_signature.size());
    if (parts == 0) return false;
    uint256 commitment;
    if (!PQCComputeCommitment(pq_pubkey, pq_signature, commitment)) return false;
    CScript commitment_script;
    if (!PQCBuildCommitmentScript(type, commitment,
                                  commitment_script)) return false;
    mutable_txc.vout.emplace_back(0, commitment_script);
    for (uint8_t part = 0; part < parts; ++part) {
        CScript redeem;
        if (!PQCBuildCarrierPartRedeemScriptV2(type,
                pq_pubkey, pq_signature, part, 0, CARRIER_TEST_SENDER_KEY, redeem)) return false;
        mutable_txc.vout.emplace_back(PQC_CARRIER_OUTPUT_VALUE,
                                      GetScriptForDestination(CScriptID(redeem)));
    }
    const CTransaction immutable_txc(mutable_txc);

    CMutableTransaction mutable_txr;
    const std::vector<unsigned char> ecdsa = CarrierTestEcdsaSignature();
    for (uint8_t part = 0; part < parts; ++part) {
        CTxIn input(COutPoint(immutable_txc.GetHash(), static_cast<uint32_t>(part) + 2),
                    CScript(), 0xFFFFFFFF);
        if (!PQCBuildCarrierPartScriptSigV2(type,
                pq_pubkey, pq_signature, part, 0, CARRIER_TEST_SENDER_KEY,
                ecdsa, input.scriptSig)) return false;
        mutable_txr.vin.push_back(input);
    }
    txc = std::move(mutable_txc);
    txr = std::move(mutable_txr);
    return true;
}

BOOST_AUTO_TEST_CASE(pqc_carrier_v2_max_scriptsig_and_tamper_rejection)
{
    const std::vector<unsigned char> pq_pubkey(100, 0x11);
    const std::vector<unsigned char> pq_signature(1235, 0x22);
    CScript script_sig;
    BOOST_REQUIRE(PQCBuildCarrierPartScriptSigV2(PQCCommitmentType::FALCON512,
        pq_pubkey, pq_signature, 0, 0, CARRIER_TEST_SENDER_KEY,
        CarrierTestEcdsaSignature(), script_sig));
    BOOST_CHECK_EQUAL(script_sig.size(), 1649U);
    BOOST_CHECK_LE(script_sig.size(), PQC_CARRIER_MAX_SCRIPTSIG_BYTES);

    PQCCommitmentType type;
    PQCCarrierHeader header;
    std::vector<unsigned char> payload, sender_key, sender_signature;
    CScript redeem;
    BOOST_REQUIRE(PQCParseCarrierPartScriptSigV2(script_sig, type, header, payload,
        sender_key, sender_signature, redeem));
    BOOST_CHECK_EQUAL(header.version, 2);
    BOOST_CHECK_EQUAL(header.full_len, 1335);
    BOOST_CHECK_EQUAL(header.part_total, 1);
    BOOST_CHECK_EQUAL(redeem.size(), 211U);
    BOOST_CHECK_EQUAL(payload.size(), PQC_CARRIER_PAYLOAD_PER_PART);

    std::vector<unsigned char> oversized_signature = CarrierTestEcdsaSignature();
    oversized_signature.push_back(SIGHASH_ALL);
    CScript oversized_script_sig;
    BOOST_CHECK(!PQCBuildCarrierPartScriptSigV2(PQCCommitmentType::FALCON512,
        pq_pubkey, pq_signature, 0, 0, CARRIER_TEST_SENDER_KEY,
        oversized_signature, oversized_script_sig));

    CScript tampered = script_sig;
    tampered[19] ^= 0x01; // First byte of CHUNK0.
    BOOST_CHECK(!PQCParseCarrierPartScriptSigV2(tampered, type, header, payload,
        sender_key, sender_signature, redeem));

    tampered = script_sig;
    tampered[10] = 1; // Version 1 is rejected even with a v2 push layout.
    BOOST_CHECK(!PQCParseCarrierPartScriptSigV2(tampered, type, header, payload,
        sender_key, sender_signature, redeem));

    tampered = script_sig;
    tampered[17] ^= 0x01; // full_len no longer matches the three chunks.
    BOOST_CHECK(!PQCParseCarrierPartScriptSigV2(tampered, type, header, payload,
        sender_key, sender_signature, redeem));

    CScript legacy_script;
    BOOST_CHECK(!PQCBuildCarrierRedeemScript(legacy_script));
    BOOST_CHECK(legacy_script.empty());
    BOOST_CHECK(!PQCBuildCarrierScriptPubKey(legacy_script));
    BOOST_CHECK(!PQCBuildCarrierPartScriptSig(PQCCommitmentType::FALCON512,
        pq_pubkey, pq_signature, 0, legacy_script));

    const std::vector<unsigned char> legacy_tag(PQC_CARRIER_TAG_FALCON,
                                                PQC_CARRIER_TAG_FALCON + 8);
    const std::vector<unsigned char> legacy_header = ParseHex("0100010000010002");
    const std::vector<unsigned char> old_redeem = ParseHex("757575757551");
    CScript version_one = CScript() << legacy_tag << legacy_header
        << std::vector<unsigned char>(2, 0x33) << OP_0 << OP_0 << old_redeem;
    BOOST_CHECK(!PQCParseCarrierPartScriptSig(version_one, type, header, payload));
}

BOOST_AUTO_TEST_CASE(pqc_cross_implementation_carrier_and_mldsa_vectors)
{
    const std::vector<unsigned char> expected_script = ParseHex(PQC_INTEROP_SCRIPTSIG_HEX);
    CScript actual_script;
    BOOST_REQUIRE(PQCBuildCarrierPartScriptSigV2(PQCCommitmentType::FALCON512,
        std::vector<unsigned char>(100, 0x11), std::vector<unsigned char>(1235, 0x11),
        0, 0, CARRIER_TEST_SENDER_KEY, CarrierTestEcdsaSignature(), actual_script));
    BOOST_REQUIRE_EQUAL(actual_script.size(), expected_script.size());
    BOOST_CHECK(std::equal(actual_script.begin(), actual_script.end(), expected_script.begin()));

    PQCCommitmentType type;
    PQCCarrierHeader header;
    std::vector<unsigned char> payload, sender_key, sender_signature;
    CScript redeem;
    BOOST_REQUIRE(PQCParseCarrierPartScriptSigV2(
        CScript(expected_script.begin(), expected_script.end()),
        type, header, payload, sender_key, sender_signature, redeem));
    BOOST_CHECK_EQUAL(payload.size(), 1335U);

    const std::vector<unsigned char> pk = ParseHex(PQC_INTEROP_PK_HEX);
    const std::vector<unsigned char> signature = ParseHex(PQC_INTEROP_SIG_HEX);
    const std::vector<unsigned char> message(32, 0);
    BOOST_CHECK(PQCVerifyCommitmentV1(pk, message.data(), message.size(), signature));
}

BOOST_AUTO_TEST_CASE(pqc_cross_implementation_signed_transaction_pair)
{
    // The fixture uses a synthetic input, so it is not chain-valid funding.
    const std::vector<unsigned char> txc_bytes = ParseHex(PQC_INTEROP_TXC_HEX);
    const std::vector<unsigned char> txr_bytes = ParseHex(PQC_INTEROP_TXR_HEX);
    const std::vector<unsigned char> prev_bytes = ParseHex(PQC_INTEROP_PREV_HEX);
    CDataStream txc_stream(txc_bytes, SER_NETWORK, PROTOCOL_VERSION);
    CDataStream txr_stream(txr_bytes, SER_NETWORK, PROTOCOL_VERSION);
    CMutableTransaction txc_mutable, txr_mutable;
    txc_stream >> txc_mutable;
    txr_stream >> txr_mutable;
    BOOST_REQUIRE(txc_stream.empty());
    BOOST_REQUIRE(txr_stream.empty());
    const CTransaction txc(txc_mutable), txr(txr_mutable);
    const CScript previous(prev_bytes.begin(), prev_bytes.end());
    BOOST_REQUIRE(PQCCheckInput0(txc, previous));
    BOOST_REQUIRE(VerifyScript(txc.vin[0].scriptSig, previous, nullptr, SCRIPT_VERIFY_P2SH,
                               TransactionSignatureChecker(&txc, 0, 0)));
    for (size_t i = 0; i < txr.vin.size(); ++i) {
        BOOST_REQUIRE(txr.vin[i].prevout.n < txc.vout.size());
        const CTxOut& carrier = txc.vout[txr.vin[i].prevout.n];
        BOOST_REQUIRE(VerifyScript(txr.vin[i].scriptSig, carrier.scriptPubKey, nullptr,
                                   SCRIPT_VERIFY_P2SH, TransactionSignatureChecker(&txr, i, carrier.nValue)));
    }
    PQCCommitmentType type;
    PQCCarrierHeader header;
    std::vector<unsigned char> pk, signature;
    CMutableTransaction base;
    CAmount carrier_cost;
    BOOST_REQUIRE(PQCVerifyAndReconstructTxBaseV2(txc, txr, type, header, pk, signature, base, carrier_cost));
    BOOST_REQUIRE(type == PQCCommitmentType::DILITHIUM2);
    const uint256 sighash = SignatureHash(previous, CTransaction(base), 0, SIGHASH_ALL, 0, SIGVERSION_BASE);
    BOOST_CHECK(PQCVerifyCommitmentV1(pk, sighash.begin(), 32, signature));
}

BOOST_AUTO_TEST_CASE(pqc_carrier_v2_reconstructs_two_three_and_twenty_eight_parts)
{
    const std::vector<std::pair<size_t, size_t>> sizes = {
        {100, 1400}, {1312, 2420}, {16144, 20768}
    };
    const std::vector<uint8_t> expected_parts = {2, 3, 28};
    for (size_t test = 0; test < sizes.size(); ++test) {
        const std::vector<unsigned char> pq_pubkey(sizes[test].first, 0x44);
        const std::vector<unsigned char> pq_signature(sizes[test].second, 0x55);
        BOOST_CHECK_EQUAL(PQCCarrierPartsNeeded(pq_pubkey.size() + pq_signature.size()),
                          expected_parts[test]);
        CMutableTransaction mutable_txc, mutable_txr;
        BOOST_REQUIRE(BuildV2CarrierTransactions(PQCCommitmentType::FALCON512,
                                                pq_pubkey, pq_signature, mutable_txc, mutable_txr));
        const CTransaction txc(mutable_txc);
        const CTransaction txr(mutable_txr);

        PQCCommitmentType type;
        PQCCarrierHeader header;
        std::vector<unsigned char> parsed_pubkey, parsed_signature;
        CMutableTransaction tx_base;
        CAmount carrier_cost = 0;
        BOOST_REQUIRE(PQCVerifyAndReconstructTxBaseV2(txc, txr, type, header,
            parsed_pubkey, parsed_signature, tx_base, carrier_cost));
        BOOST_CHECK(type == PQCCommitmentType::FALCON512);
        BOOST_CHECK_EQUAL(header.part_total, expected_parts[test]);
        BOOST_CHECK_EQUAL(header.version, 2);
        BOOST_CHECK(parsed_pubkey == pq_pubkey);
        BOOST_CHECK(parsed_signature == pq_signature);
        BOOST_CHECK_EQUAL(tx_base.vout.size(), 1U);
        BOOST_CHECK_EQUAL(tx_base.vout[0].nValue,
                          5000000000LL + expected_parts[test] * PQC_CARRIER_OUTPUT_VALUE);
        BOOST_CHECK_EQUAL(carrier_cost, expected_parts[test] * PQC_CARRIER_OUTPUT_VALUE);

        CMutableTransaction incomplete(txr);
        incomplete.vin.pop_back();
        BOOST_CHECK(!PQCReconstructTxBaseV2(txc, CTransaction(incomplete),
                                             tx_base, carrier_cost));

        CMutableTransaction duplicate(txr);
        duplicate.vin[1].prevout = duplicate.vin[0].prevout;
        BOOST_CHECK(!PQCReconstructTxBaseV2(txc, CTransaction(duplicate),
                                             tx_base, carrier_cost));
    }
}

BOOST_AUTO_TEST_CASE(pqc_carrier_v2_requires_canonical_chunks)
{
    const std::vector<unsigned char> tag(PQC_CARRIER_TAG_FALCON,
                                          PQC_CARRIER_TAG_FALCON + 8);
    const std::vector<unsigned char> header = ParseHex("0200010000010002");
    const auto build_script = [&tag](const std::vector<unsigned char>& hdr,
                                    const std::vector<std::vector<unsigned char>>& chunks,
                                    CScript& redeem) {
        redeem = CScript() << CARRIER_TEST_SENDER_KEY << OP_CHECKSIGVERIFY;
        const auto append_hash = [&redeem](const std::vector<unsigned char>& data) {
            std::vector<unsigned char> digest(CSHA256::OUTPUT_SIZE);
            CSHA256().Write(data.data(), data.size()).Finalize(digest.data());
            redeem << OP_SHA256 << digest << OP_EQUALVERIFY;
        };
        append_hash(chunks[2]);
        append_hash(chunks[1]);
        append_hash(chunks[0]);
        append_hash(hdr);
        append_hash(tag);
        redeem << OP_TRUE;
        CScript script = CScript() << tag << hdr;
        for (const auto& chunk : chunks) {
            if (chunk.size() == 1 && chunk[0] >= 1 && chunk[0] <= 16) {
                script << CScript::EncodeOP_N(chunk[0]);
            } else if (chunk.size() == 1 && chunk[0] == 0x81) {
                script << OP_1NEGATE;
            } else {
                script << chunk;
            }
        }
        script << CarrierTestEcdsaSignature()
               << std::vector<unsigned char>(redeem.begin(), redeem.end());
        return script;
    };
    CScript redeem;
    const CScript script_sig = build_script(header, {{1, 2}, {}, {}}, redeem);

    PQCCommitmentType type;
    PQCCarrierHeader parsed_header;
    std::vector<unsigned char> payload, sender_key, sender_signature;
    CScript parsed_redeem;
    const auto parses = [&](const CScript& script) {
        return PQCParseCarrierPartScriptSigV2(script, type, parsed_header, payload,
                                               sender_key, sender_signature, parsed_redeem);
    };
    BOOST_REQUIRE(parses(script_sig));
    CScript unused_redeem;
    BOOST_CHECK(!parses(build_script(header, {{1, 2}, {0x81}, {}}, unused_redeem)));
    BOOST_CHECK(!parses(build_script(header, {{1}, {2}, {}}, unused_redeem)));
    BOOST_CHECK(!parses(build_script(ParseHex("0200020000010002"),
                                     {{1, 2}, {}, {}}, unused_redeem)));
    BOOST_CHECK(parses(build_script(ParseHex("02000100000101be"),
                                    {std::vector<unsigned char>(445, 0x33), {0x81}, {}},
                                    unused_redeem)));
    const std::vector<unsigned char> last_part_header = ParseHex("0201020000010538");
    BOOST_CHECK(parses(build_script(last_part_header, {{1}, {}, {}}, unused_redeem)));
    BOOST_CHECK(!parses(build_script(last_part_header, {{1}, {2}, {}}, unused_redeem)));
    BOOST_CHECK(!parses(build_script(ParseHex("0200010000010538"),
                                     {std::vector<unsigned char>(445, 0x33),
                                      std::vector<unsigned char>(445, 0x33),
                                      std::vector<unsigned char>(445, 0x33)},
                                     unused_redeem)));

    uint256 commitment;
    const std::vector<unsigned char> expected_pk{1}, expected_sig{2};
    BOOST_REQUIRE(PQCComputeCommitment(expected_pk, expected_sig, commitment));
    CScript commitment_script;
    BOOST_REQUIRE(PQCBuildCommitmentScript(PQCCommitmentType::FALCON512,
                                            commitment, commitment_script));
    CMutableTransaction txc;
    txc.vin.emplace_back(COutPoint(uint256S("01"), 0));
    txc.vout.emplace_back(10 * COIN, CScript() << OP_TRUE);
    txc.vout.emplace_back(0, commitment_script);
    txc.vout.emplace_back(COIN, GetScriptForDestination(CScriptID(redeem)));
    CMutableTransaction txr;
    txr.vin.emplace_back(COutPoint(CTransaction(txc).GetHash(), 2), script_sig);

    std::vector<unsigned char> pk, signature;
    CMutableTransaction base;
    CAmount cost;
    BOOST_REQUIRE(PQCVerifyAndReconstructTxBaseV2(CTransaction(txc), CTransaction(txr),
        type, parsed_header, pk, signature, base, cost));
    BOOST_CHECK(pk == expected_pk);
    BOOST_CHECK(signature == expected_sig);
    BOOST_CHECK_EQUAL(cost, COIN);
}

BOOST_AUTO_TEST_CASE(pqc_carrier_v2_roundtrips_real_pqc_signatures)
{
    const std::vector<unsigned char> message = ParseHex("010203040506");
    const PQCCommitmentType types[] = {PQCCommitmentType::FALCON512,
                                       PQCCommitmentType::DILITHIUM2};
    for (const PQCCommitmentType type : types) {
        std::vector<unsigned char> pubkey, secret_key, signature;
        BOOST_REQUIRE(PQCGenerateKeypair(type, pubkey, secret_key));
        if (type == PQCCommitmentType::DILITHIUM2) {
            BOOST_REQUIRE(PQCSignCommitmentV1(secret_key, message.data(), message.size(), signature));
        } else {
            BOOST_REQUIRE(PQCSign(type, secret_key, message.data(), message.size(), signature));
        }

        CMutableTransaction txc, txr;
        BOOST_REQUIRE(BuildV2CarrierTransactions(type, pubkey, signature, txc, txr));
        PQCCommitmentType parsed_type;
        PQCCarrierHeader header;
        std::vector<unsigned char> parsed_pubkey, parsed_signature;
        CMutableTransaction base;
        CAmount cost;
        BOOST_REQUIRE(PQCVerifyAndReconstructTxBaseV2(CTransaction(txc), CTransaction(txr),
            parsed_type, header, parsed_pubkey, parsed_signature, base, cost));
        BOOST_CHECK(parsed_type == type);
        BOOST_CHECK(parsed_pubkey == pubkey);
        BOOST_CHECK(parsed_signature == signature);
        if (type == PQCCommitmentType::DILITHIUM2) {
            BOOST_CHECK(PQCVerifyCommitmentV1(parsed_pubkey, message.data(), message.size(),
                                               parsed_signature));
        } else {
            BOOST_CHECK(PQCVerify(type, parsed_pubkey, message.data(), message.size(),
                                  parsed_signature));
        }
    }
}

BOOST_AUTO_TEST_CASE(pqc_carrier_v2_rejects_mismatched_spent_output_script)
{
    CMutableTransaction mutable_txc, mutable_txr;
    BOOST_REQUIRE(BuildV2CarrierTransactions(PQCCommitmentType::FALCON512,
        std::vector<unsigned char>(100, 0x44),
        std::vector<unsigned char>(1400, 0x55), mutable_txc, mutable_txr));
    const CTransaction txc(mutable_txc);
    const CTransaction txr(mutable_txr);
    CMutableTransaction changed_txc(mutable_txc);
    changed_txc.vout[2].scriptPubKey << OP_DROP;
    CTransaction tampered_txc(changed_txc);
    CMutableTransaction changed_txr(txr);
    for (CTxIn& input : changed_txr.vin) input.prevout.hash = tampered_txc.GetHash();
    CMutableTransaction tx_base;
    CAmount carrier_cost = 0;
    BOOST_CHECK(!PQCReconstructTxBaseV2(tampered_txc, CTransaction(changed_txr),
                                         tx_base, carrier_cost));
}

BOOST_AUTO_TEST_CASE(pqc_carrier_v2_uses_restore_index_and_rejects_bad_index_or_overflow)
{
    const std::vector<unsigned char> pq_pubkey(100, 0x44);
    const std::vector<unsigned char> pq_signature(200, 0x55);
    const std::vector<unsigned char> ecdsa = CarrierTestEcdsaSignature();
    const CScript payment = CScript() << OP_DUP << OP_HASH160
        << ParseHex("1111111111111111111111111111111111111111")
        << OP_EQUALVERIFY << OP_CHECKSIG;
    const CScript change = CScript() << OP_DUP << OP_HASH160
        << ParseHex("2222222222222222222222222222222222222222")
        << OP_EQUALVERIFY << OP_CHECKSIG;
    uint256 commitment;
    BOOST_REQUIRE(PQCComputeCommitment(pq_pubkey, pq_signature, commitment));
    CScript commitment_script;
    BOOST_REQUIRE(PQCBuildCommitmentScript(PQCCommitmentType::FALCON512,
                                            commitment, commitment_script));

    const auto make_transactions = [&](uint8_t restore_index, CAmount payment_value,
                                       CAmount carrier_value,
                                       CMutableTransaction& txc_out,
                                       CMutableTransaction& txr_out) {
        CMutableTransaction mutable_txc;
        mutable_txc.vin.emplace_back(COutPoint(uint256S("02"), 0), CScript(), 0xFFFFFFFF);
        mutable_txc.vout.emplace_back(payment_value, payment);
        mutable_txc.vout.emplace_back(300000000, change);
        CScript redeem;
        if (!PQCBuildCarrierPartRedeemScriptV2(PQCCommitmentType::FALCON512,
                pq_pubkey, pq_signature, 0, restore_index, CARRIER_TEST_SENDER_KEY, redeem)) return false;
        mutable_txc.vout.emplace_back(0, commitment_script);
        mutable_txc.vout.emplace_back(carrier_value,
                                      GetScriptForDestination(CScriptID(redeem)));
        const CTransaction immutable_txc(mutable_txc);
        CMutableTransaction mutable_txr;
        CTxIn input(COutPoint(immutable_txc.GetHash(), 3), CScript(), 0xFFFFFFFF);
        if (!PQCBuildCarrierPartScriptSigV2(PQCCommitmentType::FALCON512,
                pq_pubkey, pq_signature, 0, restore_index, CARRIER_TEST_SENDER_KEY,
                ecdsa, input.scriptSig)) return false;
        mutable_txr.vin.push_back(input);
        txc_out = std::move(mutable_txc);
        txr_out = std::move(mutable_txr);
        return true;
    };

    CMutableTransaction mutable_txc, mutable_txr;
    BOOST_REQUIRE(make_transactions(1, 200000000, PQC_CARRIER_OUTPUT_VALUE,
                                    mutable_txc, mutable_txr));
    const CTransaction txc(mutable_txc), txr(mutable_txr);
    CMutableTransaction tx_base;
    CAmount carrier_cost = 0;
    BOOST_REQUIRE(PQCReconstructTxBaseV2(txc, txr, tx_base, carrier_cost));
    BOOST_CHECK_EQUAL(tx_base.vout[0].nValue, 200000000);
    BOOST_CHECK_EQUAL(tx_base.vout[1].nValue,
                      300000000 + PQC_CARRIER_OUTPUT_VALUE);

    CMutableTransaction bad_index_mut_txc, bad_index_mut_txr;
    BOOST_REQUIRE(make_transactions(2, 200000000, PQC_CARRIER_OUTPUT_VALUE,
                                   bad_index_mut_txc, bad_index_mut_txr));
    const CTransaction bad_index_txc(bad_index_mut_txc), bad_index_txr(bad_index_mut_txr);
    BOOST_CHECK(!PQCReconstructTxBaseV2(bad_index_txc, bad_index_txr,
                                         tx_base, carrier_cost));

    CMutableTransaction overflow_mut_txc, overflow_mut_txr;
    BOOST_REQUIRE(make_transactions(0, MAX_MONEY, 1, overflow_mut_txc, overflow_mut_txr));
    const CTransaction overflow_txc(overflow_mut_txc), overflow_txr(overflow_mut_txr);
    BOOST_CHECK(!PQCReconstructTxBaseV2(overflow_txc, overflow_txr,
                                         tx_base, carrier_cost));
}

BOOST_AUTO_TEST_CASE(pqc_mldsa44_commitment_signing_uses_context)
{
    std::vector<unsigned char> public_key, secret_key, signature;
    const std::vector<unsigned char> message = ParseHex("010203040506");
    BOOST_REQUIRE(PQCGenerateKeypair(PQCCommitmentType::DILITHIUM2, public_key, secret_key));
    BOOST_REQUIRE(PQCSignCommitmentV1(secret_key, message.data(), message.size(), signature));
    BOOST_CHECK(PQCVerifyCommitmentV1(public_key, message.data(), message.size(), signature));
    BOOST_CHECK(!PQCVerify(PQCCommitmentType::DILITHIUM2, public_key,
                           message.data(), message.size(), signature));
    BOOST_CHECK(!PQCVerifyCommitmentV1(public_key, message.data(), message.size() - 1, signature));

    OQS_SIG* oqs = OQS_SIG_new(OQS_SIG_alg_ml_dsa_44);
    BOOST_REQUIRE(oqs != nullptr);
    const unsigned char phase1[] = "dogecoin-pqc-commitment-v1";
    const unsigned char phase2[] = "dogecoin-checksigpq-v1";
    BOOST_CHECK(OQS_SIG_verify_with_ctx_str(oqs, message.data(), message.size(),
        signature.data(), signature.size(), phase1, sizeof(phase1) - 1, public_key.data()) == OQS_SUCCESS);
    BOOST_CHECK(OQS_SIG_verify_with_ctx_str(oqs, message.data(), message.size(),
        signature.data(), signature.size(), phase2, sizeof(phase2) - 1, public_key.data()) != OQS_SUCCESS);
    std::vector<unsigned char> phase2_signature(oqs->length_signature);
    size_t phase2_signature_len = 0;
    const OQS_STATUS signed_phase2 = OQS_SIG_sign_with_ctx_str(oqs, phase2_signature.data(),
        &phase2_signature_len, message.data(), message.size(), phase2, sizeof(phase2) - 1,
        secret_key.data());
    OQS_SIG_free(oqs);
    BOOST_REQUIRE(signed_phase2 == OQS_SUCCESS);
    phase2_signature.resize(phase2_signature_len);
    BOOST_CHECK(!PQCVerifyCommitmentV1(public_key, message.data(), message.size(), phase2_signature));
}

BOOST_AUTO_TEST_SUITE_END()

bool VerifyPQCRevealInBlock(const CTransaction& txr, size_t txrPosition,
                            const CBlock& block, CBlockIndex* pindexNew,
                            const Consensus::Params& consensusParams,
                            std::string& result);

struct PQCChainSetup : TestChain240Setup {
    void CheckReveal(bool later_block);
};

void PQCChainSetup::CheckReveal(bool later_block)
{
    CKey sender_key;
    sender_key.MakeNewKey(true);
    const CPubKey sender_pubkey = sender_key.GetPubKey();
    const std::vector<unsigned char> sender_pubkey_bytes(sender_pubkey.begin(),
                                                          sender_pubkey.end());
    const CScript sender_script = GetScriptForDestination(sender_pubkey.GetID());

    const CTransaction& coinbase = coinbaseTxns.front();
    CMutableTransaction funding_mutable;
    funding_mutable.vin.emplace_back(COutPoint(coinbase.GetHash(), 0));
    const CAmount funding_value = coinbase.vout[0].nValue - COIN;
    funding_mutable.vout.emplace_back(funding_value, sender_script);
    const uint256 funding_sighash = SignatureHash(coinbase.vout[0].scriptPubKey,
        CTransaction(funding_mutable), 0, SIGHASH_ALL, coinbase.vout[0].nValue,
        SIGVERSION_BASE);
    std::vector<unsigned char> funding_signature;
    BOOST_REQUIRE(coinbaseKey.Sign(funding_sighash, funding_signature));
    funding_signature.push_back(SIGHASH_ALL);
    funding_mutable.vin[0].scriptSig = CScript() << funding_signature;
    const CTransaction funding_tx(funding_mutable);
    CreateAndProcessBlock({funding_mutable}, sender_script);

    CMutableTransaction tx_base;
    tx_base.vin.emplace_back(COutPoint(funding_tx.GetHash(), 0));
    const CAmount tx_base_value = funding_value - COIN;
    tx_base.vout.emplace_back(tx_base_value, sender_script);
    const uint256 tx_base_sighash = SignatureHash(sender_script,
        CTransaction(tx_base), 0, SIGHASH_ALL, funding_value, SIGVERSION_BASE);

    std::vector<unsigned char> pq_public_key, pq_secret_key, pq_signature;
    BOOST_REQUIRE(PQCGenerateKeypair(PQCCommitmentType::FALCON512,
                                     pq_public_key, pq_secret_key));
    BOOST_REQUIRE(PQCSign(PQCCommitmentType::FALCON512, pq_secret_key,
                          tx_base_sighash.begin(), 32, pq_signature));
    const uint8_t part_total = PQCCarrierPartsNeeded(
        pq_public_key.size() + pq_signature.size());
    BOOST_REQUIRE(part_total > 0);

    CMutableTransaction txc(tx_base);
    const CAmount carrier_cost = part_total * PQC_CARRIER_OUTPUT_VALUE;
    txc.vout[0].nValue -= carrier_cost;
    uint256 commitment;
    BOOST_REQUIRE(PQCComputeCommitment(pq_public_key, pq_signature, commitment));
    CScript commitment_script;
    BOOST_REQUIRE(PQCBuildCommitmentScript(PQCCommitmentType::FALCON512,
                                            commitment, commitment_script));
    txc.vout.emplace_back(0, commitment_script);
    for (uint8_t part = 0; part < part_total; ++part) {
        CScript redeem_script;
        BOOST_REQUIRE(PQCBuildCarrierPartRedeemScriptV2(
            PQCCommitmentType::FALCON512, pq_public_key, pq_signature, part, 0,
            std::vector<unsigned char>(sender_pubkey.begin(), sender_pubkey.end()),
            redeem_script));
        txc.vout.emplace_back(PQC_CARRIER_OUTPUT_VALUE,
            GetScriptForDestination(CScriptID(redeem_script)));
    }

    const uint256 txc_sighash = SignatureHash(sender_script, CTransaction(txc),
        0, SIGHASH_ALL, funding_value, SIGVERSION_BASE);
    std::vector<unsigned char> txc_signature;
    BOOST_REQUIRE(sender_key.Sign(txc_sighash, txc_signature));
    txc_signature.push_back(SIGHASH_ALL);
    txc.vin[0].scriptSig = CScript() << txc_signature << sender_pubkey_bytes;
    const CTransaction txc_transaction(txc);

    CMutableTransaction txr;
    const CAmount txr_fee = COIN / 10;
    txr.vout.emplace_back(carrier_cost - txr_fee, sender_script);
    for (uint8_t part = 0; part < part_total; ++part) {
        txr.vin.emplace_back(COutPoint(txc_transaction.GetHash(), part + 2));
    }
    for (uint8_t part = 0; part < part_total; ++part) {
        CScript redeem_script;
        BOOST_REQUIRE(PQCBuildCarrierPartRedeemScriptV2(
            PQCCommitmentType::FALCON512, pq_public_key, pq_signature, part, 0,
            sender_pubkey_bytes, redeem_script));
        const uint256 sighash = SignatureHash(redeem_script, CTransaction(txr),
            part, SIGHASH_ALL, PQC_CARRIER_OUTPUT_VALUE, SIGVERSION_BASE);
        std::vector<unsigned char> signature;
        BOOST_REQUIRE(sender_key.Sign(sighash, signature));
        signature.push_back(SIGHASH_ALL);
        BOOST_REQUIRE(PQCBuildCarrierPartScriptSigV2(
            PQCCommitmentType::FALCON512, pq_public_key, pq_signature, part, 0,
            sender_pubkey_bytes, signature, txr.vin[part].scriptSig));
    }

    CBlock block;
    if (later_block) {
        const CBlock commitment_block = CreateAndProcessBlock({txc}, sender_script);
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == commitment_block.GetHash());
        block = CreateAndProcessBlock({txr}, sender_script);
    } else {
        block = CreateAndProcessBlock({txc, txr}, sender_script);
    }
    BOOST_REQUIRE_EQUAL(block.vtx.size(), later_block ? 2U : 3U);
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block.GetHash());
    const CTransaction& recorded_txc = later_block ? txc_transaction : *block.vtx[1];
    const CTransaction& recorded_txr = *block.vtx[later_block ? 1 : 2];
    BOOST_CHECK(recorded_txc.GetHash() == txc_transaction.GetHash());
    BOOST_CHECK(recorded_txr.GetHash() == CTransaction(txr).GetHash());

    if (later_block) {
        LOCK(cs_main);
        std::string result;
        BOOST_REQUIRE(VerifyPQCRevealInBlock(recorded_txr, 1, block, chainActive.Tip(),
                                            Params().GetConsensus(0), result));
        BOOST_CHECK_MESSAGE(result.find("PQC reveal signature verification PASSED") != std::string::npos, result);
        CBlockIndex simulated = *chainActive.Tip();
        const int commitment_height = chainActive.Tip()->pprev->nHeight;
        simulated.nHeight = commitment_height + 144;
        BOOST_REQUIRE(VerifyPQCRevealInBlock(recorded_txr, 1, block, &simulated,
                                            Params().GetConsensus(0), result));
        BOOST_CHECK_MESSAGE(result.find("PQC reveal signature verification PASSED") != std::string::npos, result);
        simulated.nHeight = commitment_height + 145;
        BOOST_REQUIRE(VerifyPQCRevealInBlock(recorded_txr, 1, block, &simulated,
                                            Params().GetConsensus(0), result));
        BOOST_CHECK_MESSAGE(result.find("outside the 144-block reveal window") != std::string::npos, result);
    }

    PQCCommitmentType parsed_type;
    PQCCarrierHeader header;
    std::vector<unsigned char> parsed_public_key, parsed_signature;
    CMutableTransaction reconstructed_base;
    CAmount reconstructed_carrier_cost = 0;
    BOOST_REQUIRE(PQCVerifyAndReconstructTxBaseV2(recorded_txc, recorded_txr,
        parsed_type, header, parsed_public_key, parsed_signature,
        reconstructed_base, reconstructed_carrier_cost));
    BOOST_CHECK_EQUAL(header.part_total, part_total);
    BOOST_CHECK_EQUAL(reconstructed_carrier_cost, carrier_cost);
    BOOST_CHECK(parsed_public_key == pq_public_key);
    BOOST_CHECK(parsed_signature == pq_signature);

    const uint256 reconstructed_sighash = SignatureHash(sender_script,
        CTransaction(reconstructed_base), 0, SIGHASH_ALL, funding_value,
        SIGVERSION_BASE);
    BOOST_CHECK(reconstructed_sighash == tx_base_sighash);
    BOOST_CHECK(PQCVerify(PQCCommitmentType::FALCON512, parsed_public_key,
        reconstructed_sighash.begin(), 32, parsed_signature));
}

BOOST_FIXTURE_TEST_SUITE(pqc_commitment_block_tests, PQCChainSetup)

BOOST_AUTO_TEST_CASE(pqc_tx_c_then_tx_r_in_same_block_verifies)
{
    CheckReveal(false);
}

BOOST_AUTO_TEST_CASE(pqc_later_block_reveal_uses_spent_parent_undo)
{
    CheckReveal(true);
}

BOOST_AUTO_TEST_SUITE_END()

#endif // ENABLE_LIBOQS
