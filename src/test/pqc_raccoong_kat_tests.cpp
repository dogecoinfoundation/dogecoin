// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license.
//
// Boost-test wrapper that drives the byte-exact Raccoon-G-44 KAT suite
// vendored verbatim from edtubbs/libdogecoin@0.1.5-dev-pqc-carrier. Each
// libdogecoin test driver (src/test/raccoong_*_tests.c) registers its
// failures through the U_TESTS_RUN / U_TESTS_FAIL counters declared in
// src/test/utest.h. Here we wire them into the existing Boost test suite
// so the carrier-level Raccoon-G implementation cannot ship without the
// upstream gate.

#include "config/bitcoin-config.h"

#include "crypto/sha256.h"
#include "raccoon_g/dogecoin/random.h"
#include "raccoon_g/raccoong.h"
#include "raccoon_g/thrc.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"

#include <boost/test/unit_test.hpp>

// Counters consumed by the u_assert_* macros in src/test/utest.h.
extern "C" int U_TESTS_RUN = 0;
extern "C" int U_TESTS_FAIL = 0;

// Forward-declarations of the libdogecoin-style test drivers (kept verbatim
// under src/test/raccoong_*_tests.c).
extern "C" {
void test_raccoong_polyr(void);
void test_raccoong_ntt(void);
void test_raccoong_gaussian(void);
void test_raccoong_shake(void);
void test_raccoong_xof_sample_q(void);
void test_raccoong_matvec(void);
void test_raccoong_keygen_t(void);
void test_raccoong_keypair(void);
void test_raccoong_hd_derive(void);
void test_raccoong_signature_serialize(void);
void test_raccoong_hash_vec(void);
void test_raccoong_chal_poly(void);
void test_raccoong_buff_mu(void);
void test_raccoong_sign(void);
}

namespace {
struct ScopedRaccoongCounters {
    int run_before;
    int fail_before;
    ScopedRaccoongCounters() : run_before(U_TESTS_RUN), fail_before(U_TESTS_FAIL) {}
    int failures() const { return U_TESTS_FAIL - fail_before; }
};
} // namespace

#define RUN_RACCOONG_KAT(name)                                                  \
    do {                                                                        \
        ScopedRaccoongCounters _g;                                              \
        U_TESTS_RUN++;                                                          \
        test_##name();                                                          \
        BOOST_CHECK_EQUAL(_g.failures(), 0);                                    \
    } while (0)

BOOST_FIXTURE_TEST_SUITE(pqc_raccoong_kat_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(raccoong_random_bytes_large_request)
{
    unsigned char bytes[67] = {};
    bytes[0] = 0x5a;
    bytes[66] = 0xa5;
    BOOST_REQUIRE(dogecoin_random_bytes(bytes + 1, 65, 0));
    BOOST_CHECK_EQUAL(bytes[0], 0x5a);
    BOOST_CHECK_EQUAL(bytes[66], 0xa5);
}

BOOST_AUTO_TEST_CASE(raccoong_polyr_kat)         { RUN_RACCOONG_KAT(raccoong_polyr); }
BOOST_AUTO_TEST_CASE(raccoong_ntt_kat)           { RUN_RACCOONG_KAT(raccoong_ntt); }
BOOST_AUTO_TEST_CASE(raccoong_shake_kat)         { RUN_RACCOONG_KAT(raccoong_shake); }
BOOST_AUTO_TEST_CASE(raccoong_xof_sample_q_kat)  { RUN_RACCOONG_KAT(raccoong_xof_sample_q); }
BOOST_AUTO_TEST_CASE(raccoong_gaussian_kat)      { RUN_RACCOONG_KAT(raccoong_gaussian); }
BOOST_AUTO_TEST_CASE(raccoong_matvec_kat)        { RUN_RACCOONG_KAT(raccoong_matvec); }
BOOST_AUTO_TEST_CASE(raccoong_keygen_t_kat)      { RUN_RACCOONG_KAT(raccoong_keygen_t); }
BOOST_AUTO_TEST_CASE(raccoong_keypair_kat)       { RUN_RACCOONG_KAT(raccoong_keypair); }
BOOST_AUTO_TEST_CASE(raccoong_hd_derive)
                                                  { RUN_RACCOONG_KAT(raccoong_hd_derive); }
BOOST_AUTO_TEST_CASE(raccoong_cross_implementation_hd_vectors)
{
    unsigned char seed[32], chain[32], parent_pk[RACCOONG_PK_BYTES], parent_sk[RACCOONG_SK_BYTES];
    unsigned char child_pk[RACCOONG_PK_BYTES], child_sk[RACCOONG_SK_BYTES], child_chain[32];
    for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = i;
    std::fill(chain, chain + sizeof(chain), 0x42);
    auto digest = [](const unsigned char* data, size_t size) {
        unsigned char hash[32];
        CSHA256().Write(data, size).Finalize(hash);
        return HexStr(hash, hash + sizeof(hash));
    };
    // Generated from libdogecoin c3e4d131 with the fixed seed and chaincode above.
    BOOST_REQUIRE(raccoong_keygen_from_seed(seed, parent_pk, sizeof(parent_pk), parent_sk, sizeof(parent_sk)));
    BOOST_CHECK_EQUAL(digest(parent_pk, sizeof(parent_pk)), "793c60ca7cfd7f96f798a3418ba793cf6b6f47d76aa3b37b592db03c4d7e82e1");
    BOOST_CHECK_EQUAL(digest(parent_sk, sizeof(parent_sk)), "4e114d708723d53590e76cc478a784b15904c77a7812c4465f3baa41d91d83fe");
    BOOST_REQUIRE(raccoong_hd_derive_priv(parent_sk, sizeof(parent_sk), parent_pk, sizeof(parent_pk),
                                          chain, 1, false, child_sk, sizeof(child_sk),
                                          child_pk, sizeof(child_pk), child_chain, sizeof(child_chain)));
    BOOST_CHECK_EQUAL(digest(child_pk, sizeof(child_pk)), "e0d826f3accf62b6d5827b1caabb2a461773b85e014084e53ddfad3a6db39091");
    BOOST_CHECK_EQUAL(digest(child_sk, sizeof(child_sk)), "fcd5ad5063359f9e82ea64a7d203eead84c558e73bc73a87865afe37789ee71a");
    BOOST_CHECK_EQUAL(digest(child_chain, sizeof(child_chain)), "299033c1df3a69659b2f09843eb027424b73b20dbd0b8cb0b55c59378ff6b111");
    BOOST_REQUIRE(raccoong_hd_derive_pub(parent_pk, sizeof(parent_pk), chain, 1,
                                         child_pk, sizeof(child_pk), child_chain, sizeof(child_chain)));
    BOOST_CHECK_EQUAL(digest(child_pk, sizeof(child_pk)), "e0d826f3accf62b6d5827b1caabb2a461773b85e014084e53ddfad3a6db39091");
    BOOST_CHECK_EQUAL(digest(child_chain, sizeof(child_chain)), "299033c1df3a69659b2f09843eb027424b73b20dbd0b8cb0b55c59378ff6b111");
    BOOST_REQUIRE(raccoong_hd_derive_priv(parent_sk, sizeof(parent_sk), parent_pk, sizeof(parent_pk),
                                          chain, 1, true, child_sk, sizeof(child_sk),
                                          child_pk, sizeof(child_pk), child_chain, sizeof(child_chain)));
    BOOST_CHECK_EQUAL(digest(child_pk, sizeof(child_pk)), "1d06c7c2b99753144a685c782542e36054cdc20a4e1d73b85c6b2355d60714e6");
    BOOST_CHECK_EQUAL(digest(child_sk, sizeof(child_sk)), "d1bbd93e79902bd6d86d37cd420d0ef12d4a350f1bd21d01477bc4e9a6fece9b");
    BOOST_CHECK_EQUAL(digest(child_chain, sizeof(child_chain)), "155daff90732e66397d54728ae151d5a19e7a2fe25f4a60a32c1309f3b6dc84b");
}
BOOST_AUTO_TEST_CASE(raccoong_signature_serialize_kat)
                                                  { RUN_RACCOONG_KAT(raccoong_signature_serialize); }
BOOST_AUTO_TEST_CASE(raccoong_hash_vec_kat)      { RUN_RACCOONG_KAT(raccoong_hash_vec); }
BOOST_AUTO_TEST_CASE(raccoong_chal_poly_kat)     { RUN_RACCOONG_KAT(raccoong_chal_poly); }
BOOST_AUTO_TEST_CASE(raccoong_buff_mu_kat)       { RUN_RACCOONG_KAT(raccoong_buff_mu); }
BOOST_AUTO_TEST_CASE(raccoong_sign_kat)          { RUN_RACCOONG_KAT(raccoong_sign); }

BOOST_AUTO_TEST_SUITE_END()
