/*

 The MIT License (MIT)

 Copyright (c) 2026 edtubbs
 Copyright (c) 2026 The Dogecoin Foundation

 Permission is hereby granted, free of charge, to any person obtaining
 a copy of this software and associated documentation files (the "Software"),
 to deal in the Software without restriction, including without limitation
 the rights to use, copy, modify, merge, publish, distribute, sublicense,
 and/or sell copies of the Software, and to permit persons to whom the
 Software is furnished to do so, subject to the following conditions:

 The above copyright notice and this permission notice shall be included
 in all copies or substantial portions of the Software.

 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
 OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
 ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 OTHER DEALINGS IN THE SOFTWARE.

*/

/* HD derivation is exercised only in the explicitly enabled experimental build. */
#include <string.h>

#include <test/utest.h>

#include "raccoon_g/raccoong.h"
#include "raccoon_g/thrc.h"

void test_raccoong_hd_derive(void)
{
    uint8_t seed[32] = {0};
    uint8_t parent_pk[RACCOONG_PK_BYTES];
    uint8_t parent_sk[RACCOONG_SK_BYTES];
    for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = (uint8_t)i;
    uint8_t chaincode[32];
    memset(chaincode, 0x42, sizeof(chaincode));
    u_assert_int_eq(raccoong_is_ready(), 1);
    u_assert_int_eq(raccoong_keygen_from_seed(seed, parent_pk, sizeof(parent_pk),
                                              parent_sk, sizeof(parent_sk)), 1);

    uint8_t message[] = {0x50, 0x51, 0x43};
    uint8_t signature[RACCOONG_SIG_BYTES];
    size_t signature_len = sizeof(signature);
    u_assert_int_eq(raccoong_sign(parent_sk, sizeof(parent_sk), message,
                                  sizeof(message), signature, &signature_len), 1);
    u_assert_int_eq(raccoong_verify(parent_pk, sizeof(parent_pk), message,
                                    sizeof(message), signature,
                                    signature_len), 1);

    uint8_t child_sk[RACCOONG_SK_BYTES];
    uint8_t child_pk[RACCOONG_PK_BYTES];
    uint8_t child_chaincode[32];
    uint8_t public_child_pk[RACCOONG_PK_BYTES];
    uint8_t public_child_chaincode[32];
    u_assert_int_eq(raccoong_hd_derive_priv(
                        parent_sk, sizeof(parent_sk), parent_pk, sizeof(parent_pk),
                        chaincode, 1, false, child_sk, sizeof(child_sk),
                        child_pk, sizeof(child_pk), child_chaincode,
                        sizeof(child_chaincode)), 1);
    u_assert_int_eq(raccoong_hd_derive_pub(
                        parent_pk, sizeof(parent_pk), chaincode, 1,
                        public_child_pk, sizeof(public_child_pk),
                        public_child_chaincode, sizeof(public_child_chaincode)), 1);
    u_assert_int_eq(memcmp(child_pk, public_child_pk, sizeof(child_pk)), 0);
    u_assert_int_eq(memcmp(child_chaincode, public_child_chaincode,
                           sizeof(child_chaincode)), 0);
    u_assert_int_eq(memcmp(child_chaincode, chaincode, sizeof(chaincode)) != 0, 1);
    signature_len = sizeof(signature);
    u_assert_int_eq(raccoong_sign(child_sk, sizeof(child_sk), message,
                                  sizeof(message), signature, &signature_len), 1);
    u_assert_int_eq(raccoong_verify(public_child_pk, sizeof(public_child_pk), message,
                                    sizeof(message), signature,
                                    signature_len), 1);

    uint8_t hardened_sk[RACCOONG_SK_BYTES];
    uint8_t hardened_pk[RACCOONG_PK_BYTES];
    uint8_t hardened_chaincode[32];
    u_assert_int_eq(raccoong_hd_derive_priv(
                        parent_sk, sizeof(parent_sk), parent_pk, sizeof(parent_pk),
                        chaincode, 1, true, hardened_sk, sizeof(hardened_sk),
                        hardened_pk, sizeof(hardened_pk), hardened_chaincode,
                        sizeof(hardened_chaincode)), 1);
    u_assert_int_eq(memcmp(child_pk, hardened_pk, sizeof(child_pk)) != 0, 1);
    u_assert_int_eq(memcmp(child_chaincode, hardened_chaincode,
                           sizeof(child_chaincode)) != 0, 1);
    signature_len = sizeof(signature);
    u_assert_int_eq(raccoong_sign(hardened_sk, sizeof(hardened_sk), message,
                                  sizeof(message), signature, &signature_len), 1);
    u_assert_int_eq(raccoong_verify(hardened_pk, sizeof(hardened_pk), message,
                                    sizeof(message), signature,
                                    signature_len), 1);

    /* The API owns the high index bit; callers may not alias hardened paths. */
    u_assert_int_eq(raccoong_hd_derive_priv(
                        parent_sk, sizeof(parent_sk), parent_pk, sizeof(parent_pk),
                        chaincode, 0x80000001u, true, child_sk,
                        sizeof(child_sk), child_pk,
                        sizeof(child_pk), child_chaincode,
                        sizeof(child_chaincode)), 0);
    u_assert_int_eq(raccoong_hd_derive_pub(
                        parent_pk, sizeof(parent_pk), chaincode, 0x80000001u,
                        public_child_pk, sizeof(public_child_pk),
                        public_child_chaincode, sizeof(public_child_chaincode)), 0);
}
