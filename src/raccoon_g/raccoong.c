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

/*
 * Raccoon-G-44 in-tree backend — public-shape glue.
 *
 * This file routes the libdogecoin Raccoon-G-44 API (defined in
 * include/dogecoin/pqc_raccoon.h) into the staged in-tree implementation
 * (polyr -> ntt -> gaussian -> thrc). It is built only when --enable-raccoon-g
 * is passed.
 *
 * The public libdogecoin API is unchanged: pqc_raccoon.c continues to expose
 * dogecoin_raccoong44_keypair / _sign / _verify / _hd_derive_*. This file
 * supplies the backend those entry points call into.
 *
 * The implementation is experimental and compiled only when explicitly
 * enabled. Known-answer tests establish conformance with the reference, not
 * production security.
 */

#include "raccoong.h"

#include "thrc.h"

/**
 * @brief Report whether the experimental Raccoon-G backend is available.
 *
 * Report whether the compile-time experimental backend is available.
 *
 * @return True when the explicitly enabled backend is compiled in.
 */
dogecoin_bool raccoong_is_ready(void)
{
    return true;
}

/** @brief Return public key length in bytes. */
size_t raccoong_pk_len(void)      { return RACCOONG_PK_BYTES; }

/** @brief Return secret key length in bytes. */
size_t raccoong_sk_len(void)      { return RACCOONG_SK_BYTES; }

/** @brief Return maximum signature length in bytes. */
size_t raccoong_sig_max_len(void) { return RACCOONG_SIG_BYTES; }

/** @brief Generate keypair from 32-byte seed. */
dogecoin_bool raccoong_keygen_from_seed(const uint8_t seed[32],
                                        uint8_t* pk_out, size_t pk_len,
                                        uint8_t* sk_out, size_t sk_len)
{
    if (!raccoong_is_ready()) return false;
    return thrc_keygen_from_seed(seed, pk_out, pk_len, sk_out, sk_len);
}

/** @brief Sign a message. */
dogecoin_bool raccoong_sign(const uint8_t* sk, size_t sk_len,
                            const uint8_t* msg, size_t msg_len,
                            uint8_t* sig_out, size_t* sig_len_inout)
{
    if (!raccoong_is_ready()) return false;
    return thrc_sign(sk, sk_len, msg, msg_len, sig_out, sig_len_inout);
}

/** @brief Verify a signature. */
dogecoin_bool raccoong_verify(const uint8_t* pk, size_t pk_len,
                              const uint8_t* msg, size_t msg_len,
                              const uint8_t* sig, size_t sig_len)
{
    if (!raccoong_is_ready()) return false;
    return thrc_verify(pk, pk_len, msg, msg_len, sig, sig_len);
}

/** @brief Derive a private child key and chaincode. */
dogecoin_bool raccoong_hd_derive_priv(const uint8_t* parent_sk, size_t parent_sk_len,
                                      const uint8_t* parent_pk, size_t parent_pk_len,
                                      const uint8_t chaincode[32],
                                      uint32_t index, dogecoin_bool hardened,
                                      uint8_t* child_sk_out, size_t child_sk_len,
                                      uint8_t* child_pk_out, size_t child_pk_len,
                                      uint8_t* child_chaincode_out,
                                      size_t child_chaincode_len)
{
    if (!raccoong_is_ready()) return false;
    return thrc_hd_derive_priv(parent_sk, parent_sk_len, parent_pk, parent_pk_len,
                               chaincode, index, hardened,
                               child_sk_out, child_sk_len,
                               child_pk_out, child_pk_len,
                               child_chaincode_out, child_chaincode_len);
}

/** @brief Derive a non-hardened public child key and chaincode. */
dogecoin_bool raccoong_hd_derive_pub(const uint8_t* parent_pk, size_t parent_pk_len,
                                     const uint8_t chaincode[32],
                                     uint32_t index,
                                     uint8_t* child_pk_out, size_t child_pk_len,
                                     uint8_t* child_chaincode_out,
                                     size_t child_chaincode_len)
{
    if (!raccoong_is_ready()) return false;
    return thrc_hd_derive_pub(parent_pk, parent_pk_len, chaincode, index,
                              child_pk_out, child_pk_len,
                              child_chaincode_out, child_chaincode_len);
}
