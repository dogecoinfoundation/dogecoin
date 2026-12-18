// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_PQC_COMMITMENT_H
#define DOGECOIN_PQC_COMMITMENT_H

#include "config/bitcoin-config.h"
#include "support/experimental.h"
#include "script/script.h"
#include "primitives/transaction.h"
#include "uint256.h"

#include <stdint.h>
#include <string>
#include <vector>

#if ENABLE_LIBOQS
EXPERIMENTAL_FEATURE
#endif

/** Supported post-quantum signature algorithms. */
enum class PQCCommitmentType {
    FALCON512,   ///< Falcon-512 (NIST round 4 alternate)
    DILITHIUM2,  ///< ML-DSA-44 (FIPS 204); enum kept for compatibility
#ifdef ENABLE_LIBOQS_RACCOON
    RACCOONG44,  ///< Raccoon-G-44 (experimental)
#endif
};

/** Commitment size in bytes (SHA256 output length). */
static const unsigned int PQC_COMMITMENT_BYTES = 32;

/** SHA256(public_key || signature). */
bool PQCComputeCommitment(const std::vector<unsigned char>& public_key,
                          const std::vector<unsigned char>& signature,
                          uint256& commitment_out);

/** Build canonical OP_RETURN commitment script:
 * OP_RETURN, 0x24, TAG4, COMMIT32.
 */
bool PQCBuildCommitmentScript(PQCCommitmentType type,
                              const uint256& commitment,
                              CScript& script_out);

/** Parse canonical OP_RETURN commitment script:
 * OP_RETURN, 0x24, TAG4, COMMIT32.
 */
bool PQCExtractCommitment(const CScript& script,
                          PQCCommitmentType& type_out,
                          uint256& commitment_out);

/** Return a human-readable string for a PQCCommitmentType (e.g. "FALCON512/FLC1"). */
const char* PQCCommitmentTypeToString(PQCCommitmentType type);

/** Parse a user-supplied algorithm name or tag into a PQCCommitmentType.
 *  Accepts case-insensitive names (falcon512, mldsa44/dilithium2, raccoong44)
 *  and 4-byte tags (FLC1, DIL2, RCG4).  Returns false on unknown input.
 */
bool ParsePQCCommitmentType(const std::string& type, PQCCommitmentType& type_out);

/** Scan tx.vout for a unique OP_RETURN commitment output.
 *  On success, sets type_out, commitment_out, and output_index_out.
 */
bool PQCExtractCommitmentFromTx(const CTransaction& tx,
                                PQCCommitmentType& type_out,
                                uint256& commitment_out,
                                uint32_t& output_index_out);

/** Check the libdogecoin v2 input-0 P2PKH and SIGHASH_ALL requirements.
 *  The caller must also validate the transaction's ECDSA signature.
 */
bool PQCCheckInput0(const CTransaction& txc, const CScript& previous_script);

// P2SH Data-Carrier (Carrier Mode)

/** Maximum bytes in each authenticated carrier chunk. */
static const unsigned int PQC_CARRIER_MAX_CHUNK_BYTES = 445;

/** Number of data-chunk pushes per carrier input (TAG8, HDR8, CHUNK0, CHUNK1, CHUNK2). */
static const unsigned int PQC_CARRIER_CHUNKS_PER_PART = 3;

/** Usable payload per carrier input: 3 x 445 bytes. */
static const unsigned int PQC_CARRIER_PAYLOAD_PER_PART = PQC_CARRIER_CHUNKS_PER_PART * PQC_CARRIER_MAX_CHUNK_BYTES;

/** Maximum serialized v2 carrier scriptSig size. */
static const unsigned int PQC_CARRIER_MAX_SCRIPTSIG_BYTES = 1650;

/** 8-byte full-material carrier tags. */
static const unsigned char PQC_CARRIER_TAG_FALCON[8]    = {'F','L','C','1','F','U','L','L'};
static const unsigned char PQC_CARRIER_TAG_DILITHIUM[8]  = {'D','I','L','2','F','U','L','L'};
#ifdef ENABLE_LIBOQS_RACCOON
static const unsigned char PQC_CARRIER_TAG_RACCOON[8]    = {'R','C','G','4','F','U','L','L'};
#endif

/** Carrier output value: 1 DOGE per carrier part (to avoid dust threshold). */
static const CAmount PQC_CARRIER_OUTPUT_VALUE = 100000000; // 1 DOGE in koinu

/** TX_R fee rate: 1000 koinu per byte (standard Dogecoin relay fee rate). */
static const CAmount PQC_CARRIER_FEE_RATE = 1000;

/** TX_R minimum fee: 0.001 DOGE. */
static const CAmount PQC_CARRIER_MIN_FEE = 100000;

/** Legacy carrier builders are retained for source compatibility and fail closed. */
bool PQCBuildCarrierRedeemScript(CScript& script_out);

/** Legacy carrier builders are retained for source compatibility and fail closed. */
bool PQCBuildCarrierScriptPubKey(CScript& script_out);

/** Version-2 carrier HDR8 header structure. */
struct PQCCarrierHeader {
    uint8_t version;       // always 0x02
    uint8_t part_index;    // 0..part_total-1
    uint8_t part_total;    // number of carrier parts
    uint8_t restore_index; // TX_BASE output index receiving carrier value
    uint16_t pk_len;       // public key length (big-endian)
    uint16_t full_len;     // total payload length (big-endian)
};

/** Compute number of carrier parts needed for a given payload size. */
uint8_t PQCCarrierPartsNeeded(size_t payload_size);

/** Legacy version-1 builder. Always fails closed; use the v2 builder below. */
bool PQCBuildCarrierPartScriptSig(PQCCommitmentType type,
                                   const std::vector<unsigned char>& pubkey,
                                   const std::vector<unsigned char>& signature,
                                   uint8_t part_index,
                                   CScript& script_sig_out);

/** Build the per-part v2 redeemScript. The script commits to TAG8, HDR8, and
 *  all three chunks, and authenticates sender_pubkey with CHECKSIGVERIFY.
 *  sender_pubkey must be a valid 33-byte compressed secp256k1 public key.
 *  Wrap this with GetScriptForDestination(CScriptID(redeem_script_out)) to
 *  create the corresponding unique TX_C P2SH output before signing TX_R.
 */
bool PQCBuildCarrierPartRedeemScriptV2(PQCCommitmentType type,
                                        const std::vector<unsigned char>& pubkey,
                                        const std::vector<unsigned char>& signature,
                                        uint8_t part_index,
                                        uint8_t restore_index,
                                        const std::vector<unsigned char>& sender_pubkey,
                                        CScript& redeem_script_out);

/** Build a v2 scriptSig after signing the carrier input with SIGHASH_ALL.
 *  sender_signature is the DER signature followed by the SIGHASH_ALL byte.
 *  The signature must be made against the complete TX_R and this part's
 *  redeemScript as the P2SH scriptCode.
 */
bool PQCBuildCarrierPartScriptSigV2(PQCCommitmentType type,
                                     const std::vector<unsigned char>& pubkey,
                                     const std::vector<unsigned char>& signature,
                                     uint8_t part_index,
                                     uint8_t restore_index,
                                     const std::vector<unsigned char>& sender_pubkey,
                                     const std::vector<unsigned char>& sender_signature,
                                     CScript& script_sig_out);

/** Detect a strictly structured version-2 carrier scriptSig. */
bool PQCDetectCarrierScriptSig(const CScript& scriptSig,
                                PQCCommitmentType& type_out);

/** Parse a strictly structured version-2 carrier scriptSig and its part payload. */
bool PQCParseCarrierPartScriptSig(const CScript& scriptSig,
                                   PQCCommitmentType& type_out,
                                   PQCCarrierHeader& header_out,
                                   std::vector<unsigned char>& payload_out);

/** Strictly parse a v2 carrier scriptSig and validate its redeemScript,
 *  chunk hashes, push layout, and size. ECDSA execution is left to script
 *  validation when TX_R is accepted.
 */
bool PQCParseCarrierPartScriptSigV2(const CScript& scriptSig,
                                     PQCCommitmentType& type_out,
                                     PQCCarrierHeader& header_out,
                                     std::vector<unsigned char>& payload_out,
                                     std::vector<unsigned char>& sender_pubkey_out,
                                     std::vector<unsigned char>& sender_signature_out,
                                     CScript& redeem_script_out);

/** Legacy carrier validation API. Always fails closed; use the v2
 *  TX_C/TX_R reconstruction API below.
 */
bool PQCValidateCommitmentFromCarrier(const CTransaction& tx,
                                       const uint256& commitment,
                                       PQCCommitmentType& type_out,
                                       uint32_t& carrier_input_index_out,
                                       uint16_t& pk_len_out,
                                       uint16_t& sig_len_out);

/** Legacy extraction API. Always fails closed; use the v2 TX_C/TX_R API. */
bool PQCExtractKeyMaterialFromCarrier(const CTransaction& tx,
                                       PQCCommitmentType& type_out,
                                       std::vector<unsigned char>& pubkey_out,
                                       std::vector<unsigned char>& signature_out);

/** Legacy carrier verification API. Always fails closed; use the v2
 *  TX_C/TX_R API and the explicit signature verification function.
 */
bool PQCVerifySignatureFromCarrier(const CTransaction& tx,
                                    const uint256& commitment,
                                    const unsigned char* message, size_t message_len,
                                    PQCCommitmentType& type_out,
                                    uint32_t& carrier_input_index_out,
                                    uint16_t& pk_len_out,
                                    uint16_t& sig_len_out);

// TX_BASE Reconstruction

/** Legacy reconstruction without TX_R outpoints cannot safely identify v2
 *  carrier outputs and always fails closed.
 */
bool PQCReconstructTxBase(const CTransaction& txc,
                          CMutableTransaction& txBase_out,
                          CAmount& carrierCost_out);

/** Reconstruct TX_BASE using authenticated carrier inputs in TX_R.
 *  Carrier outputs are identified only by TX_R outpoints; all parts,
 *  commitment and restore-index checks must succeed.
 */
bool PQCReconstructTxBaseV2(const CTransaction& txc,
                            const CTransaction& txr,
                            CMutableTransaction& txBase_out,
                            CAmount& carrierCost_out);

/** Validate TX_R's v2 spends against TX_C and return the parsed PQ material,
 *  common carrier header, and deterministic TX_BASE. Does not execute ECDSA;
 *  consensus script validation enforces each SIGHASH_ALL signature.
 */
bool PQCVerifyAndReconstructTxBaseV2(const CTransaction& txc,
                                      const CTransaction& txr,
                                      PQCCommitmentType& type_out,
                                      PQCCarrierHeader& header_out,
                                      std::vector<unsigned char>& pubkey_out,
                                      std::vector<unsigned char>& signature_out,
                                      CMutableTransaction& txBase_out,
                                      CAmount& carrierCost_out);

/** Return the maximum signature length (in bytes) for a given PQC algorithm.
 *  Uses liboqs OQS_SIG metadata.  Returns 0 on failure.
 */
size_t PQCMaxSignatureLength(PQCCommitmentType type);

// liboqs PQC Cryptographic Operations

/** Get the liboqs OQS_SIG algorithm identifier string for a PQC type.
 *  Returns nullptr if the type is unknown or not supported. */
const char* PQCGetOQSAlgorithmName(PQCCommitmentType type);

/** Generate a real PQC keypair using liboqs.
 *  public_key_out will be e.g. 897 bytes for Falcon-512.
 *  secret_key_out will be e.g. 1281 bytes for Falcon-512.
 */
bool PQCGenerateKeypair(PQCCommitmentType type,
                         std::vector<unsigned char>& public_key_out,
                         std::vector<unsigned char>& secret_key_out);

/** Sign a message with a PQC secret key using liboqs.
 *  signature_out will be variable-length (e.g. ~660 bytes for Falcon-512).
 */
bool PQCSign(PQCCommitmentType type,
             const std::vector<unsigned char>& secret_key,
             const unsigned char* message, size_t message_len,
             std::vector<unsigned char>& signature_out);

/** Sign/verify using pure ML-DSA-44 with context "dogecoin-pqc-commitment-v1".
 *  This context is also used by the Phase 2 signature APIs.
 */
bool PQCSignCommitmentV1(const std::vector<unsigned char>& secret_key,
                         const unsigned char* message, size_t message_len,
                         std::vector<unsigned char>& signature_out);

bool PQCVerifyCommitmentV1(const std::vector<unsigned char>& public_key,
                           const unsigned char* message, size_t message_len,
                           const std::vector<unsigned char>& signature);

/** Get a human-readable name of the verifier function actually used for a
 *  given PQC algorithm. Returns "raccoong_verify()" for the in-tree
 *  Raccoon-G-44 port (when ENABLE_LIBOQS_RACCOON is defined) and
 *  "OQS_SIG_verify()" for Falcon/Dilithium variants verified via liboqs.
 *  Returns "PQCVerify()" if no specific backend applies. The returned
 *  pointer references static storage. */
const char* PQCGetVerifierName(PQCCommitmentType type);

/** Verify a PQC signature using liboqs.
 *  Returns true if the signature is valid.
 */
bool PQCVerify(PQCCommitmentType type,
               const std::vector<unsigned char>& public_key,
               const unsigned char* message, size_t message_len,
               const std::vector<unsigned char>& signature);

#endif // DOGECOIN_PQC_COMMITMENT_H
