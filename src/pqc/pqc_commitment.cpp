// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "pqc/pqc_commitment.h"

#include "crypto/sha256.h"
#include "hash.h"
#include "amount.h"
#include "pubkey.h"
#include "script/script.h"
#include "script/standard.h"
#include "script/interpreter.h"
#include "support/cleanse.h"
#include "support/experimental.h"

#include <string.h>
#include <algorithm>
#include <mutex>
#include <utility>

#if ENABLE_LIBOQS
EXPERIMENTAL_FEATURE
#include <oqs/oqs.h>
#endif

#ifdef ENABLE_LIBOQS_RACCOON
// In-tree Raccoon-G-44 C port (vendored from edtubbs/libdogecoin@0.1.5-dev-pqc-carrier).
// The ENABLE_LIBOQS_RACCOON macro name is preserved across the codebase as the
// Raccoon-G-44 visibility gate; the implementation lives natively under
// src/raccoon_g/.
#include "raccoon_g/raccoong.h"
#include "raccoon_g/thrc.h"
#include "raccoon_g/dogecoin/random.h"

namespace {
// The Raccoon-G-44 keygen/sign/verify primitives in src/raccoon_g/thrc.c
// use file-scope `static polyr` scratch (documented at src/raccoon_g/thrc.h
// ~lines 112-130). The upstream port requires callers to externally
// serialize all keygen / sign / verify / HD-derive calls. This mutex
// provides that serialization for every Raccoon-G-44 entry point exposed
// through PQCGenerateKeypair / PQCSign / PQCVerify so concurrent Qt + RPC
// callers (or two Qt clicks in flight) cannot race on the shared scratch.
std::mutex& RaccoonGMutex()
{
    static std::mutex m;
    return m;
}
} // namespace
#endif

static const unsigned char PQC_COMMITMENT_OP_RETURN = OP_RETURN;
static const unsigned char PQC_COMMITMENT_PUSH_LEN = 36;
static const unsigned char PQC_TAG_FALCON[4] = {'F', 'L', 'C', '1'};
static const unsigned char PQC_TAG_DILITHIUM[4] = {'D', 'I', 'L', '2'};
#ifdef ENABLE_LIBOQS_RACCOON
static const unsigned char PQC_TAG_RACCOON[4] = {'R', 'C', 'G', '4'};
#endif
static const unsigned int PQC_TAG_BYTES = 4;
static const unsigned int PQC_SCRIPT_BYTES = 2 + PQC_TAG_BYTES + PQC_COMMITMENT_BYTES;

bool PQCCheckInput0(const CTransaction& txc, const CScript& previous_script)
{
    if (txc.vin.empty()) return false;
    const CScript& script = txc.vin[0].scriptSig;
    CScript::const_iterator pos = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> signature, key;
    if (!script.GetOp(pos, opcode, signature) || opcode != signature.size() ||
        signature.size() < 9 || signature.size() > 73 || signature.back() != SIGHASH_ALL ||
        !script.GetOp(pos, opcode, key) || opcode != key.size() ||
        pos != script.end() || key.size() != 33 || (key[0] != 2 && key[0] != 3)) {
        return false;
    }
    const CPubKey pubkey(key);
    return previous_script == GetScriptForDestination(pubkey.GetID());
}

/** Map PQCCommitmentType to its 4-byte OP_RETURN script tag. Returns nullptr for unknown types. */
static const unsigned char* GetTagForType(PQCCommitmentType type)
{
    switch (type) {
    case PQCCommitmentType::FALCON512:
        return PQC_TAG_FALCON;
    case PQCCommitmentType::DILITHIUM2:
        return PQC_TAG_DILITHIUM;
#ifdef ENABLE_LIBOQS_RACCOON
    case PQCCommitmentType::RACCOONG44:
        return PQC_TAG_RACCOON;
#endif
    default:
        return nullptr;
    }
}

/** Compute commitment = SHA256(public_key || signature). */
bool PQCComputeCommitment(const std::vector<unsigned char>& public_key,
                          const std::vector<unsigned char>& signature,
                          uint256& commitment_out)
{
    if (public_key.empty() || signature.empty()) {
        return false;
    }

    CSHA256()
        .Write(public_key.data(), public_key.size())
        .Write(signature.data(), signature.size())
        .Finalize(commitment_out.begin());
    return true;
}

/** Build canonical OP_RETURN commitment script: OP_RETURN 0x24 TAG4 COMMIT32. */
bool PQCBuildCommitmentScript(PQCCommitmentType type,
                              const uint256& commitment,
                              CScript& script_out)
{
    const unsigned char* tag = GetTagForType(type);
    if (tag == nullptr) {
        return false;
    }

    std::vector<unsigned char> raw(PQC_SCRIPT_BYTES);
    raw[0] = PQC_COMMITMENT_OP_RETURN;
    raw[1] = PQC_COMMITMENT_PUSH_LEN;
    memcpy(&raw[2], tag, PQC_TAG_BYTES);
    memcpy(&raw[2 + PQC_TAG_BYTES], commitment.begin(), PQC_COMMITMENT_BYTES);
    script_out = CScript(raw.begin(), raw.end());
    return true;
}

/** Parse canonical OP_RETURN commitment script and extract tag and 32-byte commitment. */
bool PQCExtractCommitment(const CScript& script,
                          PQCCommitmentType& type_out,
                          uint256& commitment_out)
{
    if (script.size() != PQC_SCRIPT_BYTES) {
        return false;
    }

    if (script[0] != PQC_COMMITMENT_OP_RETURN || script[1] != PQC_COMMITMENT_PUSH_LEN) {
        return false;
    }

    const unsigned char* data = &script[2];
    if (memcmp(data, PQC_TAG_FALCON, PQC_TAG_BYTES) == 0) {
        type_out = PQCCommitmentType::FALCON512;
    } else if (memcmp(data, PQC_TAG_DILITHIUM, PQC_TAG_BYTES) == 0) {
        type_out = PQCCommitmentType::DILITHIUM2;
#ifdef ENABLE_LIBOQS_RACCOON
    } else if (memcmp(data, PQC_TAG_RACCOON, PQC_TAG_BYTES) == 0) {
        type_out = PQCCommitmentType::RACCOONG44;
#endif
    } else {
        return false;
    }

    std::vector<unsigned char> commitment_bytes(PQC_COMMITMENT_BYTES);
    memcpy(commitment_bytes.data(), data + PQC_TAG_BYTES, PQC_COMMITMENT_BYTES);
    commitment_out = uint256(commitment_bytes);
    return true;
}

/** Return a human-readable string for a PQCCommitmentType (e.g. "FALCON512/FLC1"). */
const char* PQCCommitmentTypeToString(PQCCommitmentType type)
{
    switch (type) {
    case PQCCommitmentType::FALCON512:
        return "FALCON512/FLC1";
    case PQCCommitmentType::DILITHIUM2:
        return "ML-DSA-44/DIL2";
#ifdef ENABLE_LIBOQS_RACCOON
    case PQCCommitmentType::RACCOONG44:
        return "RACCOONG44/RCG4";
#endif
    default:
        return "UNKNOWN";
    }
}

/** Parse a user-supplied algorithm name or 4-byte tag into a PQCCommitmentType. */
bool ParsePQCCommitmentType(const std::string& type, PQCCommitmentType& type_out)
{
    if (type == "falcon512" || type == "FALCON512" || type == "flc1" || type == "FLC1") {
        type_out = PQCCommitmentType::FALCON512;
        return true;
    }
    if (type == "mldsa44" || type == "ML-DSA-44" || type == "ml-dsa-44" ||
        type == "dilithium2" || type == "DILITHIUM2" || type == "dil2" || type == "DIL2") {
        type_out = PQCCommitmentType::DILITHIUM2;
        return true;
    }
#ifdef ENABLE_LIBOQS_RACCOON
    if (type == "raccoong44" || type == "RACCOONG44" || type == "raccoong" || type == "RACCOONG" || type == "rcg4" || type == "RCG4") {
        type_out = PQCCommitmentType::RACCOONG44;
        return true;
    }
#endif
    return false;
}

/** Scan tx.vout for a unique OP_RETURN commitment output. */
bool PQCExtractCommitmentFromTx(const CTransaction& tx,
                                PQCCommitmentType& type_out,
                                uint256& commitment_out,
                                uint32_t& output_index_out)
{
    bool found = false;
    for (uint32_t i = 0; i < tx.vout.size(); ++i) {
        PQCCommitmentType type;
        uint256 commitment;
        if (PQCExtractCommitment(tx.vout[i].scriptPubKey, type, commitment)) {
            if (found) return false;
            type_out = type;
            commitment_out = commitment;
            output_index_out = i;
            found = true;
        }
    }
    return found;
}

// P2SH Data-Carrier (Carrier Mode)

namespace {

bool CarrierTypeFromTag(const std::vector<unsigned char>& tag, PQCCommitmentType& type)
{
    if (tag.size() != 8) return false;
    if (memcmp(tag.data(), PQC_CARRIER_TAG_FALCON, 8) == 0) {
        type = PQCCommitmentType::FALCON512;
        return true;
    }
    if (memcmp(tag.data(), PQC_CARRIER_TAG_DILITHIUM, 8) == 0) {
        type = PQCCommitmentType::DILITHIUM2;
        return true;
    }
#ifdef ENABLE_LIBOQS_RACCOON
    if (memcmp(tag.data(), PQC_CARRIER_TAG_RACCOON, 8) == 0) {
        type = PQCCommitmentType::RACCOONG44;
        return true;
    }
#endif
    return false;
}

const unsigned char* CarrierTagForType(PQCCommitmentType type)
{
    switch (type) {
    case PQCCommitmentType::FALCON512: return PQC_CARRIER_TAG_FALCON;
    case PQCCommitmentType::DILITHIUM2: return PQC_CARRIER_TAG_DILITHIUM;
#ifdef ENABLE_LIBOQS_RACCOON
    case PQCCommitmentType::RACCOONG44: return PQC_CARRIER_TAG_RACCOON;
#endif
    default: return nullptr;
    }
}

void EncodeV2Header(const PQCCarrierHeader& header, unsigned char bytes[8])
{
    bytes[0] = header.version;
    bytes[1] = header.part_index;
    bytes[2] = header.part_total;
    bytes[3] = header.restore_index;
    bytes[4] = static_cast<unsigned char>(header.pk_len >> 8);
    bytes[5] = static_cast<unsigned char>(header.pk_len);
    bytes[6] = static_cast<unsigned char>(header.full_len >> 8);
    bytes[7] = static_cast<unsigned char>(header.full_len);
}

bool DecodeV2Header(const unsigned char bytes[8], PQCCarrierHeader& header)
{
    header.version = bytes[0];
    header.part_index = bytes[1];
    header.part_total = bytes[2];
    header.restore_index = bytes[3];
    header.pk_len = (static_cast<uint16_t>(bytes[4]) << 8) | bytes[5];
    header.full_len = (static_cast<uint16_t>(bytes[6]) << 8) | bytes[7];
    return header.version == 2 && header.part_total != 0 &&
           header.part_index < header.part_total && header.pk_len != 0 &&
           header.pk_len < header.full_len;
}

bool IsCompressedCarrierKey(const std::vector<unsigned char>& bytes)
{
    if (bytes.size() != 33) return false;
    const CPubKey key(bytes.begin(), bytes.end());
    return key.IsValid() && key.IsCompressed();
}

bool IsCarrierSighashAllSignature(const std::vector<unsigned char>& bytes)
{
    return bytes.size() >= 9 && bytes.size() <= 73 && bytes.back() == SIGHASH_ALL;
}

void SplitCarrierPayload(const std::vector<unsigned char>& full_payload, size_t part_index,
                         std::vector<unsigned char> chunks[PQC_CARRIER_CHUNKS_PER_PART])
{
    const size_t offset = part_index * PQC_CARRIER_PAYLOAD_PER_PART;
    size_t remaining = std::min(full_payload.size() - offset,
                                static_cast<size_t>(PQC_CARRIER_PAYLOAD_PER_PART));
    size_t consumed = 0;
    for (size_t i = 0; i < PQC_CARRIER_CHUNKS_PER_PART; ++i) {
        const size_t length = std::min(remaining,
                                       static_cast<size_t>(PQC_CARRIER_MAX_CHUNK_BYTES));
        if (length != 0) {
            chunks[i].assign(full_payload.begin() + offset + consumed,
                             full_payload.begin() + offset + consumed + length);
        }
        consumed += length;
        remaining -= length;
    }
}

void AppendCarrierHashCheck(CScript& script, const std::vector<unsigned char>& data)
{
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(data.data(), data.size()).Finalize(digest);
    script << OP_SHA256 << std::vector<unsigned char>(digest, digest + sizeof(digest))
           << OP_EQUALVERIFY;
}

bool BuildV2CarrierRedeem(const std::vector<unsigned char>& sender_key,
                          const std::vector<unsigned char>& tag,
                          const std::vector<unsigned char>& header,
                          const std::vector<unsigned char> chunks[3],
                          CScript& redeem)
{
    if (!IsCompressedCarrierKey(sender_key) || tag.size() != 8 || header.size() != 8) return false;
    redeem = CScript();
    redeem << sender_key << OP_CHECKSIGVERIFY;
    AppendCarrierHashCheck(redeem, chunks[2]);
    AppendCarrierHashCheck(redeem, chunks[1]);
    AppendCarrierHashCheck(redeem, chunks[0]);
    AppendCarrierHashCheck(redeem, header);
    AppendCarrierHashCheck(redeem, tag);
    redeem << OP_TRUE;
    return redeem.size() == 211;
}

void PushCarrierData(CScript& script, const std::vector<unsigned char>& data)
{
    if (data.size() == 1 && data[0] >= 1 && data[0] <= 16) {
        script << CScript::EncodeOP_N(data[0]);
    } else if (data.size() == 1 && data[0] == 0x81) {
        script << OP_1NEGATE;
    } else {
        script << data;
    }
}

bool ReadCanonicalCarrierPushes(const CScript& script,
                                std::vector<std::vector<unsigned char>>& pushes)
{
    if (script.empty() || script.size() > PQC_CARRIER_MAX_SCRIPTSIG_BYTES) return false;
    pushes.clear();
    CScript::const_iterator it = script.begin();
    while (it != script.end()) {
        opcodetype opcode;
        std::vector<unsigned char> data;
        if (!script.GetOp(it, opcode, data)) return false;
        if (opcode >= OP_1 && opcode <= OP_16) {
            data.push_back(CScript::DecodeOP_N(opcode));
        } else if (opcode == OP_1NEGATE) {
            data.push_back(0x81);
        } else if (opcode > OP_PUSHDATA4) {
            return false;
        }
        pushes.push_back(data);
    }
    CScript canonical;
    for (const auto& push : pushes) PushCarrierData(canonical, push);
    return canonical == script;
}

bool ValidateV2CarrierChunks(const PQCCarrierHeader& header,
                             const std::vector<unsigned char> chunks[3],
                             size_t& total_length)
{
    const size_t capacity = PQC_CARRIER_PAYLOAD_PER_PART;
    if (header.part_total != (header.full_len + capacity - 1) / capacity) return false;
    size_t remaining = header.full_len - static_cast<size_t>(header.part_index) * capacity;
    total_length = 0;
    for (size_t i = 0; i < PQC_CARRIER_CHUNKS_PER_PART; ++i) {
        const size_t expected = std::min(remaining, static_cast<size_t>(PQC_CARRIER_MAX_CHUNK_BYTES));
        if (chunks[i].size() != expected) return false;
        total_length += expected;
        remaining -= expected;
    }
    return true;
}

struct ParsedV2CarrierPart {
    PQCCommitmentType type;
    PQCCarrierHeader header;
    std::vector<unsigned char> payload;
    std::vector<unsigned char> sender_key;
};

bool CollectAndValidateV2Parts(const CTransaction& txc, const CTransaction& txr,
                               uint32_t commitment_index, PQCCommitmentType commitment_type,
                               const uint256& commitment, std::vector<ParsedV2CarrierPart>& parts,
                               std::vector<unsigned char>& pq_pubkey,
                               std::vector<unsigned char>& pq_signature,
                               CMutableTransaction& base, CAmount& carrier_cost)
{
    const uint256 txc_hash = txc.GetHash();
    if (commitment_index == 0 || txc.vout[commitment_index].nValue != 0 ||
        txc.vout.size() <= commitment_index + 1 ||
        txc.vout.size() - commitment_index - 1 > 255) return false;
    std::vector<uint32_t> carrier_indices;
    parts.clear();
    for (size_t i = 0; i < txr.vin.size(); ++i) {
        for (size_t j = i + 1; j < txr.vin.size(); ++j) {
            if (txr.vin[i].prevout == txr.vin[j].prevout) return false;
        }
        const COutPoint& prevout = txr.vin[i].prevout;
        if (prevout.hash != txc_hash) continue;
        if (prevout.n <= commitment_index || prevout.n >= txc.vout.size()) continue;

        PQCCommitmentType type;
        PQCCarrierHeader header;
        std::vector<unsigned char> payload, sender_key, sender_signature;
        CScript redeem;
        if (!PQCParseCarrierPartScriptSigV2(txr.vin[i].scriptSig, type, header, payload,
                                            sender_key, sender_signature, redeem)) return false;
        if (txc.vout[prevout.n].scriptPubKey !=
            GetScriptForDestination(CScriptID(redeem))) return false;
        const CAmount value = txc.vout[prevout.n].nValue;
        if (!MoneyRange(value)) return false;
        parts.push_back({type, header, std::move(payload), std::move(sender_key)});
        carrier_indices.push_back(prevout.n);
    }
    if (parts.empty()) return false;

    std::sort(parts.begin(), parts.end(), [](const ParsedV2CarrierPart& a,
                                             const ParsedV2CarrierPart& b) {
        return a.header.part_index < b.header.part_index;
    });
    const PQCCarrierHeader& first = parts.front().header;
    if (parts.size() != first.part_total ||
        parts.size() != txc.vout.size() - commitment_index - 1) {
        return false;
    }
    std::vector<unsigned char> full_payload;
    full_payload.reserve(first.full_len);
    for (size_t i = 0; i < parts.size(); ++i) {
        const PQCCarrierHeader& header = parts[i].header;
        if (header.part_index != i || header.part_total != first.part_total ||
            header.restore_index != first.restore_index || header.pk_len != first.pk_len ||
            header.full_len != first.full_len || parts[i].type != parts.front().type ||
            parts[i].type != commitment_type) return false;
        full_payload.insert(full_payload.end(), parts[i].payload.begin(), parts[i].payload.end());
    }
    if (full_payload.size() != first.full_len) return false;
    pq_pubkey.assign(full_payload.begin(), full_payload.begin() + first.pk_len);
    pq_signature.assign(full_payload.begin() + first.pk_len, full_payload.end());
    uint256 calculated_commitment;
    if (!PQCComputeCommitment(pq_pubkey, pq_signature, calculated_commitment) ||
        calculated_commitment != commitment) return false;

    for (size_t i = 0; i < txc.vin.size(); ++i) {
        for (size_t j = i + 1; j < txc.vin.size(); ++j) {
            if (txc.vin[i].prevout == txc.vin[j].prevout) return false;
        }
    }
    std::sort(carrier_indices.begin(), carrier_indices.end());
    if (std::adjacent_find(carrier_indices.begin(), carrier_indices.end()) != carrier_indices.end()) return false;

    CMutableTransaction reconstructed;
    reconstructed.nVersion = txc.nVersion;
    reconstructed.nLockTime = txc.nLockTime;
    for (const CTxIn& input : txc.vin) {
        reconstructed.vin.emplace_back(input.prevout, CScript(), input.nSequence);
    }
    carrier_cost = 0;
    for (uint32_t i = 0; i < txc.vout.size(); ++i) {
        if (i == commitment_index) continue;
        if (std::binary_search(carrier_indices.begin(), carrier_indices.end(), i)) {
            const CAmount value = txc.vout[i].nValue;
            if (value < 0 || carrier_cost > MAX_MONEY - value) return false;
            carrier_cost += value;
            continue;
        }
        reconstructed.vout.push_back(txc.vout[i]);
    }
    if (first.restore_index >= reconstructed.vout.size()) return false;
    CTxOut& restore = reconstructed.vout[first.restore_index];
    if (restore.nValue < 0 || carrier_cost > MAX_MONEY - restore.nValue) return false;
    restore.nValue += carrier_cost;
    if (!MoneyRange(restore.nValue)) return false;
    base = std::move(reconstructed);
    return true;
}

} // namespace

bool PQCBuildCarrierRedeemScript(CScript& script_out)
{
    script_out.clear();
    return false;
}

bool PQCBuildCarrierScriptPubKey(CScript& script_out)
{
    script_out.clear();
    return false;
}

uint8_t PQCCarrierPartsNeeded(size_t payload_size)
{
    if (payload_size == 0) return 0;
    const size_t count = 1 + (payload_size - 1) / PQC_CARRIER_PAYLOAD_PER_PART;
    return count > 0xFF ? 0 : static_cast<uint8_t>(count);
}

bool PQCBuildCarrierPartRedeemScriptV2(PQCCommitmentType type,
                                        const std::vector<unsigned char>& pubkey,
                                        const std::vector<unsigned char>& signature,
                                        uint8_t part_index,
                                        uint8_t restore_index,
                                        const std::vector<unsigned char>& sender_pubkey,
                                        CScript& redeem_script_out)
{
    redeem_script_out.clear();
    const unsigned char* tag_data = CarrierTagForType(type);
    if (!tag_data || pubkey.empty() || signature.empty() || pubkey.size() > 0xFFFF ||
        signature.size() > 0xFFFF - pubkey.size()) return false;
    std::vector<unsigned char> full_payload(pubkey);
    full_payload.insert(full_payload.end(), signature.begin(), signature.end());
    const uint8_t total = PQCCarrierPartsNeeded(full_payload.size());
    if (!total || part_index >= total) return false;
    PQCCarrierHeader header{2, part_index, total, restore_index,
                            static_cast<uint16_t>(pubkey.size()),
                            static_cast<uint16_t>(full_payload.size())};
    unsigned char encoded_header[8];
    EncodeV2Header(header, encoded_header);
    std::vector<unsigned char> tag(tag_data, tag_data + 8);
    std::vector<unsigned char> header_bytes(encoded_header, encoded_header + 8);
    std::vector<unsigned char> chunks[3];
    SplitCarrierPayload(full_payload, part_index, chunks);
    return BuildV2CarrierRedeem(sender_pubkey, tag, header_bytes, chunks, redeem_script_out);
}

bool PQCBuildCarrierPartScriptSigV2(PQCCommitmentType type,
                                     const std::vector<unsigned char>& pubkey,
                                     const std::vector<unsigned char>& signature,
                                     uint8_t part_index,
                                     uint8_t restore_index,
                                     const std::vector<unsigned char>& sender_pubkey,
                                     const std::vector<unsigned char>& sender_signature,
                                     CScript& script_sig_out)
{
    script_sig_out.clear();
    const unsigned char* tag_data = CarrierTagForType(type);
    if (!tag_data || !IsCarrierSighashAllSignature(sender_signature)) return false;
    CScript redeem;
    if (!PQCBuildCarrierPartRedeemScriptV2(type, pubkey, signature, part_index,
                                           restore_index, sender_pubkey, redeem)) return false;
    std::vector<unsigned char> full_payload(pubkey);
    full_payload.insert(full_payload.end(), signature.begin(), signature.end());
    const uint8_t total = PQCCarrierPartsNeeded(full_payload.size());
    PQCCarrierHeader header{2, part_index, total, restore_index,
                            static_cast<uint16_t>(pubkey.size()),
                            static_cast<uint16_t>(full_payload.size())};
    unsigned char encoded_header[8];
    EncodeV2Header(header, encoded_header);
    std::vector<unsigned char> chunks[3];
    SplitCarrierPayload(full_payload, part_index, chunks);
    script_sig_out = CScript();
    PushCarrierData(script_sig_out, std::vector<unsigned char>(tag_data, tag_data + 8));
    PushCarrierData(script_sig_out, std::vector<unsigned char>(encoded_header, encoded_header + 8));
    for (const auto& chunk : chunks) PushCarrierData(script_sig_out, chunk);
    PushCarrierData(script_sig_out, sender_signature);
    PushCarrierData(script_sig_out, std::vector<unsigned char>(redeem.begin(), redeem.end()));
    if (script_sig_out.size() > PQC_CARRIER_MAX_SCRIPTSIG_BYTES) {
        script_sig_out.clear();
        return false;
    }
    return true;
}

bool PQCParseCarrierPartScriptSigV2(const CScript& scriptSig,
                                     PQCCommitmentType& type_out,
                                     PQCCarrierHeader& header_out,
                                     std::vector<unsigned char>& payload_out,
                                     std::vector<unsigned char>& sender_pubkey_out,
                                     std::vector<unsigned char>& sender_signature_out,
                                     CScript& redeem_script_out)
{
    header_out = PQCCarrierHeader{};
    payload_out.clear();
    sender_pubkey_out.clear();
    sender_signature_out.clear();
    redeem_script_out.clear();
    std::vector<std::vector<unsigned char>> pushes;
    if (!ReadCanonicalCarrierPushes(scriptSig, pushes) || pushes.size() != 7 ||
        pushes[0].size() != 8 || pushes[1].size() != 8 ||
        !CarrierTypeFromTag(pushes[0], type_out) ||
        !DecodeV2Header(pushes[1].data(), header_out) ||
        !IsCarrierSighashAllSignature(pushes[5])) return false;

    std::vector<unsigned char> chunks[3] = {pushes[2], pushes[3], pushes[4]};
    size_t payload_size;
    if (!ValidateV2CarrierChunks(header_out, chunks, payload_size)) return false;
    const CScript redeem(pushes[6].begin(), pushes[6].end());
    CScript::const_iterator it = redeem.begin();
    opcodetype opcode;
    std::vector<unsigned char> sender_key;
    if (!redeem.GetOp(it, opcode, sender_key) || opcode != 33 ||
        !IsCompressedCarrierKey(sender_key)) return false;
    CScript expected;
    if (!BuildV2CarrierRedeem(sender_key, pushes[0], pushes[1], chunks, expected) ||
        expected != redeem) return false;

    payload_out.clear();
    payload_out.reserve(payload_size);
    for (const auto& chunk : chunks) payload_out.insert(payload_out.end(), chunk.begin(), chunk.end());
    sender_pubkey_out = std::move(sender_key);
    sender_signature_out = pushes[5];
    redeem_script_out = redeem;
    return true;
}

bool PQCDetectCarrierScriptSig(const CScript& scriptSig, PQCCommitmentType& type_out)
{
    PQCCarrierHeader header;
    std::vector<unsigned char> payload, sender_key, sender_signature;
    CScript redeem;
    return PQCParseCarrierPartScriptSigV2(scriptSig, type_out, header, payload,
                                          sender_key, sender_signature, redeem);
}

bool PQCParseCarrierPartScriptSig(const CScript& scriptSig,
                                   PQCCommitmentType& type_out,
                                   PQCCarrierHeader& header_out,
                                   std::vector<unsigned char>& payload_out)
{
    std::vector<unsigned char> sender_key, sender_signature;
    CScript redeem;
    return PQCParseCarrierPartScriptSigV2(scriptSig, type_out, header_out, payload_out,
                                          sender_key, sender_signature, redeem);
}

bool PQCBuildCarrierPartScriptSig(PQCCommitmentType,
                                   const std::vector<unsigned char>&,
                                   const std::vector<unsigned char>&,
                                   uint8_t,
                                   CScript& script_sig_out)
{
    script_sig_out.clear();
    return false;
}

bool PQCValidateCommitmentFromCarrier(const CTransaction&, const uint256&,
                                       PQCCommitmentType&, uint32_t&, uint16_t&, uint16_t&)
{
    return false;
}

bool PQCExtractKeyMaterialFromCarrier(const CTransaction&, PQCCommitmentType&,
                                       std::vector<unsigned char>& pubkey_out,
                                       std::vector<unsigned char>& signature_out)
{
    pubkey_out.clear();
    signature_out.clear();
    return false;
}

bool PQCVerifySignatureFromCarrier(const CTransaction&, const uint256&,
                                    const unsigned char*, size_t, PQCCommitmentType&,
                                    uint32_t&, uint16_t&, uint16_t&)
{
    return false;
}

bool PQCReconstructTxBase(const CTransaction&, CMutableTransaction& txBase_out,
                          CAmount& carrierCost_out)
{
    txBase_out = CMutableTransaction();
    carrierCost_out = 0;
    return false;
}

bool PQCVerifyAndReconstructTxBaseV2(const CTransaction& txc, const CTransaction& txr,
                                      PQCCommitmentType& type_out,
                                      PQCCarrierHeader& header_out,
                                      std::vector<unsigned char>& pubkey_out,
                                      std::vector<unsigned char>& signature_out,
                                      CMutableTransaction& txBase_out,
                                      CAmount& carrierCost_out)
{
    txBase_out = CMutableTransaction();
    carrierCost_out = 0;
    pubkey_out.clear();
    signature_out.clear();
    header_out = PQCCarrierHeader{};
    if (txc.vin.empty() || txc.vout.empty() || txr.vin.empty()) return false;

    PQCCommitmentType commitment_type;
    uint256 commitment;
    uint32_t commitment_index;
    if (!PQCExtractCommitmentFromTx(txc, commitment_type, commitment, commitment_index)) return false;

    std::vector<ParsedV2CarrierPart> parts;
    CMutableTransaction base;
    if (!CollectAndValidateV2Parts(txc, txr, commitment_index, commitment_type,
                                   commitment, parts, pubkey_out, signature_out,
                                   base, carrierCost_out)) {
        pubkey_out.clear();
        signature_out.clear();
        carrierCost_out = 0;
        return false;
    }
    type_out = parts.front().type;
    header_out = parts.front().header;
    txBase_out = std::move(base);
    return true;
}

bool PQCReconstructTxBaseV2(const CTransaction& txc, const CTransaction& txr,
                            CMutableTransaction& txBase_out, CAmount& carrierCost_out)
{
    PQCCommitmentType type;
    PQCCarrierHeader header;
    std::vector<unsigned char> pubkey, signature;
    return PQCVerifyAndReconstructTxBaseV2(txc, txr, type, header, pubkey, signature,
                                           txBase_out, carrierCost_out);
}

/** Return the maximum signature length for a PQC type.
 *  Falcon-512 / ML-DSA-44 lengths come from liboqs metadata; Raccoon-G-44
 *  comes from the in-tree port's RACCOONG_SIG_BYTES constant.
 */
size_t PQCMaxSignatureLength(PQCCommitmentType type)
{
#ifdef ENABLE_LIBOQS_RACCOON
    if (type == PQCCommitmentType::RACCOONG44) {
        return raccoong_sig_max_len();
    }
#endif
#if ENABLE_LIBOQS
    const char* alg_name = PQCGetOQSAlgorithmName(type);
    if (!alg_name) return 0;

    OQS_SIG* sig = OQS_SIG_new(alg_name);
    if (!sig) return 0;

    size_t max_len = sig->length_signature;
    OQS_SIG_free(sig);
    return max_len;
#else
    (void)type;
    return 0;
#endif
}

// liboqs PQC Cryptographic Operations (Falcon-512 and ML-DSA-44).
// Raccoon-G-44 is served by the in-tree port under src/raccoon_g/.

/** Return the liboqs OQS_SIG algorithm name string for a PQC type, or nullptr
 *  for types not served by liboqs (such as Raccoon-G-44). */
const char* PQCGetOQSAlgorithmName(PQCCommitmentType type)
{
#if ENABLE_LIBOQS
    switch (type) {
    case PQCCommitmentType::FALCON512:
        return OQS_SIG_alg_falcon_512;
    case PQCCommitmentType::DILITHIUM2:
        return OQS_SIG_alg_ml_dsa_44;
    default:
        return nullptr;
    }
#else
    (void)type;
    return nullptr;
#endif
}

/** Generate a PQC keypair. Falcon-512 / ML-DSA-44 use liboqs; Raccoon-G-44
 *  uses the in-tree port (32-byte seed -> raccoong_keygen_from_seed).
 */
bool PQCGenerateKeypair(PQCCommitmentType type,
                         std::vector<unsigned char>& public_key_out,
                         std::vector<unsigned char>& secret_key_out)
{
#ifdef ENABLE_LIBOQS_RACCOON
    if (type == PQCCommitmentType::RACCOONG44) {
        std::lock_guard<std::mutex> lock(RaccoonGMutex());
        // The probe reports that the explicitly enabled experimental backend
        // was compiled; it is not a production security approval.
        if (!raccoong_is_ready()) return false;
        public_key_out.resize(raccoong_pk_len());
        secret_key_out.resize(raccoong_sk_len());
        uint8_t seed[32];
        if (!dogecoin_random_bytes(seed, sizeof(seed), 0)) {
            memory_cleanse(secret_key_out.data(), secret_key_out.size());
            public_key_out.clear();
            secret_key_out.clear();
            return false;
        }
        bool ok = raccoong_keygen_from_seed(seed,
                                            public_key_out.data(), public_key_out.size(),
                                            secret_key_out.data(), secret_key_out.size()) != 0;
        // Wipe the ephemeral seed.
        memory_cleanse(seed, sizeof(seed));
        if (!ok) {
            // The C port may have written partial secret material into the
            // output buffer before failing; wipe it before releasing the
            // allocation back to the standard allocator.
            memory_cleanse(secret_key_out.data(), secret_key_out.size());
            public_key_out.clear();
            secret_key_out.clear();
        }
        return ok;
    }
#endif
#if ENABLE_LIBOQS
    const char* alg_name = PQCGetOQSAlgorithmName(type);
    if (!alg_name) return false;

    OQS_SIG* sig = OQS_SIG_new(alg_name);
    if (!sig) return false;

    public_key_out.resize(sig->length_public_key);
    secret_key_out.resize(sig->length_secret_key);

    OQS_STATUS status = OQS_SIG_keypair(sig, public_key_out.data(), secret_key_out.data());
    OQS_SIG_free(sig);

    if (status != OQS_SUCCESS) {
        public_key_out.clear();
        memory_cleanse(secret_key_out.data(), secret_key_out.size());
        secret_key_out.clear();
        return false;
    }
    return true;
#else
    (void)type;
    (void)public_key_out;
    (void)secret_key_out;
    return false;
#endif
}

/** Sign message with a PQC secret key. Falcon-512 / ML-DSA-44 use liboqs;
 *  Raccoon-G-44 uses the in-tree port's raccoong_sign.
 *  signature_out is resized to the actual signature length after signing.
 */
bool PQCSign(PQCCommitmentType type,
             const std::vector<unsigned char>& secret_key,
             const unsigned char* message, size_t message_len,
             std::vector<unsigned char>& signature_out)
{
#ifdef ENABLE_LIBOQS_RACCOON
    if (type == PQCCommitmentType::RACCOONG44) {
        std::lock_guard<std::mutex> lock(RaccoonGMutex());
        if (!raccoong_is_ready()) return false;
        if (secret_key.empty() || !message || message_len == 0) return false;
        if (secret_key.size() != raccoong_sk_len()) return false;
        signature_out.resize(raccoong_sig_max_len());
        size_t sig_len = signature_out.size();
        if (raccoong_sign(secret_key.data(), secret_key.size(),
                          message, message_len,
                          signature_out.data(), &sig_len) == 0) {
            signature_out.clear();
            return false;
        }
        signature_out.resize(sig_len);
        return true;
    }
#endif
#if ENABLE_LIBOQS
    const char* alg_name = PQCGetOQSAlgorithmName(type);
    if (!alg_name) return false;
    if (secret_key.empty() || !message || message_len == 0) return false;

    OQS_SIG* sig = OQS_SIG_new(alg_name);
    if (!sig) return false;

    if (secret_key.size() != sig->length_secret_key) {
        OQS_SIG_free(sig);
        return false;
    }

    signature_out.resize(sig->length_signature);
    size_t sig_len = 0;

    OQS_STATUS status = OQS_SIG_sign(sig, signature_out.data(), &sig_len,
                                      message, message_len, secret_key.data());
    OQS_SIG_free(sig);

    if (status != OQS_SUCCESS) {
        signature_out.clear();
        return false;
    }
    signature_out.resize(sig_len);
    return true;
#else
    (void)type;
    (void)secret_key;
    (void)message;
    (void)message_len;
    (void)signature_out;
    return false;
#endif
}

/** Verify a PQC signature. Falcon-512 / ML-DSA-44 use liboqs; Raccoon-G-44
 *  uses the in-tree port's raccoong_verify. */
const char* PQCGetVerifierName(PQCCommitmentType type)
{
#ifdef ENABLE_LIBOQS_RACCOON
    if (type == PQCCommitmentType::RACCOONG44) {
        return "raccoong_verify()";
    }
#endif
#if ENABLE_LIBOQS
    if (PQCGetOQSAlgorithmName(type) != nullptr) {
        return "OQS_SIG_verify()";
    }
#endif
    (void)type;
    return "PQCVerify()";
}

bool PQCVerify(PQCCommitmentType type,
               const std::vector<unsigned char>& public_key,
               const unsigned char* message, size_t message_len,
               const std::vector<unsigned char>& signature)
{
#ifdef ENABLE_LIBOQS_RACCOON
    if (type == PQCCommitmentType::RACCOONG44) {
        std::lock_guard<std::mutex> lock(RaccoonGMutex());
        if (!raccoong_is_ready()) return false;
        if (public_key.empty() || !message || message_len == 0 || signature.empty()) return false;
        if (public_key.size() != raccoong_pk_len()) return false;
        return raccoong_verify(public_key.data(), public_key.size(),
                               message, message_len,
                               signature.data(), signature.size()) != 0;
    }
#endif
#if ENABLE_LIBOQS
    const char* alg_name = PQCGetOQSAlgorithmName(type);
    if (!alg_name) return false;
    if (public_key.empty() || !message || message_len == 0 || signature.empty()) return false;

    OQS_SIG* sig = OQS_SIG_new(alg_name);
    if (!sig) return false;

    if (public_key.size() != sig->length_public_key) {
        OQS_SIG_free(sig);
        return false;
    }

    OQS_STATUS status = OQS_SIG_verify(sig, message, message_len,
                                        signature.data(), signature.size(),
                                        public_key.data());
    OQS_SIG_free(sig);
    return status == OQS_SUCCESS;
#else
    (void)type;
    (void)public_key;
    (void)message;
    (void)message_len;
    (void)signature;
    return false;
#endif
}

bool PQCSignCommitmentV1(const std::vector<unsigned char>& secret_key,
                         const unsigned char* message, size_t message_len,
                         std::vector<unsigned char>& signature_out)
{
    signature_out.clear();
#if ENABLE_LIBOQS
    const char* algorithm = PQCGetOQSAlgorithmName(PQCCommitmentType::DILITHIUM2);
    static const unsigned char context[] = "dogecoin-pqc-commitment-v1";
    if (!algorithm || !OQS_SIG_supports_ctx_str(algorithm) ||
        secret_key.empty() || !message || message_len == 0) return false;
    OQS_SIG* sig = OQS_SIG_new(algorithm);
    if (!sig) return false;
    if (!sig->sign_with_ctx_str || secret_key.size() != sig->length_secret_key) {
        OQS_SIG_free(sig);
        return false;
    }
    signature_out.resize(sig->length_signature);
    size_t signature_len = 0;
    const OQS_STATUS status = OQS_SIG_sign_with_ctx_str(
        sig, signature_out.data(), &signature_len, message, message_len,
        context, sizeof(context) - 1, secret_key.data());
    OQS_SIG_free(sig);
    if (status != OQS_SUCCESS || signature_len > signature_out.size()) {
        signature_out.clear();
        return false;
    }
    signature_out.resize(signature_len);
    return true;
#else
    (void)secret_key;
    (void)message;
    (void)message_len;
    signature_out.clear();
    return false;
#endif
}

bool PQCVerifyCommitmentV1(const std::vector<unsigned char>& public_key,
                           const unsigned char* message, size_t message_len,
                           const std::vector<unsigned char>& signature)
{
#if ENABLE_LIBOQS
    const char* algorithm = PQCGetOQSAlgorithmName(PQCCommitmentType::DILITHIUM2);
    static const unsigned char context[] = "dogecoin-pqc-commitment-v1";
    if (!algorithm || !OQS_SIG_supports_ctx_str(algorithm) ||
        public_key.empty() || !message || message_len == 0 || signature.empty()) return false;
    OQS_SIG* sig = OQS_SIG_new(algorithm);
    if (!sig) return false;
    if (!sig->verify_with_ctx_str || public_key.size() != sig->length_public_key) {
        OQS_SIG_free(sig);
        return false;
    }
    const OQS_STATUS status = OQS_SIG_verify_with_ctx_str(
        sig, message, message_len, signature.data(), signature.size(),
        context, sizeof(context) - 1, public_key.data());
    OQS_SIG_free(sig);
    return status == OQS_SUCCESS;
#else
    (void)public_key;
    (void)message;
    (void)message_len;
    (void)signature;
    return false;
#endif
}
