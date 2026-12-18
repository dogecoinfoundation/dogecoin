// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_QT_PQC_KEY_VALIDATION_H
#define DOGECOIN_QT_PQC_KEY_VALIDATION_H

#include "pqc/pqc_commitment.h"
#include "support/cleanse.h"
#include "wallet/crypter.h"

#include <QByteArray>
#include <QJsonObject>
#include <string>

static inline std::string PQCKeyEncryptionContext(const std::string& algorithm,
                                                  const std::string& public_key_hex)
{
    return "Dogecoin PQC key v2|" + algorithm + "|" + public_key_hex;
}

/** Check that a stored PQC secret key actually matches its displayed public key. */
static inline bool PQCValidateKeyPair(PQCCommitmentType type,
                                      const std::vector<unsigned char>& public_key,
                                      const std::vector<unsigned char>& secret_key)
{
    static const unsigned char challenge[] = "Dogecoin PQC keypair validation";
    std::vector<unsigned char> signature;
    if (!PQCSign(type, secret_key, challenge, sizeof(challenge) - 1, signature)) {
        return false;
    }

    const bool valid = PQCVerify(type, public_key, challenge, sizeof(challenge) - 1, signature);
    memory_cleanse(signature.data(), signature.size());
    return valid;
}

static inline bool PQCUpgradeLegacyKeyMetadata(QJsonObject& metadata, const CCrypter& crypter,
                                                const std::string& context,
                                                const CKeyingMaterial& secret)
{
    std::vector<unsigned char> encrypted;
    if (!crypter.EncryptAuthenticated(secret, context, encrypted)) return false;
    metadata["encrypted_private_key_hex"] = QString::fromLatin1(
        QByteArray(reinterpret_cast<const char*>(encrypted.data()), encrypted.size()).toHex());
    metadata["encryption"] = "aes256cbc-hmacsha256-v1";
    metadata["version"] = 2;
    return true;
}

#endif // DOGECOIN_QT_PQC_KEY_VALIDATION_H
