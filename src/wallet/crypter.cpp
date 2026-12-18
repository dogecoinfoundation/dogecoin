// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypter.h"

#include "crypto/aes.h"
#include "crypto/hmac_sha256.h"
#include "crypto/sha512.h"
#include "script/script.h"
#include "script/standard.h"
#include "support/cleanse.h"
#include "util.h"

#include <string>
#include <vector>
#include <boost/foreach.hpp>

#ifdef USE_BIP39
#include "wallet/bip39/bip39.h"
#include "support/experimental.h"
#endif

int CCrypter::BytesToKeySHA512AES(const std::vector<unsigned char>& chSalt, const SecureString& strKeyData, int count, unsigned char *key,unsigned char *iv) const
{
    // This mimics the behavior of openssl's EVP_BytesToKey with an aes256cbc
    // cipher and sha512 message digest. Because sha512's output size (64b) is
    // greater than the aes256 block size (16b) + aes256 key size (32b),
    // there's no need to process more than once (D_0).

    if(!count || !key || !iv)
        return 0;

    unsigned char buf[CSHA512::OUTPUT_SIZE];
    CSHA512 di;

    di.Write((const unsigned char*)strKeyData.c_str(), strKeyData.size());
    if(chSalt.size())
        di.Write(&chSalt[0], chSalt.size());
    di.Finalize(buf);

    for(int i = 0; i != count - 1; i++)
        di.Reset().Write(buf, sizeof(buf)).Finalize(buf);

    memcpy(key, buf, WALLET_CRYPTO_KEY_SIZE);
    memcpy(iv, buf + WALLET_CRYPTO_KEY_SIZE, WALLET_CRYPTO_IV_SIZE);
    memory_cleanse(buf, sizeof(buf));
    return WALLET_CRYPTO_KEY_SIZE;
}

bool CCrypter::SetKeyFromPassphrase(const SecureString& strKeyData, const std::vector<unsigned char>& chSalt, const unsigned int nRounds, const unsigned int nDerivationMethod)
{
    if (nRounds < 1 || chSalt.size() != WALLET_CRYPTO_SALT_SIZE)
        return false;

    int i = 0;
    if (nDerivationMethod == 0)
        i = BytesToKeySHA512AES(chSalt, strKeyData, nRounds, vchKey.data(), vchIV.data());

    if (i != (int)WALLET_CRYPTO_KEY_SIZE)
    {
        memory_cleanse(vchKey.data(), vchKey.size());
        memory_cleanse(vchIV.data(), vchIV.size());
        return false;
    }

    fKeySet = true;
    return true;
}

bool CCrypter::SetKey(const CKeyingMaterial& chNewKey, const std::vector<unsigned char>& chNewIV)
{
    if (chNewKey.size() != WALLET_CRYPTO_KEY_SIZE || chNewIV.size() != WALLET_CRYPTO_IV_SIZE)
        return false;

    memcpy(vchKey.data(), chNewKey.data(), chNewKey.size());
    memcpy(vchIV.data(), chNewIV.data(), chNewIV.size());

    fKeySet = true;
    return true;
}

bool CCrypter::Encrypt(const CKeyingMaterial& vchPlaintext, std::vector<unsigned char> &vchCiphertext) const
{
    if (!fKeySet)
        return false;

    // max ciphertext len for a n bytes of plaintext is
    // n + AES_BLOCKSIZE bytes
    vchCiphertext.resize(vchPlaintext.size() + AES_BLOCKSIZE);

    AES256CBCEncrypt enc(vchKey.data(), vchIV.data(), true);
    size_t nLen = enc.Encrypt(&vchPlaintext[0], vchPlaintext.size(), &vchCiphertext[0]);
    if(nLen < vchPlaintext.size())
        return false;
    vchCiphertext.resize(nLen);

    return true;
}

bool CCrypter::Decrypt(const std::vector<unsigned char>& vchCiphertext, CKeyingMaterial& vchPlaintext) const
{
    if (!fKeySet)
        return false;

    // plaintext will always be equal to or lesser than length of ciphertext
    int nLen = vchCiphertext.size();

    vchPlaintext.resize(nLen);

    AES256CBCDecrypt dec(vchKey.data(), vchIV.data(), true);
    nLen = dec.Decrypt(&vchCiphertext[0], vchCiphertext.size(), &vchPlaintext[0]);
    if(nLen == 0)
        return false;
    vchPlaintext.resize(nLen);
    return true;
}

bool CCrypter::ComputeAuthenticatedTag(const std::string& context,
                                      const std::vector<unsigned char>& ciphertext,
                                      unsigned char tag[32]) const
{
    if (!fKeySet) return false;

    static const unsigned char key_domain[] = "Dogecoin authenticated PQC secret encryption v1";
    unsigned char mac_key[CHMAC_SHA256::OUTPUT_SIZE];
    CHMAC_SHA256 key_derivation(vchKey.data(), vchKey.size());
    key_derivation.Write(key_domain, sizeof(key_domain) - 1).Finalize(mac_key);
    memory_cleanse(&key_derivation, sizeof(key_derivation));

    unsigned char context_length[8];
    uint64_t length = context.size();
    for (int i = 7; i >= 0; --i) {
        context_length[i] = static_cast<unsigned char>(length & 0xff);
        length >>= 8;
    }

    CHMAC_SHA256 authenticator(mac_key, sizeof(mac_key));
    authenticator.Write(context_length, sizeof(context_length));
    authenticator.Write(reinterpret_cast<const unsigned char*>(context.data()), context.size());
    if (!ciphertext.empty()) {
        authenticator.Write(ciphertext.data(), ciphertext.size());
    }
    authenticator.Finalize(tag);
    memory_cleanse(&authenticator, sizeof(authenticator));
    memory_cleanse(mac_key, sizeof(mac_key));
    memory_cleanse(context_length, sizeof(context_length));
    return true;
}

bool CCrypter::EncryptAuthenticated(const CKeyingMaterial& plaintext,
                                    const std::string& context,
                                    std::vector<unsigned char>& ciphertext) const
{
    if (plaintext.empty()) return false;
    std::vector<unsigned char> encrypted;
    if (!Encrypt(plaintext, encrypted)) return false;

    unsigned char tag[CHMAC_SHA256::OUTPUT_SIZE];
    if (!ComputeAuthenticatedTag(context, encrypted, tag)) {
        memory_cleanse(encrypted.data(), encrypted.size());
        return false;
    }
    encrypted.insert(encrypted.end(), tag, tag + sizeof(tag));
    memory_cleanse(tag, sizeof(tag));
    memory_cleanse(ciphertext.data(), ciphertext.size());
    ciphertext.swap(encrypted);
    return true;
}

bool CCrypter::DecryptAuthenticated(const std::vector<unsigned char>& ciphertext,
                                    const std::string& context,
                                    CKeyingMaterial& plaintext) const
{
    memory_cleanse(plaintext.data(), plaintext.size());
    plaintext.clear();
    if (ciphertext.size() <= CHMAC_SHA256::OUTPUT_SIZE) return false;

    const size_t encrypted_size = ciphertext.size() - CHMAC_SHA256::OUTPUT_SIZE;
    std::vector<unsigned char> encrypted(ciphertext.begin(), ciphertext.begin() + encrypted_size);
    unsigned char expected_tag[CHMAC_SHA256::OUTPUT_SIZE];
    if (!ComputeAuthenticatedTag(context, encrypted, expected_tag)) return false;

    unsigned char difference = 0;
    for (size_t i = 0; i < sizeof(expected_tag); ++i) {
        difference |= expected_tag[i] ^ ciphertext[encrypted_size + i];
    }
    memory_cleanse(expected_tag, sizeof(expected_tag));
    if (difference != 0) {
        memory_cleanse(encrypted.data(), encrypted.size());
        return false;
    }

    const bool decrypted = Decrypt(encrypted, plaintext);
    memory_cleanse(encrypted.data(), encrypted.size());
    if (!decrypted) {
        memory_cleanse(plaintext.data(), plaintext.size());
        plaintext.clear();
    }
    return decrypted;
}


static bool EncryptSecret(const CKeyingMaterial& vMasterKey, const CKeyingMaterial &vchPlaintext, const uint256& nIV, std::vector<unsigned char> &vchCiphertext)
{
    CCrypter cKeyCrypter;
    std::vector<unsigned char> chIV(WALLET_CRYPTO_IV_SIZE);
    memcpy(&chIV[0], &nIV, WALLET_CRYPTO_IV_SIZE);
    if(!cKeyCrypter.SetKey(vMasterKey, chIV))
        return false;
    return cKeyCrypter.Encrypt(*((const CKeyingMaterial*)&vchPlaintext), vchCiphertext);
}

static bool DecryptSecret(const CKeyingMaterial& vMasterKey, const std::vector<unsigned char>& vchCiphertext, const uint256& nIV, CKeyingMaterial& vchPlaintext)
{
    CCrypter cKeyCrypter;
    std::vector<unsigned char> chIV(WALLET_CRYPTO_IV_SIZE);
    memcpy(&chIV[0], &nIV, WALLET_CRYPTO_IV_SIZE);
    if(!cKeyCrypter.SetKey(vMasterKey, chIV))
        return false;
    return cKeyCrypter.Decrypt(vchCiphertext, *((CKeyingMaterial*)&vchPlaintext));
}

static bool DecryptKey(const CKeyingMaterial& vMasterKey, const std::vector<unsigned char>& vchCryptedSecret, const CPubKey& vchPubKey, CKey& key)
{
    CKeyingMaterial vchSecret;
    if(!DecryptSecret(vMasterKey, vchCryptedSecret, vchPubKey.GetHash(), vchSecret))
        return false;

    if (vchSecret.size() != 32)
        return false;

    key.Set(vchSecret.begin(), vchSecret.end(), vchPubKey.IsCompressed());
    return key.VerifyPubKey(vchPubKey);
}

bool CCryptoKeyStore::SetCrypted()
{
    LOCK(cs_KeyStore);
    if (fUseCrypto)
        return true;
    if (!mapKeys.empty())
        return false;
    fUseCrypto = true;
    return true;
}

bool CCryptoKeyStore::Lock()
{
    if (!SetCrypted())
        return false;

    {
        LOCK(cs_KeyStore);
        vMasterKey.clear();
    }

    NotifyStatusChanged(this);
    return true;
}

bool CCryptoKeyStore::Unlock(const CKeyingMaterial& vMasterKeyIn)
{
    {
        LOCK(cs_KeyStore);
        if (!SetCrypted())
            return false;

        bool keyPass = false;
        bool keyFail = false;
        CryptedKeyMap::const_iterator mi = mapCryptedKeys.begin();
        for (; mi != mapCryptedKeys.end(); ++mi)
        {
            const CPubKey &vchPubKey = (*mi).second.first;
            const std::vector<unsigned char> &vchCryptedSecret = (*mi).second.second;
            CKey key;
            if (!DecryptKey(vMasterKeyIn, vchCryptedSecret, vchPubKey, key))
            {
#ifdef USE_BIP39
EXPERIMENTAL_FEATURE
                // Decrypt BIP39 wallet and continue if successful
                CKeyingMaterial plaintext;
                if (DecryptSecret(vMasterKeyIn, vchCryptedSecret, vchPubKey.GetHash(), plaintext))
                {
                    keyPass = true;
                    memory_cleanse(plaintext.data(), plaintext.size());
                    continue;
                }
#endif
                keyFail = true;
                break;
            }
            keyPass = true;
            if (fDecryptionThoroughlyChecked)
                break;
        }
        if (keyPass && keyFail)
        {
            LogPrintf("The wallet is probably corrupted: Some keys decrypt but not all.\n");
            assert(false);
        }
        if (keyFail || !keyPass)
            return false;
        vMasterKey = vMasterKeyIn;
        fDecryptionThoroughlyChecked = true;
    }
    NotifyStatusChanged(this);
    return true;
}

bool CCryptoKeyStore::AddKeyPubKey(const CKey& key, const CPubKey &pubkey)
{
    {
        LOCK(cs_KeyStore);
        if (!IsCrypted())
            return CBasicKeyStore::AddKeyPubKey(key, pubkey);

        if (IsLocked())
            return false;

        std::vector<unsigned char> vchCryptedSecret;
        CKeyingMaterial vchSecret(key.begin(), key.end());
        if (!EncryptSecret(vMasterKey, vchSecret, pubkey.GetHash(), vchCryptedSecret))
            return false;

        if (!AddCryptedKey(pubkey, vchCryptedSecret))
            return false;
    }
    return true;
}

#ifdef USE_BIP39
EXPERIMENTAL_FEATURE
bool CCryptoKeyStore::
AddBip39Mnemonic(const std::string& mnemonic, const std::string& passphrase, const std::string& extraWord, const std::string& keyPath)
{
    SEED bip39_seed;
    seedFromMnemonic(mnemonic.c_str(), extraWord.c_str(), bip39_seed);
    std::vector<unsigned char> seed(bip39_seed, bip39_seed + 64);
    memory_cleanse(bip39_seed, sizeof(bip39_seed));

    // Initialize the master key with the BIP39 seed and get the public key
    CExtKey masterKey;
    masterKey.SetMaster(seed.data(), seed.size());
    memory_cleanse(seed.data(), seed.size());

    CExtPubKey masterPubKey = masterKey.Neuter();
    masterKey.Clear();

    CPubKey pubkey = masterPubKey.pubkey;
    {
        LOCK(cs_KeyStore);

        if (IsLocked())
            return false;

        CKeyingMaterial vchSecret(mnemonic.begin(), mnemonic.end());
        vchSecret.push_back(0x00); // delimiter
        std::vector<unsigned char> vchCryptedSecret;
        vchSecret.insert(vchSecret.end(), extraWord.begin(), extraWord.end());
        vchSecret.push_back(0x00); // delimiter
        if (!keyPath.empty()) {
            vchSecret.insert(vchSecret.end(), keyPath.begin(), keyPath.end());
            vchSecret.push_back(0x00); // delimiter
        }
        if (!EncryptSecret(vMasterKey, vchSecret, pubkey.GetHash(), vchCryptedSecret)) {
            memory_cleanse(vchSecret.data(), vchSecret.size());
            return false;
        }
        memory_cleanse(vchSecret.data(), vchSecret.size());

        if (!AddCryptedKey(pubkey, vchCryptedSecret))
            return false;
    }
    return true;
}
#endif

bool CCryptoKeyStore::AddCryptedKey(const CPubKey &vchPubKey, const std::vector<unsigned char> &vchCryptedSecret)
{
    {
        LOCK(cs_KeyStore);
        if (!SetCrypted())
            return false;

        mapCryptedKeys[vchPubKey.GetID()] = make_pair(vchPubKey, vchCryptedSecret);
    }
    return true;
}

bool CCryptoKeyStore::GetKey(const CKeyID &address, CKey& keyOut) const
{
    {
        LOCK(cs_KeyStore);
        if (!IsCrypted())
            return CBasicKeyStore::GetKey(address, keyOut);

        CryptedKeyMap::const_iterator mi = mapCryptedKeys.find(address);
        if (mi != mapCryptedKeys.end())
        {
            const CPubKey &vchPubKey = (*mi).second.first;
            const std::vector<unsigned char> &vchCryptedSecret = (*mi).second.second;
            return DecryptKey(vMasterKey, vchCryptedSecret, vchPubKey, keyOut);
        }
    }
    return false;
}

bool CCryptoKeyStore::GetPubKey(const CKeyID &address, CPubKey& vchPubKeyOut) const
{
    {
        LOCK(cs_KeyStore);
        if (!IsCrypted())
            return CBasicKeyStore::GetPubKey(address, vchPubKeyOut);

        CryptedKeyMap::const_iterator mi = mapCryptedKeys.find(address);
        if (mi != mapCryptedKeys.end())
        {
            vchPubKeyOut = (*mi).second.first;
            return true;
        }
        // Check for watch-only pubkeys
        return CBasicKeyStore::GetPubKey(address, vchPubKeyOut);
    }
    return false;
}

#ifdef USE_BIP39
EXPERIMENTAL_FEATURE
bool CCryptoKeyStore::GetBip39Mnemonic(const CKeyID &address, std::string& mnemonicOut, std::string& extraWordOut, std::string& keyPathOut) const
{
    {
        LOCK(cs_KeyStore);
        if (!IsCrypted())
            return false;

        CryptedKeyMap::const_iterator mi = mapCryptedKeys.find(address);
        if (mi != mapCryptedKeys.end())
        {
            const CPubKey &vchPubKey = (*mi).second.first;
            const std::vector<unsigned char> &vchCryptedSecret = (*mi).second.second;
            CKeyingMaterial plaintext;
            DecryptSecret(vMasterKey, vchCryptedSecret, vchPubKey.GetHash(), plaintext);

            SEED bip39_seed;

            auto mnemonicEnd = std::find(plaintext.begin(), plaintext.end(), 0x00);
            std::string mnemonic(plaintext.begin(), mnemonicEnd);

            std::string extraWord;
            std::string keyPath;

            // Check if extraWord exists
            if (mnemonicEnd + 1 < plaintext.end()) {
                auto extraWordStart = mnemonicEnd + 1;
                auto extraWordEnd = std::find(extraWordStart, plaintext.end(), 0x00);
                extraWord = std::string(extraWordStart, extraWordEnd);

                // Check if keyPath exists
                if (extraWordEnd + 1 < plaintext.end()) {
                    auto keyPathStart = extraWordEnd + 1;
                    keyPath = std::string(keyPathStart, plaintext.end());
                }
            }

            seedFromMnemonic(mnemonic.c_str(), extraWord.c_str(), bip39_seed);
            mnemonic.clear();
            std::vector<unsigned char> seed(bip39_seed, bip39_seed + 64);
            memory_cleanse(bip39_seed, sizeof(bip39_seed));

            CExtKey masterKey;
            masterKey.SetMaster(seed.data(), seed.size());
            memory_cleanse(seed.data(), seed.size());

            CExtPubKey masterPubKey = masterKey.Neuter();
            masterKey.Clear();

            CPubKey pubkey = masterPubKey.pubkey;
            if (pubkey == vchPubKey)
            {
                mnemonicOut = std::string(plaintext.begin(), plaintext.end());
                extraWordOut = extraWord;
                keyPathOut = keyPath;
                memory_cleanse(plaintext.data(), plaintext.size());
                return true;
            }
            memory_cleanse(plaintext.data(), plaintext.size());
        }
    }
    return false;
}
#endif

bool CCryptoKeyStore::EncryptKeys(CKeyingMaterial& vMasterKeyIn)
{
    {
        LOCK(cs_KeyStore);
        if (!mapCryptedKeys.empty() || IsCrypted())
            return false;

        fUseCrypto = true;
        BOOST_FOREACH(KeyMap::value_type& mKey, mapKeys)
        {
            const CKey &key = mKey.second;
            CPubKey vchPubKey = key.GetPubKey();
            CKeyingMaterial vchSecret(key.begin(), key.end());
            std::vector<unsigned char> vchCryptedSecret;
            if (!EncryptSecret(vMasterKeyIn, vchSecret, vchPubKey.GetHash(), vchCryptedSecret))
                return false;
            if (!AddCryptedKey(vchPubKey, vchCryptedSecret))
                return false;
        }
        mapKeys.clear();
    }
    return true;
}
