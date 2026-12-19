// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include "config/bitcoin-config.h"
#endif

#if ENABLE_LIBOQS && ENABLE_WALLET
#include "consensus/validation.h"
#include "key.h"
#include "optionsmodel.h"
#include "pqccommitmentutil.h"
#include "pqc/pqc_commitment.h"
#include "validation.h"
#include "walletmodel.h"
#include "walletmodeltransaction.h"
#include "wallet/db.h"
#include "wallet/wallet.h"

#include <QDebug>
#include <memory>

bool pqcRecoveryTests()
{
    bool ok = true;
    const auto check = [&ok](bool condition, const char* message) {
        if (!condition) {
            qCritical() << "PQC recovery test:" << message;
            ok = false;
        }
    };
    const std::string walletFile = "pqc_recovery_test.dat";
    const std::string carrierData = "{\"signature\":\"ab12\",\"carrier_mode\":true}";
    const std::string commitmentData = "{\"signature\":\"cd34\",\"carrier_mode\":false}";
    std::string carrierTxid, commitmentTxid;
    const std::vector<unsigned char> publicKey{1, 2, 3};
    const std::vector<unsigned char> signature{4, 5};
    uint256 commitment;
    check(PQCComputeCommitment(publicKey, signature, commitment), "compute commitment");
    const std::string rawHex = PqcCommitmentHex(commitment);
    check(rawHex == HexStr(commitment.begin(), commitment.end()) &&
          rawHex != commitment.GetHex(), "display commitment in natural digest order");
    CScript commitmentScript;
    PQCCommitmentType type;
    uint256 extracted;
    check(PQCBuildCommitmentScript(PQCCommitmentType::DILITHIUM2, commitment, commitmentScript) &&
          PQCExtractCommitment(commitmentScript, type, extracted) &&
          PqcCommitmentHex(extracted) == rawHex, "decoded commitment matches displayed digest");
    OptionsModel options;
    bitdb.MakeMock();
    {
        CWallet wallet(walletFile);
        bool firstRun = false;
        check(wallet.LoadWallet(firstRun) == DB_LOAD_OK, "load wallet");
        CKey key;
        key.MakeNewKey(true);
        check(wallet.SetDefaultKey(key.GetPubKey()), "set default key");
        WalletModel model(nullptr, &wallet, &options);
        const auto commit = [&](uint32_t locktime, const std::string& data, std::string& txid) {
            CMutableTransaction tx;
            tx.nLockTime = locktime;
            uint256 previous;
            previous.begin()[0] = static_cast<unsigned char>(locktime);
            tx.vin.emplace_back(COutPoint(previous, 0));
            tx.vout.emplace_back(1, CScript() << OP_TRUE);
            CValidationState state;
            check(CheckTransaction(CTransaction(tx), state), "TX_C fixture is structurally valid");
            WalletModelTransaction transaction(QList<SendCoinsRecipient>{});
            *transaction.getTransaction() = CWalletTx(&wallet, MakeTransactionRef(tx));
            transaction.newPossibleKeyChange(&wallet);
            txid = transaction.getTransaction()->GetHash().GetHex();
            check(model.savePqcRevealData(txid, data), "save reveal data before TX_C");
            check(model.sendCoins(transaction).status == WalletModel::OK, "commit TX_C");
            return *transaction.getTransaction()->tx;
        };
        const CTransaction carrierTx = commit(1, carrierData, carrierTxid);
        commit(2, commitmentData, commitmentTxid);
        QString error;
        uint256 txr;
        check(!model.sendCarrierTx(carrierTx, PQCCommitmentType::DILITHIUM2, {}, {},
                                   0, {}, txr, error) && !error.isEmpty(),
              "failed TX_R reports an error");
        check(!model.savePqcRevealData(carrierTxid, "different"),
              "existing record cannot be overwritten");
        int locks = 0;
        QObject::connect(&model, &WalletModel::pqcWalletLocked, [&locks]() { ++locks; });
        const uint64_t epoch = model.pqcLockEpoch();
        check(wallet.Lock() && model.pqcLockEpoch() == epoch + 1 && locks == 1,
              "wallet lock emits an immediate invalidation event");
    }
    {
        CWallet wallet(walletFile);
        bool firstRun = false;
        check(wallet.LoadWallet(firstRun) == DB_LOAD_OK, "reload wallet");
        WalletModel model(nullptr, &wallet, &options);
        std::string value;
        check(model.getWalletMeta("pqc_reveal_" + carrierTxid, &value) && value == carrierData,
              "failed reveal payload survives wallet reload");
        check(model.getWalletMeta("pqc_reveal_" + commitmentTxid, &value) && value == commitmentData,
              "commitment-only payload survives wallet reload");
    }
    {
        CWallet wallet;
        WalletModel model(nullptr, &wallet, &options);
        check(!model.savePqcRevealData("txid", carrierData),
              "non-durable wallet rejects reveal storage");
    }
    {
        CWallet wallet("pqc_reservation_test.dat");
        bool firstRun = false;
        check(wallet.LoadWallet(firstRun) == DB_LOAD_OK && wallet.TopUpKeyPool(),
              "initialize reservation test wallet");
        WalletModel model(nullptr, &wallet, &options);
        const unsigned int initialSize = wallet.GetKeyPoolSize();
        CPubKey first, repeated, returned;
        {
            std::unique_ptr<CReserveKey> preview(model.newPqcChangeReservation());
            check(preview->GetReservedKey(first) && preview->GetReservedKey(repeated) &&
                  first == repeated && wallet.GetKeyPoolSize() == initialSize - 1,
                  "repeated templates reuse one reserved change key");
        }
        check(wallet.GetKeyPoolSize() == initialSize, "abandoned preview returns change key");
        {
            std::unique_ptr<CReserveKey> send(model.newPqcChangeReservation());
            check(send->GetReservedKey(returned) && returned == first,
                  "returned preview key remains available");
            send->KeepKey();
        }
        check(wallet.GetKeyPoolSize() == initialSize - 1, "committed change key is kept");
    }
    bitdb.Flush(true);
    bitdb.Reset();
    return ok;
}
#else
bool pqcRecoveryTests() { return true; }
#endif
