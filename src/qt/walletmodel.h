// Copyright (c) 2011-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_WALLETMODEL_H
#define BITCOIN_QT_WALLETMODEL_H

#include "walletmodeltransaction.h"

#include "amount.h"
#include "script/standard.h"
#include "support/allocators/secure.h"
#if ENABLE_LIBOQS
#include "pqc/pqc_commitment.h"
#include "uint256.h"
#endif

#include <map>
#include <atomic>
#include <vector>

#include <QObject>

class AddressTableModel;
class OptionsModel;
class PlatformStyle;
class RecentRequestsTableModel;
class TransactionTableModel;
class WalletModelTransaction;

class CCoinControl;
class CKey;
class CReserveKey;
class CKeyID;
class COutPoint;
class COutput;
class CPubKey;
class CWallet;
class uint256;
class CScript;
struct CMutableTransaction;

QT_BEGIN_NAMESPACE
class QTimer;
QT_END_NAMESPACE

class SendCoinsRecipient
{
public:
    explicit SendCoinsRecipient() : amount(0), fSubtractFeeFromAmount(false), includePqcCommitment(false), pqcCarrierMode(false), pqcCarrierParts(1), pqcRestoreIndex(0), nVersion(SendCoinsRecipient::CURRENT_VERSION) { }
    explicit SendCoinsRecipient(const QString &addr, const QString &_label, const CAmount& _amount, const QString &_message):
        address(addr), label(_label), amount(_amount), message(_message), fSubtractFeeFromAmount(false), includePqcCommitment(false), pqcCarrierMode(false), pqcCarrierParts(1), pqcRestoreIndex(0), nVersion(SendCoinsRecipient::CURRENT_VERSION) {}

    // If from an unauthenticated payment request, this is used for storing
    // the addresses, e.g. address-A<br />address-B<br />address-C.
    // Info: As we don't need to process addresses in here when using
    // payment requests, we can abuse it for displaying an address list.
    // Todo: This is a hack, should be replaced with a cleaner solution!
    QString address;
    QString label;
    CAmount amount;
    // If from a payment request, this is used for storing the memo
    QString message;

    bool fSubtractFeeFromAmount; // memory only
    bool includePqcCommitment; // memory only, tx-level setting attached in UI
    bool pqcCarrierMode;       // memory only, when true TX_C includes P2SH carrier outputs
    uint8_t pqcCarrierParts;   // memory only, number of P2SH carrier outputs needed (1..N)
    uint8_t pqcRestoreIndex;   // memory only, TX_BASE output that receives carrier value
    QString pqcCommitmentScriptPubKey; // memory only, hex encoded script
    QString pqcAlgorithm; // memory only
    QString pqcPublicKeyHex; // memory only
    QString pqcSignatureHex; // memory only
    QString pqcSenderPubKeyHex; // memory only, compressed secp256k1 sender key

    static const int CURRENT_VERSION = 1;
    int nVersion;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        std::string sAddress = address.toStdString();
        std::string sLabel = label.toStdString();
        std::string sMessage = message.toStdString();
        std::string sPaymentRequest = "";
        std::string sAuthenticatedMerchant = "";

        READWRITE(this->nVersion);
        READWRITE(sAddress);
        READWRITE(sLabel);
        READWRITE(amount);
        READWRITE(sMessage);
        READWRITE(sPaymentRequest);
        READWRITE(sAuthenticatedMerchant);

        if (ser_action.ForRead())
        {
            address = QString::fromStdString(sAddress);
            label = QString::fromStdString(sLabel);
            message = QString::fromStdString(sMessage);
        }
    }
};

/** Interface to Bitcoin wallet from Qt view code. */
class WalletModel : public QObject
{
    Q_OBJECT

public:
    explicit WalletModel(const PlatformStyle *platformStyle, CWallet *wallet, OptionsModel *optionsModel, QObject *parent = 0);
    ~WalletModel();

    enum StatusCode // Returned by sendCoins
    {
        OK,
        InvalidAmount,
        InvalidAddress,
        AmountExceedsBalance,
        AmountWithFeeExceedsBalance,
        DuplicateAddress,
        TransactionCreationFailed, // Error returned when wallet is still locked
        TransactionCommitFailed,
        AbsurdFee
    };

    enum EncryptionStatus
    {
        Unencrypted,  // !wallet->IsCrypted()
        Locked,       // wallet->IsCrypted() && wallet->IsLocked()
        Unlocked      // wallet->IsCrypted() && !wallet->IsLocked()
    };

    OptionsModel *getOptionsModel();
    AddressTableModel *getAddressTableModel();
    TransactionTableModel *getTransactionTableModel();
    RecentRequestsTableModel *getRecentRequestsTableModel();

    CAmount getBalance(const CCoinControl *coinControl = NULL) const;
    CAmount getUnconfirmedBalance() const;
    CAmount getImmatureBalance() const;
    bool haveWatchOnly() const;
    CAmount getWatchBalance() const;
    CAmount getWatchUnconfirmedBalance() const;
    CAmount getWatchImmatureBalance() const;
    EncryptionStatus getEncryptionStatus() const;

    // Check address for validity
    bool validateAddress(const QString &address);

    // Return status record for SendCoins, contains error id + information
    struct SendCoinsReturn
    {
        SendCoinsReturn(StatusCode _status = OK, QString _reasonCommitFailed = "")
            : status(_status),
              reasonCommitFailed(_reasonCommitFailed)
        {
        }
        StatusCode status;
        QString reasonCommitFailed;
    };

    // prepare transaction for getting txfee before sending coins
    SendCoinsReturn prepareTransaction(WalletModelTransaction &transaction, const CCoinControl *coinControl = NULL);

    // Send coins to a list of recipients
    SendCoinsReturn sendCoins(WalletModelTransaction &transaction);

#if ENABLE_LIBOQS
    uint64_t pqcLockEpoch() const { return pqcLockEpochCounter.load(); }
    void notifyPqcWalletLocked();
    // The caller owns the reservation until TX_C is committed or abandoned.
    CReserveKey* newPqcChangeReservation();
    bool savePqcRevealData(const std::string& txid, const std::string& data);

    // Build an unsigned TX_C (with dummy OP_RETURN + carriers), then
    // reconstruct TX_BASE from it using the BIP spec-compliant approach:
    // strip OP_RETURN + carriers, restore carrier cost to vout[0].
    // Returns the reconstructed TX_BASE and the change destination
    // (needed to keep the final TX_C deterministic).
    bool prepareBaseTransaction(const QList<SendCoinsRecipient>& recipients,
                                const CCoinControl *coinControl,
                                CReserveKey& reserveKey,
                                CMutableTransaction& txBase_out,
                                CScript& scriptPubKeyForInput0_out,
                                CAmount& input0Amount_out,
                                std::vector<COutPoint>& selectedCoins_out,
                                CAmount& nFeeRet_out,
                                QString& error_out,
                                CTxDestination& changeAddr_out,
                                int& nChangePosRet_out,
                                uint32_t& nLockTimeRet_out,
                                uint8_t& restoreIndex_out,
                                std::vector<unsigned char>& senderPubkey_out,
                                PQCCommitmentType pqcType,
                                uint8_t carrierParts,
                                bool carrierMode);
#endif

#if ENABLE_LIBOQS
    // Create and broadcast TX_R (carrier reveal transaction) after TX_C succeeds.
    // Spends the P2SH carrier output from TX_C, embedding PQC key material in scriptSig.
    // Returns the TX_R txid on success, or empty uint256 on failure.
    bool sendCarrierTx(const CTransaction& txc,
                       PQCCommitmentType pqcType,
                       const std::vector<unsigned char>& pubkey,
                       const std::vector<unsigned char>& signature,
                       uint8_t restoreIndex,
                       const std::vector<unsigned char>& senderPubkey,
                       uint256& txr_txid_out,
                       QString& error_out);
#endif

    // Wallet encryption
    bool setWalletEncrypted(bool encrypted, const SecureString &passphrase);
    // Passphrase only needed when unlocking
    bool setWalletLocked(bool locked, const SecureString &passPhrase=SecureString());
    bool changePassphrase(const SecureString &oldPass, const SecureString &newPass);
    // Wallet backup
    bool backupWallet(const QString &filename);

    // RAI object for unlocking wallet, returned by requestUnlock()
    class UnlockContext
    {
    public:
        UnlockContext(WalletModel *wallet, bool valid, bool relock);
        ~UnlockContext();

        bool isValid() const { return valid; }

        // Copy operator and constructor transfer the context
        UnlockContext(const UnlockContext& obj) { CopyFrom(obj); }
        UnlockContext& operator=(const UnlockContext& rhs) { CopyFrom(rhs); return *this; }
    private:
        WalletModel *wallet;
        bool valid;
        mutable bool relock; // mutable, as it can be set to false by copying

        void CopyFrom(const UnlockContext& rhs);
    };

    UnlockContext requestUnlock();

    bool getPubKey(const CKeyID &address, CPubKey& vchPubKeyOut) const;
    bool havePrivKey(const CKeyID &address) const;
    bool getPrivKey(const CKeyID &address, CKey& vchPrivKeyOut) const;
    void getOutputs(const std::vector<COutPoint>& vOutpoints, std::vector<COutput>& vOutputs);
    bool isSpent(const COutPoint& outpoint) const;
    void listCoins(std::map<QString, std::vector<COutput> >& mapCoins) const;

    bool isLockedCoin(uint256 hash, unsigned int n) const;
    void lockCoin(COutPoint& output);
    void unlockCoin(COutPoint& output);
    void listLockedCoins(std::vector<COutPoint>& vOutpts);

    void loadReceiveRequests(std::vector<std::string>& vReceiveRequests);
    bool saveReceiveRequest(const std::string &sAddress, const int64_t nId, const std::string &sRequest);
    bool getWalletMeta(const std::string &key, std::string *value) const;
    bool saveWalletMeta(const std::string &key, const std::string &value);
    bool replaceWalletMeta(const std::string &key, const std::string &expected,
                           const std::string &value);
    // Enumerate all wallet metadata entries on the default key destination whose
    // storage key begins with the given prefix. Returns (storageKey, value) pairs.
    // Used by the PQC key UI to list multiple stored keys per algorithm.
    std::vector<std::pair<std::string, std::string>> listWalletMetaWithPrefix(const std::string &prefix) const;
    QString getWalletFilePath() const;

    bool transactionCanBeAbandoned(uint256 hash) const;
    bool abandonTransaction(uint256 hash) const;

    static bool isWalletEnabled();

    bool hdEnabled() const;

    int getDefaultConfirmTarget() const;

private:
    CWallet *wallet;
    bool fHaveWatchOnly;
    bool fForceCheckBalanceChanged;

    // Wallet has an options model for wallet-specific options
    // (transaction fee, for example)
    OptionsModel *optionsModel;

    AddressTableModel *addressTableModel;
    TransactionTableModel *transactionTableModel;
    RecentRequestsTableModel *recentRequestsTableModel;

    // Cache some values to be able to detect changes
    CAmount cachedBalance;
    CAmount cachedUnconfirmedBalance;
    CAmount cachedImmatureBalance;
    CAmount cachedWatchOnlyBalance;
    CAmount cachedWatchUnconfBalance;
    CAmount cachedWatchImmatureBalance;
    EncryptionStatus cachedEncryptionStatus;
#if ENABLE_LIBOQS
    std::atomic<uint64_t> pqcLockEpochCounter{0};
#endif
    int cachedNumBlocks;

    QTimer *pollTimer;

    void subscribeToCoreSignals();
    void unsubscribeFromCoreSignals();
    void checkBalanceChanged();

Q_SIGNALS:
    // Signal that balance in wallet changed
    void balanceChanged(const CAmount& balance, const CAmount& unconfirmedBalance, const CAmount& immatureBalance,
                        const CAmount& watchOnlyBalance, const CAmount& watchUnconfBalance, const CAmount& watchImmatureBalance);

    // Encryption status of wallet changed
    void encryptionStatusChanged(int status);
#if ENABLE_LIBOQS
    void pqcWalletLocked();
#endif

    // Signal emitted when wallet needs to be unlocked
    // It is valid behaviour for listeners to keep the wallet locked after this signal;
    // this means that the unlocking failed or was cancelled.
    void requireUnlock();

    // Fired when a message should be reported to the user
    void message(const QString &title, const QString &message, unsigned int style);

    // Coins sent: from wallet, to recipient, in (serialized) transaction:
    void coinsSent(CWallet* wallet, SendCoinsRecipient recipient, QByteArray transaction);

    // Show progress dialog e.g. for rescan
    void showProgress(const QString &title, int nProgress);

    // Watch-only address added
    void notifyWatchonlyChanged(bool fHaveWatchonly);

    // Wallet metadata changed for key
    void walletMetaChanged(const QString &key);

public Q_SLOTS:
    /* Wallet status might have changed */
    void updateStatus();
    /* New transaction, or transaction changed status */
    void updateTransaction();
    /* New, updated or removed address book entry */
    void updateAddressBook(const QString &address, const QString &label, bool isMine, const QString &purpose, int status);
    /* Watch-only added */
    void updateWatchOnlyFlag(bool fHaveWatchonly);
    /* Current, immature or unconfirmed balance might have changed - emit 'balanceChanged' if so */
    void pollBalanceChanged();
};

#endif // BITCOIN_QT_WALLETMODEL_H
