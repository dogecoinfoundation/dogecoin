// Copyright (c) 2016 The Bitcoin Core developers
// Copyright (c) 2020-2022 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include "config/bitcoin-config.h"
#endif

#include "rpcnestedtests.h"

#include "chainparams.h"
#include "consensus/validation.h"
#include "fs.h"
#include "validation.h"
#include "rpc/register.h"
#include "rpc/server.h"
#include "rpcconsole.h"
#include "test/testutil.h"
#include "univalue.h"
#include "util.h"

#if ENABLE_LIBOQS && ENABLE_WALLET
#include "bitcoinunits.h"
#include "key.h"
#include "pqc/pqc_commitment.h"
#include "random.h"
#include "script/interpreter.h"
#include "script/standard.h"
#include "transactiondesc.h"
#include "transactionrecord.h"
#include "utilstrencodings.h"
#include "wallet/wallet.h"
#endif

#include <QDir>
#include <QtGlobal>

#include <algorithm>

static UniValue rpcNestedTest_rpc(const JSONRPCRequest& request)
{
    if (request.fHelp) {
        return "help message";
    }
    return request.params.write(0, 0);
}

static const CRPCCommand vRPCCommands[] =
{
    { "test", "rpcNestedTest", &rpcNestedTest_rpc, true, {} },
};

#if ENABLE_LIBOQS && ENABLE_WALLET
static void pqcTransactionDetailsTest()
{
    RandomInit();
    CKey sender;
    sender.MakeNewKey(true);
    const CPubKey senderPubkey = sender.GetPubKey();
    const std::vector<unsigned char> senderBytes(senderPubkey.begin(), senderPubkey.end());
    const CScript prevScript = GetScriptForDestination(senderPubkey.GetID());
    const CAmount prevValue = 6000000000LL;
    const COutPoint prevout(uint256S("01"), 0);
    CMutableTransaction base;
    base.vin.emplace_back(prevout);
    base.vout.emplace_back(5000000000LL, prevScript);
    const uint256 sighash = SignatureHash(prevScript, CTransaction(base), 0, SIGHASH_ALL,
                                          prevValue, SIGVERSION_BASE);
    std::vector<unsigned char> pubkey, secret, signature;
    QVERIFY(PQCGenerateKeypair(PQCCommitmentType::DILITHIUM2, pubkey, secret));
    QVERIFY(PQCSignCommitmentV1(secret, sighash.begin(), 32, signature));
    const uint8_t parts = PQCCarrierPartsNeeded(pubkey.size() + signature.size());
    QVERIFY(parts > 1);
    uint256 commitment;
    QVERIFY(PQCComputeCommitment(pubkey, signature, commitment));
    CScript commitmentScript;
    QVERIFY(PQCBuildCommitmentScript(PQCCommitmentType::DILITHIUM2, commitment, commitmentScript));
    CMutableTransaction txc(base);
    txc.vout[0].nValue -= parts * PQC_CARRIER_OUTPUT_VALUE;
    txc.vout.emplace_back(0, commitmentScript);
    std::vector<CScript> redeemScripts;
    for (uint8_t i = 0; i < parts; ++i) {
        CScript redeem;
        QVERIFY(PQCBuildCarrierPartRedeemScriptV2(PQCCommitmentType::DILITHIUM2, pubkey,
                                                  signature, i, 0, senderBytes, redeem));
        redeemScripts.push_back(redeem);
        txc.vout.emplace_back(PQC_CARRIER_OUTPUT_VALUE, GetScriptForDestination(CScriptID(redeem)));
    }
    std::vector<unsigned char> secpSignature;
    QVERIFY(sender.Sign(SignatureHash(prevScript, CTransaction(txc), 0, SIGHASH_ALL,
                                      prevValue, SIGVERSION_BASE), secpSignature));
    secpSignature.push_back(SIGHASH_ALL);
    txc.vin[0].scriptSig = CScript() << secpSignature << senderBytes;
    CMutableTransaction txr;
    for (uint8_t i = 0; i < parts; ++i)
        txr.vin.emplace_back(COutPoint(CTransaction(txc).GetHash(), i + 2));
    txr.vout.emplace_back(parts * PQC_CARRIER_OUTPUT_VALUE - 100000, prevScript);
    for (uint8_t i = 0; i < parts; ++i) {
        std::vector<unsigned char> carrierSignature;
        QVERIFY(sender.Sign(SignatureHash(redeemScripts[i], CTransaction(txr), i, SIGHASH_ALL,
                                          PQC_CARRIER_OUTPUT_VALUE, SIGVERSION_BASE), carrierSignature));
        carrierSignature.push_back(SIGHASH_ALL);
        QVERIFY(PQCBuildCarrierPartScriptSigV2(PQCCommitmentType::DILITHIUM2, pubkey, signature,
                    i, 0, senderBytes, carrierSignature, txr.vin[i].scriptSig));
    }
    {
        LOCK(cs_main);
        CCoinsModifier coins = pcoinsTip->ModifyCoins(prevout.hash);
        coins->vout.resize(prevout.n + 1);
        coins->vout[prevout.n] = CTxOut(prevValue, prevScript);
    }

    CWallet wallet;
    const auto details = [&](const CMutableTransaction& commitment,
                             const CMutableTransaction& reveal, bool showReveal) {
        wallet.mapWallet.clear();
        CTransactionRef txcRef = MakeTransactionRef(commitment);
        CTransactionRef txrRef = MakeTransactionRef(reveal);
        wallet.mapWallet.emplace(txcRef->GetHash(), CWalletTx(&wallet, txcRef));
        wallet.mapWallet.emplace(txrRef->GetHash(), CWalletTx(&wallet, txrRef));
        CWalletTx& selected = wallet.mapWallet.at(showReveal ? txrRef->GetHash() : txcRef->GetHash());
        TransactionRecord record(selected.GetHash(), 0);
        return TransactionDesc::toHTML(&wallet, selected, &record, BitcoinUnits::BTC);
    };

    const QString txcDetails = details(txc, txr, false);
    const QString txrDetails = details(txc, txr, true);
    QVERIFY(txcDetails.contains("PASSED"));
    QVERIFY(txrDetails.contains("PASSED"));
    QVERIFY(txrDetails.contains("does not establish spend authorization"));
    QVERIFY(txcDetails.contains(QString::fromStdString(HexStr(commitmentScript.begin(), commitmentScript.end()))));
    QVERIFY(txcDetails.contains(QString::fromStdString(HexStr(commitment.begin(), commitment.end()))));
    QVERIFY(txcDetails.contains("PQC public key size"));
    QVERIFY(txcDetails.contains("PQC signature size"));
    QVERIFY(txcDetails.contains("Carrier P2SH scriptPubKey"));
    QVERIFY(txcDetails.contains("Carrier redeemScript"));
    QVERIFY(txcDetails.contains("Total carrier output value"));
    QVERIFY(txcDetails.contains("TX_R transaction fee"));
    QVERIFY(txrDetails.contains("TX_R transaction fee"));

    CMutableTransaction incomplete = txr;
    incomplete.vin.pop_back();
    QVERIFY(details(txc, incomplete, true).contains("invalid v2 carrier structure"));

    CMutableTransaction extraInput = txr;
    extraInput.vin.emplace_back(COutPoint(uint256S("02"), 0));
    const QString extraInputDetails = details(txc, extraInput, true);
    QVERIFY(extraInputDetails.contains("PASSED"));
    QVERIFY(!extraInputDetails.contains("TX_R transaction fee"));

    CMutableTransaction wrongSighashTxc = txc;
    const unsigned int signatureLength = wrongSighashTxc.vin[0].scriptSig[0];
    wrongSighashTxc.vin[0].scriptSig[signatureLength] = SIGHASH_NONE;
    CMutableTransaction wrongSighashTxr = txr;
    for (CTxIn& input : wrongSighashTxr.vin)
        input.prevout.hash = CTransaction(wrongSighashTxc).GetHash();
    QVERIFY(details(wrongSighashTxc, wrongSighashTxr, true).contains("not a matching SIGHASH_ALL P2PKH input"));

    CMutableTransaction changedTxc = txc;
    ++changedTxc.vout[0].nValue;
    CMutableTransaction changedTxr = txr;
    for (CTxIn& input : changedTxr.vin)
        input.prevout.hash = CTransaction(changedTxc).GetHash();
    QVERIFY(details(changedTxc, changedTxr, true).contains("PQC signature does not verify"));

    {
        LOCK(cs_main);
        CCoinsModifier coins = pcoinsTip->ModifyCoins(prevout.hash);
        coins->vout[prevout.n].scriptPubKey = CScript() << OP_TRUE;
    }
    QVERIFY(details(txc, txr, true).contains("not a matching SIGHASH_ALL P2PKH input"));
    {
        LOCK(cs_main);
        CCoinsModifier coins = pcoinsTip->ModifyCoins(prevout.hash);
        coins->vout[prevout.n].SetNull();
    }
    QVERIFY(details(txc, txr, true).contains("TX_C input 0 prevout is unavailable"));
}

static void pqcCommitmentRecordDigestTest()
{
    CWallet wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    CKey key;
    const std::vector<unsigned char> secret = ParseHex("0000000000000000000000000000000000000000000000000000000000000001");
    key.Set(secret.begin(), secret.end(), true);
    const CPubKey pubkey = key.GetPubKey();
    QVERIFY(wallet.AddKeyPubKey(key, pubkey));

    CMutableTransaction funding;
    funding.vin.emplace_back(COutPoint(uint256S("02"), 0));
    funding.vout.emplace_back(1000000000, GetScriptForDestination(pubkey.GetID()));
    CTransactionRef fundingRef = MakeTransactionRef(funding);
    wallet.mapWallet.emplace(fundingRef->GetHash(), CWalletTx(&wallet, fundingRef));

    const std::string expected = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const std::vector<unsigned char> digestBytes = ParseHex(expected);
    uint256 commitment;
    std::copy(digestBytes.begin(), digestBytes.end(), commitment.begin());
    CScript commitmentScript;
    QVERIFY(PQCBuildCommitmentScript(PQCCommitmentType::DILITHIUM2, commitment, commitmentScript));
    CMutableTransaction spend;
    spend.vin.emplace_back(COutPoint(fundingRef->GetHash(), 0));
    spend.vout.emplace_back(900000000, CScript() << OP_TRUE);
    spend.vout.emplace_back(0, commitmentScript);
    CTransactionRef spendRef = MakeTransactionRef(spend);
    CWalletTx wtx(&wallet, spendRef);

    const QList<TransactionRecord> records = TransactionRecord::decomposeTransaction(&wallet, wtx);
    int commitments = 0;
    for (const TransactionRecord& record : records) {
        if (record.pqcRole != TransactionRecord::PqcTxCCommitment) continue;
        ++commitments;
        QCOMPARE(record.idx, 1);
        QCOMPARE(QString::fromStdString(record.address), QString::fromStdString(expected));
        QCOMPARE(QString::fromStdString(record.pqcCommitmentHash), QString::fromStdString(expected));
    }
    QCOMPARE(commitments, 1);
}
#endif

void RPCNestedTests::rpcNestedTests()
{
    UniValue jsonRPCError;

    // do some test setup
    // could be moved to a more generic place when we add more tests on QT level
    const CChainParams& chainparams = Params();
    RegisterAllCoreRPCCommands(tableRPC);
    tableRPC.appendCommand("rpcNestedTest", &vRPCCommands[0]);
    ClearDatadirCache();
    std::string path = QDir::tempPath().toStdString() + "/" + strprintf("test_bitcoin_qt_%lu_%i", (unsigned long)GetTime(), (int)(GetRand(100000)));
    QDir dir(QString::fromStdString(path));
    dir.mkpath(".");
    ForceSetArg("-datadir", path);
    //mempool.setSanityCheck(1.0);
    pblocktree = new CBlockTreeDB(1 << 20, true);
    pcoinsdbview = new CCoinsViewDB(1 << 23, true);
    pcoinsTip = new CCoinsViewCache(pcoinsdbview);
    InitBlockIndex(chainparams);
    {
        CValidationState state;
        bool ok = ActivateBestChain(state, chainparams);
        QVERIFY(ok);
    }

    SetRPCWarmupFinished();

    std::string result;
    std::string result2;
    std::string filtered;
    RPCConsole::RPCExecuteCommandLine(result, "getblockchaininfo()[chain]", &filtered); //simple result filtering with path
    QVERIFY(result=="main");
    QVERIFY(filtered == "getblockchaininfo()[chain]");

    RPCConsole::RPCExecuteCommandLine(result, "getblock(getbestblockhash())"); //simple 2 level nesting
    RPCConsole::RPCExecuteCommandLine(result, "getblock(getblock(getbestblockhash())[hash], true)");

    RPCConsole::RPCExecuteCommandLine(result, "getblock( getblock( getblock(getbestblockhash())[hash] )[hash], true)"); //4 level nesting with whitespace, filtering path and boolean parameter

    RPCConsole::RPCExecuteCommandLine(result, "getblockchaininfo");
    QVERIFY(result.substr(0,1) == "{");

    RPCConsole::RPCExecuteCommandLine(result, "getblockchaininfo()");
    QVERIFY(result.substr(0,1) == "{");

    RPCConsole::RPCExecuteCommandLine(result, "getblockchaininfo "); //whitespace at the end will be tolerated
    QVERIFY(result.substr(0,1) == "{");

    (RPCConsole::RPCExecuteCommandLine(result, "getblockchaininfo()[\"chain\"]")); //Quote path identifier are allowed, but look after a child contaning the quotes in the key
    QVERIFY(result == "null");

    (RPCConsole::RPCExecuteCommandLine(result, "createrawtransaction [] {} 0")); //parameter not in brackets are allowed
    (RPCConsole::RPCExecuteCommandLine(result2, "createrawtransaction([],{},0)")); //parameter in brackets are allowed
    QVERIFY(result == result2);
    (RPCConsole::RPCExecuteCommandLine(result2, "createrawtransaction( [],  {} , 0   )")); //whitespace between parametres is allowed
    QVERIFY(result == result2);

    RPCConsole::RPCExecuteCommandLine(result, "getblock(getbestblockhash())[tx][0]", &filtered);
    QVERIFY(result == "5b2a3f53f605d62c53e62932dac6925e3d74afa5a4b459745c36d42d0ed26a69");
    QVERIFY(filtered == "getblock(getbestblockhash())[tx][0]");

    RPCConsole::RPCParseCommandLine(result, "importprivkey", false, &filtered);
    QVERIFY(filtered == "importprivkey(…)");
    RPCConsole::RPCParseCommandLine(result, "signmessagewithprivkey abc", false, &filtered);
    QVERIFY(filtered == "signmessagewithprivkey(…)");
    RPCConsole::RPCParseCommandLine(result, "signmessagewithprivkey abc,def", false, &filtered);
    QVERIFY(filtered == "signmessagewithprivkey(…)");
    RPCConsole::RPCParseCommandLine(result, "signrawtransaction(abc)", false, &filtered);
    QVERIFY(filtered == "signrawtransaction(…)");
    RPCConsole::RPCParseCommandLine(result, "walletpassphrase(help())", false, &filtered);
    QVERIFY(filtered == "walletpassphrase(…)");
    RPCConsole::RPCParseCommandLine(result, "walletpassphrasechange(help(walletpassphrasechange(abc)))", false, &filtered);
    QVERIFY(filtered == "walletpassphrasechange(…)");
    RPCConsole::RPCParseCommandLine(result, "help(encryptwallet(abc, def))", false, &filtered);
    QVERIFY(filtered == "help(encryptwallet(…))");
    RPCConsole::RPCParseCommandLine(result, "help(importprivkey())", false, &filtered);
    QVERIFY(filtered == "help(importprivkey(…))");
    RPCConsole::RPCParseCommandLine(result, "help(importprivkey(help()))", false, &filtered);
    QVERIFY(filtered == "help(importprivkey(…))");
    RPCConsole::RPCParseCommandLine(result, "help(importprivkey(abc), walletpassphrase(def))", false, &filtered);
    QVERIFY(filtered == "help(importprivkey(…), walletpassphrase(…))");

    RPCConsole::RPCExecuteCommandLine(result, "rpcNestedTest");
    QVERIFY(result == "[]");
    RPCConsole::RPCExecuteCommandLine(result, "rpcNestedTest ''");
    QVERIFY(result == "[\"\"]");
    RPCConsole::RPCExecuteCommandLine(result, "rpcNestedTest \"\"");
    QVERIFY(result == "[\"\"]");
    RPCConsole::RPCExecuteCommandLine(result, "rpcNestedTest '' abc");
    QVERIFY(result == "[\"\",\"abc\"]");
    RPCConsole::RPCExecuteCommandLine(result, "rpcNestedTest abc '' abc");
    QVERIFY(result == "[\"abc\",\"\",\"abc\"]");
    RPCConsole::RPCExecuteCommandLine(result, "rpcNestedTest abc  abc");
    QVERIFY(result == "[\"abc\",\"abc\"]");
    RPCConsole::RPCExecuteCommandLine(result, "rpcNestedTest abc\t\tabc");
    QVERIFY(result == "[\"abc\",\"abc\"]");
    RPCConsole::RPCExecuteCommandLine(result, "rpcNestedTest(abc )");
    QVERIFY(result == "[\"abc\"]");
    RPCConsole::RPCExecuteCommandLine(result, "rpcNestedTest( abc )");
    QVERIFY(result == "[\"abc\"]");
    RPCConsole::RPCExecuteCommandLine(result, "rpcNestedTest(   abc   ,   cba )");
    QVERIFY(result == "[\"abc\",\"cba\"]");

#if QT_VERSION >= 0x050300
    // do the QVERIFY_EXCEPTION_THROWN checks only with Qt5.3 and higher (QVERIFY_EXCEPTION_THROWN was introduced in Qt5.3)
    QVERIFY_EXCEPTION_THROWN(RPCConsole::RPCExecuteCommandLine(result, "getblockchaininfo() .\n"), std::runtime_error); //invalid syntax
    QVERIFY_EXCEPTION_THROWN(RPCConsole::RPCExecuteCommandLine(result, "getblockchaininfo() getblockchaininfo()"), std::runtime_error); //invalid syntax
    (RPCConsole::RPCExecuteCommandLine(result, "getblockchaininfo(")); //tolerate non closing brackets if we have no arguments
    (RPCConsole::RPCExecuteCommandLine(result, "getblockchaininfo()()()")); //tolerate non command brackts
    QVERIFY_EXCEPTION_THROWN(RPCConsole::RPCExecuteCommandLine(result, "getblockchaininfo(True)"), UniValue); //invalid argument
    QVERIFY_EXCEPTION_THROWN(RPCConsole::RPCExecuteCommandLine(result, "a(getblockchaininfo(True))"), UniValue); //method not found
    QVERIFY_EXCEPTION_THROWN(RPCConsole::RPCExecuteCommandLine(result, "rpcNestedTest abc,,abc"), std::runtime_error); //don't tollerate empty arguments when using ,
    QVERIFY_EXCEPTION_THROWN(RPCConsole::RPCExecuteCommandLine(result, "rpcNestedTest(abc,,abc)"), std::runtime_error); //don't tollerate empty arguments when using ,
    QVERIFY_EXCEPTION_THROWN(RPCConsole::RPCExecuteCommandLine(result, "rpcNestedTest(abc,,)"), std::runtime_error); //don't tollerate empty arguments when using ,
#endif

#if ENABLE_LIBOQS && ENABLE_WALLET
    pqcTransactionDetailsTest();
    pqcCommitmentRecordDigestTest();
#endif

    delete pcoinsTip;
    delete pcoinsdbview;
    delete pblocktree;

    fs::remove_all(fs::path(path));
}
