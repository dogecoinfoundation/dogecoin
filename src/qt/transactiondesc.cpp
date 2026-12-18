// Copyright (c) 2011-2016 The Bitcoin Core developers
// Copyright (c) 2022-2023 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "config/bitcoin-config.h"

#include "transactiondesc.h"

#include "bitcoinunits.h"
#include "guiutil.h"
#include "paymentserver.h"
#include "transactionrecord.h"

#include "base58.h"
#include "chainparams.h"
#include "consensus/consensus.h"
#if ENABLE_LIBOQS
#include "pqc/pqc_commitment.h"
#include "support/experimental.h"
EXPERIMENTAL_FEATURE
#endif
#include "validation.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/standard.h"
#include "timedata.h"
#include "util.h"
#include "utilstrencodings.h"
#include "wallet/db.h"
#include "wallet/wallet.h"

#include <stdint.h>
#include <string>

#if ENABLE_LIBOQS
// toHTML holds cs_main and cs_wallet throughout these lookups.
static CTransactionRef FindPQCTransaction(const CWallet* wallet, const uint256& hash)
{
    auto it = wallet->mapWallet.find(hash);
    if (it != wallet->mapWallet.end())
        return it->second.tx;

    CTransactionRef tx;
    uint256 blockHash;
    if (GetTransaction(hash, tx, Params().GetConsensus(0), blockHash, true))
        return tx;
    return CTransactionRef();
}

static bool FindPQCPrevout(const CWallet* wallet, const COutPoint& prevout, CTxOut& output)
{
    auto it = wallet->mapWallet.find(prevout.hash);
    if (it != wallet->mapWallet.end()) {
        if (prevout.n >= it->second.tx->vout.size()) return false;
        output = it->second.tx->vout[prevout.n];
        return true;
    }

    const CCoins* coins = pcoinsTip->AccessCoins(prevout.hash);
    if (coins && coins->IsAvailable(prevout.n)) {
        output = coins->vout[prevout.n];
        return true;
    }
    CTransactionRef tx = FindPQCTransaction(wallet, prevout.hash);
    if (!tx || prevout.n >= tx->vout.size()) return false;
    output = tx->vout[prevout.n];
    return true;
}

static bool ReconstructPQCReveal(const CTransaction& txc, const CTransaction& txr)
{
    PQCCommitmentType type;
    PQCCarrierHeader header;
    std::vector<unsigned char> pubkey, signature;
    CMutableTransaction base;
    CAmount cost;
    return PQCVerifyAndReconstructTxBaseV2(txc, txr, type, header, pubkey, signature, base, cost);
}
#endif

QString TransactionDesc::FormatTxStatus(const CWalletTx& wtx)
{
    AssertLockHeld(cs_main);
    if (!CheckFinalTx(wtx))
    {
        if (wtx.tx->nLockTime < LOCKTIME_THRESHOLD)
            return tr("Open for %n more block(s)", "", wtx.tx->nLockTime - chainActive.Height());
        else
            return tr("Open until %1").arg(GUIUtil::dateTimeStr(wtx.tx->nLockTime));
    }
    else
    {
        int nDepth = wtx.GetDepthInMainChain();
        if (nDepth < 0)
            return tr("conflicted with a transaction with %1 confirmations").arg(-nDepth);
        else if (nDepth == 0)
            return tr("0/unconfirmed, %1").arg((wtx.InMempool() ? tr("in memory pool") : tr("not in memory pool"))) + (wtx.isAbandoned() ? ", "+tr("abandoned") : "");
        else if (nDepth < 6)
            return tr("%1/unconfirmed").arg(nDepth);
        else
            return tr("%1 confirmations").arg(nDepth);
    }
}

QString TransactionDesc::toHTML(CWallet *wallet, CWalletTx &wtx, TransactionRecord *rec, int unit)
{
    QString strHTML;

    LOCK2(cs_main, wallet->cs_wallet);
    strHTML.reserve(4000);
    strHTML += "<html><font face='verdana, arial, helvetica, sans-serif'>";

    int64_t nTime = wtx.GetTxTime();
    CAmount nCredit = wtx.GetCredit(ISMINE_ALL);
    CAmount nDebit = wtx.GetDebit(ISMINE_ALL);
    CAmount nNet = nCredit - nDebit;

    strHTML += "<b>" + tr("Status") + ":</b> " + FormatTxStatus(wtx);
    strHTML += "<br>";

    strHTML += "<b>" + tr("Date") + ":</b> " + (nTime ? GUIUtil::dateTimeStr(nTime) : "") + "<br>";

    //
    // From
    //
    if (wtx.IsCoinBase())
    {
        strHTML += "<b>" + tr("Source") + ":</b> " + tr("Generated") + "<br>";
    }
    else if (wtx.mapValue.count("from") && !wtx.mapValue["from"].empty())
    {
        // Online transaction
        strHTML += "<b>" + tr("From") + ":</b> " + GUIUtil::HtmlEscape(wtx.mapValue["from"]) + "<br>";
    }
    else
    {
        // Offline transaction
        if (nNet > 0)
        {
            // Credit
            if (CBitcoinAddress(rec->address).IsValid())
            {
                CTxDestination address = CBitcoinAddress(rec->address).Get();
                if (wallet->mapAddressBook.count(address))
                {
                    strHTML += "<b>" + tr("From") + ":</b> " + tr("unknown") + "<br>";
                    strHTML += "<b>" + tr("To") + ":</b> ";
                    strHTML += GUIUtil::HtmlEscape(rec->address);
                    QString addressOwned = (::IsMine(*wallet, address) == ISMINE_SPENDABLE) ? tr("own address") : tr("watch-only");
                    if (!wallet->mapAddressBook[address].name.empty())
                        strHTML += " (" + addressOwned + ", " + tr("label") + ": " + GUIUtil::HtmlEscape(wallet->mapAddressBook[address].name) + ")";
                    else
                        strHTML += " (" + addressOwned + ")";
                    strHTML += "<br>";
                }
            }
        }
    }

    //
    // To
    //
    if (wtx.mapValue.count("to") && !wtx.mapValue["to"].empty())
    {
        // Online transaction
        std::string strAddress = wtx.mapValue["to"];
        strHTML += "<b>" + tr("To") + ":</b> ";
        CTxDestination dest = CBitcoinAddress(strAddress).Get();
        if (wallet->mapAddressBook.count(dest) && !wallet->mapAddressBook[dest].name.empty())
            strHTML += GUIUtil::HtmlEscape(wallet->mapAddressBook[dest].name) + " ";
        strHTML += GUIUtil::HtmlEscape(strAddress) + "<br>";
    }

    //
    // Amount
    //
    if (wtx.IsCoinBase() && nCredit == 0)
    {
        //
        // Coinbase
        //
        CAmount nUnmatured = 0;
        BOOST_FOREACH(const CTxOut& txout, wtx.tx->vout)
            nUnmatured += wallet->GetCredit(txout, ISMINE_ALL);
        strHTML += "<b>" + tr("Credit") + ":</b> ";
        if (wtx.IsInMainChain())
            strHTML += BitcoinUnits::formatHtmlWithUnit(unit, nUnmatured)+ " (" + tr("matures in %n more block(s)", "", wtx.GetBlocksToMaturity()) + ")";
        else
            strHTML += "(" + tr("not accepted") + ")";
        strHTML += "<br>";
    }
    else if (nNet > 0)
    {
        //
        // Credit
        //
        strHTML += "<b>" + tr("Credit") + ":</b> " + BitcoinUnits::formatHtmlWithUnit(unit, nNet) + "<br>";
    }
    else
    {
        isminetype fAllFromMe = ISMINE_SPENDABLE;
        BOOST_FOREACH(const CTxIn& txin, wtx.tx->vin)
        {
            isminetype mine = wallet->IsMine(txin);
            if(fAllFromMe > mine) fAllFromMe = mine;
        }

        isminetype fAllToMe = ISMINE_SPENDABLE;
        BOOST_FOREACH(const CTxOut& txout, wtx.tx->vout)
        {
            isminetype mine = wallet->IsMine(txout);
            if(fAllToMe > mine) fAllToMe = mine;
        }

        if (fAllFromMe)
        {
            if(fAllFromMe & ISMINE_WATCH_ONLY)
                strHTML += "<b>" + tr("From") + ":</b> " + tr("watch-only") + "<br>";

            //
            // Debit
            //
            BOOST_FOREACH(const CTxOut& txout, wtx.tx->vout)
            {
                // Ignore change
                isminetype toSelf = wallet->IsMine(txout);
                if ((toSelf == ISMINE_SPENDABLE) && (fAllFromMe == ISMINE_SPENDABLE))
                    continue;

                if (!wtx.mapValue.count("to") || wtx.mapValue["to"].empty())
                {
                    // Offline transaction
                    CTxDestination address;
                    if (ExtractDestination(txout.scriptPubKey, address))
                    {
                        strHTML += "<b>" + tr("To") + ":</b> ";
                        if (wallet->mapAddressBook.count(address) && !wallet->mapAddressBook[address].name.empty())
                            strHTML += GUIUtil::HtmlEscape(wallet->mapAddressBook[address].name) + " ";
                        strHTML += GUIUtil::HtmlEscape(CBitcoinAddress(address).ToString());
                        if(toSelf == ISMINE_SPENDABLE)
                            strHTML += " (" + tr("own address") + ")";
                        else if(toSelf & ISMINE_WATCH_ONLY)
                            strHTML += " (" + tr("watch-only") + ")";
                        strHTML += "<br>";
                    }
                }

                strHTML += "<b>" + tr("Debit") + ":</b> " + BitcoinUnits::formatHtmlWithUnit(unit, -txout.nValue) + "<br>";
                if(toSelf)
                    strHTML += "<b>" + tr("Credit") + ":</b> " + BitcoinUnits::formatHtmlWithUnit(unit, txout.nValue) + "<br>";
            }

            if (fAllToMe)
            {
                // Payment to self
                CAmount nChange = wtx.GetChange();
                CAmount nValue = nCredit - nChange;
                strHTML += "<b>" + tr("Total debit") + ":</b> " + BitcoinUnits::formatHtmlWithUnit(unit, -nValue) + "<br>";
                strHTML += "<b>" + tr("Total credit") + ":</b> " + BitcoinUnits::formatHtmlWithUnit(unit, nValue) + "<br>";
            }

            CAmount nTxFee = nDebit - wtx.tx->GetValueOut();
            if (nTxFee > 0)
                strHTML += "<b>" + tr("Transaction fee") + ":</b> " + BitcoinUnits::formatHtmlWithUnit(unit, -nTxFee) + "<br>";
        }
        else
        {
            //
            // Mixed debit transaction
            //
            BOOST_FOREACH(const CTxIn& txin, wtx.tx->vin)
                if (wallet->IsMine(txin))
                    strHTML += "<b>" + tr("Debit") + ":</b> " + BitcoinUnits::formatHtmlWithUnit(unit, -wallet->GetDebit(txin, ISMINE_ALL)) + "<br>";
            BOOST_FOREACH(const CTxOut& txout, wtx.tx->vout)
                if (wallet->IsMine(txout))
                    strHTML += "<b>" + tr("Credit") + ":</b> " + BitcoinUnits::formatHtmlWithUnit(unit, wallet->GetCredit(txout, ISMINE_ALL)) + "<br>";
        }
    }

    strHTML += "<b>" + tr("Net amount") + ":</b> " + BitcoinUnits::formatHtmlWithUnit(unit, nNet, true) + "<br>";

    //
    // Message
    //
    if (wtx.mapValue.count("message") && !wtx.mapValue["message"].empty())
        strHTML += "<br><b>" + tr("Message") + ":</b><br>" + GUIUtil::HtmlEscape(wtx.mapValue["message"], true) + "<br>";
    if (wtx.mapValue.count("comment") && !wtx.mapValue["comment"].empty())
        strHTML += "<br><b>" + tr("Comment") + ":</b><br>" + GUIUtil::HtmlEscape(wtx.mapValue["comment"], true) + "<br>";

    strHTML += "<b>" + tr("Transaction ID") + ":</b> " + rec->getTxID() + "<br>";
    strHTML += "<b>" + tr("Transaction total size") + ":</b> " + QString::number(wtx.tx->GetTotalSize()) + " bytes<br>";
    strHTML += "<b>" + tr("Output index") + ":</b> " + QString::number(rec->getOutputIndex()) + "<br>";

#if ENABLE_LIBOQS
    const auto showPQCReveal = [&](const CTransaction& txc, const CTransaction& txr) {
        PQCCommitmentType type;
        PQCCarrierHeader header;
        std::vector<unsigned char> pubkey, signature;
        CMutableTransaction base;
        CAmount carrierCost = 0;
        if (!PQCVerifyAndReconstructTxBaseV2(txc, txr, type, header, pubkey,
                                             signature, base, carrierCost)) {
            strHTML += "<b>" + tr("PQC signature validation") + ":</b> <span style=\"color:red;\">"
                      + tr("FAILED — invalid v2 carrier structure or commitment mismatch") + "</span><br>";
            return;
        }

        strHTML += "<b>" + tr("PQC algorithm") + ":</b> "
                  + QString::fromLatin1(PQCCommitmentTypeToString(type)) + "<br>";
        strHTML += "<b>" + tr("Carrier parts") + ":</b> " + QString::number(header.part_total) + "<br>";
        strHTML += "<b>" + tr("PQC public key") + ":</b> "
                  + QString::fromStdString(HexStr(pubkey.begin(), pubkey.end())) + "<br>";
        strHTML += "<b>" + tr("PQC public key size") + ":</b> "
                  + QString::number(pubkey.size()) + " " + tr("bytes") + "<br>";
        strHTML += "<b>" + tr("PQC signature") + ":</b> "
                  + QString::fromStdString(HexStr(signature.begin(), signature.end())) + "<br>";
        strHTML += "<b>" + tr("PQC signature size") + ":</b> "
                  + QString::number(signature.size()) + " " + tr("bytes") + "<br>";
        strHTML += "<b>" + tr("Carrier structure and commitment") + ":</b> "
                  + tr("valid") + "<br>";
        strHTML += "<b>" + tr("Total carrier output value") + ":</b> "
                  + BitcoinUnits::formatHtmlWithUnit(unit, carrierCost) + "<br>";
        CAmount revealInputValue = 0;
        bool allInputsKnown = true;
        PQCCommitmentType txcType;
        uint256 txcCommitment;
        uint32_t txcCommitmentIndex = 0;
        PQCExtractCommitmentFromTx(txc, txcType, txcCommitment, txcCommitmentIndex);
        for (const CTxIn& input : txr.vin) {
            CTxOut output;
            if (input.prevout.hash == txc.GetHash() && input.prevout.n < txc.vout.size()) {
                output = txc.vout[input.prevout.n];
            } else if (!FindPQCPrevout(wallet, input.prevout, output)) {
                allInputsKnown = false;
                continue;
            }
            if (!MoneyRange(output.nValue) || revealInputValue > MAX_MONEY - output.nValue) {
                allInputsKnown = false;
                continue;
            }
            revealInputValue += output.nValue;
            PQCCommitmentType partType;
            PQCCarrierHeader partHeader;
            std::vector<unsigned char> payload, senderKey, senderSignature;
            CScript redeemScript;
            if (input.prevout.hash != txc.GetHash() || input.prevout.n <= txcCommitmentIndex ||
                !PQCParseCarrierPartScriptSigV2(input.scriptSig, partType, partHeader, payload,
                                                senderKey, senderSignature, redeemScript)) continue;
            strHTML += "<b>" + tr("Carrier part %1 output index").arg(partHeader.part_index) + ":</b> "
                      + QString::number(input.prevout.n) + "<br>";
            strHTML += "<b>" + tr("Carrier P2SH scriptPubKey") + ":</b> "
                      + QString::fromStdString(HexStr(output.scriptPubKey.begin(), output.scriptPubKey.end())) + "<br>";
            strHTML += "<b>" + tr("Carrier redeemScript") + ":</b> "
                      + QString::fromStdString(HexStr(redeemScript.begin(), redeemScript.end())) + "<br>";
            CTxDestination dest;
            if (ExtractDestination(output.scriptPubKey, dest))
                strHTML += "<b>" + tr("Carrier P2SH address") + ":</b> "
                          + GUIUtil::HtmlEscape(QString::fromStdString(CBitcoinAddress(dest).ToString())) + "<br>";
            strHTML += "<b>" + tr("Carrier output value") + ":</b> "
                      + BitcoinUnits::formatHtmlWithUnit(unit, output.nValue) + "<br>";
        }
        const CAmount revealOutputValue = txr.GetValueOut();
        if (allInputsKnown && revealInputValue >= revealOutputValue)
            strHTML += "<b>" + tr("TX_R transaction fee") + ":</b> "
                      + BitcoinUnits::formatHtmlWithUnit(unit, -(revealInputValue - revealOutputValue)) + "<br>";

        CTxOut previousOutput;
        if (txc.vin.empty() || base.vin.empty() ||
            !FindPQCPrevout(wallet, txc.vin[0].prevout, previousOutput)) {
            strHTML += "<b>" + tr("PQC signature validation") + ":</b> <span style=\"color:#aa6600;\">"
                      + tr("NOT VERIFIED — TX_C input 0 prevout is unavailable") + "</span><br>";
            return;
        }
        txnouttype prevoutType;
        std::vector<std::vector<unsigned char>> solutions;
        if (!Solver(previousOutput.scriptPubKey, prevoutType, solutions) ||
            prevoutType != TX_PUBKEYHASH || !PQCCheckInput0(txc, previousOutput.scriptPubKey)) {
            strHTML += "<b>" + tr("PQC signature validation") + ":</b> <span style=\"color:red;\">"
                      + tr("FAILED — TX_C input 0 is not a matching SIGHASH_ALL P2PKH input") + "</span><br>";
            return;
        }

        const uint256 sighash = SignatureHash(previousOutput.scriptPubKey, CTransaction(base), 0,
                                              SIGHASH_ALL, previousOutput.nValue, SIGVERSION_BASE);
        strHTML += "<b>" + tr("TX_BASE sighash32 (message bytes)") + ":</b> "
                  + QString::fromStdString(HexStr(sighash.begin(), sighash.end())) + "<br>";
        const bool valid = type == PQCCommitmentType::DILITHIUM2
            ? PQCVerifyCommitmentV1(pubkey, sighash.begin(), 32, signature)
            : PQCVerify(type, pubkey, sighash.begin(), 32, signature);
        if (valid) {
            strHTML += "<b>" + tr("PQC signature validation") + ":</b> <span style=\"color:green;\">"
                      + tr("PASSED — PQC signature is valid for the reconstructed message") + "</span><br>";
            strHTML += tr("This does not establish spend authorization or bind the PQC key to the secp256k1 key. "
                          "Carrier and transaction script authorization, confirmation, and reveal timing are not checked here.") + "<br>";
        } else {
            strHTML += "<b>" + tr("PQC signature validation") + ":</b> <span style=\"color:red;\">"
                      + tr("FAILED — PQC signature does not verify against the reconstructed message") + "</span><br>";
        }
    };

    PQCCommitmentType commitmentType;
    uint256 commitment;
    uint32_t commitmentIndex = 0;
    const bool hasCommitment = PQCExtractCommitmentFromTx(*wtx.tx, commitmentType,
                                                          commitment, commitmentIndex);
    if (hasCommitment) {
        strHTML += "<br><b>" + tr("Commitment Transaction (TX_C)") + ":</b><br>";
        strHTML += "<b>" + tr("PQC algorithm") + ":</b> "
                  + QString::fromLatin1(PQCCommitmentTypeToString(commitmentType)) + "<br>";
        strHTML += "<b>" + tr("PQC commitment (digest bytes)") + ":</b> "
                  + QString::fromStdString(HexStr(commitment.begin(), commitment.end())) + "<br>";
        strHTML += "<b>" + tr("PQC OP_RETURN output index") + ":</b> " + QString::number(commitmentIndex) + "<br>";
        const CScript& commitmentScript = wtx.tx->vout[commitmentIndex].scriptPubKey;
        strHTML += "<b>" + tr("OP_RETURN scriptPubKey") + ":</b> "
                  + QString::fromStdString(HexStr(commitmentScript.begin(), commitmentScript.end())) + "<br>";

        CTransactionRef reveal;
        for (const auto& item : wallet->mapWallet) {
            const CTransactionRef& candidate = item.second.tx;
            bool spendsCarrier = false;
            for (const CTxIn& input : candidate->vin) {
                PQCCommitmentType inputType;
                if (input.prevout.hash == wtx.GetHash() &&
                    input.prevout.n > commitmentIndex && input.prevout.n < wtx.tx->vout.size() &&
                    PQCDetectCarrierScriptSig(input.scriptSig, inputType)) {
                    spendsCarrier = true;
                    break;
                }
            }
            if (!spendsCarrier) continue;
            if (!reveal) reveal = candidate;
            if (ReconstructPQCReveal(*wtx.tx, *candidate)) {
                reveal = candidate;
                break;
            }
        }
        if (reveal) {
            strHTML += "<br><b>" + tr("Reveal Transaction (TX_R)") + ":</b><br>";
            strHTML += "<b>" + tr("TX_R txid") + ":</b> "
                      + QString::fromStdString(reveal->GetHash().GetHex()) + "<br>";
            showPQCReveal(*wtx.tx, *reveal);
        } else {
            strHTML += "<b>" + tr("TX_R status") + ":</b> "
                      + tr("not found in wallet; signature not verified") + "<br>";
        }
    } else {
        CTransactionRef txc;
        COutPoint carrierPrevout;
        bool isReveal = false;
        for (const CTxIn& input : wtx.tx->vin) {
            PQCCommitmentType inputType;
            if (!PQCDetectCarrierScriptSig(input.scriptSig, inputType)) continue;
            if (!isReveal) carrierPrevout = input.prevout;
            isReveal = true;
            CTransactionRef candidate = FindPQCTransaction(wallet, input.prevout.hash);
            if (!candidate) continue;
            if (!txc) {
                txc = candidate;
                carrierPrevout = input.prevout;
            }
            if (ReconstructPQCReveal(*candidate, *wtx.tx)) {
                txc = candidate;
                carrierPrevout = input.prevout;
                break;
            }
        }
        if (isReveal) {
            for (const CTxIn& input : wtx.tx->vin) {
                CTxOut previousOutput;
                if (!FindPQCPrevout(wallet, input.prevout, previousOutput)) continue;
                CTxDestination dest;
                if (ExtractDestination(previousOutput.scriptPubKey, dest)) {
                    strHTML += "<b>" + tr("From") + ":</b> "
                              + GUIUtil::HtmlEscape(QString::fromStdString(CBitcoinAddress(dest).ToString())) + "<br>";
                }
            }
            for (const CTxOut& output : wtx.tx->vout) {
                CTxDestination dest;
                if (ExtractDestination(output.scriptPubKey, dest)) {
                    strHTML += "<b>" + tr("To") + ":</b> "
                              + GUIUtil::HtmlEscape(QString::fromStdString(CBitcoinAddress(dest).ToString()));
                    if (::IsMine(*wallet, dest) == ISMINE_SPENDABLE)
                        strHTML += " (" + tr("own address") + ")";
                    strHTML += "<br>";
                }
            }
            strHTML += "<br><b>" + tr("Reveal Transaction (TX_R)") + ":</b><br>";
            strHTML += "<b>" + tr("TX_C txid") + ":</b> "
                      + QString::fromStdString(carrierPrevout.hash.GetHex()) + "<br>";
            strHTML += "<b>" + tr("TX_C carrier output index") + ":</b> "
                      + QString::number(carrierPrevout.n) + "<br>";
            if (txc) {
                showPQCReveal(*txc, *wtx.tx);
            } else {
                strHTML += "<b>" + tr("PQC signature validation") + ":</b> <span style=\"color:#aa6600;\">"
                          + tr("NOT VERIFIED — TX_C is unavailable") + "</span><br>";
            }
        } else {
            strHTML += "<b>" + tr("PQC validation") + ":</b> " + tr("no commitment detected") + "<br>";
        }
    }
#endif

    // Message from normal bitcoin:URI (bitcoin:123...?message=example)
    for (const PAIRTYPE(std::string, std::string)& r : wtx.vOrderForm)
        if (r.first == "Message")
            strHTML += "<br><b>" + tr("Message") + ":</b><br>" + GUIUtil::HtmlEscape(r.second, true) + "<br>";

    if (wtx.IsCoinBase())
    {
        quint32 nCoinbaseMaturity = Params().GetConsensus(chainActive.Height()).nCoinbaseMaturity + 1;
        strHTML += "<br>" + tr("Generated coins must mature %1 blocks before they can be spent. When you generated this block, it was broadcast to the network to be added to the block chain. If it fails to get into the chain, its state will change to \"not accepted\" and it won't be spendable. This may occasionally happen if another node generates a block within a few seconds of yours.").arg(QString::number(nCoinbaseMaturity)) + "<br>";
    }

    //
    // Debug view
    //
    if (fDebug)
    {
        strHTML += "<hr><br>" + tr("Debug information") + "<br><br>";
        BOOST_FOREACH(const CTxIn& txin, wtx.tx->vin)
            if(wallet->IsMine(txin))
                strHTML += "<b>" + tr("Debit") + ":</b> " + BitcoinUnits::formatHtmlWithUnit(unit, -wallet->GetDebit(txin, ISMINE_ALL)) + "<br>";
        BOOST_FOREACH(const CTxOut& txout, wtx.tx->vout)
            if(wallet->IsMine(txout))
                strHTML += "<b>" + tr("Credit") + ":</b> " + BitcoinUnits::formatHtmlWithUnit(unit, wallet->GetCredit(txout, ISMINE_ALL)) + "<br>";

        strHTML += "<br><b>" + tr("Transaction") + ":</b><br>";
        strHTML += GUIUtil::HtmlEscape(wtx.tx->ToString(), true);

        strHTML += "<br><b>" + tr("Inputs") + ":</b>";
        strHTML += "<ul>";

        BOOST_FOREACH(const CTxIn& txin, wtx.tx->vin)
        {
            COutPoint prevout = txin.prevout;

            CCoins prev;
            if(pcoinsTip->GetCoins(prevout.hash, prev))
            {
                if (prevout.n < prev.vout.size())
                {
                    strHTML += "<li>";
                    const CTxOut &vout = prev.vout[prevout.n];
                    CTxDestination address;
                    if (ExtractDestination(vout.scriptPubKey, address))
                    {
                        if (wallet->mapAddressBook.count(address) && !wallet->mapAddressBook[address].name.empty())
                            strHTML += GUIUtil::HtmlEscape(wallet->mapAddressBook[address].name) + " ";
                        strHTML += QString::fromStdString(CBitcoinAddress(address).ToString());
                    }
                    strHTML = strHTML + " " + tr("Amount") + "=" + BitcoinUnits::formatHtmlWithUnit(unit, vout.nValue);
                    strHTML = strHTML + " IsMine=" + (wallet->IsMine(vout) & ISMINE_SPENDABLE ? tr("true") : tr("false")) + "</li>";
                    strHTML = strHTML + " IsWatchOnly=" + (wallet->IsMine(vout) & ISMINE_WATCH_ONLY ? tr("true") : tr("false")) + "</li>";
                }
            }
        }

        strHTML += "</ul>";
    }

    strHTML += "</font></html>";
    return strHTML;
}
