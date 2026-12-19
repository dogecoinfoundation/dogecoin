// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_PQCCOMMITMENTUTIL_H
#define BITCOIN_QT_PQCCOMMITMENTUTIL_H

#include "uint256.h"
#include "utilstrencodings.h"

inline std::string PqcCommitmentHex(const uint256& commitment)
{
    return HexStr(commitment.begin(), commitment.end());
}

#endif
