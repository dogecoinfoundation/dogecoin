#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""
Integration tests for the PQC wallet RPC commands:
  generatepqccommitment
  sendpqccommitment
  sendpqcreveal

These tests require a running dogecoind node compiled with ENABLE_LIBOQS.
If the node binary does not expose the PQC RPCs the test is skipped
gracefully (exit 0 with a SKIP message).

Test scenarios
--------------
1. generatepqccommitment — correct output format and known-vector values.
2. sendpqccommitment and sendpqcreveal: the version 2 TX_BASE carrier flow for
   each algorithm, a node without the sender key failing to spend a carrier,
   and the reveal being refused when repeated or outside the 144-block window.
"""

from decimal import Decimal
import hashlib
import sys

from test_framework.test_framework import BitcoinTestFramework
from test_framework.mininode import CTransaction, CTxOut, FromHex, ToHex
from test_framework.script import CScript
from test_framework.util import (
    start_nodes,
    assert_equal,
    hex_str_to_bytes,
    JSONRPCException,
)


# Helpers

def _sha256_natural(pubkey_hex: str, sig_hex: str) -> str:
    """SHA256(pubkey||sig) — natural byte order (wire order in scriptPubKey)."""
    return hashlib.sha256(
        bytes.fromhex(pubkey_hex) + bytes.fromhex(sig_hex)
    ).digest().hex()


def _expected_script(algo: str, pubkey_hex: str, sig_hex: str) -> str:
    tag_map = {
        "falcon512": "464c4331", "flc1": "464c4331",
        "mldsa44": "44494c32", "dilithium2": "44494c32", "dil2": "44494c32",
        "raccoong44": "52434734", "rcg4": "52434734",
    }
    tag = tag_map[algo.lower()]
    sha = _sha256_natural(pubkey_hex, sig_hex)
    return "6a24" + tag + sha


# Test class

class PQCSendRPCTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [["-txindex", "-debug=mempool", "-debug=validation"]] * 2)
        self.is_network_split = False

    # Helpers

    def _check_pqc_available(self):
        """Return False (and print SKIP) if PQC RPCs are not compiled in."""
        try:
            self.nodes[0].generatepqccommitment("falcon512", "aa55", "bb66")
            return True
        except JSONRPCException as exc:
            if "Method not found" in str(exc) or "method not found" in str(exc):
                print("SKIP: PQC RPCs not available (node not built with ENABLE_LIBOQS)")
                return False
            raise

    # generatepqccommitment

    def _test_generate_commitment(self):
        node = self.nodes[0]

        # known-vector: falcon512
        result = node.generatepqccommitment("falcon512", "aa55", "bb66")
        assert "algorithm" in result, "missing 'algorithm' key"
        assert "commitment" in result, "missing 'commitment' key"
        assert "scriptPubKey" in result, "missing 'scriptPubKey' key"

        assert_equal(result["commitment"], _sha256_natural("aa55", "bb66"))
        assert_equal(result["scriptPubKey"], _expected_script("falcon512", "aa55", "bb66"))
        assert "FLC1" in result["algorithm"].upper()

        # alias flc1 produces the same output
        result_alias = node.generatepqccommitment("flc1", "aa55", "bb66")
        assert_equal(result["commitment"],   result_alias["commitment"])
        assert_equal(result["scriptPubKey"], result_alias["scriptPubKey"])

        # dilithium2 tag
        result_dil = node.generatepqccommitment("dilithium2", "aa55", "bb66")
        assert result_dil["scriptPubKey"].startswith("6a2444494c32"), \
            "dilithium2 script must start with OP_RETURN PUSH36 DIL2"
        assert_equal(result_dil["commitment"], _sha256_natural("aa55", "bb66"))

        # dil2 alias
        result_dil2 = node.generatepqccommitment("dil2", "aabb", "ccdd")
        result_dil_full = node.generatepqccommitment("dilithium2", "aabb", "ccdd")
        assert_equal(result_dil2["commitment"],   result_dil_full["commitment"])
        assert_equal(result_dil2["scriptPubKey"], result_dil_full["scriptPubKey"])
        result_mldsa44 = node.generatepqccommitment("mldsa44", "aabb", "ccdd")
        assert_equal(result_mldsa44["algorithm"], "ML-DSA-44/DIL2")
        assert_equal(result_mldsa44["scriptPubKey"], result_dil_full["scriptPubKey"])

        # script is always 38 bytes (76 hex chars)
        assert_equal(len(result["scriptPubKey"]), 76)

        # commitment is always 32 bytes (64 hex chars)
        assert_equal(len(result["commitment"]), 64)

        # different inputs produce different commitment
        result2 = node.generatepqccommitment("falcon512", "aabb", "ccdd")
        assert result["commitment"] != result2["commitment"], \
            "different inputs must give different commitments"

        # error: unknown algorithm
        try:
            node.generatepqccommitment("unknown_algo", "aa55", "bb66")
            raise AssertionError("expected RPC error for unknown algorithm")
        except JSONRPCException as exc:
            assert "Unknown PQC algorithm" in str(exc) or "unknown" in str(exc).lower(), \
                f"unexpected error message: {exc}"

        # error: non-hex pubkey
        try:
            node.generatepqccommitment("falcon512", "zzzz", "bb66")
            raise AssertionError("expected RPC error for non-hex pubkey")
        except JSONRPCException as exc:
            assert "hex" in str(exc).lower(), f"unexpected error: {exc}"

        # error: non-hex signature
        try:
            node.generatepqccommitment("falcon512", "aa55", "zzzz")
            raise AssertionError("expected RPC error for non-hex signature")
        except JSONRPCException as exc:
            assert "hex" in str(exc).lower(), f"unexpected error: {exc}"

        print("  generatepqccommitment: PASS")

    # sendpqccommitment and sendpqcreveal

    def _sync_thief(self):
        """Give node 1 every block node 0 has. The nodes are never connected."""
        for height in range(self.nodes[1].getblockcount() + 1, self.nodes[0].getblockcount() + 1):
            self.nodes[1].submitblock(self.nodes[0].getblock(self.nodes[0].getblockhash(height), False))
        assert_equal(self.nodes[1].getbestblockhash(), self.nodes[0].getbestblockhash())

    def _test_carrier_flow(self, algo, parts):
        node, thief = self.nodes[0], self.nodes[1]
        keys = node.generatepqckeypair(algo)
        dest = node.getnewaddress()

        sent = node.sendpqccommitment(dest, 4, algo, keys["public_key"], keys["secret_key"])
        assert_equal(sent["parts"], parts)
        assert_equal(sent["commitment"], _sha256_natural(sent["public_key"], sent["signature"]))
        txc = node.getrawtransaction(sent["txid"], True)
        # payment, change, commitment, then the carriers as a suffix
        assert_equal(len(txc["vout"]), 3 + parts)
        assert_equal(txc["vout"][0]["value"], 4)
        assert_equal(txc["vout"][2]["scriptPubKey"]["hex"], _expected_script(algo, sent["public_key"], sent["signature"]))
        for out in txc["vout"][3:]:
            assert_equal(out["value"], 1)
            assert_equal(out["scriptPubKey"]["type"], "scripthash")

        # a reveal for other data is refused before anything is built
        try:
            flipped = "%02x" % (int(sent["signature"][:2], 16) ^ 1)
            node.sendpqcreveal(sent["txid"], sent["public_key"], flipped + sent["signature"][2:])
            raise AssertionError("reveal with a wrong signature must fail")
        except JSONRPCException as exc:
            assert "do not match the commitment" in str(exc), f"unexpected error: {exc}"

        node.generate(1)
        self._sync_thief()

        txr_id = node.sendpqcreveal(sent["txid"], sent["public_key"], sent["signature"])
        txr = FromHex(CTransaction(), node.getrawtransaction(txr_id))
        assert_equal(len(txr.vin), parts)
        for txin in txr.vin:
            assert len(txin.scriptSig) <= 1650

        # The reveal data is public once TX_R is seen. Node 1 has TX_C but not TX_R:
        # reuse the pushes there to pay someone else, with the sender's signature and without.
        for strip_signature in (False, True):
            steal = FromHex(CTransaction(), node.getrawtransaction(txr_id))
            steal.vout = [CTxOut(steal.vout[0].nValue, CScript(hex_str_to_bytes(
                thief.validateaddress(thief.getnewaddress())["scriptPubKey"])))]
            if strip_signature:
                for txin in steal.vin:
                    pushes = [op for op in CScript(txin.scriptSig)]
                    pushes[5] = b""
                    txin.scriptSig = CScript(pushes)
            try:
                thief.sendrawtransaction(ToHex(steal))
                raise AssertionError("a carrier output was spent without the sender key")
            except JSONRPCException as exc:
                # a signature for another transaction, or none: both fail the signature check
                expected = "OP_CHECKSIGVERIFY" if strip_signature else "Signature must be zero for failed CHECK"
                assert expected in str(exc), f"unexpected error: {exc}"
        assert_equal(thief.getrawmempool(), [])
        # the untouched reveal is valid there
        assert_equal(thief.sendrawtransaction(node.getrawtransaction(txr_id)), txr_id)

        # a second reveal is refused and leaves nothing behind in the wallet
        wallet_before = len(node.listtransactions("*", 1000))
        try:
            node.sendpqcreveal(sent["txid"], sent["public_key"], sent["signature"])
            raise AssertionError("a second reveal must fail")
        except JSONRPCException as exc:
            assert "already spent" in str(exc), f"unexpected error: {exc}"
        assert_equal(len(node.listtransactions("*", 1000)), wallet_before)
        assert_equal(node.getrawmempool(), [txr_id])

        node.generate(1)
        decoded = node.getrawtransaction(txr_id, True)
        assert_equal(decoded["confirmations"], 1)
        reveal = decoded["pqc_reveal"]
        assert_equal(reveal["txc"], sent["txid"])
        assert_equal(reveal["txc_found"], True)
        assert_equal(reveal["commitment_matches"], True)
        assert_equal(reveal["carrier_pk_hex"], sent["public_key"])
        assert_equal(reveal["carrier_sig_hex"], sent["signature"])
        assert_equal(reveal["restore_index"], sent["restore_index"])
        assert "pqc_reveal" not in txc and txc["pqc_commitment"]["commitment"] == sent["commitment"]
        self._sync_thief()
        print(f"  {algo}: {parts} carrier part(s), commitment and reveal confirmed, theft rejected: PASS")

    def _test_send_errors(self):
        node = self.nodes[0]
        keys = node.generatepqckeypair("falcon512")
        other = node.generatepqckeypair("falcon512")
        mempool_before = set(node.getrawmempool())
        try:
            node.sendpqccommitment(node.getnewaddress(), 4, "falcon512", other["public_key"], keys["secret_key"])
            raise AssertionError("mismatched keypair must fail")
        except JSONRPCException as exc:
            assert "does not match" in str(exc), f"unexpected error: {exc}"
        try:
            node.sendpqcreveal("00" * 32, "aa55", "bb66")
            raise AssertionError("unknown TX_C must fail")
        except JSONRPCException as exc:
            assert "not found in wallet" in str(exc), f"unexpected error: {exc}"
        try:
            node.sendpqccommitment(node.getnewaddress(), "0.0001", "falcon512", keys["public_key"], keys["secret_key"])
            raise AssertionError("dust amount must fail")
        except JSONRPCException as exc:
            assert "amount too small" in str(exc), f"unexpected error: {exc}"
        assert_equal(set(node.getrawmempool()), mempool_before)

        # the fee is the wallet's rate for the size, with no dust penalty for the change
        sent = node.sendpqccommitment(node.getnewaddress(), 4, "falcon512", keys["public_key"], keys["secret_key"])
        entry = node.getmempoolentry(sent["txid"])
        assert entry["fee"] < Decimal("0.01"), entry["fee"]

        # a commitment deeper than the reveal window cannot be revealed
        node.generate(145)
        try:
            node.sendpqcreveal(sent["txid"], sent["public_key"], sent["signature"])
            raise AssertionError("reveal outside the window must fail")
        except JSONRPCException as exc:
            assert "reveal window has passed" in str(exc), f"unexpected error: {exc}"
        assert_equal(node.getrawmempool(), [])
        print("  send errors: PASS")

    # Main entry point

    def run_test(self):
        if not self._check_pqc_available():
            return

        print("Testing generatepqccommitment...")
        self._test_generate_commitment()

        # Coinbase outputs pay to a public key. The commitment needs P2PKH inputs.
        node = self.nodes[0]
        node.generate(100)
        for _ in range(4):
            node.sendtoaddress(node.getnewaddress(), 100000)
        node.generate(1)

        print("Testing sendpqccommitment and sendpqcreveal...")
        self._test_carrier_flow("falcon512", 2)
        self._test_carrier_flow("mldsa44", 3)
        if "raccoong44" in node.help("generatepqckeypair"):
            self._test_carrier_flow("raccoong44", 28)
        self._test_send_errors()

        print("All PQC send RPC tests PASSED")


if __name__ == "__main__":
    PQCSendRPCTest().main()
