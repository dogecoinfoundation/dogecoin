# Cross-Validation for PQC Commitment Transactions

This document records the interoperability invariants for the Phase 1
TX_C/TX_R carrier format. The normative specification is
[`bip-post-quantum-signature-commitments.mediawiki`](bip-post-quantum-signature-commitments.mediawiki).
Command-line workflows belong in the libdogecoin documentation.

## Shared invariants

Both implementations must agree on all of the following:

1. A commitment is the raw 32-byte SHA256 digest of
   `public_key_bytes || signature_bytes`, in natural digest byte order.
2. A TX_C contains at most one canonical commitment output. A carrier reveal
   must match that commitment and the algorithm tag.
3. TX_BASE is reconstructed by removing the commitment output and every
   referenced carrier output from TX_C, then adding their total value to the
   output selected by the one-byte restore index in HDR8. Invalid or missing
   restore indexes are rejected.
4. HDR8 carries version, part index, part count, restore index, public-key
   length, and full payload length. Reassembly follows part order, rejects
   inconsistent or duplicate parts, and truncates to `full_len` before
   splitting the public key and signature.
5. Carrier redeem scripts are sender-authorized and unique to their encoded
   part. TX_R's ECDSA signatures use `SIGHASH_ALL`.
6. The post-quantum signature verifies over the `SIGHASH_ALL` digest of input
   0 of reconstructed TX_BASE, using the previous output's script and value.
   ML-DSA-44 uses pure ML-DSA with context `dogecoin-pqc-commitment-v1`,
   distinct from the Phase 2 opcode context.
7. TX_R may follow TX_C later in the same block only when TX_C appears first.
   Otherwise TX_C must be in an earlier block, and the block-height distance
   must be at most 144.
8. Raccoon-G-44 remains experimental and must not be presented as production
   ready.

## CLI verification

Obtain TX_C and TX_R with `dogecoin-cli getrawtransaction <txid>`, then
reconstruct TX_BASE and extract the public key and signature from TX_R as
specified in the BIP. With libdogecoin's PQC-enabled `such`:

```bash
./such -c tx_sighash32 -x <tx_base_hex> -s <input0_prevout_script_hex> -i 0 -h 1
./such -c falcon_verify -k <pubkey_hex> -x <sighash_hex> -s <signature_hex>
./such -c mldsa44_verify -k <pubkey_hex> -x <sighash_hex> -s <signature_hex>
./such -c raccoong_verify -k <pubkey_hex> -x <sighash_hex> -s <signature_hex>
```

Use the verifier for the transaction's algorithm. `mldsa44_verify`, not
`dilithium2_verify`, uses the required Phase 1 context.

## Core wallet reveal data

PQC private-key records use a separately supplied passphrase; they are not
encrypted with the wallet master key. A prepared key is cleared when a wallet
lock event is processed. Preparing a PQC key while the wallet is already
locked is still possible using that separate passphrase.

Before sending a PQC commitment, the Qt wallet saves its public key, exact
signature, signing digest and TX_C identifier in wallet metadata. Carrier
records also include the restore index and sender public key. Back up the
updated wallet; older backups do not contain these records. The data is
unencrypted and contains no private key, but can reveal transaction
associations. The send dialog's **Export reveal data** button exports a record
as JSON, including for commitment-only sends or failed automatic reveals.
Records may also exist for transactions that were never broadcast.

Export does not automatically retry TX_R. Manual recovery needs compatible
transaction-building software and the sender's secp256k1 private key. A
carrier reveal must satisfy the 144-block window described above; saving or
exporting a record does not extend it.

## Cross-implementation test matrix

For each supported algorithm, compare the following results between Core and
libdogecoin using identical public-key, signature, TX_C, and TX_R bytes:

| Check | Expected result |
|---|---|
| Commitment derivation | Identical natural-order 32-byte digest |
| Commitment parsing | Identical algorithm tag and digest |
| Carrier parsing | Identical header fields and per-part payload |
| TX_BASE reconstruction | Byte-identical serialized transaction |
| Sighash derivation | Identical 32-byte digest |
| Signature verification | Accept valid signatures; reject altered messages, keys, or signatures |
| Reveal timing | Accept ordered same-block TX_C/TX_R and earlier-block TX_C within 144 blocks; reject later ordering and expired reveals |

Core tests include ML-DSA-44 vectors and a signed transaction pair generated
by libdogecoin commit `d47d219a1428fd18bf89a2c73ea3233feb12f140`, plus
carrier and Raccoon-G HD derivation vectors from
`c3e4d13126869f71472c9f620b10ece431761c6d`. Signed
TX_C/TX_R pairs for Falcon, ML-DSA-44 and experimental Raccoon-G were also
verified in both directions against the earlier revision; the ML-DSA-44
context subsequently changed. The Core block tests cover
same-block and later-block reveals and the 144/145 height boundary. This does
not establish cross-application wallet or network workflow coverage.
