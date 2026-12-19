# PQC Commitment Validation Log (Template)

Use this template while validating testnet/mainnet transactions carrying PQC
commitment OP_RETURN outputs.

Quick validation from an end-to-end log file:

```
python3 qa/rpc-tests/pqc_verify_commitment.py --log-file /path/to/log.txt
```

The command recomputes `SHA256(pubkey || signature)`, rebuilds the canonical
script (`6a24 + tag + commitment`), and returns non-zero if `commitment_hex` or
`script_pub_key_hex` in the log do not match.

On-chain testnet checkpoint scan (starts `dogecoind -testnet -checkpoints=1`,
waits for sync, finds `txid` at `height`, and verifies computed PQC script in
the transaction outputs). This is a manual, network-dependent tool, not an RPC
regression test; its
self-contained helper tests can be run with
`qa/pull-tester/rpc-tests.py pqc_testnet_checkpoint_scan_test`.
You can provide either direct Core end-to-end fields or an optional key/value
`--log-file`:

```
python3 qa/rpc-tests/pqc_testnet_checkpoint_scan.py \
  --srcdir /path/to/dogecoin/src \
  --txid <txid> \
  --height <height> \
  --commitment-type FLC1|DIL2|RCG4 \
  --pubkey-hex <pubkey_hex> \
  --signature-hex <signature_hex> \
  --wallet-address <optional_testnet_address> \
  --output-log /path/to/core-e2e-log.txt \
  --datadir /path/to/testnet-datadir
```

`--output-log` writes a template-compatible key/value logfile for the Core-based
end-to-end run (including `match`, checkpoint data, on-chain match flags, and
the `console_log_path` to the captured node console stream).
If omitted, the script still writes a logfile to
`core-e2e-validation-<txid>.log` in the current working directory.
By default, dogecoind console output is captured to
`core-e2e-validation-<txid>.console.log` (override with `--console-log`) so
runtime lines like UpdateTip/progress can be reviewed.
For libdogecoin E2E interoperability, CLI aliases are supported:
`--txis` (`--txid`), `--tag` (`--commitment-type`), `--pubkey`,
`--signature`, and `--dogecoin-testnet-wallet-address`.
A captured Core run artifact is committed at
`doc/spec/core-e2e-validation-real.log`.
Captured console artifact: `doc/spec/core-e2e-validation-real.console.log`.

```
date_utc:
network:
txid:
height:
commitment_type: FLC1|DIL2|RCG4
script_pub_key_hex:
commitment_hex:
pubkey_hex:
signature_hex:
recomputed_commitment_hex:
match: true|false
txis:
tag: FLC1|DIL2|RCG4
dogecoin_testnet_wallet_address:
checkpoints_enabled: true|false
checkpoint_sync_target_height:
checkpoint_sync_reached: true|false
testnet_block_sync_from_checkpoint: true|false
sync_target_height:
notes:
console_log_path:
```
