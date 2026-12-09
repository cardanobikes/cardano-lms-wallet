# Preprod run

The wallet's transactions on Cardano's preprod testnet on 9 December 2026, listed under [On preprod](../README.md#on-preprod), were made with `lw.py` and `offchain/lmsw.py`. `2026-12-09.json` is the record: script and address, transaction ids, signed intents, fees, sizes, declared and used execution, and the dry runs. No keys are in it.

## How each spend was checked before it was submitted

1. Build the transaction with `cardano-cli conway transaction build-raw`: the index UTxO and every other wallet UTxO as inputs, a placeholder redeemer the size of a signature, the next state as the index UTxO's inline datum. Compute the fee and rebuild.
2. With `--grind`, try one-lovelace fee steps and count the hash-chain steps each candidate's signature would walk. The count needs the message, the leaf and the key's randomizer, not a signature. Keep the first candidate at or under the target, with the budget for that many steps.
3. Read the intent back from the transaction body (inputs in ledger order, outputs as Plutus V3 `TxInfo` Data, under the wallet's domain tag). `lmsw.py` checks that the next state moves the index past the signing leaf, records the leaf, and signs.
4. Rebuild with the signature and check that the intent didn't change.
5. Witness the collateral with the classical key and run the transaction through the ledger's own script evaluator (`calculate-plutus-script-cost online`). Every script must come in under its declared units.
6. Submit, and wait for the index UTxO's new output before the next spend.

## A wallet of your own

A synced preprod node (`CARDANO_NODE_SOCKET_PATH`), cardano-cli, Aiken v1.1.21 and Python 3. Work in a fresh folder with `lw.py` and `lmsw.py` in it.

```
python3 lmsw.py init
```
```
cardano-cli conway address key-gen --verification-key-file payment.vkey --signing-key-file payment.skey
```
```
cardano-cli conway address build --payment-verification-key-file payment.vkey --testnet-magic 1 --out-file payment.addr
```

Fund `payment.addr` from the preprod faucet so that it holds two UTxOs: one of at least 170 tADA (the seed) and a small one (collateral). Then, in the repository:

```
aiken build
```
```
aiken blueprint apply -o applied.json -m wallet -v wallet $(python3 offchain/lmsw.py seed <seed txhash>#<index>)
```
```
python3 offchain/lmsw.py script applied.json wallet.plutus
```

Copy `wallet.plutus` to the working folder, and there:

```
cardano-cli conway query protocol-parameters --testnet-magic 1 --out-file pparams.json
```
```
cardano-cli conway query era-history --testnet-magic 1 --out-file era-history.cbor
```
```
BYRON_GENESIS=/path/to/byron-genesis.json python3 lw.py dry ok
```
```
python3 lw.py setup <seed txhash>#<index> <collateral txhash>#<index>
```
```
python3 lw.py submit setup
```
```
python3 lw.py spend pay --pay $(cat payment.addr):5000000
```
```
python3 lw.py submit pay
```
```
python3 lw.py spend reuse --pay $(cat payment.addr):100000000 --grind 64
```
```
python3 lw.py submit reuse
```
```
python3 lw.py spend move --new-key 1 --grind 64
```
```
python3 lw.py submit move
```
```
python3 lw.py spend close --rest-to $(cat payment.addr) --grind 64
```
```
python3 lw.py submit close
```

Wait for each transaction to be confirmed before the next `spend`. The other dry runs are `tamper`, `stale`, `stuck`, `token-out`, `rotate`, `exhaust`, `last-leaf`, `bad-key` and `spread 20`.

`lw.py` is a test harness, not a wallet: every spend takes all of the wallet's UTxOs, and it keeps its view of them in `live.json`.
