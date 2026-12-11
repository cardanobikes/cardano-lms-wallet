# cardano-lms-wallet

**Current version: [v3, the BIKES wallet](#v3-the-bikes-wallet)** (domain tag `BIKES/lms-wallet/v3`), run on preprod on 10 December 2026. **[v4](#v4-gated-on-the-quantum-canary)** (`BIKES/lms-wallet/v4`, preprod 11 December 2026) adds a cheaper Ed25519 path that works only while the BIKES quantum canary is unclaimed; use v3 for a wallet that should never have a classical path. v1 and v2 below are unchanged.

A post-quantum wallet for Cardano with a reusable address, on LMS hash-based signatures (RFC 8554, NIST SP 800-208). It works today, in Plutus V3, with no new builtins. LMS is a stateful scheme: a key is a tree of 1,024 one-time keys, and each leaf may sign once. Here the chain keeps the state too. The wallet's index UTxO holds the lowest leaf still allowed, every spend moves it up, and a signature from a leaf below it can never be accepted again.

The verifier is cardanobikes' [improve.blue](https://improve.blue) `aiken-lms` record entry, unchanged. For the other designs in this family see [post-quantum-cardano](https://github.com/cardanobikes/post-quantum-cardano): a one-time-key vault ([cardano-pq-vault](https://github.com/cardanobikes/cardano-pq-vault)), and stateless wallets on SLH-DSA and Falcon.

**Cost:** on Cardano's preprod testnet a whole spend cost **0.42–0.43 ADA** in fees (0.46 for the first one, built without the fee grinding described below). That is close to the one-time-key vault (0.38–0.39) and about half of the SLH-DSA and Falcon wallets (0.89 and 0.94), with an address that is reused and can be staked. An ordinary payment is about 0.17. Execution is about 0.09 ADA of the fee (about 5% of a transaction's CPU limit and 6% of its memory); most of the rest is the 2,512-byte signature.

Not audited. Testnet only. The keys in this repository are test keys.

## How it works

| | |
|---|---|
| Address | Payment credential: this script, with a seed output reference applied, so every wallet is its own script. Any stake credential: funds stay stakeable |
| Token | Spending the seed mints one token (this script is also its minting policy, and it mints once). The token marks the index UTxO |
| Index UTxO | The one wallet UTxO that holds the token. Its inline datum is `State { key, index }`: the 60-byte LMS public key that may sign, and the lowest leaf index still allowed |
| Deposits | Plain UTxOs at the address. No datum needed, so any wallet can send to it |
| Redeemer | `Authorize(signature)` (2,512 bytes) on the wallet's first input in the transaction; `Delegate` on its other inputs |
| Signed message | `blake2b_256("cardanochest/lms-wallet/v1" ‖ cbor(input references) ‖ cbor(outputs))` |

For the wallet's first input, the validator:

1. finds the index UTxO among the inputs and reads `key` and `index`;
2. finds the output that puts the token back at the wallet and reads the next state;
3. runs the LMS verifier on the intent, which answers with the leaf `q` that signed, or −1;
4. requires `q ≥ 0` and `q ≥ index`;
5. requires the next index to be below 1,024, and
   - with the same key: above `q`;
   - with a new key: not negative, and the new key must be 60 bytes that start like a key of this kind.

The wallet's other inputs pass because an earlier input from the same wallet exists: the ledger runs every input's script, so the transaction is valid only if that first one passes. One signature check per transaction.

**What gets signed.** The same shape as the other cardanobikes wallets: every input reference and every output, under this wallet's domain tag. The outputs include the index UTxO's next state, so nobody can change the next index or the next key. The signature can't cover the transaction id, because the body commits to the redeemer through `script_data_hash`.

**Why the chain keeps the index.** The danger in a stateful scheme is signing two messages with one leaf, usually after restoring an old backup. Two things follow from keeping the index on chain:

- A leaf below the stored index is dead even with a valid signature, whatever the signer's own records say.
- Every spend takes the index UTxO, so of all the signatures a wallet has outstanding only one can land, and landing it cancels the rest.

A wallet restored from its seed alone reads the index from the chain and continues. The signer still has to keep its own record, because the chain only knows about spends that were confirmed (rule 2 below). [QRL](https://docs-archive.theqrl.org/developers/ots) enforces one-time index use at protocol level; this is the same idea as a script.

**Moving to a new key.** A spend may write a different key into the next state. The current key signs the outputs, so it authorizes its successor. A key lasts 1,024 spends; the spend that uses the last leaf has to name a new key, so the wallet can't be left pointing at a used-up one. The address doesn't change. [HarmonicLabs/winternitz-vault](https://github.com/HarmonicLabs/winternitz-vault) keeps a stable address the same way, with the current one-time key's hash in a UTxO marked by an NFT and rotated on every spend.

**Cheaper signatures by grinding the fee.** An LMS check walks a number of hash-chain steps that depends on the message digest: 502 ± 37, always a multiple of 15. The signer can compute that number before it signs, and each lovelace added to the fee changes the message. So `preprod/lw.py` tries one-lovelace fee steps (64 by default) and keeps the first whose signature walks 435 steps or fewer. That is a standard RFC 8554 signature; the signer just picked which transaction to sign. It saves about 0.006 ADA of execution, and because the budget is known before the signature exists it removes the safety margin (about 0.02 ADA) a signer would otherwise pay. WOTS+C and the HarmonicLabs vault's builder grind for the same reason.

## Operating rules for a wallet

1. **One key, one wallet, one signer.** Never use an LMS key in two wallets or copy its state to a second machine that also signs.
2. **Never sign two different messages with one leaf.** `offchain/lmsw.py` records each leaf before the signature exists and refuses a second message for it. Asking again for the same message returns the same signature, which is what a resubmission needs. Two published signatures from one leaf leak enough to start forging with that leaf until the index moves past it.
3. **After a restore from the seed, skip ahead.** The chain's index covers confirmed spends only. Start a few leaves above it, in case a signature was made and never landed.
4. **Sign only from confirmed outputs.** The signature fixes inputs and outputs, not the transaction id: anyone can resubmit a pending spend with their own collateral, validity interval or metadata ([tested on preprod](https://github.com/cardanobikes/cardano-pq-vault#operating-rules-for-a-wallet) with the vault; this wallet signs the same shape). The funds still go where the owner signed. A child signed against the expected id fails; here that costs one leaf, and the child is signed again with the next.
5. **Move to a new key in time.** `lmsw.py next` warns when 24 leaves are left.
6. **One spend at a time.** Every spend takes the index UTxO, so a second spend waits for the first to confirm.
7. **The index UTxO stays.** About 2 ADA sits in it for as long as the wallet lives. The token can't be burned or sent away.
8. **Fees and collateral.** The wallet pays its own fee. The collateral input and its Ed25519 witness are classical, but collateral is only taken if a script fails.

## Tests

`aiken check` runs 30 tests on TEST keys (`gen/vectors.py`).

- **Accepted:** a payment that moves the index up; a later leaf that skips ahead; three deposits merged with one signature; a move to a new key, and the new key spending; the last leaf handing over to a new key; minting the token with the seed.
- **Rejected:** a leaf below the stored index (validly signed); a next state that keeps the signing leaf alive; the old key after a move; the last leaf keeping its key; a new key of the wrong length or at an index past its last leaf; a changed amount, payee, next index or next key; an extra output; an added input; another key's signature; four tampered signatures; an invalid signature under a negative index; minting without the seed, a second token, another name, burning.
- **Fails:** no index UTxO going back; the token leaving the wallet; no index UTxO coming in (all three with valid signatures); a first input without the signature; another script's input coming first; a missing own input.

The verifier exported from this project is byte for byte the improve.blue record program (1,193 bytes, sha256 `c5ba93f2…ca28` of the flat bytes). Inside the wallet script, 268 broken signatures in place of a valid one were all refused on the judge (`measure/mutations.py`): single-bit flips across every field, wrong lengths, other leaf numbers and typecodes, swapped chain values and a valid signature of another message. `offchain/lmsw.py`'s signer matches the challenge's independent Python reference byte for byte, and its verifier agrees with the judge's expected results on 651 generated cases.

## Measured (judge, pinned PV11 cost model)

Full ScriptContexts traced from Aiken, on improve.blue's `uplc-judge`. Script: 2,343 bytes of flat UPLC; 2,390 bytes on chain, with a seed applied and the CBOR wrapper.

| Case | CPU | Memory | Execution |
|---|---|---|---|
| Pay, the signed input (570 chain steps) | 559.0M (5.6%) | 983,900 (6.0%) | 0.0971 ADA |
| Pay, another wallet input | 19.5M | 45,383 | 0.0040 ADA |
| Merge three deposits, the signed input | 546.3M | 977,896 | 0.0958 ADA |
| Pay and move to a new key | 528.0M | 950,846 | 0.0929 ADA |
| Last leaf hands over to a new key | 504.0M | 920,657 | 0.0895 ADA |
| Tampered signature; leaf below the index | | | fail |

Percentages are of a mainnet transaction's limits (10B CPU, 16.5M memory). On the ledger's own evaluator, with preprod's parameters, a check costs about 251M CPU and 614K memory plus 538K CPU and 657 memory per chain step. In those dry runs 44 fresh signatures were all accepted. The 24 made with the first version of the script ranged from 420 to 600 chain steps, and from 0.086 to 0.100 ADA for the signed input.

## On preprod

9 December 2026, blocks 5,510,139 to 5,510,143. Koios confirms every transaction, with every script valid. Wallet: [`addr_test1wq867q0rw82zdaz2hszvjue6hrxcuaxx920gelmzgdr03pqfm8ysw`](https://preprod.cardanoscan.io/address/addr_test1wq867q0rw82zdaz2hszvjue6hrxcuaxx920gelmzgdr03pqfm8ysw), script hash `0faf01e371d426f44abc04c9733ab8cd8e74c62a9e8cff624346f884`.

| Transaction | Fee (tADA) | Size | Leaf, chain steps | Signed input used |
|---|---|---|---|---|
| [Setup](https://preprod.cardanoscan.io/transaction/c7c127b93eeaf89d60c41925beaaf5c58ff4d88baf713298fe1e914b046ccbe2): mints the token, makes the index UTxO (key 0, index 0), publishes the script, deposits 100 + 50 with no datum | 0.411501 | 5,463 B | | |
| [Pay](https://preprod.cardanoscan.io/transaction/81622dc2d8c82f4d24885f439b7948c8bfd24d819a8228edb8d381ad91a346f7): index UTxO and both deposits, one signature; 5 out, the rest back to the same address | 0.456948 | 3,220 B | key 0 leaf 0, 510 | 525.6M, 952K |
| [Reuse](https://preprod.cardanoscan.io/transaction/21170258114f17c579710ba6afe675b2e7c4930d94f49215e529e358d2c269ca): same address and key; 100 out | **0.425580** | 3,166 B | key 0 leaf 1, 420 | 472.2M, 889K |
| [Move](https://preprod.cardanoscan.io/transaction/990f4ffc41d31feee347f1b1fe74259ec54b0418f984457c8fe7097c001cd890): key 0 signs a state that names key 1 | **0.423939** | 3,129 B | key 0 leaf 2, 435 | 465.8M, 894K |
| [Close](https://preprod.cardanoscan.io/transaction/144bf76a209540d61d06035d8a30a0f0ba82d4cc462069bfde0864e43df7e5aa): key 1 pays out everything but the index UTxO | **0.423946** | 3,129 B | key 1 leaf 0, 420 | 457.2M, 882K |

- **The pay was built without grinding.** Its fee was fixed for a budget wide enough for almost any signature; with the signed input's budget at exactly what it used, the minimum was 0.438. The three spends after it ground the fee (25, 12 and 19 tries) and paid within 0.005 ADA of their exact minimums.
- **Where a 0.4256 fee goes:** 0.295 for the transaction's bytes (0.110 of it the signature), 0.036 for the reference script, 0.095 for execution.
- **Dry runs on the ledger evaluator before going live** (made-up UTxOs, a throwaway key): a tampered signature, a leaf below the index, a state that isn't moved up, the token leaving the wallet, the last leaf keeping its key and a 59-byte new key were all refused. A plain spend, a move to a new key and the last leaf handing over were accepted.
- An earlier version of the script, without the last-leaf and new-key rules, made the same five transactions the same way a few minutes before (`preprod/2026-12-09.json`).

How the run was made, and the record: [preprod/](preprod/README.md).

## v2: stake, DRep and votes

`validators/wallet_v2.ak` makes the same LMS key the wallet's stake credential and DRep credential. The script hash, with a seed applied, is the wallet's payment credential, its stake credential and its DRep credential, so an address with the script in both places has no Ed25519 key at all. It is the same design as the v2 of cardanobikes' [SLH-DSA](https://github.com/cardanobikes/cardano-slh-dsa-wallet#v2-on-preprod), [Falcon](https://github.com/cardanobikes/cardano-falcon-wallet#v2-on-preprod) and [passkey](https://github.com/cardanobikes/cardano-passkey-wallet#v2-on-preprod) wallets, with one difference that LMS's state forces.

- **Purposes:** spending, minting (once, the wallet's token, as in v1), certificates, withdrawals and votes. Proposing is refused.
- **Every authorized transaction spends the index UTxO.** A leaf may sign once, and the chain only knows a leaf is used when the index moves. So a transaction that registers, delegates, withdraws or votes also spends the index UTxO and puts it back with a higher index. The wallet's runs for certificates, withdrawals and votes pass only when the transaction spends from the wallet. They then defer to its first input, which checks the signature and the move of the index with the v1 rules.
- **Signed message:** `blake2b_256("cardanochest/lms-wallet/v2" ‖ serialiseData([input refs, outputs, fee, mint, certificates, withdrawals, validity range, votes, proposals, treasury donation]))`. These are TxInfo fields 0 (as references), 2–7, 12, 13 and 15, read with builtins from the raw ScriptContext, so the signed bytes are exactly the ledger's. Compared with v1, it also covers the fee and the validity range (see the vault's re-wrap tests).
- **Fixed before signing:** because the fee is signed and the fee depends on the declared budget, the budget is declared before the leaf signs. A leaf can't sign a second message with a bumped fee, so the budget has room: 0.75B / 1.4M against 0.55–0.63B / 1.03–1.14M measured.
- **Script:** 2,401 bytes on chain unapplied, 2,446 with a seed. v1's validator is unchanged and still compiles to the same code.

**Judge** (`gen/make_vectors_v2.py`, 34 cases, `measure/v2/`): every case matches a Python model of the validator. The cases are:
- pay; the other wallet input defers;
- rejected signatures: tampered, another key, a v1 signature of the same spend, `Delegate` on the first input;
- signed fields changed after signing: fee, validity range, an added withdrawal, an added donation, the delegated pool, the withdrawal amount, the vote;
- index rules: a leaf below the index, the index not moved, the last leaf keeping its key, the last leaf handing over to a new key, a 59-byte new key, no index UTxO in, the index UTxO sent elsewhere;
- certificates, a withdrawal and a vote deferring to the index spend;
- a certificate without a wallet spend (refused);
- minting once, minting two tokens, minting again;
- proposing.

A checking run costs 0.55–0.63B CPU and 1.03–1.14M memory (0.10–0.11 ADA); a deferring run costs 15–30M.

**On preprod (10 Dec 2026)**, script `b215128951753607ce49cb6f36ee9b223f43aa34f70a0112fa35ca6f`, built with `preprod/lms2.py` in [post-quantum-cardano](https://github.com/cardanobikes/post-quantum-cardano/tree/main/preprod). The record is [preprod/2026-12-10-v2.json](preprod/2026-12-10-v2.json).

| Tx | Leaf | Block | Fee (ADA) | Size | The index spend used |
|---|---|---|---|---|---|
| Setup: mint, index UTxO (key 0, index 0), reference script, 100 tADA deposit | | 5,513,071 | 0.409780 | 5,572 B | mint 17.5M / 47K |
| Register + delegate to a pool + register as DRep + delegate votes to it | 0 | 5,513,073 | 0.516926 | 3,374 B | 551M / 1.04M; 4 certificates defer (18.0M each) |
| Withdraw 0 + vote Abstain on an InfoAction | 1 | 5,513,074 | 0.492216 | 3,232 B | 572M / 1.08M; withdrawal and vote defer |
| Spend the deposit + retire the DRep + deregister | 2 | 5,513,075 | 0.500963 | 3,221 B | 578M / 1.09M; the deposit input and 2 certificates defer |

- **Koios:** all four on chain; deposits +502 and −502 tADA; the vote is in its vote list (DRep `drep1ywep2y5f296nvp7wf89k7dhwnv3r7sa2xnms5qgjlg6u5mc5lthkq`, Abstain, block 5,513,074).
- **The node afterwards:** no stake address and no DRep. The index UTxO stays at the wallet with index 3.
- **Costs:** offline and online evaluations matched exactly.
- **Comparison:** each action cost about 0.49–0.52 ADA, against 0.90–0.91 for the SLH-DSA v2 and 0.95–0.97 for the Falcon v2.

### v2 compiled with case-on-Bool

Aiken v1.1.21 compiles every `if`/`else` (and `and`, `or`, `when` on Bool) to `force (case (constr 0 c (delay a) (delay b)) ifThenElse)`. Since protocol version 11, UPLC can `case` on a Bool directly, `(case c b a)`, and still evaluate only the chosen branch. `tools/casebool.py` rewrites the first form into the second in a decoded program. It leaves strict `ifThenElse` calls alone. The source, the rules and the signed message don't change, but the script hash does. `plutus-casebool.json` holds wallet_v2 after the rewrite (46 sites), ready for `aiken blueprint apply`.

| | v2 as compiled | v2, case-on-Bool | Change |
|---|---|---|---|
| Script with a seed | 2,446 B | 2,221 B | −225 B |
| Checking run, judge (accepted cases) | 0.102–0.111 ADA | 0.089–0.097 ADA | −12 to −13% |
| Deferring run | 16.5–30.3M CPU | 15.2–28.9M CPU | −5 to −8% |
| LMS verifier alone, 300 valid signatures | 75,227 lovelace | 64,425 lovelace | −14.4% |
| Whole transaction on preprod | 0.492–0.517 ADA | 0.471–0.494 ADA | about −0.022 ADA |

**Checked.**
- The verifier (`lms.hss_verify`, which exports to the record's bytes) and its rewrite were run side by side on 32,447 inputs on the judge, built by `measure/casebool/gen.py` along the audit checklist: 300 valid signatures over random leaves and messages; every signature length from 0 to 3,400 and key length from 0 to 600; every value of every key-header and signature-header byte; leaf indexes past 1023 with keys whose level count matches; every single-bit change of key, message and signature (20,832); and wrong-length key/signature pairs that fit each other. Every result was identical, with 330 accepted, 8 evaluation errors (signatures under 8 bytes) and the rest −1 (`measure/casebool/summary.json`).
- The rewritten wallet matches the model on all 34 v2 cases (`measure/v2-casebool/`).
- The Haskell evaluator in cardano-cli and the preprod ledger accepted the case-on-Bool form.

**Not checked:** the record audit's 355-case file wasn't available here, and neither the exhaustive digit and checksum sweep (feeding the program chosen message hashes) nor the root-readout forgery check was rerun. The rewrite only changes how a branch is taken, never which branch.

**On preprod (10 Dec 2026)**, script `dde58b2d7d6b76456382b484496ce8014de049eea37bb3a702f7bd90`, with its own LMS key (key 1). The record is [preprod/2026-12-10-v2-casebool.json](preprod/2026-12-10-v2-casebool.json).

| Tx | Leaf | Block | Fee (ADA) | The index spend used |
|---|---|---|---|---|
| Setup | | 5,513,142 | 0.389980 | mint 15.8M / 42K |
| Register + delegate + register DRep + delegate votes | 0 | 5,513,143 | 0.493503 | 531M / 0.91M |
| Withdraw 0 + vote Abstain | 1 | 5,513,144 | 0.470524 | 585M / 0.99M |
| Spend the deposit + retire DRep + deregister | 2 | 5,513,146 | 0.478405 | 509M / 0.90M |

Koios shows all four on chain, deposits +502 / −502 tADA and the vote recorded (`drep1y0w7tzed044hv3trs26ggjtvaqq5mczfa63hhva8qtmmmyq8h5s85`). Afterwards the node had no stake address and no DRep.

## v3: the BIKES wallet

v3 is v2 with the BIKES domain tag, `BIKES/lms-wallet/v3`. The logic, the costs and the rules are v2's; the script hash is new, and a v2 signature doesn't verify under v3 (test case `pay-v2-signature`). v1 and v2 stay as they are, so their preprod wallets and test vectors still check.

- **Signed message:** `blake2b_256("BIKES/lms-wallet/v3" ‖ serialiseData([input refs, outputs, fee, mint, certificates, withdrawals, validity range, votes, proposals, treasury donation]))`
- **Script:** `validators/wallet_v3.ak` with `lib/lms_wallet_v3.ak` (`wallet_v3.wallet_v3.else` in `plutus.json`), and its case-on-Bool build, the second entry in `plutus-casebool.json` (hash `e54ad0b6…`, 46 sites rewritten; the same tool rebuilds v2's `77276fb5…` exactly). v1 and v2 compile to the same bytes as before.
- **Tests:** `gen/make_vectors_v3.py` writes `measure/v3/`: v2's 34 cases plus `pay-v2-signature`. The judge agrees with the model on all 35, for both builds (`measure/v3-casebool/`). A payment's checking run: 0.55B CPU, 0.95M memory, 0.095 ADA with case-on-Bool; 0.60B, 1.12M, 0.108 ADA as Aiken compiles it.

### v3 on preprod (10 December 2026)

The same cycle as v2, with a new key. [Koios](https://preprod.koios.rest) reports every script as valid.

| Transaction | Run that checks | Block | Fee | Execution used |
|---|---|---|---|---|
| Register the stake credential, delegate to a pool, register as a DRep, delegate the wallet's votes to it | Index UTxO | 5,513,470 | 493,222 | 556M CPU, 0.94M memory (94,539); 4 runs defer (4,137) |
| Withdraw 0 and vote Abstain on an InfoAction as the DRep | Index UTxO | 5,513,471 | 470,243 | 544M CPU, 0.94M memory (93,643); 2 runs defer (3,808, 4,161) |
| Spend 100 tADA, retire the DRep, deregister (502 tADA of deposits back) | Index UTxO | 5,513,472 | 478,300 | 573M CPU, 0.98M memory (97,853); 3 runs defer (4,137, 6,521) |

Amounts in lovelace.

Transactions:
- Setup (mint the index token into the index UTxO, reference script, 100 tADA to the wallet; funding key): [b1c8b573…](https://preprod.cardanoscan.io/transaction/b1c8b5731bf9e0aefa3ea86f0a99dd5bff5300dbec0e9bc2aa546e888f40350a)
- Certificates: [d3c5abb0…](https://preprod.cardanoscan.io/transaction/d3c5abb08aba3529316dafdfe13cc8abf60817bf92acfc57f50acce52c2548ce)
- Withdraw and vote: [6e0ca20a…](https://preprod.cardanoscan.io/transaction/6e0ca20af07a1c944e5164fa7dd27b0f8855880710df08757db4f2a8f7959112)
- Spend and deregister: [058f78e2…](https://preprod.cardanoscan.io/transaction/058f78e2684512a79e01b7f0609be70bb5d704084fe9ee6d8965cfa8eedbd28b)

The v3 script is `66d77e917447d79a9cadf4c6dddac810406c89f04993858623496513` (2,214 bytes with its seed). Wallet address `addr_test1xpndwl53w3ra0x5u4h6vdhw6eqgyqmyf7pye8pvxydyk2ymx6alfzaz867dfet05cmwa4jqsgpkgnuzfjwzcvg6fv5fsew37h7`, stake address `stake_test17pndwl53w3ra0x5u4h6vdhw6eqgyqmyf7pye8pvxydyk2ycd8lgd6`. The harness is [post-quantum-cardano/preprod](https://github.com/cardanobikes/post-quantum-cardano/tree/main/preprod) (`lms3.py --casebool live`).

Preprod ran the case-on-Bool build with its own LMS key; leaves 0, 1 and 2 signed the three transactions, and the setup minted the index token.

## v4: gated on the quantum canary

v4 is v3 with the domain tag `BIKES/lms-wallet/v4` and a second way to authorize a spend: an Ed25519 path that works only while the [BIKES quantum canary](https://github.com/cardanobikes/cardano-quantum-canary) is unclaimed. The LMS path is v3's and always works.

- **Parameters:** the seed UTxO (as before), the canary's token policy and an owner key hash.
- **Redeemers on the wallet's first input:**
  - `Authorize(signature)`: the LMS path, unchanged. It spends the index UTxO and moves the leaf index up.
  - `Classic`: the Ed25519 path. The owner's key hash is a required signer, so the ledger checks its signature over the whole transaction body. A reference input must hold the canary's token (quantity 1, empty name), and the index UTxO must not be among the inputs, so the LMS key and leaf index change only under an LMS signature.
- **Why it closes:** the canary's token exists only while nobody has broken the canary's secp256k1 key. Claiming the canary burns it, so from then on no reference input can show it and only the LMS path is left.
- **What it costs:** a `Classic` spend uses no LMS leaf and costs about half an LMS spend (preprod: 0.241 against 0.470 tADA).
- **The trade-off:** someone who breaks Ed25519 without claiming the canary can use the `Classic` path. The canary catches only a breaker who would rather claim it (see the canary's README). Leave the owner unused, or keep using v3, for a wallet that should never have a classical path.
- **Other wallet runs** (other inputs, certificates, withdrawals, votes) defer to the first input as in v3, so `Classic` also authorizes staking and governance.
- **Script:** `validators/wallet_v4.ak` with `lib/lms_wallet_v4.ak` (`wallet_v4.wallet_v4.else` in `plutus.json`, 2,621 bytes unapplied, hash `429b433a…`), and its case-on-Bool build in `plutus-casebool.json` (2,360 bytes on the judge, hash `e19414cd…`, 53 sites rewritten). v1 to v3 compile to the same bytes as before.
- **Tests:** `gen/make_vectors_v4.py` writes `measure/v4/`: v3's 35 cases re-signed under the v4 tag, `pay-v3-signature`, and 16 cases for the `Classic` path (accepted with the canary and the owner; refused without the canary, with a token of another policy, with a quantity of 2, without the owner, when it spends the index UTxO, with an LMS signature on a transaction that has no index UTxO, and with `Classic` on an LMS spend). The judge agrees with the model on all 52, for both builds (`measure/v4-casebool/`).

| Check (judge, case-on-Bool build) | CPU | Memory | Execution |
|---|---|---|---|
| LMS payment, signing input | 570M | 979K | 97,574 |
| `Classic` payment, signing input | 69M | 187K | 15,759 |
| `Classic`, another wallet input | 29M | 79K | 6,702 |

### v4 on preprod (11 December 2026)

The case-on-Bool build, applied to a seed, the canary v2's policy (`742cfbac…`, the real canary, unclaimed) and the funding key's hash as owner. Script `2295d983caa2b4b902f8cf70c09f323240324dfd0fb9e185044e88eb` (2,476 bytes applied), wallet address `addr_test1xq3ftkvre23tfwgzlr8hpsylxgeyqvjdl58mncv9q38g36ezjhvc8j4zkjus97x0wrqf7v3jgqeymlg0h8sc2pzw3r4szpd5dh`. Every transaction was run through the node's evaluator before it was signed.

| Transaction | Path | Fee | Execution used |
|---|---|---|---|
| Setup: mint the index token into the index UTxO (LMS key 0, index 0), reference script, 100 tADA to the wallet | mint | 422,171 | 19M CPU, 49K memory (4,242) |
| Pay 10 tADA from the deposit, with the canary UTxO as a reference input and the owner as a required signer | `Classic` | 240,662 | 66M CPU, 178K memory (15,009) |
| Pay 10 tADA from the change and move the index to 1 (leaf 0) | LMS | 470,360 | 533M CPU, 933K memory (92,270); the other input defers (6,702) |

Amounts in lovelace. Transactions: setup [0bd1e344…](https://preprod.cardanoscan.io/transaction/0bd1e3444f866625be4ab66529e8474b5beb57611da4ff8b797762929c4b741a), `Classic` [c89322d8…](https://preprod.cardanoscan.io/transaction/c89322d8346177e71fd47a6f836a961ac39bc208715163bab8f986a7e07c5d7b), LMS [ebe5761f…](https://preprod.cardanoscan.io/transaction/ebe5761f3d3291980a9d244f933a081e187f371c929d9f4e3e8727ae39bc9a2b).

Refused by the node's evaluator, nothing submitted: a `Classic` spend of the wallet's remaining UTxO without the canary reference input, and one without the owner as a required signer. The same transaction with both built (the control). The harness is `lms4run.py` in [post-quantum-cardano/preprod](https://github.com/cardanobikes/post-quantum-cardano/tree/main/preprod); the record is `2026-12-11-lms4.json` there.

Not run on preprod: a `Classic` spend after a claim. With the canary claimed its token is burned, and that is the same as the refused case without the canary reference input, since no UTxO can hold the token any more. The canary repo's own run showed the gate's Ed25519 path closing after its TEST claim.

## Limits

- **Not audited.** Research code, tested on a testnet.
- **Stateful.** The chain's index removes the worst failure, not all of them: rules 1 to 3 are still the signer's job.
- **The verifier depends on what the compiler emits.** It is tuned Aiken, and its checks were audited on the compiled record program. Here it is compiled into a larger validator; it exports to the same bytes, and the validator's tests and 44 ledger-evaluated signatures pass, but the embedded copy hasn't had the record's full audit.
- **The transaction id isn't fixed until confirmed, a signed spend's validity interval is advisory, and metadata isn't covered** (rule 4). A spend that lands cancels this wallet's other outstanding signatures.
- **A new key isn't proven.** The script checks its shape, not that the owner holds it. A wrong key locks the wallet.
- **One parameter set:** L = 1, LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W4.
- **The stake credential is classical** if it's a key: breaking it lets someone redelegate and take rewards, though not spend. v2 removes that by using the wallet's own script as the stake credential. The collateral key is classical in both.
- **v2: every stake or governance action spends the index UTxO**, so it takes the wallet's one-spend-at-a-time slot and a leaf.
- **Mainnet's memory limit** is 16.5M per transaction (preprod's is 17.5M); this wallet uses about 1M.

## Reproduce

Aiken v1.1.21 (the challenge's pinned compiler) and Python 3.8+:

```
aiken check
```
```
python3 offchain/lmsw.py selftest
```
```
python3 gen/vectors.py
```

Judge measurements, with `uplc-judge` from https://github.com/Ryun1/cardano-pq-challenges (`challenges/aiken-lms/judge`). The cases pass the seed first, then the ScriptContext:

```
uplc-judge import measure/wallet.json --out wallet.flat.hex
```
```
uplc-judge eval --program wallet.flat.hex --cases measure/cases.json
```

The verifier alone, to compare with the record program:

```
aiken export --module lms --name hss_verify --trace-level silent
```

v2, with a cardano-falcon-wallet checkout next to this one (for `pdata.py` and `context.py`):

```
python3 gen/make_vectors_v2.py
```
```
uplc-judge import measure/v2/wallet_v2.json --out wallet_v2.flat.hex
```
```
uplc-judge eval --program wallet_v2.flat.hex --cases measure/v2/cases.json
```

The case-on-Bool build (Aiken's `uplc decode` and `uplc encode` round-trip the program exactly):

```
aiken uplc decode wallet_v2.flat > wallet_v2.uplc
```
```
python3 tools/casebool.py wallet_v2.uplc wallet_v2_casebool.uplc
```
```
aiken uplc encode wallet_v2_casebool.uplc --hex
```

A wallet of your own on preprod: [preprod/README.md](preprod/README.md).

## Layout

- `validators/wallet_v3.ak`, `lib/lms_wallet_v3.ak`, `gen/make_vectors_v3.py`, `measure/v3/`, `measure/v3-casebool/`: v3, the BIKES wallet.
- `validators/wallet_v4.ak`, `lib/lms_wallet_v4.ak`, `gen/make_vectors_v4.py`, `measure/v4/`, `measure/v4-casebool/`: v4, gated on the quantum canary.
- `validators/wallet.ak`: the wallet (spend and mint) and its tests.
- `lib/lms.ak`: the LMS verifier, the improve.blue `aiken-lms` entry `cardanochest-marker-byte`, unchanged.
- `lib/lms_wallet.ak`: the state datum and the signed intent.
- `validators/wallet_v2.ak`, `lib/lms_wallet_v2.ak`: v2 (stake, DRep and votes; the v2 intent on the raw ScriptContext).
- `gen/make_vectors_v2.py`, `measure/v2/`: v2's judge cases, the model's expected results and the judge's results.
- `tools/casebool.py`, `plutus-casebool.json`, `measure/casebool/`, `measure/v2-casebool/`: the case-on-Bool rewrite, the rewritten wallet_v2, the verifier's differential check and the wallet's judge results.
- `lib/wallet_vectors.ak`, `gen/`: TEST keys and signatures, and their generator.
- `offchain/lmsw.py`: keys, leaf records, intents, signing and verifying. Standard library only.
- `preprod/`: the transaction builder used on preprod (`lw.py`), how to run it, and the run record.
- `measure/`: judge inputs and results.

## Credits and sources

- **Ryun1 / improve.blue:** the `aiken-lms` challenge this verifier was built for, the `uplc-judge`, its pinned cost model, its case generator and its Python reference (`lms_ref.py`), which the signer here was checked against: https://github.com/Ryun1/cardano-pq-challenges
- **LMS:** RFC 8554 (McGrew, Curcio, Fluhrer); NIST SP 800-208. State handling: RFC 10033.
- **HarmonicLabs/winternitz-vault:** the first Winternitz vault on Cardano; signing the serialised inputs and outputs instead of the transaction id; a stable address through a key UTxO marked by an NFT; grinding the message by bumping the fee: https://github.com/HarmonicLabs/winternitz-vault
- **QRL:** one-time signature indexes enforced by the ledger: https://docs-archive.theqrl.org/developers/ots
- **WOTS+C:** Hülsing, Kudinov, Ronen and Yogev, "SPHINCS+C: Compressing SPHINCS+ With (Almost) No Cost", IEEE S&P 2023, for grinding a Winternitz message.
- **cardanobikes' other wallets:** the first-input rule and the intent come from [cardano-passkey-wallet](https://github.com/cardanobikes/cardano-passkey-wallet) and [cardano-pq-vault](https://github.com/cardanobikes/cardano-pq-vault); the Plutus Data encoder and transaction reader in `lmsw.py` follow the vault's `pqv.py` and [cardano-falcon-wallet](https://github.com/cardanobikes/cardano-falcon-wallet)'s `pdata.py`. The re-wrap tests cited in rule 4 are in the vault's repository.
- **Aiken** and **aiken-lang/stdlib** (v3.1.0).
- **IntersectMBO plutus-ledger-api:** the Plutus V3 ScriptContext, TxCert and Voter encodings v2 reads.
- **IntersectMBO** cardano-node and cardano-cli, **IOG**'s Mithril (which bootstrapped the preprod node) and **Koios** (an independent check that the preprod transactions landed with valid scripts).
- **This repository:** cardanobikes (BIKES stake pool), author. Research, code and measurements were done with Claude (Anthropic) as an AI assistant.

## License

Apache-2.0.
