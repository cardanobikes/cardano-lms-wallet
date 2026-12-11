//// v4 of the LMS wallet: v3 (domain tag BIKES/lms-wallet/v4) plus an Ed25519 path gated on the
//// BIKES quantum canary.
////
//// Two ways to authorize a transaction, decided on the wallet's first input:
////
//// - Authorize(signature): the LMS path, exactly as in v3. Always works. It spends the index UTxO
////   and moves the stored leaf index up.
//// - Classic: the Ed25519 path. `owner` signs the transaction (its key hash is in the required
////   signers, so the ledger checks the signature over the whole body), and a reference input holds
////   the canary's token (policy `canary`, empty name). The canary token exists only while nobody has
////   broken the canary's secp256k1 key: claiming the canary burns it. So this path closes for good
////   once a break is public, and the LMS path is left. The Classic path may not spend the index
////   UTxO, so the LMS key and leaf index change only under an LMS signature.
////
//// The trade-off: while the canary stands, a spend costs about what an Ed25519 key spend costs
//// plus this script, not an LMS check; but someone who breaks Ed25519 without claiming the canary
//// can use the Classic path. The canary only catches a breaker who claims it.
////
//// The wallet's other inputs, its certificates, withdrawals and votes pass only when the
//// transaction spends from the wallet, and then defer to the first input, as in v3.

use aiken/builtin
use cardano/script_context.{ScriptContext}
use cardano/transaction.{OutputReference}
use lms
use lms_wallet_v4.{
  drop, field0, fields, find_pair, first_input, holds_index, index_input,
  index_output, intent_v4, own_credential, quantity, state_of, tag,
}

/// Leaves in one key: LMS_SHA256_M32_H10.
const leaves = 1024

/// How a key for this verifier starts: L = 1, LMS type 6, LM-OTS type 3.
const key_header = #"000000010000000600000003"

pub type WalletRedeemer {
  /// On the wallet's first input: an LMS signature of the v4 intent, 2,512 bytes, as Data.
  Authorize(Data)
  /// On any other run of the wallet's script in the transaction.
  Delegate
  /// On the wallet's first input: the canary-gated Ed25519 path.
  Classic
}

validator wallet_v4(
  seed: OutputReference,
  canary: ByteArray,
  owner: ByteArray,
) {
  else(ctx: ScriptContext) {
    let raw: Data = ctx
    let f = fields(raw)
    let tx = builtin.head_list(f)
    let redeemer = builtin.head_list(builtin.tail_list(f))
    let info = builtin.head_list(builtin.tail_list(builtin.tail_list(f)))
    if tag(info) == 0 {
      // Minting: once, when the seed is spent, one token with the empty name and nothing else.
      let seed_data: Data = seed
      let policy = field0(info)
      let tf = fields(tx)
      let spends_seed =
        first_ref(builtin.un_list_data(builtin.head_list(tf)), seed_data)
      expect Some(minted) =
        find_pair(builtin.un_map_data(builtin.head_list(drop(tf, 4))), policy)
      and {
        spends_seed,
        minted == builtin.map_data(
          [Pair(builtin.b_data(""), builtin.i_data(1))],
        ),
      }
    } else {
      let cred = own_credential(tx, info)
      expect Some(first) =
        first_input(builtin.un_list_data(builtin.head_list(fields(tx))), cred)
      if tag(info) == 1 && first == field0(info) {
        // Authorize(signature) is constructor 0, Classic is constructor 2.
        let t = tag(redeemer)
        if t == 0 {
          check(tx, cred, field0(redeemer))
        } else {
          expect t == 2
          classic(tx, cred, canary, owner)
        }
      } else {
        True
      }
    }
  }
}

fn first_ref(inputs: List<Data>, r: Data) -> Bool {
  when inputs is {
    [] -> False
    [i, ..rest] ->
      if field0(i) == r {
        True
      } else {
        first_ref(rest, r)
      }
  }
}

/// The Ed25519 path: the owner signs, the canary token is shown, the index UTxO stays put.
fn classic(tx: Data, cred: Data, canary: ByteArray, owner: ByteArray) -> Bool {
  expect tag(cred) == 1
  let policy = field0(cred)
  let tf = fields(tx)
  let canary_policy = builtin.b_data(canary)
  and {
    list_has(
      builtin.un_list_data(builtin.head_list(drop(tf, 8))),
      builtin.b_data(owner),
    ),
    shows_canary(
      builtin.un_list_data(builtin.head_list(builtin.tail_list(tf))),
      canary_policy,
    ),
    !spends_index(builtin.un_list_data(builtin.head_list(tf)), cred, policy),
  }
}

fn list_has(l: List<Data>, x: Data) -> Bool {
  when l is {
    [] -> False
    [y, ..rest] ->
      if y == x {
        True
      } else {
        list_has(rest, x)
      }
  }
}

/// Does a reference input hold the canary's token?
fn shows_canary(refs: List<Data>, canary_policy: Data) -> Bool {
  when refs is {
    [] -> False
    [i, ..rest] ->
      if quantity(value_of(out_of(i)), canary_policy) == 1 {
        True
      } else {
        shows_canary(rest, canary_policy)
      }
  }
}

/// The TxOut of a TxInInfo.
fn out_of(input: Data) -> Data {
  builtin.head_list(builtin.tail_list(fields(input)))
}

/// The Value of a TxOut.
fn value_of(out: Data) -> Data {
  builtin.head_list(builtin.tail_list(fields(out)))
}

fn spends_index(inputs: List<Data>, cred: Data, policy: Data) -> Bool {
  when inputs is {
    [] -> False
    [i, ..rest] ->
      if holds_index(out_of(i), cred, policy) {
        True
      } else {
        spends_index(rest, cred, policy)
      }
  }
}

/// The signature and the move of the index UTxO, as in v1.
fn check(tx: Data, cred: Data, signature: Data) -> Bool {
  expect tag(cred) == 1
  let policy = field0(cred)
  let tf = fields(tx)
  let (key, index) =
    state_of(
      index_input(builtin.un_list_data(builtin.head_list(tf)), cred, policy),
    )
  let (next_key, next_index) =
    state_of(
      index_output(
        builtin.un_list_data(builtin.head_list(drop(tf, 2))),
        cred,
        policy,
      ),
    )
  // The leaf that signed, or -1.
  let q = lms.hss_verify(key, builtin.b_data(intent_v4(tx)), signature)
  and {
    q >= 0,
    // A leaf below the stored index is dead, even with a valid signature.
    q >= index,
    // The spend that signs with the last leaf has to name a new key.
    next_index < leaves,
    if next_key == key {
      next_index > q
    } else {
      let k = builtin.un_b_data(next_key)
      and {
        next_index >= 0,
        builtin.length_of_bytearray(k) == 60,
        builtin.slice_bytearray(0, 12, k) == key_header,
      }
    },
  }
}
