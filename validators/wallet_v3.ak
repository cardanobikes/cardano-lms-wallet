//// v3 of the LMS wallet (v2 with the BIKES domain tag): one LMS key for spending, staking and governance.
////
//// The script hash is the wallet's payment credential, its stake credential and its DRep
//// credential. It runs for spending, minting (once, the wallet's token), withdrawals, certificates
//// and votes, and refuses proposing.
////
//// Every transaction the wallet authorizes spends its index UTxO, so that each signature moves the
//// stored leaf index up (see lms_wallet_v3). The wallet's first input checks the signature over
//// lms_wallet_v3.intent_v3 and the move of the index UTxO, with the same rules as v1. The wallet's
//// other inputs, its certificates, withdrawals and votes pass only when the transaction spends from
//// the wallet, and then defer to that first input.

use aiken/builtin
use cardano/script_context.{ScriptContext}
use cardano/transaction.{OutputReference}
use lms
use lms_wallet_v3.{
  drop, field0, fields, find_pair, first_input, index_input, index_output,
  intent_v3, own_credential, state_of, tag,
}

/// Leaves in one key: LMS_SHA256_M32_H10.
const leaves = 1024

/// How a key for this verifier starts: L = 1, LMS type 6, LM-OTS type 3.
const key_header = #"000000010000000600000003"

pub type WalletRedeemer {
  /// On the wallet's first input: an LMS signature of the v2 intent, 2,512 bytes, as Data.
  Authorize(Data)
  /// On any other run of the wallet's script in the transaction.
  Delegate
}

validator wallet_v3(seed: OutputReference) {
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
        expect Authorize(signature): WalletRedeemer = redeemer
        check(tx, cred, signature)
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
  let q = lms.hss_verify(key, builtin.b_data(intent_v3(tx)), signature)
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
