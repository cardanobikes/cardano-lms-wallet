//// v4 of the LMS wallet is v3 with the domain tag BIKES/lms-wallet/v4 and a canary-gated Ed25519 path
//// (validators/wallet_v4.ak); a v3 signature is refused.
//// v3 of the LMS wallet is v2 with the BIKES domain tag (BIKES/lms-wallet/v3); a v2 signature is refused.
//// v2 of the LMS wallet: the wallet's script is also its stake credential and its DRep credential,
//// and the signed intent covers certificates, withdrawals, votes, the fee and the validity range as
//// well as inputs and outputs. Same intent as the other cardanobikes wallets' v2, written with
//// builtins on the raw ScriptContext so the signed bytes are exactly the ledger's.
////
//// One difference from the stateless wallets: an LMS leaf may sign once, and the chain keeps the
//// lowest leaf still allowed in the index UTxO. So every transaction the wallet authorizes spends
//// its index UTxO, also when it only registers, delegates, withdraws or votes. The signature is
//// then always checked by the wallet's first input, which moves the index up.

use aiken/builtin
use aiken/crypto.{blake2b_256}
use aiken/primitive/bytearray

/// Domain tag, so a v2 signature can't be reused as a v1 signature or for anything else.
pub const domain_v4 = "BIKES/lms-wallet/v4"

pub fn fields(d: Data) -> List<Data> {
  builtin.snd_pair(builtin.un_constr_data(d))
}

pub fn tag(d: Data) -> Int {
  builtin.fst_pair(builtin.un_constr_data(d))
}

pub fn field0(d: Data) -> Data {
  builtin.head_list(fields(d))
}

fn field1(d: Data) -> Data {
  builtin.head_list(builtin.tail_list(fields(d)))
}

fn refs(inputs: List<Data>) -> List<Data> {
  when inputs is {
    [] -> []
    [i, ..rest] -> [field0(i), ..refs(rest)]
  }
}

pub fn drop(l: List<Data>, n: Int) -> List<Data> {
  if n == 0 {
    l
  } else {
    drop(builtin.tail_list(l), n - 1)
  }
}

/// blake2b_256(domain || serialiseData([input refs, outputs, fee, mint, certificates, withdrawals,
/// validity range, votes, proposals, treasury donation])): TxInfo fields 0 (as refs), 2-7, 12, 13
/// and 15, in TxInfo order.
pub fn intent_v4(tx: Data) -> ByteArray {
  let f = fields(tx)
  let in_refs =
    builtin.list_data(refs(builtin.un_list_data(builtin.head_list(f))))
  let t2 = drop(f, 2)
  let t7 = drop(t2, 5)
  let t12 = drop(t7, 5)
  let t13 = builtin.tail_list(t12)
  let t15 = drop(t13, 2)
  let picked =
    [
      in_refs,
      builtin.head_list(t2),
      builtin.head_list(drop(t2, 1)),
      builtin.head_list(drop(t2, 2)),
      builtin.head_list(drop(t2, 3)),
      builtin.head_list(drop(t2, 4)),
      builtin.head_list(t7),
      builtin.head_list(t12),
      builtin.head_list(t13),
      builtin.head_list(t15),
    ]
  blake2b_256(
    bytearray.concat(
      domain_v4,
      builtin.serialise_data(builtin.list_data(picked)),
    ),
  )
}

/// The payment credential of a TxOut.
pub fn out_credential(out: Data) -> Data {
  field0(field0(out))
}

/// The payment credential of a TxInInfo.
fn payment_credential(input: Data) -> Data {
  out_credential(field1(input))
}

/// The credential a ScriptInfo is about, for rewarding, certifying and voting: a withdrawal's
/// credential, field 0 of a certificate, field 0 of a voter. Pool certificates and pool voters give a
/// key hash, which never equals a script credential. Anything else (proposing) fails.
pub fn own_credential(tx: Data, info: Data) -> Data {
  let t = tag(info)
  if t == 1 {
    own_input_credential(builtin.un_list_data(field0(tx)), field0(info))
  } else if t == 2 {
    field0(info)
  } else if t == 3 {
    field0(field1(info))
  } else if t == 4 {
    field0(field0(info))
  } else {
    fail
  }
}

fn own_input_credential(inputs: List<Data>, own_ref: Data) -> Data {
  when inputs is {
    [] -> fail
    [i, ..rest] ->
      if field0(i) == own_ref {
        payment_credential(i)
      } else {
        own_input_credential(rest, own_ref)
      }
  }
}

/// The reference of the transaction's first input paid to the wallet, if any.
pub fn first_input(inputs: List<Data>, cred: Data) -> Option<Data> {
  when inputs is {
    [] -> None
    [i, ..rest] ->
      if payment_credential(i) == cred {
        Some(field0(i))
      } else {
        first_input(rest, cred)
      }
  }
}

/// How many of (policy, "") a Plutus V3 Value holds.
pub fn quantity(value: Data, policy: Data) -> Int {
  when find_pair(builtin.un_map_data(value), policy) is {
    None -> 0
    Some(names) ->
      when find_pair(builtin.un_map_data(names), builtin.b_data("")) is {
        None -> 0
        Some(q) -> builtin.un_i_data(q)
      }
  }
}

pub fn find_pair(pairs: Pairs<Data, Data>, key: Data) -> Option<Data> {
  when pairs is {
    [] -> None
    [Pair(k, v), ..rest] ->
      if k == key {
        Some(v)
      } else {
        find_pair(rest, key)
      }
  }
}

/// Is this TxOut the wallet's index UTxO: paid to the wallet and holding its token?
pub fn holds_index(out: Data, cred: Data, policy: Data) -> Bool {
  out_credential(out) == cred && quantity(field1(out), policy) == 1
}

/// The first input (as its TxOut) that is the index UTxO.
pub fn index_input(inputs: List<Data>, cred: Data, policy: Data) -> Data {
  when inputs is {
    [] -> fail @"no index UTxO among the inputs"
    [i, ..rest] -> {
      let out = field1(i)
      if holds_index(out, cred, policy) {
        out
      } else {
        index_input(rest, cred, policy)
      }
    }
  }
}

/// The first output that is the index UTxO.
pub fn index_output(outputs: List<Data>, cred: Data, policy: Data) -> Data {
  when outputs is {
    [] -> fail @"no index UTxO among the outputs"
    [o, ..rest] ->
      if holds_index(o, cred, policy) {
        o
      } else {
        index_output(rest, cred, policy)
      }
  }
}

/// The State { key, index } in a TxOut's inline datum, as (key, index).
pub fn state_of(out: Data) -> (Data, Int) {
  let d = builtin.head_list(builtin.tail_list(builtin.tail_list(fields(out))))
  expect tag(d) == 2
  let s = fields(field0(d))
  (
    builtin.head_list(s),
    builtin.un_i_data(builtin.head_list(builtin.tail_list(s))),
  )
}
