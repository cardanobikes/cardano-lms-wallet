//// A post-quantum Cardano wallet on LMS hash-based signatures (RFC 8554, NIST SP 800-208), with
//// the leaf index kept on chain.
////
//// The validator is parameterized by a seed output reference, so each wallet is its own script
//// and its address can carry any stake credential: funds stay stakeable, and the address is
//// reused. Spending that seed mints the wallet's one token (this script is also its minting
//// policy). The token marks the index UTxO, whose datum holds the LMS public key that may sign
//// and the lowest leaf index still allowed (`lms_wallet.State`).
////
//// To spend, the owner signs `lms_wallet.intent(input references, outputs)` with an unused
//// leaf. Every spend takes the index UTxO in and puts it back with a higher index, so a
//// signature from a leaf below the stored index can never be accepted again, whatever the
//// signer's own records say. The new state may instead name a new key: that is how a wallet
//// moves on before its 1,024 leaves run out, and the spend that uses the last leaf must do it.
////
//// Only the wallet's first input in a transaction carries the signature; the ledger runs
//// every input's script, so the wallet's other inputs defer to that one and the signature is
//// checked once.

use aiken/builtin
use aiken/collection/dict
use aiken/collection/list
use cardano/address.{Script}
use cardano/assets.{PolicyId}
use cardano/transaction.{InlineDatum, Output, OutputReference, Transaction}
use lms
use lms_wallet.{State, intent}

use aiken/cbor
use aiken/primitive/bytearray
use cardano/address.{Address, from_script, from_verification_key, with_delegation_key}
use cardano/assets.{from_lovelace}
use cardano/script_context.{ScriptContext, Spending}
use cardano/transaction.{Input, NoDatum, Spend} as tx
use wallet_vectors.{
  key_1, key_2, sig_bad_key, sig_consolidate, sig_exhaust, sig_last_leaf, sig_new_key,
  sig_new_key_index, sig_no_index_in, sig_no_index_out, sig_no_token, sig_old_key, sig_pay,
  sig_rotate, sig_same_index, sig_same_leaf, sig_skip, sig_stale,
}

/// Leaves in one key: LMS_SHA256_M32_H10.
const leaves = 1024

/// How a key for this verifier starts: L = 1, LMS type 6, LM-OTS type 3.
const key_header = #"000000010000000600000003"

pub type WalletRedeemer {
  /// On the wallet's first input in the transaction: an LMS signature of the intent, 2,512
  /// bytes, as a Data byte string.
  Authorize(Data)
  /// On any other input from the same wallet.
  Delegate
}

validator wallet(seed: OutputReference) {
  spend(
    _datum: Option<Data>,
    redeemer: WalletRedeemer,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    expect Some(own_input) = transaction.find_input(self.inputs, own_ref)
    let own_credential = own_input.output.address.payment_credential
    expect Some(first) =
      list.find(
        self.inputs,
        fn(i) { i.output.address.payment_credential == own_credential },
      )
    if first.output_reference == own_ref {
      expect Authorize(signature) = redeemer
      expect Script(own_hash) = own_credential
      // The index UTxO is the wallet output that holds the wallet's token. Only one exists.
      let holds_index =
        fn(o: Output) {
          o.address.payment_credential == own_credential && assets.quantity_of(
            o.value,
            own_hash,
            "",
          ) == 1
        }
      expect Some(index_in) = list.find(self.inputs, fn(i) { holds_index(i.output) })
      expect InlineDatum(old) = index_in.output.datum
      expect State { key, index }: State = old
      expect Some(index_out) = list.find(self.outputs, holds_index)
      expect InlineDatum(new) = index_out.datum
      expect State { key: next_key, index: next_index }: State = new
      let spent = list.map(self.inputs, fn(i) { i.output_reference })
      // The leaf that signed, or -1.
      let q =
        lms.hss_verify(
          key,
          builtin.b_data(intent(spent, self.outputs)),
          signature,
        )
      and {
        q >= 0,
        // A leaf below the stored index is dead, even with a valid signature.
        q >= index,
        // The next state always names a leaf that exists, so the wallet can't be left with a
        // used-up key: the spend that signs with the last leaf has to name a new key.
        next_index < leaves,
        if next_key == key {
          // The same key goes on only with a higher index.
          next_index > q
        } else {
          // A new key starts where the owner, who signed the outputs, says. It has to look
          // like a key this verifier takes; a mistyped one would lock the wallet.
          let k = builtin.un_b_data(next_key)
          and {
            next_index >= 0,
            builtin.length_of_bytearray(k) == 60,
            builtin.slice_bytearray(0, 12, k) == key_header,
          }
        },
      }
    } else {
      // An earlier input from this wallet carries the signature, and its script must pass too.
      True
    }
  }

  mint(_redeemer: Data, policy_id: PolicyId, self: Transaction) {
    and {
      // Once: the seed can be spent in one transaction only.
      list.any(self.inputs, fn(i) { i.output_reference == seed }),
      // One token with the empty name, and nothing else under this policy, ever. No burning:
      // a wallet without its index UTxO could not spend.
      dict.to_pairs(assets.tokens(self.mint, policy_id)) == [Pair("", 1)],
    }
  }

  else(_) {
    fail
  }
}

// ## Tests
//
// The keys and signatures in `wallet_vectors` are deterministic TEST values from gen/vectors.py:
// `show_intents` traces the messages, the generator signs them with the leaves named below, and
// the other tests check them.


const wallet_hash = #"abababababababababababababababababababababababababababab"

const stake_key = #"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"

const payee_key = #"cccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

const thief_key = #"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

/// Key 2 with its last byte missing.
const short_key = #"000000010000000600000003aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

fn ref_of(n: Int) -> OutputReference {
  OutputReference {
    transaction_id: #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    output_index: n,
  }
}

const seed_ref =
  OutputReference {
    transaction_id: #"5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed",
    output_index: 3,
  }

/// The wallet's address, staked with an ordinary stake key.
fn wallet_address() -> Address {
  with_delegation_key(from_script(wallet_hash), stake_key)
}

fn wallet_output(lovelace: Int) -> Output {
  Output {
    address: wallet_address(),
    value: from_lovelace(lovelace),
    datum: NoDatum,
    reference_script: None,
  }
}

/// The index UTxO: 2 ADA, the wallet's token, and the state.
fn index_output(key: ByteArray, index: Int) -> Output {
  Output {
    address: wallet_address(),
    value: assets.add(from_lovelace(2_000_000), wallet_hash, "", 1),
    datum: InlineDatum(State { key, index }),
    reference_script: None,
  }
}

fn key_output(key: ByteArray, lovelace: Int) -> Output {
  Output {
    address: from_verification_key(key),
    value: from_lovelace(lovelace),
    datum: NoDatum,
    reference_script: None,
  }
}

fn index_input(key: ByteArray, index: Int) -> Input {
  Input { output_reference: ref_of(0), output: index_output(key, index) }
}

fn wallet_input(n: Int, lovelace: Int) -> Input {
  Input { output_reference: ref_of(n), output: wallet_output(lovelace) }
}

fn tx_with(inputs: List<Input>, outputs: List<Output>) -> Transaction {
  Transaction {
    ..tx.placeholder,
    inputs: inputs,
    outputs: outputs,
    fee: 500_000,
    id: #"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
  }
}

/// The wallet holds 50 ADA besides its index UTxO, pays 10 ADA and keeps the change.
fn pay_outputs(key: ByteArray, next_index: Int) -> List<Output> {
  [key_output(payee_key, 10_000_000), index_output(key, next_index), wallet_output(39_500_000)]
}

/// State (key, index) going in, (next_key, next_index) coming out.
fn pay_tx(key: ByteArray, index: Int, next_key: ByteArray, next_index: Int) -> Transaction {
  tx_with([index_input(key, index), wallet_input(1, 50_000_000)], pay_outputs(next_key, next_index))
}

/// Three deposits merged into one UTxO with a single signature.
fn consolidate_tx() -> Transaction {
  tx_with(
    [index_input(key_1, 1), wallet_input(1, 20_000_000), wallet_input(2, 30_000_000), wallet_input(3, 40_000_000)],
    [index_output(key_1, 2), wallet_output(89_500_000)],
  )
}

/// A payment that does not put the index UTxO back.
fn no_index_out_tx() -> Transaction {
  tx_with(
    [index_input(key_1, 0), wallet_input(1, 50_000_000)],
    [key_output(payee_key, 10_000_000), wallet_output(41_500_000)],
  )
}

/// The state goes back to the wallet, but the token leaves with the payee.
fn no_token_tx() -> Transaction {
  let stateless =
    Output { ..wallet_output(2_000_000), datum: InlineDatum(State { key: key_1, index: 1 }) }
  let payee =
    Output { ..key_output(payee_key, 10_000_000), value: assets.add(from_lovelace(10_000_000), wallet_hash, "", 1) }
  tx_with([index_input(key_1, 0), wallet_input(1, 50_000_000)], [payee, stateless, wallet_output(39_500_000)])
}

/// A spend of a deposit alone, with a state output made up from nothing.
fn no_index_in_tx() -> Transaction {
  tx_with([wallet_input(1, 50_000_000)], pay_outputs(key_1, 1))
}

fn intent_of(t: Transaction) -> ByteArray {
  intent(list.map(t.inputs, fn(i) { i.output_reference }), t.outputs)
}

fn flip(bytes: ByteArray, i: Int) -> ByteArray {
  bytearray.concat(
    bytearray.take(bytes, i),
    builtin.cons_bytearray(255 - builtin.index_bytearray(bytes, i), bytearray.drop(bytes, i + 1)),
  )
}

test show_intents() {
  trace @"key_1 leaf 0 pay": intent_of(pay_tx(key_1, 0, key_1, 1))
  trace @"key_1 leaf 7 skip": intent_of(pay_tx(key_1, 5, key_1, 8))
  trace @"key_1 leaf 2 stale": intent_of(pay_tx(key_1, 3, key_1, 4))
  trace @"key_1 leaf 0 same_index": intent_of(pay_tx(key_1, 0, key_1, 0))
  trace @"key_1 leaf 1 same_leaf": intent_of(pay_tx(key_1, 0, key_1, 1))
  trace @"key_1 leaf 4 rotate": intent_of(pay_tx(key_1, 4, key_2, 0))
  trace @"key_2 leaf 0 new_key": intent_of(pay_tx(key_2, 0, key_2, 1))
  trace @"key_1 leaf 5 old_key": intent_of(pay_tx(key_2, 0, key_2, 6))
  trace @"key_1 leaf 1 consolidate": intent_of(consolidate_tx())
  trace @"key_1 leaf 0 no_index_out": intent_of(no_index_out_tx())
  trace @"key_1 leaf 0 no_token": intent_of(no_token_tx())
  trace @"key_1 leaf 0 no_index_in": intent_of(no_index_in_tx())
  trace @"key_1 leaf 1023 last_leaf": intent_of(pay_tx(key_1, 1023, key_2, 0))
  trace @"key_1 leaf 1023 exhaust": intent_of(pay_tx(key_1, 1023, key_1, 1024))
  trace @"key_1 leaf 4 bad_key": intent_of(pay_tx(key_1, 4, short_key, 0))
  trace @"key_1 leaf 4 new_key_index": intent_of(pay_tx(key_1, 4, key_2, 1024))
  True
}

fn context(t: Transaction, own: OutputReference, redeemer: WalletRedeemer) -> ScriptContext {
  ScriptContext {
    transaction: Transaction { ..t, redeemers: [Pair(Spend(own), as_data(redeemer))] },
    redeemer: as_data(redeemer),
    info: Spending { output: own, datum: None },
  }
}

test show_contexts() {
  trace @"ctx_pay": cbor.serialise(context(pay_tx(key_1, 0, key_1, 1), ref_of(0), Authorize(sig_pay)))
  trace @"ctx_pay_deposit": cbor.serialise(context(pay_tx(key_1, 0, key_1, 1), ref_of(1), Delegate))
  trace @"ctx_pay_tampered": cbor.serialise(
    context(pay_tx(key_1, 0, key_1, 1), ref_of(0), Authorize(flip(sig_pay, 700))),
  )
  trace @"ctx_stale": cbor.serialise(context(pay_tx(key_1, 3, key_1, 4), ref_of(0), Authorize(sig_stale)))
  trace @"ctx_rotate": cbor.serialise(context(pay_tx(key_1, 4, key_2, 0), ref_of(0), Authorize(sig_rotate)))
  trace @"ctx_consolidate": cbor.serialise(context(consolidate_tx(), ref_of(0), Authorize(sig_consolidate)))
  trace @"ctx_last_leaf": cbor.serialise(
    context(pay_tx(key_1, 1023, key_2, 0), ref_of(0), Authorize(sig_last_leaf)),
  )
  trace @"outputs_pay": cbor.serialise(pay_outputs(key_1, 1))
  True
}

test pays_and_moves_the_index_up() {
  let t = pay_tx(key_1, 0, key_1, 1)
  and {
    wallet.spend(seed_ref, None, Authorize(sig_pay), ref_of(0), t),
    wallet.spend(seed_ref, None, Delegate, ref_of(1), t),
  }
}

test a_later_leaf_may_skip_ahead() {
  // The stored index is 5, leaf 7 signs, and the new state says 8.
  wallet.spend(seed_ref, None, Authorize(sig_skip), ref_of(0), pay_tx(key_1, 5, key_1, 8))
}

test consolidates_three_deposits_with_one_signature() {
  let t = consolidate_tx()
  and {
    wallet.spend(seed_ref, None, Authorize(sig_consolidate), ref_of(0), t),
    wallet.spend(seed_ref, None, Delegate, ref_of(1), t),
    wallet.spend(seed_ref, None, Delegate, ref_of(2), t),
    wallet.spend(seed_ref, None, Delegate, ref_of(3), t),
  }
}

test rejects_a_leaf_below_the_stored_index() {
  // A valid signature of exactly this transaction, from leaf 2, when the chain says 3.
  !wallet.spend(seed_ref, None, Authorize(sig_stale), ref_of(0), pay_tx(key_1, 3, key_1, 4))
}

test rejects_a_state_that_keeps_the_signing_leaf_alive() {
  and {
    // Leaf 0 signs and the new state still says 0.
    !wallet.spend(seed_ref, None, Authorize(sig_same_index), ref_of(0), pay_tx(key_1, 0, key_1, 0)),
    // Leaf 1 signs and the new state says 1.
    !wallet.spend(seed_ref, None, Authorize(sig_same_leaf), ref_of(0), pay_tx(key_1, 0, key_1, 1)),
  }
}

test moves_to_a_new_key() {
  and {
    // Key 1 signs a state that names key 2 ...
    wallet.spend(seed_ref, None, Authorize(sig_rotate), ref_of(0), pay_tx(key_1, 4, key_2, 0)),
    // ... then key 2 signs for the wallet ...
    wallet.spend(seed_ref, None, Authorize(sig_new_key), ref_of(0), pay_tx(key_2, 0, key_2, 1)),
    // ... and key 1 no longer can, whatever leaf it uses.
    !wallet.spend(seed_ref, None, Authorize(sig_old_key), ref_of(0), pay_tx(key_2, 0, key_2, 6)),
  }
}

test the_last_leaf_can_hand_over_to_a_new_key() {
  wallet.spend(seed_ref, None, Authorize(sig_last_leaf), ref_of(0), pay_tx(key_1, 1023, key_2, 0))
}

test the_last_leaf_cannot_keep_its_key() {
  // Leaf 1023 signs a state that stays on key 1 at index 1024: no leaf would be left to spend with.
  !wallet.spend(seed_ref, None, Authorize(sig_exhaust), ref_of(0), pay_tx(key_1, 1023, key_1, 1024))
}

test a_new_key_must_look_like_a_key() {
  and {
    // 59 bytes: validly signed by key 1, and refused.
    !wallet.spend(seed_ref, None, Authorize(sig_bad_key), ref_of(0), pay_tx(key_1, 4, short_key, 0)),
    // A real key, but at an index past its last leaf.
    !wallet.spend(seed_ref, None, Authorize(sig_new_key_index), ref_of(0), pay_tx(key_1, 4, key_2, 1024)),
  }
}

test rejects_changed_amount() {
  let outputs = [key_output(payee_key, 11_000_000), index_output(key_1, 1), wallet_output(38_500_000)]
  !wallet.spend(seed_ref, None, Authorize(sig_pay), ref_of(0), tx_with([index_input(key_1, 0), wallet_input(1, 50_000_000)], outputs))
}

test rejects_redirected_payment() {
  let outputs = [key_output(thief_key, 10_000_000), index_output(key_1, 1), wallet_output(39_500_000)]
  !wallet.spend(seed_ref, None, Authorize(sig_pay), ref_of(0), tx_with([index_input(key_1, 0), wallet_input(1, 50_000_000)], outputs))
}

test rejects_a_changed_next_state() {
  and {
    // Someone raises the new index to burn the key's leaves.
    !wallet.spend(seed_ref, None, Authorize(sig_pay), ref_of(0), pay_tx(key_1, 0, key_1, 1000)),
    // Someone names their own key in the new state.
    !wallet.spend(seed_ref, None, Authorize(sig_pay), ref_of(0), pay_tx(key_1, 0, key_2, 0)),
  }
}

test rejects_extra_output() {
  let outputs = list.concat(pay_outputs(key_1, 1), [key_output(thief_key, 1_000_000)])
  !wallet.spend(seed_ref, None, Authorize(sig_pay), ref_of(0), tx_with([index_input(key_1, 0), wallet_input(1, 50_000_000)], outputs))
}

test rejects_added_input() {
  let inputs =
    [
      index_input(key_1, 0),
      wallet_input(1, 50_000_000),
      Input { output_reference: ref_of(9), output: key_output(thief_key, 2_000_000) },
    ]
  !wallet.spend(seed_ref, None, Authorize(sig_pay), ref_of(0), tx_with(inputs, pay_outputs(key_1, 1)))
}

test rejects_another_keys_signature() {
  // Key 1 signed exactly this transaction, but the wallet's state names key 2.
  !wallet.spend(seed_ref, None, Authorize(sig_old_key), ref_of(0), pay_tx(key_2, 0, key_2, 6))
}

test rejects_tampered_signature() {
  let t = pay_tx(key_1, 0, key_1, 1)
  and {
    // the leaf number, the randomizer, a chain value, the tree path
    !wallet.spend(seed_ref, None, Authorize(flip(sig_pay, 7)), ref_of(0), t),
    !wallet.spend(seed_ref, None, Authorize(flip(sig_pay, 20)), ref_of(0), t),
    !wallet.spend(seed_ref, None, Authorize(flip(sig_pay, 700)), ref_of(0), t),
    !wallet.spend(seed_ref, None, Authorize(flip(sig_pay, 2300)), ref_of(0), t),
  }
}

test an_invalid_signature_fails_even_below_a_negative_index() {
  // The verifier answers -1 for a bad signature; a state with a negative index must not let
  // that through.
  let t =
    tx_with(
      [index_input(key_1, -5), wallet_input(1, 50_000_000)],
      pay_outputs(key_1, 1),
    )
  !wallet.spend(seed_ref, None, Authorize(flip(sig_pay, 700)), ref_of(0), t)
}

test the_three_refused_shapes_carry_valid_signatures() {
  // So the three failures below are about the index UTxO, not about the signature.
  and {
    lms.hss_verify(key_1, builtin.b_data(intent_of(no_index_out_tx())), sig_no_index_out) == 0,
    lms.hss_verify(key_1, builtin.b_data(intent_of(no_token_tx())), sig_no_token) == 0,
    lms.hss_verify(key_1, builtin.b_data(intent_of(no_index_in_tx())), sig_no_index_in) == 0,
  }
}

test fails_without_the_index_utxo_going_back() fail {
  wallet.spend(seed_ref, None, Authorize(sig_no_index_out), ref_of(0), no_index_out_tx())
}

test fails_when_the_token_leaves_the_wallet() fail {
  wallet.spend(seed_ref, None, Authorize(sig_no_token), ref_of(0), no_token_tx())
}

test fails_without_the_index_utxo_coming_in() fail {
  wallet.spend(seed_ref, None, Authorize(sig_no_index_in), ref_of(1), no_index_in_tx())
}

test first_wallet_input_must_carry_the_signature() fail {
  wallet.spend(seed_ref, None, Delegate, ref_of(0), pay_tx(key_1, 0, key_1, 1))
}

test only_inputs_from_this_wallet_can_carry_the_signature() fail {
  // An input from some other script comes first; this wallet's first input still needs the signature.
  let other =
    Input {
      output_reference: OutputReference {
        transaction_id: #"0000000000000000000000000000000000000000000000000000000000000000",
        output_index: 0,
      },
      output: Output { ..key_output(thief_key, 5_000_000), address: from_script(#"0101010101010101010101010101010101010101010101010101010101") },
    }
  let t = pay_tx(key_1, 0, key_1, 1)
  wallet.spend(seed_ref, None, Delegate, ref_of(0), Transaction { ..t, inputs: [other, ..t.inputs] })
}

test fails_when_own_input_missing() fail {
  wallet.spend(seed_ref, None, Authorize(sig_pay), ref_of(0), tx_with([], pay_outputs(key_1, 1)))
}

// The token: minted once, with the seed, and never again.

fn mint_tx(inputs: List<Input>, minted: assets.Value) -> Transaction {
  Transaction { ..tx.placeholder, inputs: inputs, mint: minted }
}

fn seed_input() -> Input {
  Input { output_reference: seed_ref, output: key_output(payee_key, 100_000_000) }
}

test mints_the_token_when_the_seed_is_spent() {
  wallet.mint(seed_ref, Void, wallet_hash, mint_tx([seed_input()], assets.from_asset(wallet_hash, "", 1)))
}

test no_mint_without_the_seed() {
  !wallet.mint(seed_ref, Void, wallet_hash, mint_tx([wallet_input(1, 5_000_000)], assets.from_asset(wallet_hash, "", 1)))
}

test no_second_token() {
  and {
    !wallet.mint(seed_ref, Void, wallet_hash, mint_tx([seed_input()], assets.from_asset(wallet_hash, "", 2))),
    !wallet.mint(seed_ref, Void, wallet_hash, mint_tx([seed_input()], assets.from_asset(wallet_hash, "x", 1))),
    !wallet.mint(
      seed_ref,
      Void,
      wallet_hash,
      mint_tx([seed_input()], assets.add(assets.from_asset(wallet_hash, "", 1), wallet_hash, "x", 1)),
    ),
  }
}

test no_burning() {
  !wallet.mint(seed_ref, Void, wallet_hash, mint_tx([seed_input()], assets.from_asset(wallet_hash, "", -1)))
}
