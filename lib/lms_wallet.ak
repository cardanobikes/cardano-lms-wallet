//// Shared pieces of the LMS wallet: the message a spend signs and the state it keeps on chain.

use aiken/cbor
use aiken/crypto.{blake2b_256}
use aiken/primitive/bytearray
use cardano/transaction.{Output, OutputReference}

/// Domain tag, so a wallet signature can't be reused as a signature for anything else.
pub const domain = "cardanochest/lms-wallet/v1"

/// The datum of the wallet's index UTxO, the one UTxO at the wallet's address that holds the
/// wallet's token. An LMS key is a tree of one-time keys, and each leaf may sign once. The
/// signer has to remember which leaves are used; here the chain remembers too.
pub type State {
  /// The HSS/LMS public key that may sign for the wallet now: 60 bytes, RFC 8554 with L = 1,
  /// LMS_SHA256_M32_H10 and LMOTS_SHA256_N32_W4. Kept as Data, the form the verifier takes.
  key: Data,
  /// The lowest leaf index a signature may still use. Leaves below it are dead for good.
  index: Int,
}

/// The message a spend signs: every input the transaction spends and every output it creates,
/// the same shape cardanobikes's other wallets sign. Input references are unique and consumed
/// once, so a signature can't be replayed, and binding the outputs means nobody can redirect
/// the funds or change the wallet's next state. It can't be the transaction id: the body
/// commits to the redeemer through script_data_hash, and the redeemer carries the signature.
pub fn intent(inputs: List<OutputReference>, outputs: List<Output>) -> ByteArray {
  blake2b_256(
    bytearray.concat(
      domain,
      bytearray.concat(cbor.serialise(inputs), cbor.serialise(outputs)),
    ),
  )
}
