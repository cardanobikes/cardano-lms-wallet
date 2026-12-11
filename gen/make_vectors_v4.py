"""Builds judge cases for the LMS wallet v4: v3 with the domain tag BIKES/lms-wallet/v4 and the
canary-gated Ed25519 path (redeemer Classic). Built from v3's generator, which is v2 with the BIKES domain tag (spending, minting, certifying, rewarding and voting):
deterministic TEST keys (seeds below: never use them for funds), LMS signatures over the v3 intents
from offchain/lmsw.py, full ScriptContexts, and each case's expected result from a model of the
validator. Writes measure/v4/cases.json and expected.json. Uses offchain/pdata.py and context.py from
a cardano-falcon-wallet checkout next to this one (or CARDANO_FALCON_WALLET_OFFCHAIN).

    python3 gen/make_vectors_v4.py
"""
import hashlib, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.environ.get("CARDANO_FALCON_WALLET_OFFCHAIN", os.path.join(HERE, "..", "..", "cardano-falcon-wallet", "offchain")),
                os.path.join(HERE, "..", "offchain")]
from pdata import Constr, Map, encode
from context import *
import lmsw

DOMAIN = b"BIKES/lms-wallet/v4"
OUT = os.path.join(HERE, "..", "measure", "v4")
TRUE, FALSE = Constr(1, []), Constr(0, [])
DELEGATE = Constr(1, [])
CLASSIC = Constr(2, [])
# The canary-gated path: the canary token's policy and the owner's Ed25519 key hash (TEST values).
CANARY, OWNER = b"\xca" * 28, b"\x0e" * 28
def authorize(sig): return Constr(0, [sig])

def test_key(n):
    I, seed = lmsw.derive(hashlib.sha256(b"cardano-lms-wallet v2 TEST keys").digest(), n)
    T = lmsw.build_tree(I, seed)
    return I, seed, T, lmsw.public_key(I, T[1])

# ---- the v2 intent and a model of the validator ----
SIGNED = [2, 3, 4, 5, 6, 7, 12, 13, 15]
def intent_v2(info):
    f = info.fields
    return hashlib.blake2b(DOMAIN + encode([[i.fields[0] for i in f[0]]] + [f[k] for k in SIGNED]),
                           digest_size=32).digest()

out_cred = lambda o: o.fields[0].fields[0]
pay_cred = lambda i: out_cred(i.fields[1])
def qty(value, policy):
    names = dict(value.pairs).get(policy)
    return dict(names.pairs).get(b"", 0) if names is not None else 0
def holds(o, cred): return out_cred(o) == cred and qty(o.fields[1], cred.fields[0]) == 1
def state(o):
    d = o.fields[2]
    if d.tag != 2: return None
    s = d.fields[0]
    return s.fields[0], s.fields[1]

def model(seed, ctx, canary=None, owner=None):
    """True/False: what the validator should decide."""
    info, redeemer, sinfo = ctx.fields
    inputs, t = info.fields[0], sinfo.tag
    if t == 0:
        policy = sinfo.fields[0]
        minted = dict(info.fields[4].pairs).get(policy)
        return any(i.fields[0] == seed for i in inputs) and minted == Map([(b"", 1)])
    if t == 1:
        own = [i for i in inputs if i.fields[0] == sinfo.fields[0]]
        cred = pay_cred(own[0])
    elif t == 2: cred = sinfo.fields[0]
    elif t == 3: cred = sinfo.fields[1].fields[0]
    elif t == 4: cred = sinfo.fields[0].fields[0]
    else: return False
    mine = [i for i in inputs if pay_cred(i) == cred]
    if not mine: return False
    if not (t == 1 and mine[0].fields[0] == sinfo.fields[0]): return True
    if isinstance(redeemer, Constr) and redeemer.tag == 2 and cred.tag == 1:
        # Classic: owner signed, a reference input holds the canary token, the index UTxO is not spent.
        return (owner in info.fields[8]
                and any(qty(r.fields[1].fields[1], canary) == 1 for r in info.fields[1])
                and not any(holds(i.fields[1], cred) for i in inputs))
    if not (isinstance(redeemer, Constr) and redeemer.tag == 0) or cred.tag != 1: return False
    ins = [i.fields[1] for i in inputs if holds(i.fields[1], cred)]
    outs = [o for o in info.fields[2] if holds(o, cred)]
    if not ins or not outs: return False
    (key, index), (nkey, nindex) = state(ins[0]), state(outs[0])
    q = lmsw.lms_verify(key, intent_v2(info), redeemer.fields[0])
    if q < 0 or q < index or nindex >= 1024: return False
    if nkey == key: return nindex > q
    return nindex >= 0 and len(nkey) == 60 and nkey[:12] == bytes.fromhex("000000010000000600000003")

# ---- Plutus V3 data for certificates, withdrawals and votes ----
def just(x): return Constr(0, [x])
def reg_staking(cred, dep): return Constr(0, [cred, just(dep)])
def unreg_staking(cred, dep): return Constr(1, [cred, just(dep)])
def deleg_stake(cred, pool): return Constr(2, [cred, Constr(0, [pool])])
def deleg_vote(cred, drep_cred): return Constr(2, [cred, Constr(1, [Constr(0, [drep_cred])])])
def reg_drep(cred, dep): return Constr(4, [cred, dep])
def unreg_drep(cred, dep): return Constr(6, [cred, dep])
def drep_voter(cred): return Constr(1, [cred])
def action_id(txid, ix): return Constr(0, [txid, ix])
VOTE_YES, ABSTAIN = Constr(1, []), Constr(2, [])
def interval(lo=None, hi=None):
    lower = Constr(0, [Constr(0, []), TRUE]) if lo is None else Constr(0, [Constr(1, [lo]), TRUE])
    upper = Constr(0, [Constr(2, []), TRUE]) if hi is None else Constr(0, [Constr(1, [hi]), FALSE])
    return Constr(0, [lower, upper])

P_MINT, P_SPEND, P_REWARD, P_CERT, P_VOTE, P_PROPOSE = 0, 1, 2, 3, 4, 5
def purpose(kind, *f): return Constr(kind, list(f))

def info_v2(inputs, outputs, fee, redeemers, certs=(), wdrl=(), votes=(), valid=None, mint=(), donation=None, refs=(), signers=()):
    order = {P_SPEND: 0, P_MINT: 1, P_CERT: 2, P_REWARD: 3, P_VOTE: 4, P_PROPOSE: 5}
    reds = sorted(redeemers, key=lambda pr: (order[pr[0].tag], encode(pr[0])))
    return Constr(0, [list(inputs), list(refs), list(outputs), fee, Map(list(mint)), list(certs), Map(list(wdrl)),
                      valid if valid is not None else EVERYTHING, list(signers), Map(reds), Map([]), b"\xdd" * 32,
                      Map(list(votes)), [], NONE, NONE if donation is None else just(donation)])

def run_as(info, sinfo, red=None):
    key = sinfo if sinfo.tag == P_CERT else Constr(sinfo.tag, sinfo.fields[:1])
    r = next(r for p, r in info.fields[9].pairs if p == key) if red is None else red
    return Constr(0, [info, r, sinfo])

# ---- the cases ----
TXID, FUND_TXID = b"\xaa" * 32, b"\xbb" * 32
W, OTHER, PAYEE, POOL, FUNDER = b"\xab" * 28, b"\x01" * 28, b"\xcc" * 28, b"\x9f" * 28, b"\x77" * 28
WC = script_cred(W)
SEED = out_ref(b"\x5e" * 32, 3)
wallet_addr = address(WC, WC)
def value(ada_lovelace, token=0):
    return Map([(b"", Map([(b"", ada_lovelace)]))] + ([(W, Map([(b"", token)]))] if token else []))
def index_utxo(key, index, token=1, addr=None):
    return output(addr or wallet_addr, value(2_000_000, token), inline_datum(Constr(0, [key, index])))
def index_in(n, key, index): return tx_in(out_ref(TXID, n), index_utxo(key, index))
def wallet_in(n, ada): return tx_in(out_ref(TXID, n), output(wallet_addr, lovelace(ada * 1_000_000)))
def fund_in(n, ada): return tx_in(out_ref(FUND_TXID, n), output(address(vk_cred(FUNDER)), lovelace(ada * 1_000_000)))
def key_out(key, n): return output(address(vk_cred(key)), lovelace(n))
def wallet_out(n): return output(wallet_addr, lovelace(n))
GOV = action_id(b"\x42" * 32, 0)
def sp(n): return Constr(1, [out_ref(TXID, n), NONE])
CANARY_TXID = b"\xc0" * 32
def canary_ref(policy=None, n=1):
    p = policy or CANARY
    return tx_in(out_ref(CANARY_TXID, 0), output(address(script_cred(p)),
                 Map([(b"", Map([(b"", 10_000_000)])), (p, Map([(b"", n)]))])))

if __name__ == "__main__":
    A, B = test_key(1), test_key(2)
    KA, KB = A[3], B[3]
    v = interval(1_700_000_000_000, 1_700_000_600_000)
    # name: (inputs, outputs, fee, extras, leaf, key); the wallet's first input (ledger order) signs.
    tx = {
        "pay": dict(ins=[index_in(0, KA, 0), wallet_in(1, 50)],
                    outs=[key_out(PAYEE, 10_000_000), index_utxo(KA, 1), wallet_out(39_100_000)], fee=900_000, valid=v, leaf=0),
        "skip-ahead": dict(ins=[index_in(0, KA, 5), wallet_in(1, 50)],
                           outs=[key_out(PAYEE, 10_000_000), index_utxo(KA, 8), wallet_out(39_100_000)], fee=900_000, leaf=7),
        "stale-leaf": dict(ins=[index_in(0, KA, 5), wallet_in(1, 50)],
                           outs=[key_out(PAYEE, 10_000_000), index_utxo(KA, 6), wallet_out(39_100_000)], fee=900_000, leaf=3),
        "index-not-moved": dict(ins=[index_in(0, KA, 2)], outs=[index_utxo(KA, 2)], fee=900_000, leaf=2),
        "last-leaf-same-key": dict(ins=[index_in(0, KA, 1023)], outs=[index_utxo(KA, 1024)], fee=900_000, leaf=1023),
        "last-leaf-new-key": dict(ins=[index_in(0, KA, 1023)], outs=[index_utxo(KB, 0)], fee=900_000, leaf=1023),
        "new-key-short": dict(ins=[index_in(0, KA, 4)], outs=[index_utxo(KB[:59], 0)], fee=900_000, leaf=4),
        "no-index-in": dict(ins=[wallet_in(1, 50)], outs=[index_utxo(KA, 1), wallet_out(47_100_000)], fee=900_000, leaf=0),
        "index-out-elsewhere": dict(ins=[index_in(0, KA, 0)], outs=[index_utxo(KA, 1, addr=address(vk_cred(PAYEE)))],
                                    fee=900_000, leaf=0),
        "certs": dict(ins=[index_in(0, KA, 10), fund_in(0, 600)], outs=[index_utxo(KA, 11), key_out(FUNDER, 97_100_000)],
                      fee=900_000, valid=v, leaf=10,
                      certs=[reg_staking(WC, 2_000_000), deleg_stake(WC, POOL), reg_drep(WC, 500_000_000), deleg_vote(WC, WC)]),
        "withdraw-vote": dict(ins=[index_in(0, KA, 11), fund_in(1, 10)], outs=[index_utxo(KA, 12), key_out(FUNDER, 9_100_000)],
                              fee=900_000, leaf=11, wdrl=[(WC, 400_000)], votes=[(drep_voter(WC), Map([(GOV, ABSTAIN)]))]),
        "spend-dereg": dict(ins=[index_in(0, KA, 12), wallet_in(1, 20)],
                            outs=[index_utxo(KA, 13), wallet_out(521_100_000)], fee=900_000, leaf=12,
                            certs=[unreg_drep(WC, 500_000_000), unreg_staking(WC, 2_000_000)]),
        # Without a wallet input: the v1 shape of the other wallets' v2. Must fail here.
        "certs-without-spend": dict(ins=[fund_in(2, 10)], outs=[key_out(FUNDER, 7_100_000)], fee=900_000,
                                    certs=[reg_staking(WC, 2_000_000)], leaf=None),
        "setup": dict(ins=[tx_in(SEED, output(address(vk_cred(FUNDER)), lovelace(50_000_000)))],
                      outs=[index_utxo(KA, 0), key_out(FUNDER, 47_100_000)], fee=900_000, leaf=None,
                      mint=[(W, Map([(b"", 1)]))]),
        "setup-two-tokens": dict(ins=[tx_in(SEED, output(address(vk_cred(FUNDER)), lovelace(50_000_000)))],
                                 outs=[index_utxo(KA, 0, token=2), key_out(FUNDER, 47_100_000)], fee=900_000, leaf=None,
                                 mint=[(W, Map([(b"", 2)]))]),
        "mint-again": dict(ins=[index_in(0, KA, 3)], outs=[index_utxo(KA, 4, token=2)], fee=900_000, leaf=3,
                           mint=[(W, Map([(b"", 1)]))]),
        # The canary-gated Ed25519 path (no LMS leaf).
        "classic-pay": dict(ins=[wallet_in(1, 50), wallet_in(2, 30)], outs=[key_out(PAYEE, 10_000_000), wallet_out(69_100_000)],
                            fee=900_000, valid=v, leaf=None, classic=True, refs=[canary_ref()], signers=[OWNER]),
        "classic-no-canary": dict(ins=[wallet_in(1, 50)], outs=[key_out(PAYEE, 10_000_000), wallet_out(39_100_000)],
                                  fee=900_000, leaf=None, classic=True, refs=[], signers=[OWNER]),
        "classic-fake-canary": dict(ins=[wallet_in(1, 50)], outs=[key_out(PAYEE, 10_000_000), wallet_out(39_100_000)],
                                    fee=900_000, leaf=None, classic=True, refs=[canary_ref(policy=b"\xcb" * 28)], signers=[OWNER]),
        "classic-canary-quantity-2": dict(ins=[wallet_in(1, 50)], outs=[key_out(PAYEE, 10_000_000), wallet_out(39_100_000)],
                                          fee=900_000, leaf=None, classic=True, refs=[canary_ref(n=2)], signers=[OWNER]),
        "classic-no-owner": dict(ins=[wallet_in(1, 50)], outs=[key_out(PAYEE, 10_000_000), wallet_out(39_100_000)],
                                 fee=900_000, leaf=None, classic=True, refs=[canary_ref()], signers=[PAYEE]),
        "classic-spends-index": dict(ins=[index_in(0, KA, 4), wallet_in(1, 50)],
                                     outs=[key_out(PAYEE, 10_000_000), index_utxo(KB, 0), wallet_out(39_100_000)],
                                     fee=900_000, leaf=None, classic=True, refs=[canary_ref()], signers=[OWNER]),
        "classic-certs": dict(ins=[wallet_in(1, 600)], outs=[wallet_out(97_100_000)], fee=900_000, leaf=None, classic=True,
                              refs=[canary_ref()], signers=[OWNER],
                              certs=[reg_staking(WC, 2_000_000), deleg_stake(WC, POOL), reg_drep(WC, 500_000_000), deleg_vote(WC, WC)]),
        "classic-withdraw-vote": dict(ins=[wallet_in(1, 10)], outs=[wallet_out(9_500_000)], fee=900_000, leaf=None, classic=True,
                                      refs=[canary_ref()], signers=[OWNER, PAYEE],
                                      wdrl=[(WC, 400_000)], votes=[(drep_voter(WC), Map([(GOV, ABSTAIN)]))]),
        # The LMS path with the canary shown and the owner signing too: still the LMS rules.
        "pay-with-canary": dict(ins=[index_in(0, KA, 0), wallet_in(1, 50)],
                                outs=[key_out(PAYEE, 10_000_000), index_utxo(KA, 1), wallet_out(39_100_000)], fee=900_000,
                                leaf=0, refs=[canary_ref()], signers=[OWNER]),
    }
    infos, sigs = {}, {}
    for name, t in tx.items():
        reds = [(purpose(P_SPEND, i.fields[0]), DELEGATE) for i in t["ins"] if pay_cred(i) == WC]
        reds += [(purpose(P_CERT, k, c), DELEGATE) for k, c in enumerate(t.get("certs", []))]
        reds += [(purpose(P_REWARD, c), DELEGATE) for c, _ in t.get("wdrl", [])]
        reds += [(purpose(P_VOTE, vt), DELEGATE) for vt, _ in t.get("votes", [])]
        reds += [(purpose(P_MINT, p), Constr(0, [])) for p, _ in t.get("mint", [])]
        info = info_v2(t["ins"], t["outs"], t["fee"], reds, t.get("certs", ()), t.get("wdrl", ()), t.get("votes", ()),
                       t.get("valid"), t.get("mint", ()), refs=t.get("refs", ()), signers=t.get("signers", ()))
        if t.get("classic"):
            first = next(i for i in t["ins"] if pay_cred(i) == WC).fields[0]
            pairs = [(p, CLASSIC if p == purpose(P_SPEND, first) else r) for p, r in info.fields[9].pairs]
            f = list(info.fields); f[9] = Map(pairs); info = Constr(0, f)
        if t["leaf"] is not None:
            I, seed, T, _ = A
            sig = lmsw.lms_sign(I, seed, T, t["leaf"], intent_v2(info))
            first = next(i for i in t["ins"] if pay_cred(i) == WC).fields[0]
            pairs = [(p, authorize(sig) if p == purpose(P_SPEND, first) else r) for p, r in info.fields[9].pairs]
            f = list(info.fields); f[9] = Map(pairs); info = Constr(0, f); sigs[name] = sig
        infos[name] = info
    # A v1 signature of the same pay, with leaf 0: refs || outputs under the v1 domain.
    pay = tx["pay"]
    msg_v1 = hashlib.blake2b(b"cardanochest/lms-wallet/v1" + encode([i.fields[0] for i in pay["ins"]]) + encode(pay["outs"]),
                             digest_size=32).digest()
    sig_v1 = lmsw.lms_sign(A[0], A[1], A[2], 0, msg_v1)
    # A v2 signature of the same pay (old cardanochest tag, same fields): must not verify under v3.
    pf = infos["pay"].fields
    sig_v2 = lmsw.lms_sign(A[0], A[1], A[2], 0, hashlib.blake2b(b"cardanochest/lms-wallet/v2" + encode([[i.fields[0] for i in pf[0]]] + [pf[k] for k in SIGNED]), digest_size=32).digest())
    sig_v3 = lmsw.lms_sign(A[0], A[1], A[2], 0, hashlib.blake2b(b"BIKES/lms-wallet/v3" + encode([[i.fields[0] for i in pf[0]]] + [pf[k] for k in SIGNED]), digest_size=32).digest())
    sig_b = lmsw.lms_sign(B[0], B[1], B[2], 0, intent_v2(infos["pay"]))
    def changed(name, k, val):
        f = list(infos[name].fields); f[k] = val; return Constr(0, f)
    def tampered(sig):
        b = bytearray(sig); b[1000] ^= 1; return bytes(b)
    c = lambda name, k: Constr(P_CERT, [k, tx[name]["certs"][k]])
    mint_info = Constr(P_MINT, [W])
    cases = [
        ("pay", run_as(infos["pay"], sp(0))),
        ("pay-other-input-defers", run_as(infos["pay"], sp(1))),
        ("pay-tampered-signature", run_as(infos["pay"], sp(0), authorize(tampered(sigs["pay"])))),
        ("pay-other-key", run_as(infos["pay"], sp(0), authorize(sig_b))),
        ("pay-v1-signature", run_as(infos["pay"], sp(0), authorize(sig_v1))),
        ("pay-v2-signature", run_as(infos["pay"], sp(0), authorize(sig_v2))),
        ("pay-v3-signature", run_as(infos["pay"], sp(0), authorize(sig_v3))),
        ("pay-classic-without-canary", run_as(infos["pay"], sp(0), CLASSIC)),
        ("pay-delegate-on-first", run_as(infos["pay"], sp(0), DELEGATE)),
        ("pay-fee-changed", run_as(changed("pay", 3, 1_000_000), sp(0))),
        ("pay-validity-changed", run_as(changed("pay", 7, interval(1_700_000_000_000, None)), sp(0))),
        ("pay-withdrawal-added", run_as(changed("pay", 6, Map([(script_cred(OTHER), 5_000_000)])), sp(0))),
        ("pay-donation-added", run_as(changed("pay", 15, just(5_000)), sp(0))),
        ("skip-ahead", run_as(infos["skip-ahead"], sp(0))),
        ("stale-leaf", run_as(infos["stale-leaf"], sp(0))),
        ("index-not-moved", run_as(infos["index-not-moved"], sp(0))),
        ("last-leaf-same-key", run_as(infos["last-leaf-same-key"], sp(0))),
        ("last-leaf-new-key", run_as(infos["last-leaf-new-key"], sp(0))),
        ("new-key-short", run_as(infos["new-key-short"], sp(0))),
        ("no-index-in", run_as(infos["no-index-in"], sp(1))),
        ("index-out-elsewhere", run_as(infos["index-out-elsewhere"], sp(0))),
        ("certs-spend-signs", run_as(infos["certs"], sp(0))),
        ("certs-reg-defers", run_as(infos["certs"], c("certs", 0))),
        ("certs-drep-defers", run_as(infos["certs"], c("certs", 2))),
        ("certs-pool-changed", run_as(changed("certs", 5, [reg_staking(WC, 2_000_000), deleg_stake(WC, b"\x66" * 28),
                                                          reg_drep(WC, 500_000_000), deleg_vote(WC, WC)]), sp(0))),
        ("withdraw-vote-spend-signs", run_as(infos["withdraw-vote"], sp(0))),
        ("withdraw-defers", run_as(infos["withdraw-vote"], Constr(P_REWARD, [WC]))),
        ("vote-defers", run_as(infos["withdraw-vote"], Constr(P_VOTE, [drep_voter(WC)]))),
        ("withdraw-amount-changed", run_as(changed("withdraw-vote", 6, Map([(WC, 400_001)])), sp(0))),
        ("vote-changed", run_as(changed("withdraw-vote", 12, Map([(drep_voter(WC), Map([(GOV, VOTE_YES)]))])), sp(0))),
        ("spend-dereg", run_as(infos["spend-dereg"], sp(0))),
        ("spend-dereg-certificate-defers", run_as(infos["spend-dereg"], c("spend-dereg", 1))),
        ("certs-without-spend", run_as(infos["certs-without-spend"], c("certs-without-spend", 0))),
        ("setup-mint", run_as(infos["setup"], mint_info)),
        ("setup-two-tokens", run_as(infos["setup-two-tokens"], mint_info)),
        ("mint-again-mint", run_as(infos["mint-again"], mint_info)),
        ("classic-pay", run_as(infos["classic-pay"], sp(1))),
        ("classic-pay-other-input-defers", run_as(infos["classic-pay"], sp(2))),
        ("classic-pay-delegate-on-first", run_as(infos["classic-pay"], sp(1), DELEGATE)),
        ("classic-pay-lms-signature", run_as(infos["classic-pay"], sp(1), authorize(sigs["pay"]))),
        ("classic-no-canary", run_as(infos["classic-no-canary"], sp(1))),
        ("classic-fake-canary", run_as(infos["classic-fake-canary"], sp(1))),
        ("classic-canary-quantity-2", run_as(infos["classic-canary-quantity-2"], sp(1))),
        ("classic-no-owner", run_as(infos["classic-no-owner"], sp(1))),
        ("classic-spends-index", run_as(infos["classic-spends-index"], sp(0))),
        ("classic-certs-spend", run_as(infos["classic-certs"], sp(1))),
        ("classic-certs-drep-defers", run_as(infos["classic-certs"], c("classic-certs", 2))),
        ("classic-withdraw-vote-spend", run_as(infos["classic-withdraw-vote"], sp(1))),
        ("classic-withdraw-defers", run_as(infos["classic-withdraw-vote"], Constr(P_REWARD, [WC]))),
        ("pay-with-canary", run_as(infos["pay-with-canary"], sp(0))),
        ("pay-with-canary-classic", run_as(infos["pay-with-canary"], sp(0), CLASSIC)),
        ("proposing-refused", Constr(0, [infos["pay"], DELEGATE, Constr(5, [0, Constr(0, [])])])),
    ]
    expected = {cid: model(SEED, ctx, CANARY, OWNER) for cid, ctx in cases}
    os.makedirs(OUT, exist_ok=True)
    json.dump({"cases": [{"id": cid, "args": [{"cbor": encode(SEED).hex()}, {"bytes": CANARY.hex()}, {"bytes": OWNER.hex()}, {"cbor": encode(ctx).hex()}]} for cid, ctx in cases]},
              open(os.path.join(OUT, "cases.json"), "w"), indent=0)
    json.dump(expected, open(os.path.join(OUT, "expected.json"), "w"), indent=1)
    for cid, e in expected.items(): print(f"{cid:34s} {'accept' if e else 'reject'}")
