#!/usr/bin/env python3
"""lw.py: builds, checks and signs cardano-lms-wallet transactions with cardano-cli (preprod).

Python 3.8+, standard library only; it uses offchain/lmsw.py for keys, intents and signatures.
Every finished transaction goes through the ledger's own script evaluator before it is signed
for submission, and nothing is submitted by `spend`: `submit` does that, one transaction at a time.

  lw.py setup SEED_TXIN COLLATERAL_TXIN [MORE_TXIN ...]
                                            mint the token, publish the script, create the index
                                            UTxO (key 0, index 0) and two deposits
  lw.py spend TAG [options]                 build, sign and check a spend of everything the wallet holds
      --pay ADDR:LOVELACE                   an output (repeatable)
      --rest-to ADDR                        where the rest goes (default: back to the wallet)
      --new-key N                           move the wallet to LMS key N in the same spend
      --grind K                             try K one-lovelace fee steps, keep the cheapest signature to check
  lw.py submit TAG                          submit work/TAG.signed and record what came back
  lw.py dry CASE                            ledger dry runs on made-up UTxOs with a throwaway key:
                                            ok, tamper, stale, stuck, token-out, rotate, exhaust,
                                            last-leaf, bad-key, spread N
  lw.py show                                the wallet's state as this tool knows it

Needs, in the working directory: wallet.plutus (the applied script, from `lmsw.py script`),
payment.addr and payment.skey (a classical key: it pays for setup and puts up collateral),
pparams.json and era-history.cbor (cardano-cli conway query protocol-parameters / era-history),
keys/ (lmsw.py init), and CARDANO_NODE_SOCKET_PATH for the live commands. BYRON_GENESIS names
preprod's byron-genesis.json for the dry runs.
"""
import hashlib, json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "offchain")]
import lmsw

CLI = os.environ.get("CARDANO_CLI", "cardano-cli")
MAGIC = ["--testnet-magic", "1"]
WORK, LIVE = "work", "live.json"
SCRIPT, PP, SKEY, ERA = "wallet.plutus", "pparams.json", "payment.skey", "era-history.cbor"
GENESIS = os.environ.get("BYRON_GENESIS", os.path.join("..", "config", "byron-genesis.json"))
INDEX_ADA = 2_000_000
# The signed input's budget before the signature exists. On the ledger a check costs about 251M
# steps and 614K memory, plus 538K steps and 657 memory for each hash-chain step. A signature
# walks 502 +- 37 chain steps (always a multiple of 15), so this covers one about six deviations out.
SIGN_EX = (660_000_000, 1_110_000)
DEFER_EX = (30_000_000, 70_000)         # a wallet input that defers to the first one
DRY_KEY = 99                            # throwaway LMS key for dry runs
STEP_CPU, STEP_MEM = 538_000, 657       # one hash-chain step, measured on the ledger evaluator


def run(args, ok=(0,)):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    if r.returncode not in ok:
        raise RuntimeError("%s %s: %s" % (os.path.basename(str(args[0])), " ".join(map(str, args[1:4])),
                                          (r.stderr or r.stdout).strip()[-2500:]))
    return r.stdout

def cli(*args):
    return run([CLI, "conway", *args])

def script_info():
    cc = lmsw.cbor_decode(bytes.fromhex(json.load(open(SCRIPT))["cborHex"]))
    h = hashlib.blake2b(b"\x03" + cc, digest_size=28).digest()
    return dict(hash=h.hex(), size=len(cc), address=lmsw.show_address(lmsw.wallet_address(h)))

def fund_addr():
    return open("payment.addr").read().strip()

def txin_key(t):
    h, ix = t.split("#")
    return bytes.fromhex(h), int(ix)

def txid_of(tx):
    return json.loads(cli("transaction", "txid", "--tx-file", tx))["txhash"]

def tx_size(tx):
    return len(json.load(open(tx))["cborHex"]) // 2

def load():
    return json.load(open(LIVE))

def save(st):
    with open(LIVE + ".tmp", "w") as f:
        json.dump(st, f, indent=1)
    os.replace(LIVE + ".tmp", LIVE)

def key_pk(n):
    I, seed, T = lmsw.load_key(n)
    return lmsw.public_key(I, T[1])


# ---- building -------------------------------------------------------------------------------

def build(out, ins, first_red, delegate_red, outs, fee, coll, ref, policy, ex_first):
    """ins: [(txin, has_inline_datum)] in ledger order, the first carries the signature.
    outs: [(address, lovelace, with_token, datum file or None)]."""
    a = ["transaction", "build-raw"]
    for k, (txin, has_datum) in enumerate(ins):
        red, ex = (first_red, ex_first) if k == 0 else (delegate_red, DEFER_EX)
        a += ["--tx-in", txin, "--spending-tx-in-reference", ref, "--spending-plutus-script-v3"]
        if has_datum:
            a += ["--spending-reference-tx-in-inline-datum-present"]
        a += ["--spending-reference-tx-in-redeemer-cbor-file", red,
              "--spending-reference-tx-in-execution-units", "(%d,%d)" % tuple(ex)]
    a += ["--tx-in-collateral", coll]
    for addr, lovelace, token, datum in outs:
        a += ["--tx-out", "%s+%d" % (addr, lovelace) + ("+1 %s" % policy if token else "")]
        if datum:
            a += ["--tx-out-inline-datum-cbor-file", datum]
    a += ["--fee", fee, "--protocol-params-file", PP, "--out-file", out]
    cli(*a)

def min_fee(tx, ref_size):
    return json.loads(cli("transaction", "calculate-min-fee", "--tx-body-file", tx, "--protocol-params-file", PP,
                          "--witness-count", "1", "--reference-script-size", ref_size))["fee"]

def evaluate(tx, utxo_file=None):
    """The ledger's script evaluator: on the node's UTxO set, or on a made-up one."""
    a = [CLI, "conway", "transaction", "calculate-plutus-script-cost"]
    if utxo_file:
        a += ["offline", "--genesis-file", GENESIS, "--era-history-file", ERA, "--utxo-file", utxo_file,
              "--protocol-params-file", PP]
    else:
        a += ["online", *MAGIC]
    r = subprocess.run(a + ["--tx-file", tx], capture_output=True, text=True)
    if r.returncode:
        err = r.stderr
        i = err.find("errored with")
        return None, (err[i:i + 400] if i >= 0 else err[-700:]).replace("\n", " ")
    costs = [dict(cpu=c["executionUnits"]["steps"], mem=c["executionUnits"]["memory"], lovelace=c["lovelaceCost"])
             for c in json.loads(r.stdout)]
    return sorted(costs, key=lambda c: -c["cpu"]), None      # the signed input first: it is far the costliest

def chain_steps(I, seed, q, msg):
    """How many hash-chain steps the verifier walks for this message and leaf. Needs no signature."""
    q4 = lmsw.u32(q)
    C = lmsw.H(I + q4 + lmsw.u16(0xfffd) + b"\xff" + seed)
    return sum(15 - x for x in lmsw.digits(lmsw.H(I + q4 + lmsw.D_MESG + C + msg)))

def budget_for(steps, base):
    """Execution units for a signature with this many chain steps; base is (steps, memory) at zero."""
    return int((base[0] + STEP_CPU * steps) * 1.02), int((base[1] + STEP_MEM * steps) * 1.02)

def spend(tag, key, chain_index, index_utxo, utxos, pays, rest_to, coll, ref, utxo_file=None, new_key=None,
          grind=0, base=None, live=True, leaf=None, next_index=None, index_to=None, tamper=False,
          next_key_raw=None):
    """Spends the index UTxO and every other wallet UTxO given: pays, puts the index UTxO back with
    the next state, and sends the rest to rest_to (the wallet when None). Returns a report."""
    info = script_info()
    W, policy = info["address"], info["hash"]
    os.makedirs(WORK, exist_ok=True)
    stem = os.path.join(WORK, tag)
    I, seed, T = lmsw.load_key(key)
    pk = lmsw.public_key(I, T[1])
    q = leaf if leaf is not None else max(lmsw.read_state(key)["next"], chain_index)
    if new_key is None:
        nk, ni = pk, q + 1
    else:
        nk, ni = key_pk(new_key), 0
    if next_index is not None:
        ni = next_index
    if next_key_raw is not None:
        nk, ni = next_key_raw, 0
    datum = stem + ".state.cbor"
    lmsw.write_cbor(datum, lmsw.state_data(nk, ni))
    ph, dl, sg = stem + ".placeholder.cbor", stem + ".delegate.cbor", stem + ".sig.cbor"
    lmsw.write_cbor(ph, lmsw.authorize(bytes(lmsw.SIG_LEN)))
    lmsw.write_cbor(dl, lmsw.DELEGATE)
    ins = sorted([(index_utxo[0], True)] + [(t, False) for t, _ in utxos], key=lambda x: txin_key(x[0]))
    total = index_utxo[1] + sum(v for _, v in utxos)
    paid = sum(v for _, v in pays)

    def outs(fee):
        o = [(a, v, False, None) for a, v in pays] + [(index_to or W, index_utxo[1], True, datum)]
        rest = total - paid - index_utxo[1] - fee
        if rest < 0:
            raise SystemExit("the wallet holds too little for this spend and its fee")
        return o + ([(rest_to or W, rest, False, None)] if rest else [])

    def draft(fee, ex):
        build(stem + ".draft", ins, ph, dl, outs(fee), fee, coll, ref, policy, ex)
        refs, o = lmsw.read_tx(stem + ".draft")
        return refs, o

    ex = SIGN_EX
    draft(2_000_000, ex)
    fee = min_fee(stem + ".draft", info["size"])
    refs, o = draft(fee, ex)
    steps = chain_steps(I, seed, q, lmsw.intent_of(refs, o))
    tried = 1
    if grind:
        # Each lovelace added to the fee changes the intent, and so the signature's chain steps.
        # Keep the first fee whose signature fits the budget of a cheap one; aim lower with more tries.
        target = 465 if grind < 16 else 450 if grind < 64 else 435 if grind < 128 else 420
        while True:
            ex = budget_for(target, base)
            draft(2_000_000, ex)
            f0 = min_fee(stem + ".draft", info["size"])
            found = None
            for k in range(grind):
                refs, o = draft(f0 + k, ex)
                s = chain_steps(I, seed, q, lmsw.intent_of(refs, o))
                tried += 1
                if s <= target:
                    found = (f0 + k, s)
                    break
            if found:
                fee, steps = found
                break
            target += 15
    msg = lmsw.intent_of(refs, o)
    if live:
        lmsw.cmd_sign(key, q, stem + ".draft", sg)          # records the leaf, then signs
    else:
        sig = lmsw.lms_sign(I, seed, T, q, msg)
        if tamper:
            b = bytearray(sig); b[len(b) // 2] ^= 1; sig = bytes(b)
        lmsw.write_cbor(sg, lmsw.authorize(sig))
    build(stem + ".tx", ins, sg, dl, outs(fee), fee, coll, ref, policy, ex)
    refs2, o2 = lmsw.read_tx(stem + ".tx")
    assert lmsw.intent_of(refs2, o2) == msg, "the intent changed between draft and final"
    need = min_fee(stem + ".tx", info["size"])
    assert need <= fee, "fee %d is below the minimum %d for the declared budget" % (fee, need)
    cli("transaction", "sign", "--tx-file", stem + ".tx", "--signing-key-file", SKEY, *MAGIC,
        "--out-file", stem + ".signed")
    costs, err = evaluate(stem + ".signed", utxo_file)
    rep = dict(tag=tag, key=key, leaf=q, steps=steps, grind_tries=tried, intent=msg.hex(), fee=fee,
               size=tx_size(stem + ".signed"), declared=list(ex), error=err, next_key=nk.hex(), next_index=ni)
    if costs:
        assert len(costs) == len(ins), "one script run per wallet input"
        assert costs[0]["cpu"] <= ex[0] and costs[0]["mem"] <= ex[1], "signed input over its budget: %r" % costs[0]
        assert all(c["cpu"] <= DEFER_EX[0] and c["mem"] <= DEFER_EX[1] for c in costs[1:]), "deferring input over budget"
        rep["inputs"] = costs
        # What the fee would be with the budget set to exactly what the scripts used.
        build(stem + ".exact", ins, sg, dl, outs(fee), fee, coll, ref, policy, (costs[0]["cpu"], costs[0]["mem"]))
        rep["min_fee_exact_first_input"] = min_fee(stem + ".exact", info["size"])
        rep["txid"] = txid_of(stem + ".signed")
        k = len(pays)
        rep["index_utxo"] = ["%s#%d" % (rep["txid"], k), index_utxo[1]]
        rest = total - paid - index_utxo[1] - fee
        rep["rest"] = ["%s#%d" % (rep["txid"], k + 1), rest] if rest and not rest_to else None
    return rep


# ---- live -----------------------------------------------------------------------------------

def setup(seed_txin, coll_txin, extra=()):
    info = script_info()
    W, policy, fund = info["address"], info["hash"], fund_addr()
    os.makedirs(WORK, exist_ok=True)
    datum = os.path.join(WORK, "setup.state.cbor")
    lmsw.write_cbor(datum, lmsw.state_data(key_pk(0), 0))
    more = [x for t in extra for x in ("--tx-in", t)]
    cli("transaction", "build", *MAGIC, "--tx-in", seed_txin, *more, "--tx-in-collateral", coll_txin,
        "--mint", "1 %s" % policy, "--mint-script-file", SCRIPT, "--mint-redeemer-value", "0",
        "--tx-out", "%s+15000000" % fund, "--tx-out-reference-script-file", SCRIPT,
        "--tx-out", "%s+%d+1 %s" % (W, INDEX_ADA, policy), "--tx-out-inline-datum-cbor-file", datum,
        "--tx-out", "%s+100000000" % W, "--tx-out", "%s+50000000" % W,
        "--change-address", fund, "--out-file", os.path.join(WORK, "setup.raw"))
    signed = os.path.join(WORK, "setup.signed")
    cli("transaction", "sign", "--tx-body-file", os.path.join(WORK, "setup.raw"), "--signing-key-file", SKEY, *MAGIC,
        "--out-file", signed)
    tid = txid_of(signed)
    st = dict(script_hash=policy, address=W, script_size=info["size"], seed=seed_txin, collateral=coll_txin,
              ref="%s#0" % tid, key=0, index=0, index_utxo=["%s#1" % tid, INDEX_ADA],
              utxos=[["%s#2" % tid, 100_000_000], ["%s#3" % tid, 50_000_000]], base=None,
              txs={"setup": dict(txid=tid, size=tx_size(signed))})
    save(st)
    print(json.dumps(st, indent=1))

def live_spend(tag, pays, rest_to, new_key, grind):
    st = load()
    if grind and not st.get("base"):
        raise SystemExit("no cost base yet: make one spend without --grind first")
    rep = spend(tag, st["key"], st["index"], st["index_utxo"], [tuple(u) for u in st["utxos"]], pays, rest_to,
                st["collateral"], st["ref"], new_key=new_key, grind=grind, base=st.get("base"))
    if rep["error"]:
        raise SystemExit("the ledger evaluator refused it: " + rep["error"])
    c = rep["inputs"][0]
    # The cost with zero chain steps, for later budgets: this shape's own measurement.
    rep["base_seen"] = [c["cpu"] - STEP_CPU * rep["steps"], c["mem"] - STEP_MEM * rep["steps"]]
    st["txs"][tag] = rep
    st["pending"] = tag
    save(st)
    print(json.dumps({k: rep[k] for k in ("tag", "txid", "key", "leaf", "steps", "grind_tries", "fee",
                                          "min_fee_exact_first_input", "size", "declared", "inputs")}, indent=1))

def submit(tag):
    st = load()
    if tag == "setup":
        print(cli("transaction", "submit", *MAGIC, "--tx-file", os.path.join(WORK, "setup.signed")))
        return
    rep = st["txs"][tag]
    print(cli("transaction", "submit", *MAGIC, "--tx-file", os.path.join(WORK, tag + ".signed")))
    # The spend took every wallet UTxO; what it made is what the wallet holds now.
    st["index_utxo"] = rep["index_utxo"]
    st["utxos"] = [rep["rest"]] if rep["rest"] else []
    if rep["next_key"] != key_pk(st["key"]).hex():
        st["key"] = next(n for n in range(st["key"] + 1, st["key"] + 50) if key_pk(n).hex() == rep["next_key"])
    st["index"] = rep["next_index"]
    base = rep["base_seen"]
    st["base"] = base if not st.get("base") else [max(base[0], st["base"][0]), max(base[1], st["base"][1])]
    st.pop("pending", None)
    save(st)


# ---- dry runs on made-up UTxOs --------------------------------------------------------------

def utxo_entry(addr, lovelace, policy=None, datum=None, ref_script=None):
    e = {"address": addr, "datum": None, "datumhash": None, "inlineDatum": None, "inlineDatumRaw": None,
         "referenceScript": None, "value": {"lovelace": lovelace}}
    if policy:
        e["value"][policy] = {"": 1}
    if datum is not None:
        raw = lmsw.encode(datum)
        e["inlineDatum"] = {"constructor": 0, "fields": [{"bytes": datum.fields[0].hex()}, {"int": datum.fields[1]}]}
        e["inlineDatumRaw"] = raw.hex()
        e["inlineDatumhash"] = hashlib.blake2b(raw, digest_size=32).hexdigest()
    if ref_script:
        e["referenceScript"] = {"script": {"cborHex": json.load(open(ref_script))["cborHex"], "description": "",
                                           "type": "PlutusScriptV3"},
                                "scriptLanguage": "PlutusScriptLanguage PlutusScriptV3"}
    return e

def dry(case, n=1):
    """One wallet (the real script, a throwaway key) on made-up UTxOs, through the ledger evaluator."""
    info, fund = script_info(), fund_addr()
    W, policy = info["address"], info["hash"]
    X, R, C = "a1" * 32, "b2" * 32, "c3" * 32
    os.makedirs(WORK, exist_ok=True)
    out = []
    for i in range(n):
        index = 5
        uf = os.path.join(WORK, "dry-utxo.json")
        kw = dict(live=False, utxo_file=uf, leaf=5 + i)
        if case == "tamper": kw["tamper"] = True
        if case == "stale": kw["leaf"] = 3                     # the chain says 5
        if case == "stuck": kw["next_index"] = 5               # leaf 5 signs, the new state says 5
        if case == "token-out": kw["index_to"] = fund          # the index UTxO leaves the wallet
        if case == "rotate": kw["new_key"] = DRY_KEY - 1
        if case == "exhaust": index, kw["leaf"] = 1023, 1023   # the last leaf signs and keeps its key
        if case == "last-leaf": index, kw["leaf"], kw["new_key"] = 1023, 1023, DRY_KEY - 1
        if case == "bad-key": kw["next_key_raw"] = key_pk(DRY_KEY - 1)[:59]
        utxo = {X + "#0": utxo_entry(W, INDEX_ADA, policy, lmsw.state_data(key_pk(DRY_KEY), index)),
                X + "#1": utxo_entry(W, 100_000_000), X + "#2": utxo_entry(W, 50_000_000),
                R + "#0": utxo_entry(fund, 15_000_000, ref_script=SCRIPT), C + "#0": utxo_entry(fund, 10_000_000)}
        json.dump(utxo, open(uf, "w"), indent=1)
        rep = spend("dry-%s" % case, DRY_KEY, index, [X + "#0", INDEX_ADA],
                    [(X + "#1", 100_000_000), (X + "#2", 50_000_000)], [(fund, 5_000_000 + i)], None,
                    C + "#0", R + "#0", **kw)
        out.append(rep)
    return out


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return
    cmd, args = argv[0], argv[1:]
    if cmd == "setup":
        setup(args[0], args[1], args[2:])
    elif cmd == "spend":
        tag, pays, rest_to, new_key, grind = args[0], [], None, None, 0
        it = iter(args[1:])
        for a in it:
            if a == "--pay":
                addr, v = next(it).rsplit(":", 1)
                pays.append((addr, int(v)))
            elif a == "--rest-to": rest_to = next(it)
            elif a == "--new-key": new_key = int(next(it))
            elif a == "--grind": grind = int(next(it))
            else: raise SystemExit("unknown option %r" % a)
        live_spend(tag, pays, rest_to, new_key, grind)
    elif cmd == "submit":
        submit(args[0])
    elif cmd == "dry":
        if args[0] == "spread":
            reps = dry("ok", int(args[1]))
            ok = [r for r in reps if r.get("inputs")]
            for r in ok:
                print(r["steps"], r["inputs"][0]["cpu"], r["inputs"][0]["mem"], r["inputs"][0]["lovelace"])
            print("ok %d of %d" % (len(ok), len(reps)))
        else:
            for r in dry(args[0]):
                print(json.dumps({k: r.get(k) for k in ("tag", "leaf", "steps", "fee", "size", "error", "inputs")}))
    elif cmd == "show":
        st = load()
        print(json.dumps({k: st[k] for k in ("address", "script_hash", "key", "index", "index_utxo", "utxos", "base")}, indent=1))
    else:
        raise SystemExit("unknown command %r; see lw.py --help" % cmd)

if __name__ == "__main__":
    main(sys.argv[1:])
