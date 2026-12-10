#!/usr/bin/env python3
"""lmsw.py: off-chain helper for cardano-lms-wallet (github.com/cardanobikes/cardano-lms-wallet).

Python 3.8+, standard library only. Works with cardano-cli transaction files.

  lmsw.py init                        create keys/master.seed (32 random bytes, mode 600)
  lmsw.py pk N                        LMS public key N, 60 bytes as hex (builds its tree once, ~2 s)
  lmsw.py seed TXHASH#INDEX           the seed as CBOR hex, the argument `aiken blueprint apply` takes
  lmsw.py script BLUEPRINT OUT        the applied wallet as a cardano-cli script file; prints its hash
  lmsw.py addr HASH [STAKE_KEY_HASH] [--mainnet]   the wallet's address (preprod by default)
  lmsw.py datum KEY_HEX INDEX OUT     the index UTxO's datum as CBOR: State { key, index }
  lmsw.py placeholder OUT             stand-in redeemer of the real size (2,512-byte signature)
  lmsw.py delegate OUT                redeemer for the wallet's other inputs
  lmsw.py next N [CHAIN_INDEX]        the leaf the next signature of key N should use
  lmsw.py intent TX                   the message a spend of TX signs, rebuilt from the tx file
  lmsw.py sign N LEAF TX OUT          sign TX's intent with leaf LEAF of key N, write the redeemer
  lmsw.py verify N TX REDEEMER        check a redeemer against TX's intent and key N; prints the leaf
  lmsw.py selftest                    RFC 8554 checks and the repository's vectors

Keys live in ./keys, or in the folder named by $LMSW_KEYS. Key N is derived from the master
seed and the number N (RFC 8554 Appendix A for the one-time keys). An LMS key has 1,024 leaves
and each leaf may sign ONE message. Two things keep that true:

- This tool records every leaf it signs with in keys/state-N.json, before the signature exists.
  It refuses a second, different message for a leaf, and a leaf below one already used. Asking
  again for the same message returns the same signature, which is what a resubmission needs.
- The wallet's index UTxO holds the lowest leaf the chain still accepts. `next` takes it into
  account, so a wallet restored from its seed alone continues from the chain's index. Leaves
  signed but never confirmed are not on chain: after a restore, skip ahead by a few.

The intent is blake2b_256("cardanochest/lms-wallet/v1" || serialiseData(input references) ||
serialiseData(outputs)), with inputs in the ledger's order and outputs as Plutus V3 TxInfo sees
them. The Plutus Data encoder and the transaction reader follow cardano-pq-vault's pqv.py.
"""
import hashlib, json, os, sys

DOMAIN = b"cardanochest/lms-wallet/v1"
KEYDIR = os.environ.get("LMSW_KEYS", "keys")

# ---------------------------------------------------------------- LMS (RFC 8554), L = 1, H10, W4
LMS_TYPE, OTS_TYPE = 6, 3          # LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W4
HEIGHT, LEAVES, P = 10, 1024, 67   # tree height, 2^h leaves, hash chains per one-time key
D_PBLC, D_MESG, D_LEAF, D_INTR = b"\x80\x80", b"\x81\x81", b"\x82\x82", b"\x83\x83"
PK_LEN, SIG_LEN = 60, 2512

def H(b):
    return hashlib.sha256(b).digest()

def u32(x):
    return x.to_bytes(4, "big")

def u16(x):
    return x.to_bytes(2, "big")

def digits(Q):
    """The 67 base-16 digits of Q || Cksm(Q) (RFC 8554, section 4.4 and 4.5)."""
    d = [x for b in Q for x in (b >> 4, b & 15)]
    c = u16((sum(15 - x for x in d) << 4) & 0xffff)
    return d + [c[0] >> 4, c[0] & 15, c[1] >> 4]

def chain(I, q4, i, x, start, end):
    pre = I + q4 + u16(i)
    for j in range(start, end):
        x = H(pre + bytes([j]) + x)
    return x

def ots_secret(I, q4, i, seed):
    """RFC 8554 Appendix A: x_q[i] = H(I || q || i || 0xff || SEED)."""
    return H(I + q4 + u16(i) + b"\xff" + seed)

def ots_public(I, q, seed):
    q4 = u32(q)
    return H(I + q4 + D_PBLC + b"".join(chain(I, q4, i, ots_secret(I, q4, i, seed), 0, 15) for i in range(P)))

def build_tree(I, seed):
    """T[1..2047] as in RFC 8554 section 5.3; T[0] is unused."""
    T = [b""] * (2 * LEAVES)
    for q in range(LEAVES):
        T[LEAVES + q] = H(I + u32(LEAVES + q) + D_LEAF + ots_public(I, q, seed))
    for r in range(LEAVES - 1, 0, -1):
        T[r] = H(I + u32(r) + D_INTR + T[2 * r] + T[2 * r + 1])
    return T

def public_key(I, root):
    return u32(1) + u32(LMS_TYPE) + u32(OTS_TYPE) + I + root

def lms_sign(I, seed, T, q, msg):
    """HSS signature with L = 1: Nspk = 0, then the LMS signature. 2,512 bytes."""
    if not 0 <= q < LEAVES:
        raise ValueError("leaf out of range")
    q4 = u32(q)
    C = H(I + q4 + u16(0xfffd) + b"\xff" + seed)      # the randomizer, derived like a one-time key
    a = digits(H(I + q4 + D_MESG + C + msg))
    ys = b"".join(chain(I, q4, i, ots_secret(I, q4, i, seed), 0, a[i]) for i in range(P))
    path = b"".join(T[((LEAVES + q) >> k) ^ 1] for k in range(HEIGHT))
    return u32(0) + q4 + u32(OTS_TYPE) + C + ys + u32(LMS_TYPE) + path

def lms_verify(pk, msg, sig):
    """The leaf index that signed, or -1. Written from RFC 8554 sections 4.6, 5.4.2 and 6.3."""
    if len(pk) != PK_LEN or len(sig) != SIG_LEN:
        return -1
    if pk[:12] != u32(1) + u32(LMS_TYPE) + u32(OTS_TYPE):
        return -1
    if sig[:4] != u32(0) or sig[8:12] != u32(OTS_TYPE) or sig[2188:2192] != u32(LMS_TYPE):
        return -1
    I, root = pk[12:28], pk[28:]
    q = int.from_bytes(sig[4:8], "big")
    if q >= LEAVES:
        return -1
    q4, C = sig[4:8], sig[12:44]
    a = digits(H(I + q4 + D_MESG + C + msg))
    zs = b"".join(chain(I, q4, i, sig[44 + 32 * i:76 + 32 * i], a[i], 15) for i in range(P))
    r = LEAVES + q
    node = H(I + u32(r) + D_LEAF + H(I + q4 + D_PBLC + zs))
    for k in range(HEIGHT):
        sib = sig[2192 + 32 * k:2224 + 32 * k]
        node = H(I + u32(r >> 1) + D_INTR + (sib + node if r & 1 else node + sib))
        r >>= 1
    return q if node == root else -1

# ---------------------------------------------------------------- Plutus Data, serialiseData encoding
class Constr:
    def __init__(self, tag, fields): self.tag, self.fields = tag, list(fields)
    def __eq__(self, o): return isinstance(o, Constr) and (self.tag, self.fields) == (o.tag, o.fields)
    def __repr__(self): return "Constr(%d, %r)" % (self.tag, self.fields)

class Map:
    def __init__(self, pairs): self.pairs = list(pairs)
    def __eq__(self, o): return isinstance(o, Map) and self.pairs == o.pairs
    def __repr__(self): return "Map(%r)" % (self.pairs,)

def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    raise ValueError("too large")

def _bytes(b):
    if len(b) <= 64:
        return _head(2, len(b)) + b
    return b"\x5f" + b"".join(_head(2, len(b[i:i + 64])) + b[i:i + 64] for i in range(0, len(b), 64)) + b"\xff"

def _list(xs):
    return b"\x80" if not xs else b"\x9f" + b"".join(encode(x) for x in xs) + b"\xff"

def encode(d):
    if isinstance(d, Constr):
        t = d.tag
        if 0 <= t < 7: return _head(6, 121 + t) + _list(d.fields)
        if 7 <= t < 128: return _head(6, 1280 + t - 7) + _list(d.fields)
        return _head(6, 102) + b"\x82" + encode(t) + _list(d.fields)
    if isinstance(d, Map):
        return _head(5, len(d.pairs)) + b"".join(encode(k) + encode(v) for k, v in d.pairs)
    if isinstance(d, list):
        return _list(d)
    if isinstance(d, bool):
        raise TypeError("bool is not Data")
    if isinstance(d, int):
        if 0 <= d < 1 << 64: return _head(0, d)
        if -(1 << 64) <= d < 0: return _head(1, -1 - d)
        m = d if d >= 0 else -1 - d
        return _head(6, 2 if d >= 0 else 3) + _bytes(m.to_bytes((m.bit_length() + 7) // 8, "big"))
    if isinstance(d, (bytes, bytearray)):
        return _bytes(bytes(d))
    raise TypeError(type(d))

# ---------------------------------------------------------------- generic CBOR decoder (transactions)
class Tag:
    def __init__(self, tag, value): self.tag, self.value = tag, value

class CMap:
    def __init__(self, pairs): self.pairs = pairs
    def get(self, key, default=None):
        for k, v in self.pairs:
            if k == key:
                return v
        return default

def cbor_decode(b):
    v, i = _cdec(b, 0)
    if i != len(b):
        raise ValueError("trailing bytes after CBOR item")
    return v

def _cdec(b, i):
    major, ai = b[i] >> 5, b[i] & 31
    i += 1
    if ai < 24:
        n = ai
    elif ai <= 27:
        size = 1 << (ai - 24)
        n = int.from_bytes(b[i:i + size], "big")
        i += size
    elif ai == 31:
        n = None
    else:
        raise ValueError("malformed CBOR")
    if major == 0: return n, i
    if major == 1: return -1 - n, i
    if major in (2, 3):
        if n is None:
            parts = []
            while b[i] != 0xff:
                part, i = _cdec(b, i)
                parts.append(part)
            return (b"".join(parts) if major == 2 else "".join(parts)), i + 1
        raw = bytes(b[i:i + n])
        return (raw if major == 2 else raw.decode()), i + n
    if major == 4:
        xs = []
        while (b[i] != 0xff) if n is None else (len(xs) < n):
            x, i = _cdec(b, i)
            xs.append(x)
        return xs, (i + 1 if n is None else i)
    if major == 5:
        pairs = []
        while (b[i] != 0xff) if n is None else (len(pairs) < n):
            k, i = _cdec(b, i)
            v, i = _cdec(b, i)
            pairs.append((k, v))
        return CMap(pairs), (i + 1 if n is None else i)
    if major == 6:
        v, i = _cdec(b, i)
        return Tag(n, v), i
    if ai in (20, 21, 22):
        return {20: False, 21: True, 22: None}[ai], i
    raise ValueError("unsupported CBOR simple value")

def to_data(v):
    """A decoded CBOR item (an inline datum, a redeemer) as Plutus Data."""
    if isinstance(v, Tag):
        t = v.tag
        if 121 <= t <= 127: return Constr(t - 121, [to_data(x) for x in v.value])
        if 1280 <= t <= 1400: return Constr(t - 1280 + 7, [to_data(x) for x in v.value])
        if t == 102: return Constr(v.value[0], [to_data(x) for x in v.value[1]])
        if t == 2: return int.from_bytes(v.value, "big")
        if t == 3: return -1 - int.from_bytes(v.value, "big")
        raise ValueError("CBOR tag %d is not Plutus Data" % t)
    if isinstance(v, CMap): return Map([(to_data(a), to_data(b)) for a, b in v.pairs])
    if isinstance(v, list): return [to_data(x) for x in v]
    if isinstance(v, bool) or v is None or isinstance(v, str): raise ValueError("not Plutus Data")
    return v

# ---------------------------------------------------------------- ledger values as Plutus V3 TxInfo sees them
NONE, NO_DATUM = Constr(1, []), Constr(0, [])

def some(x):
    return Constr(0, [x])

def _nat(b, i):
    n = 0
    while True:
        x = b[i]
        i += 1
        n = (n << 7) | (x & 0x7f)
        if not x & 0x80:
            return n, i

def address_data(a):
    t = a[0] >> 4
    if t <= 3:          # base: bit 0 payment is a script, bit 1 stake is a script
        if len(a) != 57: raise ValueError("bad base address")
        return Constr(0, [Constr(t & 1, [a[1:29]]), some(Constr(0, [Constr((t >> 1) & 1, [a[29:57]])]))])
    if t in (4, 5):     # pointer
        slot, i = _nat(a, 29)
        txix, i = _nat(a, i)
        cert, i = _nat(a, i)
        return Constr(0, [Constr(t & 1, [a[1:29]]), some(Constr(1, [slot, txix, cert]))])
    if t in (6, 7):     # enterprise
        if len(a) != 29: raise ValueError("bad enterprise address")
        return Constr(0, [Constr(t & 1, [a[1:29]]), NONE])
    raise ValueError("Byron or reward address in an output: Plutus V3 scripts can't be run on it")

def value_data(v):
    """Lovelace first, then each policy and its asset names in byte order, as the ledger lists them."""
    if isinstance(v, int):
        return Map([(b"", Map([(b"", v)]))])
    pairs = [(b"", Map([(b"", v[0])]))]
    for policy, names in sorted(v[1].pairs, key=lambda kv: kv[0]):
        pairs.append((policy, Map(sorted(names.pairs, key=lambda kv: kv[0]))))
    return Map(pairs)

def datum_data(d):
    if d is None: return NO_DATUM
    if d[0] == 0: return Constr(1, [d[1]])
    return Constr(2, [to_data(cbor_decode(d[1].value))])

def script_ref_data(s):
    if s is None: return NONE
    payload = s.value
    lang = cbor_decode(payload)[0]
    if lang == 0:       # native script: hash its own bytes, after the 2-element array head and the tag
        assert payload[:2] == b"\x82\x00"
        raw = payload[2:]
    else:
        raw = cbor_decode(payload)[1]
    return some(hashlib.blake2b(bytes([lang]) + raw, digest_size=28).digest())

def output_data(o):
    if isinstance(o, list):     # pre-Babbage shape: [address, value, datum hash?]
        return Constr(0, [address_data(o[0]), value_data(o[1]),
                          Constr(1, [o[2]]) if len(o) > 2 else NO_DATUM, NONE])
    return Constr(0, [address_data(o.get(0)), value_data(o.get(1)), datum_data(o.get(2)),
                      script_ref_data(o.get(3))])

def read_tx(path):
    env = json.load(open(path))
    tx = cbor_decode(bytes.fromhex(env["cborHex"]))
    body = tx[0] if isinstance(tx, list) else tx
    ins = body.get(0)
    ins = ins.value if isinstance(ins, Tag) else ins
    refs = sorted((bytes(t), ix) for t, ix in ins)   # the ledger's input order
    return refs, body.get(1)

def intent_of(refs, outs, domain=DOMAIN):
    ref_data = [Constr(0, [t, ix]) for t, ix in refs]
    return hashlib.blake2b(domain + encode(ref_data) + encode([output_data(o) for o in outs]),
                           digest_size=32).digest()

def state_data(key, index):
    """lms_wallet.State { key, index }."""
    return Constr(0, [key, index])

def states_in(outs):
    """Every output datum shaped like a wallet State: [(key, index)]."""
    found = []
    for o in outs:
        d = None if isinstance(o, list) else o.get(2)
        if d is None or d[0] != 1:
            continue
        v = to_data(cbor_decode(d[1].value))
        if (isinstance(v, Constr) and v.tag == 0 and len(v.fields) == 2
                and isinstance(v.fields[0], bytes) and isinstance(v.fields[1], int)
                and not isinstance(v.fields[1], bool)):
            found.append((v.fields[0], v.fields[1]))
    return found

# ---------------------------------------------------------------- addresses
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

def _polymod(values):
    gen = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk

def bech32(hrp, data):
    acc = bits = 0
    d = []
    for x in data:
        acc, bits = (acc << 8) | x, bits + 8
        while bits >= 5:
            bits -= 5
            d.append((acc >> bits) & 31)
    if bits:
        d.append((acc << (5 - bits)) & 31)
    hx = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = _polymod(hx + d + [0] * 6) ^ 1
    return hrp + "1" + "".join(CHARSET[x] for x in d + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])

def show_address(a):
    return bech32("addr" if a[0] & 15 else "addr_test", a)

def wallet_address(script_hash, stake_key_hash=None, mainnet=False):
    net = 1 if mainnet else 0
    if stake_key_hash is None:
        return bytes([0x70 | net]) + script_hash
    return bytes([0x10 | net]) + script_hash + stake_key_hash

# ---------------------------------------------------------------- keys and their state
def master_seed():
    path = os.path.join(KEYDIR, "master.seed")
    if not os.path.exists(path):
        raise SystemExit("no %s: run `lmsw.py init` first" % path)
    m = open(path, "rb").read()
    if len(m) != 32:
        raise SystemExit("%s must hold 32 bytes" % path)
    return m

def derive(master, n):
    """Key N's identifier I and SEED from the master seed."""
    tag = b"cardanochest/lms-wallet/key" + u32(n)
    return H(master + tag + b"I")[:16], H(master + tag + b"SEED")

def load_key(n):
    """(I, SEED, tree) for key N. The tree (65 KB of public hashes) is cached in keys/tree-N.bin."""
    I, seed = derive(master_seed(), n)
    path = os.path.join(KEYDIR, "tree-%d.bin" % n)
    if os.path.exists(path):
        raw = open(path, "rb").read()
        if len(raw) == 32 * 2 * LEAVES and raw[:16] == I:
            return I, seed, [raw[32 * r:32 * r + 32] for r in range(2 * LEAVES)]
    T = build_tree(I, seed)
    T[0] = I + bytes(16)            # slot 0 is unused by RFC 8554; it marks whose tree this is
    with open(path, "wb") as f:
        f.write(b"".join(T))
    return I, seed, T

def read_state(n):
    path = os.path.join(KEYDIR, "state-%d.json" % n)
    if os.path.exists(path):
        return json.load(open(path))
    return {"next": 0, "signed": {}}

def write_state(n, st):
    path = os.path.join(KEYDIR, "state-%d.json" % n)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)

def describe(refs, outs):
    lines = ["inputs (ledger order):"] + ["  %s#%d" % (t.hex(), ix) for t, ix in refs] + ["outputs:"]
    for o in outs:
        a = o[0] if isinstance(o, list) else o.get(0)
        v = o[1] if isinstance(o, list) else o.get(1)
        coin = v if isinstance(v, int) else v[0]
        extra = "" if isinstance(v, int) else " +tokens"
        if isinstance(o, list):
            extra += " +datum hash" if len(o) > 2 else ""
        else:
            d = o.get(2)
            extra += "" if d is None else (" +datum hash" if d[0] == 0 else " +inline datum")
            extra += " +script" if o.get(3) is not None else ""
        lines.append("  %s  %d lovelace%s" % (show_address(a), coin, extra))
    return "\n".join(lines)

def write_cbor(path, data):
    open(path, "wb").write(encode(data))

def authorize(sig):
    return Constr(0, [sig])         # WalletRedeemer.Authorize

DELEGATE = Constr(1, [])            # WalletRedeemer.Delegate

# ---------------------------------------------------------------- commands
def cmd_init():
    os.makedirs(KEYDIR, mode=0o700, exist_ok=True)
    path = os.path.join(KEYDIR, "master.seed")
    if os.path.exists(path):
        raise SystemExit("%s exists; not overwriting it" % path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, os.urandom(32))
    os.close(fd)
    print("wrote", path)

def cmd_script(blueprint, out):
    """Write the applied wallet (aiken blueprint apply) as a cardano-cli script file."""
    vs = json.load(open(blueprint))["validators"]
    v = next(v for v in vs if v["title"].endswith(".spend"))
    if v.get("parameters"):
        raise SystemExit("this blueprint still has a parameter: run `aiken blueprint apply` with the seed first")
    cc = bytes.fromhex(v["compiledCode"])
    h = hashlib.blake2b(b"\x03" + cc, digest_size=28).digest()
    json.dump({"type": "PlutusScriptV3", "description": "cardano-lms-wallet " + v["title"],
               "cborHex": (_head(2, len(cc)) + cc).hex()}, open(out, "w"), indent=4)
    print(h.hex())
    print("wrote %s: %d bytes" % (out, len(cc)), file=sys.stderr)

def cmd_next(n, chain_index):
    st = read_state(n)
    q = max(st["next"], chain_index)
    if q >= LEAVES:
        raise SystemExit("key %d has no leaves left: the wallet must move to a new key" % n)
    if q >= LEAVES - 24:
        print("warning: key %d has %d leaves left; move the wallet to key %d soon" % (n, LEAVES - q, n + 1),
              file=sys.stderr)
    print(q)

def cmd_sign(n, q, txpath, out):
    refs, outs = read_tx(txpath)
    msg = intent_of(refs, outs)
    I, seed, T = load_key(n)
    pk = public_key(I, T[1])
    st = read_state(n)
    prev = st["signed"].get(str(q))
    if prev is not None and prev != msg.hex():
        raise SystemExit("leaf %d of key %d already signed a different intent (%s).\n"
                         "A second signature from one leaf lets anyone forge with it. Use the next leaf:\n"
                         "the transaction's new state must then say index %d or higher." % (q, n, prev, st["next"] + 1))
    if prev is None and q < st["next"]:
        raise SystemExit("leaf %d is below key %d's next unused leaf (%d)" % (q, n, st["next"]))
    # The transaction has to put the wallet's state back, and it must not leave this leaf usable.
    states = states_in(outs)
    if not states:
        raise SystemExit("no output carries a wallet state datum: the wallet would refuse this spend")
    for key, index in states:
        if key == pk and index <= q:
            raise SystemExit("the new state keeps key %d at index %d: it must be above the signing leaf %d" % (n, index, q))
        if key == pk and index >= LEAVES:
            raise SystemExit("leaf %d is key %d's last: this spend has to move the wallet to a new key" % (q, n))
        if key != pk and (len(key) != PK_LEN or key[:12] != pk[:12] or not 0 <= index < LEAVES):
            raise SystemExit("the new state names something that isn't a fresh LMS key of this kind")
    st["signed"][str(q)] = msg.hex()                # recorded before the signature exists
    st["next"] = max(st["next"], q + 1)
    write_state(n, st)
    sig = lms_sign(I, seed, T, q, msg)
    assert lms_verify(pk, msg, sig) == q
    write_cbor(out, authorize(sig))
    print(describe(refs, outs), file=sys.stderr)
    print("key %d leaf %d signed intent %s -> %s" % (n, q, msg.hex(), out), file=sys.stderr)

def cmd_verify(n, txpath, rpath):
    refs, outs = read_tx(txpath)
    msg = intent_of(refs, outs)
    r = to_data(cbor_decode(open(rpath, "rb").read()))
    I, seed, T = load_key(n)
    q = -1
    if isinstance(r, Constr) and r.tag == 0 and len(r.fields) == 1 and isinstance(r.fields[0], bytes):
        q = lms_verify(public_key(I, T[1]), msg, r.fields[0])
    print("OK leaf %d" % q if q >= 0 else "BAD", msg.hex())
    sys.exit(0 if q >= 0 else 1)

def selftest():
    here = os.path.dirname(os.path.abspath(__file__))
    # 1. digits: the checksum of an all-zero digest is 64 * 15 = 960 = 0x3c0, shifted left 4
    assert digits(bytes(32))[64:] == [3, 0xc, 0] and digits(b"\xff" * 32)[64:] == [0, 0, 0]
    # 2. a small key signs and verifies; every changed field is refused
    I, seed = derive(bytes(32), 7)
    T = build_tree(I, seed)
    pk = public_key(I, T[1])
    for q in (0, 1, 513, 1023):
        sig = lms_sign(I, seed, T, q, b"intent %d" % q)
        assert len(sig) == SIG_LEN and lms_verify(pk, b"intent %d" % q, sig) == q
        assert lms_verify(pk, b"other", sig) == -1
        for at in (0, 5, 9, 20, 100, 2190, 2200, 2511):
            bad = bytearray(sig); bad[at] ^= 1
            assert lms_verify(pk, b"intent %d" % q, bytes(bad)) == -1, at
    # 3. the repository's vectors (gen/vectors.json): keys, intents from Aiken, signatures
    vec = os.path.join(here, "..", "gen", "vectors.json")
    if os.path.exists(vec):
        v = json.load(open(vec))
        assert pk.hex() != v["key_1"]
        for name, case in v["signatures"].items():
            got = lms_verify(bytes.fromhex(v[case["key"]]), bytes.fromhex(case["intent"]), bytes.fromhex(case["sig"]))
            assert got == case["leaf"], name
        print("selftest OK: LMS sign and verify, and %d repository signatures" % len(v["signatures"]))
    else:
        print("selftest OK: LMS sign and verify (no gen/vectors.json next to this copy)")

def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return
    cmd, args = argv[0], argv[1:]
    mainnet = "--mainnet" in args
    args = [a for a in args if not a.startswith("--")]
    if cmd == "init":
        cmd_init()
    elif cmd == "pk":
        I, seed, T = load_key(int(args[0]))
        print(public_key(I, T[1]).hex())
    elif cmd == "seed":
        txhash, ix = args[0].split("#")
        if len(bytes.fromhex(txhash)) != 32:
            raise SystemExit("a transaction hash is 32 bytes")
        print(encode(Constr(0, [bytes.fromhex(txhash), int(ix)])).hex())
    elif cmd == "script":
        cmd_script(args[0], args[1])
    elif cmd == "addr":
        stake = bytes.fromhex(args[1]) if len(args) > 1 else None
        print(show_address(wallet_address(bytes.fromhex(args[0]), stake, mainnet)))
    elif cmd == "datum":
        key = bytes.fromhex(args[0])
        if len(key) != PK_LEN:
            raise SystemExit("an LMS key is %d bytes" % PK_LEN)
        write_cbor(args[2], state_data(key, int(args[1])))
    elif cmd == "placeholder":
        write_cbor(args[0], authorize(bytes(SIG_LEN)))
    elif cmd == "delegate":
        write_cbor(args[0], DELEGATE)
    elif cmd == "next":
        cmd_next(int(args[0]), int(args[1]) if len(args) > 1 else 0)
    elif cmd == "intent":
        refs, outs = read_tx(args[0])
        print(describe(refs, outs), file=sys.stderr)
        print(intent_of(refs, outs).hex())
    elif cmd == "sign":
        cmd_sign(int(args[0]), int(args[1]), args[2], args[3])
    elif cmd == "verify":
        cmd_verify(int(args[0]), args[1], args[2])
    elif cmd == "selftest":
        selftest()
    else:
        raise SystemExit("unknown command %r; see lmsw.py --help" % cmd)

if __name__ == "__main__":
    main(sys.argv[1:])
