"""Differential cases for the LMS verifier: the record program against its case-on-Bool rewrite.
Inputs cover the audit's checklist (aiken-lms-audit.md): valid signatures over many leaves and
messages, every signature length 0-3,400 and key length 0-600, every value of every header byte,
leaf indexes past 1023 with a matching key, every single-bit change of key, message and signature,
and wrong-length key/signature pairs that fit each other.

    python3 measure/casebool/gen.py valid|lengths|headers|flips|pairs

Writes <part>N.json case files here (not committed); summary.json has the results."""
import hashlib, json, os, random, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "offchain"), os.environ.get("CARDANO_FALCON_WALLET_OFFCHAIN", os.path.join(HERE, "..", "..", "..", "cardano-falcon-wallet", "offchain"))]
import lmsw
from pdata import encode
random.seed(20261210)
I, seed = lmsw.derive(hashlib.sha256(b"lms casebool differential").digest(), 0)
T = lmsw.build_tree(I, seed); pk = lmsw.public_key(I, T[1])
def sig(q, m): return lmsw.lms_sign(I, seed, T, q, m)
cases = []
def add(cid, k, m, s): cases.append({"id": cid, "args": [{"cbor": encode(k).hex()}, {"cbor": encode(m).hex()}, {"cbor": encode(s).hex()}]})
msg = hashlib.sha256(b"m").digest(); s0 = sig(5, msg)
part = sys.argv[1]
if part == "valid":
    for j in range(300):
        q = random.randrange(1024); m = os.urandom(random.choice([0, 1, 31, 32, 33, 64, 200]))
        add(f"valid-{j}-q{q}", pk, m, sig(q, m))
elif part == "lengths":
    for n in range(0, 3401): add(f"siglen-{n}", pk, msg, (s0 + os.urandom(1000))[:n] if n > len(s0) else s0[:n])
    for n in range(0, 601): add(f"keylen-{n}", (pk + os.urandom(600))[:n], msg, s0)
elif part == "headers":
    for pos in range(12):
        for v in range(256):
            k = bytearray(pk); k[pos] = v; add(f"key-{pos}-{v}", bytes(k), msg, s0)
    for pos in list(range(0, 12)) + list(range(2188, 2192)):
        for v in range(256):
            s = bytearray(s0); s[pos] = v; add(f"sig-{pos}-{v}", pk, msg, bytes(s))
elif part == "flips":
    for b in range(len(pk) * 8):
        k = bytearray(pk); k[b // 8] ^= 1 << (b % 8); add(f"keybit-{b}", bytes(k), msg, s0)
    for b in range(len(msg) * 8):
        m = bytearray(msg); m[b // 8] ^= 1 << (b % 8); add(f"msgbit-{b}", pk, bytes(m), s0)
    for b in range(len(s0) * 8):
        s = bytearray(s0); s[b // 8] ^= 1 << (b % 8); add(f"sigbit-{b}", pk, msg, bytes(s))
elif part == "pairs":
    for d in range(1, 40):
        add(f"pair-key-short-{d}", pk[:-d], msg, s0 + pk[-d:])
        add(f"pair-key-long-{d}", pk + s0[-d:], msg, s0[:-d])
        add(f"pair-both-long-{d}", pk + bytes(d), msg, s0 + bytes(d))
    for q in (1024, 1025, 2047, 2048, 65535, 2**31, 2**32 - 1):
        s = bytearray(s0); s[4:8] = q.to_bytes(4, "big"); add(f"q-{q}", pk, msg, bytes(s))
        for L in (2, 3, 7):
            k = bytearray(pk); k[0:4] = L.to_bytes(4, "big"); add(f"q-{q}-L{L}", bytes(k), msg, bytes(s))
# The judge reads at most 64 MiB of cases per file: 4,000 cases a file.
for n in range(0, len(cases), 4000):
    json.dump({"cases": cases[n:n + 4000]}, open(os.path.join(HERE, f"{part}{n // 4000}.json"), "w"))
print(part, len(cases))
