#!/usr/bin/env python3
"""Cases for the judge: the `pay` context with its signature replaced by 268 broken ones.

  python3 measure/mutations.py > mutations.json
  uplc-judge eval --program wallet.flat.hex --cases mutations.json

Only the case `valid` may return unit. Single-bit flips across every field of the signature,
wrong lengths, other leaf numbers, typecodes and level counts, swapped chain values, an empty
tree path, and a valid signature of another message.
"""
import json, os, random, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "offchain"))
import lmsw

cases = json.load(open(os.path.join(HERE, "cases.json")))["cases"]
pay = next(c for c in cases if c["id"] == "pay-signed-input")
seed = pay["args"][0]
ctx = lmsw.to_data(lmsw.cbor_decode(bytes.fromhex(pay["args"][1]["cbor"])))
vec = json.load(open(os.path.join(HERE, "..", "gen", "vectors.json")))
sig = bytes.fromhex(vec["signatures"]["pay"]["sig"])

def with_sig(new):
    """The context with the signature swapped, in the redeemer and in the redeemers map."""
    def sub(d):
        if isinstance(d, lmsw.Constr): return lmsw.Constr(d.tag, [sub(x) for x in d.fields])
        if isinstance(d, lmsw.Map): return lmsw.Map([(sub(a), sub(b)) for a, b in d.pairs])
        if isinstance(d, list): return [sub(x) for x in d]
        return new if isinstance(d, bytes) and d == sig else d
    return lmsw.encode(sub(ctx)).hex()

assert with_sig(sig) == pay["args"][1]["cbor"], "the encoder does not reproduce Aiken's context"
rnd = random.Random(20261209)
muts = {}
positions = (list(range(44)) + [44 + 32 * i + rnd.randrange(32) for i in range(67)] + list(range(2188, 2192))
             + [2192 + 32 * k + rnd.randrange(32) for k in range(10)] + [rnd.randrange(2512) for _ in range(120)])
for p in sorted(set(positions)):
    b = bytearray(sig); b[p] ^= 1 << rnd.randrange(8); muts["flip-%04d" % p] = bytes(b)
for n in (0, 1, 31, 2511, 2513, 2544, 2480, 5024):
    muts["len-%d" % n] = (sig * 3)[:n]
for q in (1, 2, 512, 1023, 1024, 65536, 2**31, 2**32 - 1):
    b = bytearray(sig); b[4:8] = q.to_bytes(4, "big"); muts["q-%d" % q] = bytes(b)
for t in (0, 1, 2, 4, 5, 6, 7):
    b = bytearray(sig); b[8:12] = t.to_bytes(4, "big"); muts["ots-type-%d" % t] = bytes(b)
    if t != 6:
        b = bytearray(sig); b[2188:2192] = t.to_bytes(4, "big"); muts["lms-type-%d" % t] = bytes(b)
for n in (1, 2, 255):
    b = bytearray(sig); b[0:4] = n.to_bytes(4, "big"); muts["nspk-%d" % n] = bytes(b)
b = bytearray(sig); b[44:76], b[76:108] = b[76:108], b[44:76]; muts["swap-chains"] = bytes(b)
b = bytearray(sig); b[2192:] = bytes(320); muts["zero-path"] = bytes(b)
muts["other-message-sig"] = bytes.fromhex(vec["signatures"]["consolidate"]["sig"])
out = [{"id": "valid", "args": [seed, {"cbor": with_sig(sig)}]}]
out += [{"id": k, "args": [seed, {"cbor": with_sig(m)}]} for k, m in muts.items()]
json.dump({"cases": out}, sys.stdout)
