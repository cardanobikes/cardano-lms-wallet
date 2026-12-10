#!/usr/bin/env python3
"""Rewrites Aiken's if/else into PV11 case-on-Bool, in a textual UPLC program.

Aiken v1.1.21 compiles `if c { a } else { b }` to
    (force (case (constr 0 c (delay a) (delay b)) ITE))
where ITE is `(force (builtin ifThenElse))` or a variable bound to it. Since protocol version 11,
UPLC 1.1.0 can `case` on a built-in Bool, and only the chosen branch is evaluated:
    (case c b a)            False branch first, then True.
Both forms evaluate c, then exactly one of a or b, so the results are the same; the second skips
two delays, a force, a constr and an ifThenElse call. Strict uses of ifThenElse (branches not
delayed) are left alone, since a rewrite would stop evaluating the other branch.

    python3 casebool.py in.uplc out.uplc
"""
import re, sys

# ---- parser: terms are tuples ------------------------------------------------------------------
# ("var", name) ("lam", name, body) ("delay", t) ("force", t) ("app", f, [args]) ("builtin", name)
# ("con", raw) ("error",) ("constr", tag, [fields]) ("case", scrut, [branches]) ("program", ver, t)

class P:
    def __init__(self, s): self.s, self.i = s, 0
    def ws(self):
        while self.i < len(self.s) and self.s[self.i].isspace(): self.i += 1
    def peek(self): self.ws(); return self.s[self.i]
    def expect(self, c):
        self.ws(); assert self.s[self.i] == c, (c, self.s[self.i:self.i + 40]); self.i += 1
    def word(self):
        self.ws(); m = re.compile(r"[^\s()\[\]]+").match(self.s, self.i); self.i = m.end(); return m.group(0)
    def term(self):
        c = self.peek()
        if c == "[":
            self.i += 1
            items = []
            while self.peek() != "]": items.append(self.term())
            self.i += 1
            return ("app", items[0], items[1:])
        if c == "(":
            start = self.i; self.i += 1
            kw = self.word()
            if kw == "con":
                depth, j = 1, self.i
                while depth:
                    ch = self.s[j]
                    if ch == "(": depth += 1
                    elif ch == ")": depth -= 1
                    j += 1
                raw = " ".join(self.s[start:j].split()); self.i = j
                return ("con", raw)
            if kw == "program":
                v = self.word(); t = self.term(); self.expect(")"); return ("program", v, t)
            if kw == "lam":
                n = self.word(); t = self.term(); self.expect(")"); return ("lam", n, t)
            if kw in ("delay", "force"):
                t = self.term(); self.expect(")"); return (kw, t)
            if kw == "builtin":
                n = self.word(); self.expect(")"); return ("builtin", n)
            if kw == "error":
                self.expect(")"); return ("error",)
            if kw == "constr":
                tag = int(self.word()); fs = []
                while self.peek() != ")": fs.append(self.term())
                self.i += 1; return ("constr", tag, fs)
            if kw == "case":
                sc = self.term(); bs = []
                while self.peek() != ")": bs.append(self.term())
                self.i += 1; return ("case", sc, bs)
            raise ValueError(kw)
        return ("var", self.word())

def show(t):
    k = t[0]
    if k == "var": return t[1]
    if k == "lam": return f"(lam {t[1]} {show(t[2])})"
    if k in ("delay", "force"): return f"({k} {show(t[1])})"
    if k == "app": return "[" + " ".join(show(x) for x in [t[1]] + t[2]) + "]"
    if k == "builtin": return f"(builtin {t[1]})"
    if k == "con": return t[1]
    if k == "error": return "(error)"
    if k == "constr": return f"(constr {t[1]}" + "".join(" " + show(x) for x in t[2]) + ")"
    if k == "case": return f"(case {show(t[1])}" + "".join(" " + show(x) for x in t[2]) + ")"
    if k == "program": return f"(program {t[1]} {show(t[2])})"

ITE = ("force", ("builtin", "ifThenElse"))

def rewrite(t, env, n):
    """env: variable -> True if bound to ITE (scoped). n: counter list."""
    k = t[0]
    def r(x, e=env): return rewrite(x, e, n)
    if k == "force":
        inner = t[1]
        if (inner[0] == "case" and len(inner[2]) == 1 and inner[1][0] == "constr" and inner[1][1] == 0
                and len(inner[1][2]) == 3 and inner[1][2][1][0] == "delay" and inner[1][2][2][0] == "delay"):
            br = inner[2][0]
            if br == ITE or (br[0] == "var" and env.get(br[1])):
                c, a, b = inner[1][2][0], inner[1][2][1][1], inner[1][2][2][1]
                n[0] += 1
                return ("case", r(c), [r(b), r(a)])
        return ("force", r(inner))
    if k == "lam":
        e = dict(env); e[t[1]] = False
        return ("lam", t[1], r(t[2], e))
    if k == "delay": return ("delay", r(t[1]))
    if k == "app":
        f, args = t[1], t[2]
        if f[0] == "lam" and args:                      # [(lam x body) arg ...]: x bound to arg
            e = dict(env); e[f[1]] = args[0] == ITE
            body = rewrite(f[2], e, n)
            return ("app", ("lam", f[1], body), [r(a) for a in args])
        return ("app", r(f), [r(a) for a in args])
    if k == "constr": return ("constr", t[1], [r(x) for x in t[2]])
    if k == "case":
        sc, bs = t[1], t[2]
        if sc[0] == "constr" and len(bs) == 1:          # (case (constr 0 a b ..) (lam x (lam y ..)))
            fields, f, e = sc[2], bs[0], dict(env)
            out_fields = [r(x) for x in fields]
            names, body = [], f
            for fld in fields:
                if body[0] != "lam": break
                names.append(body[1]); e[body[1]] = fld == ITE; body = body[2]
            body = rewrite(body, e, n)
            for nm in reversed(names): body = ("lam", nm, body)
            return ("case", ("constr", sc[1], out_fields), [body])
        return ("case", r(sc), [r(b) for b in bs])
    if k == "program": return ("program", t[1], r(t[2]))
    return t

if __name__ == "__main__":
    sys.setrecursionlimit(1_000_000)
    src = open(sys.argv[1]).read()
    tree = P(src).term()
    n = [0]
    out = rewrite(tree, {}, n)
    open(sys.argv[2], "w").write(show(out))
    print(f"{n[0]} if/else sites rewritten", file=sys.stderr)
