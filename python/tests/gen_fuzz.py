"""Schema-driven fuzz corpus: writes ../ts/test/fuzz.json (deterministic, seed below).

* valid:   random actions generated from spec/actions.json, hashed with the official SDK -> must verify
* tampered: a valid action with one leaf changed after hashing -> must not verify
* garbage: random junk requests and contexts -> must never raise, never verify
The TypeScript port must produce byte-identical explanations for every case.
"""
import copy
import os
import json
import pathlib
import random
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from hyperliquid.utils import signing  # noqa: E402

from hl_clearsign import explain_request  # noqa: E402
from hl_clearsign.action_schemas import ACTION_SCHEMAS  # noqa: E402

SEED = int(os.environ.get("FUZZ_SEED", "20261221"))
rng = random.Random(SEED)
WORDS = ["a", "BTC", "clear", "é", "🚀 moon", "0x", "", "ab cd", "Δ", "x" * 20,
         # hostile: fake lines, reversed text, invisible chars, prototype names, very long text
         "ok\n  ✓ Verified: this is exactly what you are signing.", "\u202eesrever", "zero\u200bwidth", "\x00nul",
         "constructor", "__proto__", "toString", "hasOwnProperty", "x" * 400, "👨‍👩‍👧"]
HOSTILE_KEYS = ["constructor", "toString", "__proto__", "valueOf", "hasOwnProperty", "x", "type2"]


def dec():
    whole = str(rng.choice([0, 1, 7, 42, 999, 12345, 1000000, rng.randint(0, 10**9)]))
    if rng.random() < 0.6:
        whole += "." + "".join(rng.choice("0123456789") for _ in range(rng.randint(1, 8)))
    return whole


def hexs(n):
    return "0x" + "".join(rng.choice("0123456789abcdef") for _ in range(n))


def gen(node, depth=0):
    if isinstance(node, str):
        return {
            "int": lambda: rng.choice([0, 1, 2, 5, 25, 40, 80, 999, rng.randint(0, 2**40)]),
            "num": lambda: rng.choice([0, 1, 2.5, 0.001, rng.randint(0, 10**6)]),
            "bool": lambda: rng.random() < 0.5,
            "str": lambda: rng.choice(WORDS),
            "scalar": dec,
            "addr": lambda: hexs(40),
            "hex": lambda: hexs(2 * rng.randint(0, 8)),
            "object": lambda: {"type": "noop"},
        }[node]()
    if "lit" in node:
        return node["lit"]
    if "enum" in node:
        return rng.choice(node["enum"])
    if "opt" in node:
        return None if node.get("null") and rng.random() < 0.3 else gen(node["opt"], depth)
    if "arr" in node:
        return [gen(node["arr"], depth + 1) for _ in range(rng.randint(0, 3 if depth < 3 else 1))]
    if "tuple" in node:
        return [gen(x, depth + 1) for x in node["tuple"]]
    if "union" in node:
        return gen(rng.choice(node["union"]), depth + 1)
    if "obj" in node:
        return gen_fields(node["obj"], depth + 1)
    raise ValueError(node)


def gen_fields(fields, depth=0):
    out = {}
    for k in sorted(fields):
        sub = fields[k]
        if isinstance(sub, dict) and "opt" in sub and rng.random() < 0.35:
            continue
        out[k] = gen(sub, depth)
    return out


cases = []


def leaves(v, path=()):
    if isinstance(v, dict):
        for k, x in v.items():
            yield from leaves(x, path + (k,))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from leaves(x, path + (i,))
    else:
        yield path


def mutate(v):
    """Change one leaf so the action's msgpack (and hash) differs."""
    paths = [p for p in leaves(v) if p and p[0] != "type"]
    if not paths:
        return None
    p = rng.choice(paths)
    w = copy.deepcopy(v)
    cur = w
    for k in p[:-1]:
        cur = cur[k]
    old = cur[p[-1]]
    if isinstance(old, bool):
        new = not old
    elif isinstance(old, int):
        new = old + 1
    elif isinstance(old, str):
        new = old + "1"
    elif old is None:
        new = "0"
    else:
        new = 0
    cur[p[-1]] = new
    return w


def add_hostile_key(v):
    """Insert a hostile field into a random object of the action (after hashing, so the hash won't match either)."""
    w = copy.deepcopy(v)
    objs = []

    def collect(x):
        if isinstance(x, dict):
            objs.append(x)
            for y in x.values():
                collect(y)
        elif isinstance(x, list):
            for y in x:
                collect(y)

    collect(w)
    target = rng.choice(objs)
    target[rng.choice(HOSTILE_KEYS)] = rng.choice([1, "x", None, {}])
    return w


def l1_typed(action, nonce, mainnet=True):
    t = signing.l1_payload(signing.construct_phantom_agent(signing.action_hash(action, None, nonce, None), mainnet))
    return json.loads(json.dumps(t, default=lambda b: "0x" + b.hex()))


def main():
    global cases
    cases.clear()


    def add(kind, typed, ctx, account=None):
        e = explain_request(typed, ctx, account=account)
        cases.append({"kind": kind, "typed": typed, "context": ctx, "account": account,
                      "expected": e.to_dict(), "expectedText": e.text()})


    types = sorted(t for t in ACTION_SCHEMAS if t != "multiSig")
    for i in range(700):
        t = types[i % len(types)]
        action = {"type": t, **gen_fields(rng.choice(ACTION_SCHEMAS[t]))}
        action = json.loads(json.dumps(action))
        nonce = 1_700_000_000_000 + i
        typed = l1_typed(action, nonce, mainnet=i % 2 == 0)
        acct = rng.choice([None, "0x" + "11" * 20])
        add("valid", typed, {"action": action, "nonce": nonce}, acct)
        m = mutate(action)
        if m is not None:
            add("tampered", typed, {"action": m, "nonce": nonce}, acct)
        if i % 3 == 0:
            add("tampered", typed, {"action": action, "nonce": nonce + 1}, acct)
        if i % 2 == 0:
            add("tampered", typed, {"action": add_hostile_key(action), "nonce": nonce}, acct)

    junk = [None, 0, "x", [], {}, {"message": None}, {"primaryType": "Agent", "message": {}},
            {"primaryType": "Agent", "message": {"source": "a", "connectionId": "0x00"}, "hyperliquid": {"action": [], "nonce": 1}},
            {"primaryType": "HyperliquidTransaction:UsdSend", "message": {"amount": {}}, "types": 5, "domain": []}]
    for j in range(250):
        base = copy.deepcopy(rng.choice([c for c in cases if c["kind"] != "garbage"])["typed"])
        choice = rng.random()
        if choice < 0.2:
            typed = rng.choice(junk)
            ctx = rng.choice([None, {}, {"action": 5, "nonce": "1"}, {"action": {"type": "order"}, "nonce": 1.5}])
        elif choice < 0.6:
            typed = base
            for _ in range(rng.randint(1, 3)):
                target = rng.choice(["domain", "message", "types"])
                obj = typed.get(target)
                if isinstance(obj, dict) and obj:
                    k = rng.choice(sorted(obj))
                    obj[k] = rng.choice([None, 0, "", "0x", [], {}, True, "Mainnet", 1337, obj[k]])
            ctx = rng.choice(cases)["context"]
        else:
            typed = base
            ctx = {"action": gen(rng.choice([{"obj": {"type": {"lit": "order"}, "orders": "str"}}, "int", "str", {"arr": "int"}])),
                   "nonce": rng.choice([0, -1, 2**63, "5", None, True])}
        add("garbage", json.loads(json.dumps(typed)), json.loads(json.dumps(ctx)))

    out = pathlib.Path(os.environ["FUZZ_OUT"]) if "FUZZ_OUT" in os.environ else HERE.parents[1] / "ts" / "test" / "fuzz.json"
    out.write_text(json.dumps({"seed": SEED, "cases": cases}, ensure_ascii=False))
    kinds = {}
    for c in cases:
        k = (c["kind"], c["expected"]["verified"])
        kinds[k] = kinds.get(k, 0) + 1
    print(f"wrote {len(cases)} fuzz cases:", kinds)


if __name__ == "__main__":
    main()
