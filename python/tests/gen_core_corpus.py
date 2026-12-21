"""Writes ../ts/test/core.json: /core requests and payloads with Python's expected explanations."""
import base64
import copy
import json
import pathlib
import random
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

import msgpack  # noqa: E402

from gen_fuzz import gen_fields, mutate  # noqa: E402
from hl_clearsign import core  # noqa: E402
from hl_clearsign.action_schemas import ACTION_SCHEMAS  # noqa: E402

rng = random.Random(7)
KEY = "0x" + "07" * 32
SLH_SK = bytes.fromhex("01" * 16 + "54" * 16) + bytes.fromhex("ababababababababababababababababf89bfa2d25c5c02743b2f3e91557bde6")
T0 = 1767225600000
cases = []


def add_request(kind, req):
    e = core.explain_core_request(req)
    cases.append({"kind": kind, "request": req, "expected": e.to_dict(), "expectedText": e.text()})


def add_payload(kind, payload):
    e = core.explain_core_payload(payload)
    cases.append({"kind": kind, "payload": payload.hex(), "expected": e.to_dict(), "expectedText": e.text()})


types = sorted(t for t in ACTION_SCHEMAS if t != "multiSig")
for i, t in enumerate(types):
    action = json.loads(json.dumps({"type": t, **gen_fields(rng.choice(ACTION_SCHEMAS[t]))}))
    if t == "setAuthState":
        continue
    if isinstance(action.get("nonce"), int):
        action["nonce"] = T0 + i
    req = core.sign_request(KEY, action, T0 + i, T0 + i + 60_000 if i % 2 else None, slh_secret_key=SLH_SK if i % 15 == 0 else None)
    add_request("valid", req)
    m = mutate(action)
    if m is not None:
        bad = copy.deepcopy(req)
        bad["a"] = m
        add_request("tampered", bad)

for slh_on in (False, True):
    me = core.sign_request(KEY, {"type": "noop"}, T0)["u"]
    add_request("valid", core.sign_request(KEY, core.set_auth_state(SLH_SK[32:], SLH_SK, me), T0 + 98,
                                           slh_secret_key=SLH_SK if slh_on else None))
    req = core.sign_request(KEY, core.set_auth_state(SLH_SK[32:], SLH_SK, "0x" + "00" * 20), T0, slh_secret_key=SLH_SK if slh_on else None)
    add_request("tampered", req)  # possession proof signed for another address
    add_request("valid", core.sign_request(KEY, core.set_auth_state(None), T0 + 99, slh_secret_key=SLH_SK if slh_on else None))

base = core.sign_request(KEY, {"type": "noop"}, T0, slh_secret_key=SLH_SK)
for label, fn in {
    "signer": lambda r: r["A"]["1"].__setitem__("S", "0x" + "33" * 20),
    "user": lambda r: r.__setitem__("u", "0x" + "33" * 20),
    "rsv": lambda r: r["A"]["1"]["e"].__setitem__("v", 29),
    "slh-key": lambda r: r["A"]["1"]["s"].__setitem__("p", "0x" + "00" * 32),
    "slh-sig": lambda r: r["A"]["1"]["s"].__setitem__("s", base64.b64encode(b"\1" * 7856).decode()),
    "slh-b64": lambda r: r["A"]["1"]["s"].__setitem__("s", "!!"),
    "kind": lambda r: r.__setitem__("k", "v"),
    "extra": lambda r: r.__setitem__("z", 1),
    "auth-type": lambda r: r.__setitem__("A", {"2": r["A"]["1"]}),
    "nonce": lambda r: r.__setitem__("n", T0 + 5),
}.items():
    r = copy.deepcopy(base)
    fn(r)
    add_request("tampered", r)
for junk in [None, 1, [], {}, {"a": 1, "k": "m", "u": 5, "n": 1, "A": {}}]:
    add_request("garbage", junk)

good = core.encode_payload({"type": "noop"}, "0x" + "11" * 20, T0)
obj = msgpack.unpackb(good)
add_payload("valid", good)
for p in [b"", b"\xc1", msgpack.packb([1]), msgpack.packb({**obj, "x": 1}),
          msgpack.packb({"k": "m", "c": "Testnet", "u": obj["u"], "a": obj["a"], "n": T0}),
          good[:1] + b"\xd9\x07Testnet" + good[9:],
          core.encode_payload({"type": "noop"}, "0x" + "11" * 20, T0, chain="Devnet"),
          core.encode_payload({"type": "evil", "x": 1}, "0x" + "11" * 20, T0)]:
    add_payload("garbage", p)

(HERE.parents[1] / "ts" / "test" / "core.json").write_text(json.dumps({"cases": cases}, ensure_ascii=False))
print("wrote", len(cases), "core cases:", {k: sum(c["kind"] == k for c in cases) for k in sorted({c["kind"] for c in cases})})
