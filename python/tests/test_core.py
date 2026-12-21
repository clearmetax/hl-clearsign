"""/core signing: reproduces hyperliquid-dex/slh-auth-example's test vectors byte for byte, then checks clear
signing of /core payloads (no app context needed) and its strictness."""
import base64
import copy
import json
import pathlib

import msgpack
import pytest
from eth_utils import keccak

from hl_clearsign import core

V = json.loads((pathlib.Path(__file__).resolve().parents[2] / "vectors" / "core_slh_auth.json").read_text())
T0 = V["T0"]
SLH_SK = bytes.fromhex(V["slhSecretKey"][2:])
USDC = "USDC:0xeb62eee3685fc4c43992febcd9e75443"
KEY1, KEY2 = "0x" + "01" * 32, "0x" + "02" * 32


def send_asset(nonce):
    return {"type": "sendAsset", "signatureChainId": "0x66eee", "hyperliquidChain": "Testnet",
            "destination": "0x" + "00" * 19 + "02", "sourceDex": "", "destinationDex": "", "token": USDC,
            "amount": "1.5", "fromSubAccount": "", "nonce": nonce}


ORDER = {"type": "order", "orders": [{"a": 0, "b": True, "p": "1000", "s": "0.1", "r": False,
                                       "t": {"limit": {"tif": "Gtc"}}}], "grouping": "na"}

CASES = {  # name: (ecdsa key, slh key?, action builder, nonce, expires)
    "set_key": (KEY1, None, lambda: core.set_auth_state(SLH_SK[32:], SLH_SK, "0x1a642f0e3c3af545e7acbd38b07251b3990914f1",
                                                        deterministic=True), T0, None),
    "noop_with_expires_after": (KEY1, SLH_SK, lambda: {"type": "noop"}, T0 + 1, T0 + 60_000),
    "send_asset": (KEY1, SLH_SK, lambda: send_asset(T0 + 2), T0 + 2, None),
    "order": (KEY2, None, lambda: copy.deepcopy(ORDER), T0 + 3, None),
    "clear_key": (KEY1, SLH_SK, lambda: core.set_auth_state(None), T0 + 4, None),
}


def placeholders(req):
    """Swap SLH signatures for the documentation's placeholders; return their keccak hashes."""
    req = copy.deepcopy(req)
    hashes = []
    s = req["A"]["1"].get("s")
    if s:
        hashes.append("0x" + keccak(base64.b64decode(s["s"])).hex())
        s["s"] = "<signature>"
    slh = req["a"].get("slh") if req["a"].get("type") == "setAuthState" else None
    if slh:
        hashes.append("0x" + keccak(base64.b64decode(slh["s"])).hex())
        slh["s"] = "<key signature>"
    return req, hashes


@pytest.mark.parametrize("name", list(CASES))
def test_official_vectors(name):
    key, slh, build, nonce, exp = CASES[name]
    want = V["cases"][name]
    action = build()
    signer = "0x1a642f0e3c3af545e7acbd38b07251b3990914f1" if key == KEY1 else "0x5050a4f4b3f9338c3472dcc01a87c76a144b3c9c"
    payload = core.encode_payload(action, signer, nonce, exp)
    if want["payload"]:
        assert "0x" + payload.hex() == want["payload"]
    else:
        sig = base64.b64decode(action["slh"]["s"])
        assert "0x" + payload.hex() == want["payloadTemplate"].replace("{}", sig.hex())
    assert "0x" + core.ecdsa_digest(payload).hex() == want["digest"]
    req = core.sign_request(key, action, nonce, exp, slh_secret_key=slh, deterministic=True)
    got, hashes = placeholders(req)
    assert got == want["documented"]
    assert hashes == want["slhSignatureKeccak"]


@pytest.mark.parametrize("name", list(CASES))
def test_official_requests_verify_and_read(name):
    key, slh, build, nonce, exp = CASES[name]
    req = core.sign_request(key, build(), nonce, exp, slh_secret_key=slh)  # randomized SLH signing
    e = core.explain_core_request(req)
    assert e.verified and e.complete, e.text()
    assert e.network == "Testnet" and e.signing_kind == "core"


def test_texts():
    req = core.sign_request(KEY1, core.set_auth_state(SLH_SK[32:], SLH_SK, "0x1a642f0e3c3af545e7acbd38b07251b3990914f1"), T0)
    t = core.explain_core_request(req).text()
    assert "Add quantum-safe key" in t and V["slhPublicKey"] in t and "Back up" in t
    t = core.explain_core_request(core.sign_request(KEY1, core.set_auth_state(None), T0, slh_secret_key=SLH_SK)).text()
    assert "Remove quantum-safe key" in t and "DANGER" in t
    e = core.explain_core_request(core.sign_request(KEY1, send_asset(T0), T0, slh_secret_key=SLH_SK))
    assert e.lines[0].startswith("Signed by 0x1a64") and any("quantum-safe key" in x for x in e.lines)


def tampered(req, fn):
    r = copy.deepcopy(req)
    fn(r)
    return core.explain_core_request(r)


def test_tampering_is_caught():
    req = core.sign_request(KEY1, send_asset(T0), T0, slh_secret_key=SLH_SK)
    assert not tampered(req, lambda r: r["a"].__setitem__("amount", "1500")).verified  # both sigs break
    assert not tampered(req, lambda r: r["A"]["1"].__setitem__("S", "0x" + "33" * 20)).verified
    assert not tampered(req, lambda r: r["A"]["1"]["s"].__setitem__("p", "0x" + "00" * 32)).verified
    assert not tampered(req, lambda r: r["A"]["1"]["s"].__setitem__("s", base64.b64encode(b"\0" * 7856).decode())).verified
    assert not tampered(req, lambda r: r.__setitem__("n", T0 + 1)).verified  # action nonce differs
    assert not tampered(req, lambda r: r["a"].__setitem__("memo", "x")).verified  # hidden field
    assert not tampered(req, lambda r: r.__setitem__("k", "x")).verified
    assert not core.explain_core_request({"A": 1}).verified
    assert not core.explain_core_request(None).verified


def test_payload_strictness():
    good = core.encode_payload({"type": "noop"}, "0x" + "11" * 20, T0)
    assert core.explain_core_payload(good).verified
    obj = msgpack.unpackb(good)
    bad = [
        b"\xc1",  # not msgpack
        msgpack.packb([1, 2]),
        msgpack.packb({"k": "m", "c": "Testnet", "u": obj["u"], "a": obj["a"], "n": T0}),  # order
        msgpack.packb({**obj, "x": 1}),  # extra field
        good[:1] + b"\xd9\x07Testnet" + good[9:],  # non-canonical str8 for a short string
        core.encode_payload({"type": "noop"}, "0x" + "11" * 20, T0, chain="Devnet"),
        core.encode_payload({"type": "noop", "x": 1}, "0x" + "11" * 20, T0),
        core.encode_payload({"type": "wipeEverything"}, "0x" + "11" * 20, T0),
    ]
    for b in bad:
        e = core.explain_core_payload(b)
        assert not e.verified and e.max_risk == "critical", b
    assert core.explain_core_payload(good).digest == "0x" + core.ecdsa_digest(good).hex()


def test_mainnet_key_message_refused():
    with pytest.raises(core.CoreError):
        core.key_message("0x" + "11" * 20, "Mainnet")


def test_adding_a_key_checks_possession_and_ownership():
    me = "0x1a642f0e3c3af545e7acbd38b07251b3990914f1"
    mine = core.set_auth_state(SLH_SK[32:], SLH_SK, me)
    e = core.explain_core_request(core.sign_request(KEY1, mine, T0))
    assert e.verified and e.max_risk == "danger" and "co-sign every future action" in e.text()
    e = core.explain_core_request(core.sign_request(KEY1, mine, T0), own_slh_keys=[V["slhPublicKey"]])
    assert e.verified and e.max_risk == "warn" and "one of your own" in e.text()
    stolen = core.set_auth_state(SLH_SK[32:], SLH_SK, "0x" + "00" * 20)  # proof made for another address
    e = core.explain_core_request(core.sign_request(KEY1, stolen, T0))
    assert not e.verified and "proof of possession" in e.text()


def test_seed_phrase_to_bound_key_end_to_end():
    from hl_clearsign import pq

    phrase = "abandon " * 23 + "art"
    me = "0x1a642f0e3c3af545e7acbd38b07251b3990914f1"
    bind = pq.bind_from_seed(phrase, me)
    own = pq.public_key_hex(phrase)
    e = core.explain_core_request(core.sign_request(KEY1, bind, T0), own_slh_keys=[own])
    assert e.verified and "one of your own" in e.text() and own in e.text()
    later = core.sign_request(KEY1, {"type": "noop"}, T0 + 1, slh_secret_key=pq.secret_key(phrase))
    e = core.explain_core_request(later)
    assert e.verified and f"Also signed with quantum-safe key {own}" in e.text()
