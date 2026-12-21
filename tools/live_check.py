"""Live check against Hyperliquid TESTNET with a fresh, unfunded throwaway key.

For each action: sign it exactly as a wallet would, explain it with hl-clearsign, then send it to the testnet
/exchange endpoint. The account does not exist, so nothing can execute; the server's error names the address it
recovered from the signature. If that equals our throwaway address, Hyperliquid computed the same signed hash we
verified, which proves both the hashing and the action's wire shape.

    python tools/live_check.py            (prints a table; exits 1 on any mismatch)
"""
import json
import pathlib
import re
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from eth_account import Account  # noqa: E402
from hyperliquid.utils import signing  # noqa: E402

from hl_clearsign import explain_request  # noqa: E402
from hl_clearsign.schemas import USER_SIGNED_SCHEMAS  # noqa: E402

URL = "https://api.hyperliquid-testnet.xyz/exchange"
ADDR = re.compile(r"0x[0-9a-fA-F]{40}")
OTHER = "0x" + "99" * 20


def post(payload):
    req = urllib.request.Request(URL, json.dumps(payload).encode(), {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:  # noqa: S310 (fixed https URL)
            return r.read().decode()
    except urllib.error.HTTPError as e:
        return e.read().decode()


def capture(fn):
    """Run an SDK signing function, capturing the EIP-712 data it signs."""
    log = []
    real = signing.sign_inner

    def spy(wallet, data):
        log.append(json.loads(json.dumps(data, default=lambda b: "0x" + b.hex())))
        return real(wallet, data)

    signing.sign_inner = spy
    try:
        sig = fn()
    finally:
        signing.sign_inner = real
    return sig, log[-1]


L1 = {
    "order": {"type": "order", "orders": [{"a": 4, "b": True, "p": "1", "s": "1", "r": False,
                                           "t": {"limit": {"tif": "Alo"}}}], "grouping": "na"},
    "cancel": {"type": "cancel", "cancels": [{"a": 4, "o": 1}]},
    "updateLeverage": {"type": "updateLeverage", "asset": 4, "isCross": True, "leverage": 3},
    "twapOrder": {"type": "twapOrder", "twap": {"a": 4, "b": True, "s": "1", "r": False, "m": 30, "t": False}},
    "twapCancel": {"type": "twapCancel", "a": 4, "t": 1},
    "topUpIsolatedOnlyMargin": {"type": "topUpIsolatedOnlyMargin", "asset": 4, "leverage": "3"},
    "scheduleCancel": {"type": "scheduleCancel"},
    "setDisplayName": {"type": "setDisplayName", "displayName": "x"},
    "spotUser": {"type": "spotUser", "toggleSpotDusting": {"optOut": True}},
    "reserveRequestWeight": {"type": "reserveRequestWeight", "weight": 1},
    "claimRewards": {"type": "claimRewards"},
    "noop": {"type": "noop"},
    "borrowLend": {"type": "borrowLend", "operation": "supply", "token": 0, "amount": "1"},
    "createSubAccount": {"type": "createSubAccount", "name": "x"},
    "registerReferrer": {"type": "registerReferrer", "code": "XYZQ"},
}
USER = {
    "usdSend": ("HyperliquidTransaction:UsdSend", {"type": "usdSend", "destination": OTHER, "amount": "1"}, "time"),
    "withdraw3": ("HyperliquidTransaction:Withdraw", {"type": "withdraw3", "destination": OTHER, "amount": "2"}, "time"),
    "cDeposit": ("HyperliquidTransaction:CDeposit", {"type": "cDeposit", "wei": 1}, "nonce"),
    "cWithdraw": ("HyperliquidTransaction:CWithdraw", {"type": "cWithdraw", "wei": 1}, "nonce"),
    "linkStakingUser": ("HyperliquidTransaction:LinkStakingUser",
                        {"type": "linkStakingUser", "user": OTHER, "isFinalize": False}, "nonce"),
    "userPortfolioMargin": ("HyperliquidTransaction:UserPortfolioMargin",
                            {"type": "userPortfolioMargin", "user": None, "enabled": False}, "nonce"),
}


def main():
    w = Account.create()
    me = w.address.lower()
    print(f"throwaway testnet key (unfunded, never reused): {w.address}\n")
    rows, bad = [], 0
    for name, action in L1.items():
        nonce = int(time.time() * 1000)
        sig, typed = capture(lambda: signing.sign_l1_action(w, action, None, nonce, None, False))
        e = explain_request(typed, {"action": action, "nonce": nonce})
        resp = post({"action": action, "nonce": nonce, "signature": sig, "vaultAddress": None, "expiresAfter": None})
        rows.append((name, "l1", e.verified, resp))
        time.sleep(0.25)
    for name, (primary, action, ts_key) in USER.items():
        nonce = int(time.time() * 1000)
        act = {**action, "signatureChainId": "0x66eee", "hyperliquidChain": "Testnet", ts_key: nonce}
        if act.get("user", "") is None:
            act["user"] = w.address.lower()
        sig, typed = capture(lambda: signing.sign_user_signed_action(w, act, USER_SIGNED_SCHEMAS[primary], primary, False))
        e = explain_request(typed, {})
        resp = post({"action": act, "nonce": nonce, "signature": sig})
        rows.append((name, "user", e.verified, resp))
        time.sleep(0.25)
    print(f"{'action':26}{'kind':6}{'verified':10}{'server recovered':18}response")
    for name, kind, verified, resp in rows:
        found = [a.lower() for a in ADDR.findall(resp)]
        status = "ours" if me in found else ("OTHER" if found else "-")
        ok = verified and status == "ours"
        bad += not ok
        print(f"{name:26}{kind:6}{str(verified):10}{status:18}{resp[:90]}")
    # /core (post-quantum path): the server names the ECDSA signer it recovers from our payload digest
    from hl_clearsign import core  # noqa: E402

    n = int(time.time() * 1000)
    req = core.sign_request(w.key, {"type": "noop"}, n, n + 60_000)
    ours = core.explain_core_request(req).verified
    wrong = json.loads(json.dumps(req))
    wrong["A"]["1"]["S"] = OTHER
    resp = post_core(wrong)
    ok = ours and me in [a.lower() for a in ADDR.findall(resp)] and "ECDSA signature is from" in resp
    bad += not ok
    print(f"{'/core noop':26}{'core':6}{str(ours):10}{'ours' if ok else 'MISMATCH':18}{resp[:90]}")
    print(f"\n{len(rows) + 1 - bad}/{len(rows) + 1} checks: hl-clearsign verified them and testnet recovered our signer")
    return 1 if bad else 0


def post_core(body):
    req = urllib.request.Request(URL.replace("/exchange", "/core"), json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:  # noqa: S310 (fixed https URL)
            return r.read().decode()
    except urllib.error.HTTPError as e:
        return e.read().decode()


if __name__ == "__main__":
    raise SystemExit(main())
