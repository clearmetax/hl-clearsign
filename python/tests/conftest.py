"""Capture real signing requests produced by the official hyperliquid-python-sdk.

We patch ``hyperliquid.utils.signing.sign_inner`` to record the EIP-712 typed data the SDK asks the
wallet to sign, and ``API.post`` to record the payload it would send (action, nonce, vaultAddress,
expiresAfter) without touching the network. Every test therefore runs against byte-for-byte what
the SDK really produces.
"""

import json
import os
import sys
from pathlib import Path

import pytest
from eth_account import Account

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

FIX = Path(__file__).parent / "fixtures"


def load(name):
    return json.loads((FIX / name).read_text())


@pytest.fixture(scope="session")
def meta_payloads():
    meta = load("mainnet_meta.json")
    spot = load("mainnet_spotMeta.json")
    dexs = load("mainnet_perpDexs.json")
    hip3 = []
    for d in dexs[1:]:
        p = FIX / f"mainnet_meta_{d['name']}.json"
        hip3.append((d["name"], json.loads(p.read_text()) if p.exists() else {"universe": []}))
    return meta, spot, hip3


@pytest.fixture(scope="session")
def meta(meta_payloads):
    from hl_clearsign import Meta

    m, s, h = meta_payloads
    return Meta.from_payloads(m, s, h)


class Capture:
    def __init__(self):
        self.typed = []
        self.posts = []
        self.sigs = []


@pytest.fixture
def sdk(monkeypatch, meta_payloads):
    """Returns (exchange, wallet, capture) for a mainnet-configured SDK Exchange that never sends."""
    import hyperliquid.api as api_mod
    import hyperliquid.exchange as ex_mod
    import hyperliquid.utils.signing as signing
    from hyperliquid.utils import constants

    cap = Capture()
    real_sign_inner = signing.sign_inner

    def spy_sign_inner(wallet, data):
        cap.typed.append(json.loads(json.dumps(data, default=lambda b: "0x" + b.hex())))
        sig = real_sign_inner(wallet, data)
        cap.sigs.append(sig)
        return sig

    monkeypatch.setattr(signing, "sign_inner", spy_sign_inner)

    def fake_post(self, path, payload=None):
        cap.posts.append(json.loads(json.dumps(payload, default=lambda b: "0x" + b.hex())))
        return {"status": "ok", "response": {"type": "captured"}}

    monkeypatch.setattr(api_mod.API, "post", fake_post)

    m, s, _ = meta_payloads
    wallet = Account.from_key("0x" + "11" * 32)
    ex = ex_mod.Exchange(wallet, constants.MAINNET_API_URL, meta=m, spot_meta=s)
    return ex, wallet, cap


@pytest.fixture
def recover():
    from eth_account.messages import encode_typed_data

    def _recover(typed, sig):
        # typed came through JSON; restore bytes32 fields for eth-account
        t = json.loads(json.dumps(typed))
        msg = t["message"]
        for k in ("connectionId", "multiSigActionHash"):
            if k in msg and isinstance(msg[k], str):
                msg[k] = bytes.fromhex(msg[k][2:])
        return Account.recover_message(encode_typed_data(full_message=t), vrs=[sig["v"], sig["r"], sig["s"]])

    return _recover
