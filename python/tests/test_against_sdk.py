"""Every action the official SDK can sign must be explained, verified, and tamper-evident."""

import copy
import json

import pytest

from hl_clearsign import CRITICAL, DANGER, explain_request, typed_data_digest


def _ctx(post):
    return {
        "action": post["action"],
        "nonce": post["nonce"],
        "vaultAddress": post.get("vaultAddress"),
        "expiresAfter": post.get("expiresAfter"),
    }


def _bytesify(typed):
    t = copy.deepcopy(typed)
    for k in ("connectionId", "multiSigActionHash"):
        if k in t["message"] and isinstance(t["message"][k], str):
            t["message"][k] = bytes.fromhex(t["message"][k][2:])
    return t


def run(cap, meta, account=None, idx=-1):
    typed = cap.typed[idx]
    post = cap.posts[idx]
    return explain_request(typed, _ctx(post), meta=meta, account=account), typed, post


# ----------------------------------------------------------------------------- L1 actions

def test_limit_order(sdk, meta, recover):
    ex, w, cap = sdk
    ex.order("BTC", True, 0.01, 97000, {"limit": {"tif": "Gtc"}})
    e, typed, _ = run(cap, meta)
    assert e.verified, e.text()
    assert e.network == "Mainnet"
    assert e.title == "Place 1 order"
    assert "Buy 0.01 BTC perp" in e.lines[0] and "limit $97,000" in e.lines[0] and "≈ $970" in e.lines[0]
    # digest matches what the SDK actually signed
    assert recover(typed, cap.sigs[-1]) == w.address
    assert e.digest == "0x" + typed_data_digest(_bytesify(typed)).hex()


def test_tampered_action_is_rejected(sdk, meta):
    ex, _, cap = sdk
    ex.order("ETH", False, 1, 3000, {"limit": {"tif": "Ioc"}})
    typed, post = cap.typed[-1], cap.posts[-1]
    evil = copy.deepcopy(post["action"])
    evil["orders"][0]["s"] = "100"  # app claims 1 ETH, would really be 100
    e = explain_request(typed, {**_ctx(post), "action": evil}, meta=meta)
    assert not e.verified
    assert e.max_risk == CRITICAL


def test_wrong_nonce_is_rejected(sdk, meta):
    ex, _, cap = sdk
    ex.cancel("BTC", 12345)
    typed, post = cap.typed[-1], cap.posts[-1]
    e = explain_request(typed, {**_ctx(post), "nonce": post["nonce"] + 1}, meta=meta)
    assert not e.verified


def test_blind_request_flagged(sdk, meta):
    ex, _, cap = sdk
    ex.cancel("BTC", 1)
    e = explain_request(cap.typed[-1], {}, meta=meta)
    assert not e.verified and e.max_risk == CRITICAL and "did not say" in e.risks[0].message


def test_trigger_and_tpsl_grouping(sdk, meta):
    ex, _, cap = sdk
    ex.bulk_orders(
        [
            {"coin": "SOL", "is_buy": True, "sz": 2, "limit_px": 150, "order_type": {"limit": {"tif": "Gtc"}},
             "reduce_only": False},
            {"coin": "SOL", "is_buy": False, "sz": 2, "limit_px": 140,
             "order_type": {"trigger": {"triggerPx": 141, "isMarket": True, "tpsl": "sl"}}, "reduce_only": True},
        ],
        grouping="normalTpsl",
    )
    e, _, _ = run(cap, meta)
    assert e.verified
    assert "Stop-loss: when price reaches $141, market" in e.lines[1]
    assert "reduce-only" in e.lines[1]
    assert any("Take-profit/stop-loss attached" in line for line in e.lines)


def test_builder_fee_on_order(sdk, meta):
    ex, _, cap = sdk
    ex.order("BTC", True, 0.001, 90000, {"limit": {"tif": "Alo"}}, builder={"b": "0x" + "ab" * 20, "f": 100})
    e, _, _ = run(cap, meta)
    assert e.verified
    assert any("App fee" in line and "0.1%" in line for line in e.lines)
    assert any("high" in r.message for r in e.risks)


def test_spot_and_hip3_names(meta):
    # spot ids start at 10000; HIP-3 builder dexs start at 110000
    assert "/" in meta.name(10000)
    assert meta.name(110000).startswith("xyz:")


def test_cancel_modify_leverage_margin_schedule(sdk, meta):
    ex, _, cap = sdk
    ex.cancel("ETH", 777)
    assert run(cap, meta)[0].lines == ["ETH order 777"]
    ex.modify_order(42, "ETH", True, 0.5, 2500, {"limit": {"tif": "Gtc"}})
    e = run(cap, meta)[0]
    assert e.verified and e.lines[0].startswith("Order 42 → Buy 0.5 ETH")
    ex.update_leverage(40, "BTC", is_cross=False)
    e = run(cap, meta)[0]
    assert e.verified and "40x, isolated" in e.lines[0] and e.risks
    ex.update_isolated_margin(25.5, "BTC")
    e = run(cap, meta)[0]
    assert e.verified and "add $25.5" in e.lines[0]
    ex.schedule_cancel(1_900_000_000_000)
    e = run(cap, meta)[0]
    assert e.verified and "2030" in e.lines[0]


def test_vault_and_subaccount(sdk, meta):
    ex, _, cap = sdk
    ex.vault_usd_transfer("0x" + "cd" * 20, True, 5_000_000)
    e = run(cap, meta)[0]
    assert e.verified and "$5 into vault" in e.lines[0]
    ex.sub_account_transfer("0x" + "ee" * 20, False, 1_250_000)
    e = run(cap, meta)[0]
    assert e.verified and "$1.25 from sub-account" in e.lines[0]


def test_vault_address_context(sdk, meta, monkeypatch):
    ex, _, cap = sdk
    ex.vault_address = "0x" + "12" * 20
    ex.order("BTC", False, 0.002, 99000, {"limit": {"tif": "Gtc"}})
    e = run(cap, meta)[0]
    assert e.verified and any("vault/sub-account" in line for line in e.lines)
    # dropping the vault from the claimed context must break verification
    typed, post = cap.typed[-1], cap.posts[-1]
    assert not explain_request(typed, {**_ctx(post), "vaultAddress": None}, meta=meta).verified


# ----------------------------------------------------------------------------- user-signed actions

def test_usd_send_to_stranger(sdk, meta):
    ex, w, cap = sdk
    ex.usd_transfer(250.5, "0x" + "99" * 20)
    e, typed, _ = run(cap, meta, account=w.address)
    assert e.verified and e.signing_kind == "user_signed"
    assert "$250.5 USDC to 0x9999" in e.lines[0]
    assert any(r.level == DANGER for r in e.risks)


def test_withdraw_to_self_is_info_only(sdk, meta):
    ex, w, cap = sdk
    ex.withdraw_from_bridge(100, w.address)
    e = run(cap, meta, account=w.address)[0]
    assert e.verified and e.title == "Withdraw USDC to Arbitrum"
    assert all(r.level != DANGER for r in e.risks)


def test_spot_send_class_transfer_send_asset(sdk, meta):
    ex, w, cap = sdk
    ex.spot_transfer(12, "0x" + "77" * 20, "PURR:0xc4bf3f870c0e9465323c0b6ed28096c2")
    e = run(cap, meta, account=w.address)[0]
    assert e.verified and "12 PURR to" in e.lines[0]
    ex.usd_class_transfer(40, True)
    e = run(cap, meta)[0]
    assert e.verified and "$40 from spot to perps" in e.lines[0]
    ex.send_asset("0x" + "55" * 20, "", "xyz", "USDC:0x6d1e7cde53ba9467b783cb7c530ce054", 3)
    e = run(cap, meta, account=w.address)[0]
    assert e.verified and "main balance" in e.lines[0] and "(xyz balance)" in e.lines[0]


def test_approve_agent_and_builder(sdk, meta):
    ex, _, cap = sdk
    ex.approve_agent("bot1")
    e = run(cap, meta)[0]
    assert e.verified and e.title == "Approve trading agent" and e.max_risk == DANGER
    ex.approve_builder_fee("0x" + "ab" * 20, "0.05%")
    e = run(cap, meta)[0]
    assert e.verified and "up to 0.05%" in e.lines[0]


def test_token_delegate(sdk, meta):
    ex, _, cap = sdk
    ex.token_delegate("0x" + "33" * 20, 150_000_000, False)
    e = run(cap, meta)[0]
    assert e.verified and e.title == "Stake HYPE" and "1.5 HYPE" in e.lines[0]


def test_convert_to_multisig_is_critical(sdk, meta):
    ex, _, cap = sdk
    users = ["0x" + "01" * 20, "0x" + "02" * 20, "0x" + "03" * 20]
    ex.convert_to_multi_sig_user(users, 2)
    e = run(cap, meta)[0]
    assert e.verified and e.title == "Convert account to multi-sig"
    assert "need 2 of these 3 keys" in e.lines[0]
    assert e.max_risk == CRITICAL


def test_extra_field_in_user_signed_types_rejected(sdk, meta):
    ex, _, cap = sdk
    ex.usd_transfer(1, "0x" + "99" * 20)
    typed = copy.deepcopy(cap.typed[-1])
    typed["types"][typed["primaryType"]].append({"name": "memo", "type": "string"})
    e = explain_request(typed, {}, meta=meta)
    assert not e.verified and e.max_risk == CRITICAL


# ----------------------------------------------------------------------------- multi-sig

def test_multisig_cosign_and_envelope(sdk, meta, recover):
    import hyperliquid.utils.signing as signing
    from eth_account import Account

    ex, leader, cap = sdk
    ms_user = "0x" + "aa" * 20
    inner = {"type": "order", "orders": [{"a": 0, "b": True, "p": "95000", "s": "0.01", "r": False,
                                          "t": {"limit": {"tif": "Gtc"}}}], "grouping": "na"}
    nonce = 1_766_000_000_000
    cosigner = Account.from_key("0x" + "22" * 32)
    sig = signing.sign_multi_sig_l1_action_payload(cosigner, inner, True, None, nonce, None, ms_user, leader.address)
    co_typed = cap.typed[-1]
    e = explain_request(co_typed, {"action": inner, "nonce": nonce, "multiSigUser": ms_user,
                                   "outerSigner": leader.address}, meta=meta)
    assert e.verified, e.text()
    assert e.lines[0].startswith("Co-signing for multi-sig account")
    assert recover(co_typed, sig) == cosigner.address
    # leader submits the envelope (user-signed SendMultiSig)
    ex.multi_sig(ms_user, inner, [sig], nonce)
    env_typed, post = cap.typed[-1], cap.posts[-1]
    e2 = explain_request(env_typed, {"action": post["action"]}, meta=meta)
    assert e2.verified, e2.text()
    assert e2.title == "Multi-sig action" and e2.inner and e2.inner.title == "Place 1 order"
    # swapping the inner order breaks the envelope
    evil = copy.deepcopy(post["action"])
    evil["payload"]["action"]["orders"][0]["s"] = "10"
    assert not explain_request(env_typed, {"action": evil}, meta=meta).verified


def test_multisig_user_signed_cosign(sdk, meta):
    import hyperliquid.utils.signing as signing
    from eth_account import Account

    ex, leader, cap = sdk
    cosigner = Account.from_key("0x" + "44" * 32)
    action = {"type": "usdSend", "signatureChainId": "0x66eee", "hyperliquidChain": "Mainnet",
              "destination": "0x" + "88" * 20, "amount": "10", "time": 1_766_000_000_000}
    signing.sign_multi_sig_user_signed_action_payload(cosigner, action, True, signing.USD_SEND_SIGN_TYPES,
                                                      "HyperliquidTransaction:UsdSend", "0x" + "aa" * 20, leader.address)
    e = explain_request(cap.typed[-1], {}, meta=meta)
    assert e.verified, e.text()
    assert "Co-signing for multi-sig account" in e.lines[0]
    assert any(r.level == DANGER for r in e.risks)


def test_unknown_action_type(meta):
    from hl_clearsign import describe_action

    e = describe_action({"type": "somethingNew"}, meta)
    assert e.max_risk == CRITICAL


def test_text_and_dict_render(sdk, meta):
    ex, _, cap = sdk
    ex.order("BTC", True, 0.01, 97000, {"limit": {"tif": "Gtc"}})
    e = run(cap, meta)[0]
    assert "✓ Verified" in e.text()
    json.dumps(e.to_dict())
