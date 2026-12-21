"""Generate a cross-language test corpus from real hyperliquid-python-sdk signing requests.

Each case: the typed data the SDK asked the wallet to sign, the context an app would send, and the
Python explanation. The TypeScript package must reproduce every explanation exactly.
Run: python tests/gen_corpus.py  (writes ../ts/test/corpus.json)
"""

import copy
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from eth_account import Account  # noqa: E402

import hyperliquid.api as api_mod  # noqa: E402
import hyperliquid.exchange as ex_mod  # noqa: E402
import hyperliquid.utils.signing as signing  # noqa: E402
from hyperliquid.utils import constants  # noqa: E402

from hl_clearsign.schemas import USER_SIGNED_SCHEMAS  # noqa: E402
from hl_clearsign import Meta, explain_request  # noqa: E402

FIX = HERE / "fixtures"
meta_p = json.loads((FIX / "mainnet_meta.json").read_text())
spot_p = json.loads((FIX / "mainnet_spotMeta.json").read_text())
dexs = json.loads((FIX / "mainnet_perpDexs.json").read_text())
hip3 = []
for d in dexs[1:]:
    p = FIX / f"mainnet_meta_{d['name']}.json"
    hip3.append((d["name"], json.loads(p.read_text()) if p.exists() else {"universe": []}))
META = Meta.from_payloads(meta_p, spot_p, hip3)

typed_log, post_log, sig_log = [], [], []
real_sign_inner = signing.sign_inner


def spy(wallet, data):
    typed_log.append(json.loads(json.dumps(data, default=lambda b: "0x" + b.hex())))
    sig = real_sign_inner(wallet, data)
    sig_log.append((wallet.address, "0x" + sig["r"][2:].rjust(64, "0") + sig["s"][2:].rjust(64, "0") + format(sig["v"], "02x")))
    return sig


signing.sign_inner = spy
api_mod.API.post = lambda self, path, payload=None: post_log.append(
    json.loads(json.dumps(payload, default=lambda b: "0x" + b.hex()))) or {"status": "ok"}

rng = random.Random(7)
cases = []


def record(label, account=None, ctx_override=None, typed_override=None):
    typed = typed_override or typed_log[-1]
    post = post_log[-1] if post_log else {}
    ctx = ctx_override if ctx_override is not None else {
        "action": post.get("action"), "nonce": post.get("nonce"),
        "vaultAddress": post.get("vaultAddress"), "expiresAfter": post.get("expiresAfter"),
    }
    e = explain_request(copy.deepcopy(typed), copy.deepcopy(ctx), meta=META, account=account)
    case = {"label": label, "typed": typed, "context": ctx, "account": account, "expected": e.to_dict(),
            "expectedText": e.text()}
    if typed_override is None and sig_log:
        case["signer"], case["signature"] = sig_log[-1]
    cases.append(case)


for net, url in (("main", constants.MAINNET_API_URL), ("test", constants.TESTNET_API_URL)):
    w = Account.from_key("0x" + ("11" if net == "main" else "12") * 32)
    ex = ex_mod.Exchange(w, url, meta=meta_p, spot_meta=spot_p)
    coins = ["BTC", "ETH", "SOL", "HYPE", "DOGE"]
    for i in range(25):
        c = rng.choice(coins)
        px = round(rng.uniform(0.1, 100000), rng.choice([0, 1, 2]))
        sz = round(rng.uniform(0.001, 50), rng.choice([1, 2, 3]))
        tif = rng.choice(["Gtc", "Ioc", "Alo"])
        builder = {"b": "0x" + "ab" * 20, "f": rng.choice([1, 10, 50, 100])} if i % 3 == 0 else None
        try:
            ex.order(c, rng.random() < 0.5, sz, px, {"limit": {"tif": tif}}, reduce_only=rng.random() < 0.2,
                     builder=builder)
        except ValueError:
            continue
        record(f"{net}-order-{i}", account=w.address)
    ex.bulk_orders([
        {"coin": "SOL", "is_buy": True, "sz": 2, "limit_px": 150, "order_type": {"limit": {"tif": "Gtc"}}, "reduce_only": False},
        {"coin": "SOL", "is_buy": False, "sz": 2, "limit_px": 170,
         "order_type": {"trigger": {"triggerPx": 168, "isMarket": False, "tpsl": "tp"}}, "reduce_only": True},
    ], grouping="normalTpsl"); record(f"{net}-tpsl")
    ex.cancel("BTC", 12345); record(f"{net}-cancel")
    ex.modify_order(42, "ETH", True, 0.5, 2500, {"limit": {"tif": "Gtc"}}); record(f"{net}-modify")
    ex.update_leverage(30, "ETH", False); record(f"{net}-lev")
    ex.update_isolated_margin(-12.25, "BTC"); record(f"{net}-margin")
    ex.schedule_cancel(1_900_000_000_000); record(f"{net}-sched")
    ex.schedule_cancel(None); record(f"{net}-sched-clear")
    ex.vault_usd_transfer("0x" + "cd" * 20, True, 5_000_000); record(f"{net}-vault")
    ex.sub_account_transfer("0x" + "ee" * 20, False, 1_250_000); record(f"{net}-sub")
    ex.usd_transfer(250.5, "0x" + "99" * 20); record(f"{net}-usdsend", account=w.address)
    ex.withdraw_from_bridge(100, w.address); record(f"{net}-withdraw-self", account=w.address)
    ex.spot_transfer(12, "0x" + "77" * 20, "PURR:0xc4bf3f870c0e9465323c0b6ed28096c2"); record(f"{net}-spotsend", account=w.address)
    ex.usd_class_transfer(40, False); record(f"{net}-class")
    ex.send_asset("0x" + "55" * 20, "", "xyz", "USDC:0x6d1e7cde53ba9467b783cb7c530ce054", 3); record(f"{net}-sendasset", account=w.address)
    ex.approve_agent("bot1"); record(f"{net}-agent")
    ex.approve_builder_fee("0x" + "ab" * 20, "0.05%"); record(f"{net}-builder")
    ex.token_delegate("0x" + "33" * 20, 150_000_000, True); record(f"{net}-delegate")
    ex.convert_to_multi_sig_user(["0x" + "01" * 20, "0x" + "02" * 20, "0x" + "03" * 20], 2); record(f"{net}-tomultisig")
    ex.convert_to_multi_sig_user([], 0); record(f"{net}-frommultisig")
    ex.set_referrer("CLEAR"); record(f"{net}-referrer")
    ex.create_sub_account("trading"); record(f"{net}-createsub")
    ex.use_big_blocks(True); record(f"{net}-bigblocks")
    ex.vault_address = "0x" + "12" * 20
    ex.order("BTC", False, 0.002, 99000, {"limit": {"tif": "Gtc"}}); record(f"{net}-vault-order")
    ex.vault_address = None
    # blind + tampered
    ex.cancel("ETH", 1)
    record(f"{net}-blind", ctx_override={})
    evil = copy.deepcopy(post_log[-1]["action"]); evil["cancels"][0]["o"] = 2
    record(f"{net}-tampered", ctx_override={**{k: post_log[-1].get(k) for k in ("nonce", "vaultAddress", "expiresAfter")},
                                            "action": evil})
    # multi-sig co-sign + envelope
    ms_user = "0x" + "aa" * 20
    inner = {"type": "order", "orders": [{"a": 0, "b": True, "p": "95000", "s": "0.01", "r": False,
                                          "t": {"limit": {"tif": "Gtc"}}}], "grouping": "na"}
    nonce = 1_766_000_000_000
    co = Account.from_key("0x" + "22" * 32)
    sig = signing.sign_multi_sig_l1_action_payload(co, inner, net == "main", None, nonce, None, ms_user, w.address)
    record(f"{net}-ms-cosign", ctx_override={"action": inner, "nonce": nonce, "multiSigUser": ms_user, "outerSigner": w.address})
    ex.multi_sig(ms_user, inner, [sig], nonce)
    record(f"{net}-ms-envelope", ctx_override={"action": post_log[-1]["action"]})
    act = {"type": "usdSend", "signatureChainId": "0x66eee", "hyperliquidChain": "Mainnet" if net == "main" else "Testnet",
           "destination": "0x" + "88" * 20, "amount": "10", "time": 1_766_000_000_000}
    signing.sign_multi_sig_user_signed_action_payload(co, act, net == "main", signing.USD_SEND_SIGN_TYPES,
                                                      "HyperliquidTransaction:UsdSend", ms_user, w.address)
    record(f"{net}-ms-usdsend-cosign", ctx_override={})
    # type-tampered user-signed
    ex.usd_transfer(1, "0x" + "99" * 20)
    t2 = copy.deepcopy(typed_log[-1]); t2["types"][t2["primaryType"]].append({"name": "memo", "type": "string"})
    record(f"{net}-types-tampered", ctx_override={}, typed_override=t2)

    # ------------------------------------------------------------------ actions the SDK has no helper for
    is_main = net == "main"
    chain = "Mainnet" if is_main else "Testnet"
    A = "0x" + "44" * 20
    l1_extra = {
        "twap": {"type": "twapOrder", "twap": {"a": 1, "b": True, "s": "2.5", "r": False, "m": 30, "t": True}},
        "twap-details": {"type": "twapOrder", "twap": {"a": 0, "b": False, "s": "0.1", "r": True, "m": 5, "t": False},
                         "details": {"s": "0.5"}},
        "twapcancel": {"type": "twapCancel", "a": 1, "t": 77},
        "topup": {"type": "topUpIsolatedOnlyMargin", "asset": 2, "leverage": "4.5"},
        "frontend-market": {"type": "order", "orders": [{"a": 3, "b": True, "p": "41.2", "s": "10", "r": False,
                                                          "t": {"limit": {"tif": "FrontendMarket"}}}], "grouping": "na"},
        "subbuilders": {"type": "order", "orders": [{"a": 0, "b": True, "p": "90000", "s": "0.01", "r": False,
                                                      "t": {"limit": {"tif": "Gtc"}}}], "grouping": "na",
                        "builder": {"b": "0x" + "ab" * 20, "f": 20, "s": [{"b": "0x" + "cd" * 20, "s": 40}]}},
        "grouping-obj": {"type": "order", "orders": [], "grouping": {"p": 3}},
        "modify-always": {"type": "modify", "oid": 7, "a": True,
                          "order": {"a": 1, "b": False, "p": "3000", "s": "1", "r": False, "t": {"limit": {"tif": "Alo"}}}},
        "borrow": {"type": "borrowLend", "operation": "borrow", "token": 0, "amount": "100"},
        "supply-max": {"type": "borrowLend", "operation": "supply", "token": 1, "amount": None},
        "createvault": {"type": "createVault", "name": "Clear Alpha", "description": "Trend following on majors",
                        "initialUsd": 100_000_000, "nonce": 1_766_000_000_000},
        "vaultmodify": {"type": "vaultModify", "vaultAddress": "0x" + "cd" * 20, "allowDeposits": False,
                        "alwaysCloseOnWithdraw": None},
        "vaultdist": {"type": "vaultDistribute", "vaultAddress": "0x" + "cd" * 20, "usd": 2_500_000},
        "displayname": {"type": "setDisplayName", "displayName": "clear"},
        "spotdust": {"type": "spotUser", "toggleSpotDusting": {"optOut": True}},
        "rename-sub": {"type": "subAccountModify", "subAccountUser": "0x" + "ee" * 20, "name": "hedge"},
        "regref": {"type": "registerReferrer", "code": "CLEAR"},
        "reserve": {"type": "reserveRequestWeight", "weight": 2000},
        "reserve-for": {"type": "reserveRequestWeight", "weight": 10, "destination": A},
        "split": {"type": "userOutcome", "splitOutcome": {"outcome": 4, "amount": "25"}},
        "merge-all": {"type": "userOutcome", "mergeOutcome": {"outcome": 4, "amount": None}},
        "mergeq": {"type": "userOutcome", "mergeQuestion": {"question": 2, "amount": "3"}},
        "negate": {"type": "userOutcome", "negateOutcome": {"question": 2, "outcome": 1, "amount": "7"}},
        "claim": {"type": "claimRewards"},
        "noop": {"type": "noop"},
        "agent-send": {"type": "agentSendAsset", "destination": A, "sourceDex": "", "destinationDex": "",
                       "token": "USDC:0x6d1e7cde53ba9467b783cb7c530ce054", "amount": "5", "fromSubAccount": "", "nonce": 9},
        "hip3liq": {"type": "hip3LiquidatorTransfer", "dex": "xyz", "ntl": 1_000_000_000, "isDeposit": True},
        "validator-stream": {"type": "validatorL1Stream", "riskFreeRate": "0.04"},
        "aqa": {"type": "authorizeAqav2Role", "token": 0, "role": "treasury"},
        # adversarial: hash matches, but the action hides or breaks something
        "evil-extra-field": {"type": "order", "orders": [{"a": 0, "b": True, "p": "1", "s": "1", "r": False,
                                                           "t": {"limit": {"tif": "Gtc"}}, "x": "hidden"}], "grouping": "na"},
        "evil-extra-top": {"type": "usdSend", "signatureChainId": "0x66eee", "hyperliquidChain": chain,
                           "destination": A, "amount": "1", "time": 1, "memo": "x"},
        "evil-wrong-type": {"type": "updateLeverage", "asset": 0, "isCross": "yes", "leverage": 10},
        "evil-not-list": {"type": "order", "orders": {"a": 0}, "grouping": "na"},
        "evil-bad-addr": {"type": "vaultTransfer", "vaultAddress": "0x1234", "isDeposit": True, "usd": 1},
        "evil-inner-ms": {"type": "multiSig", "signatureChainId": "0x66eee", "signatures": [],
                          "payload": {"multiSigUser": ms_user, "outerSigner": w.address.lower(),
                                      "action": {"type": "usdSend", "signatureChainId": "0x66eee", "hyperliquidChain": chain,
                                                 "destination": A, "amount": "1", "time": 1, "note": "?"}}},
        "evil-unknown": {"type": "drainEverything", "to": A},
    }
    for label, action in l1_extra.items():
        n = 1_766_000_000_000 + len(cases)
        signing.sign_l1_action(w, action, None, n, None, is_main)
        record(f"{net}-x-{label}", account=w.address, ctx_override={"action": action, "nonce": n})

    us_extra = {
        "cdeposit": ("HyperliquidTransaction:CDeposit", {"type": "cDeposit", "wei": 250_000_000, "nonce": 1_766_000_000_005}),
        "cwithdraw": ("HyperliquidTransaction:CWithdraw", {"type": "cWithdraw", "wei": 100_000_000, "nonce": 1_766_000_000_006}),
        "linkstaking": ("HyperliquidTransaction:LinkStakingUser", {"type": "linkStakingUser", "user": A,
                                                                   "isFinalize": False, "nonce": 1_766_000_000_007}),
        "staking-disable": ("HyperliquidTransaction:StakingLinkDisableTradingUser",
                            {"type": "stakingLinkDisableTradingUser", "tradingUser": A, "nonce": 1_766_000_000_008}),
        "portfolio-margin": ("HyperliquidTransaction:UserPortfolioMargin",
                             {"type": "userPortfolioMargin", "user": w.address, "enabled": True, "nonce": 1_766_000_000_009}),
        "to-evm": ("HyperliquidTransaction:SendToEvmWithData",
                   {"type": "sendToEvmWithData", "token": "USDC", "amount": "50", "sourceDex": "",
                    "destinationRecipient": A, "addressEncoding": "hex", "destinationChainId": 42161,
                    "gasLimit": 200000, "data": "0xdeadbeef", "nonce": 1_766_000_000_010}),
    }
    for label, (primary, action) in us_extra.items():
        act = {**action, "signatureChainId": "0x66eee", "hyperliquidChain": chain}
        signing.sign_user_signed_action(w, act, USER_SIGNED_SCHEMAS[primary], primary, is_main)
        record(f"{net}-x-{label}", account=w.address, ctx_override={})

    # adversarial envelopes around a valid usdSend
    ex.usd_transfer(3, A)
    base = typed_log[-1]
    def env(label, fn):
        t = copy.deepcopy(base); fn(t); record(f"{net}-env-{label}", ctx_override={}, typed_override=t)
    env("domain-salt", lambda t: t["domain"].__setitem__("salt", "0x" + "00" * 32))
    env("domain-version", lambda t: t["domain"].__setitem__("version", "2"))
    env("msg-extra", lambda t: t["message"].__setitem__("memo", "hi"))
    env("msg-type", lambda t: t["message"].__setitem__("type", "withdraw3"))
    env("chainid-mismatch", lambda t: t["message"].__setitem__("signatureChainId", "0xa4b1"))
    env("extra-type", lambda t: t["types"].__setitem__("Other", [{"name": "x", "type": "string"}]))
    ex.cancel("ETH", 3)
    l1 = typed_log[-1]
    for label, fn in {"l1-chainid": lambda t: t["domain"].__setitem__("chainId", 1),
                      "l1-source": lambda t: t["message"].__setitem__("source", "c"),
                      "l1-msg-extra": lambda t: t["message"].__setitem__("note", "x")}.items():
        t = copy.deepcopy(l1); fn(t)
        record(f"{net}-env-{label}", ctx_override={k: post_log[-1].get(k) for k in ("action", "nonce", "vaultAddress", "expiresAfter")},
               typed_override=t)

out = HERE.parents[1] / "ts" / "test" / "corpus.json"
out.parent.mkdir(parents=True, exist_ok=True)
mini_meta = {str(a): {"name": META.name(a), "kind": META.kind(a)} for a in range(0, 300)}
mini_meta.update({str(a): {"name": META.name(a), "kind": META.kind(a)} for a in range(10000, 10400)})
mini_meta.update({str(a): {"name": META.name(a), "kind": META.kind(a)} for a in range(110000, 110060)})
out.write_text(json.dumps({"meta": {"assets": mini_meta, "spotTokens": META.spot_tokens}, "cases": cases}, indent=1))
print(f"wrote {len(cases)} cases to {out}")
