"""CLI.

    python -m hl_clearsign demo                 explain sample requests captured from the official SDK
    python -m hl_clearsign explain request.json  explain {"typed": ..., "context": ..., "account": ...}
                                                (fetches live mainnet/testnet asset names unless --offline)
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

from . import Meta, explain_request
from .meta import MAINNET_API_URL, TESTNET_API_URL

ROOT = pathlib.Path(__file__).resolve().parents[2]
CORPUS = ROOT / "ts" / "test" / "corpus.json"
DEMO = ["main-order-0", "main-tpsl", "main-x-twap", "main-x-to-evm", "main-usdsend", "main-agent",
        "main-tomultisig", "main-ms-envelope", "main-tampered", "main-blind", "main-x-evil-extra-field",
        "main-env-domain-salt"]


def _snapshot_meta(c: dict) -> Meta:
    m = Meta()
    from .meta import AssetInfo

    for k, v in c["meta"]["assets"].items():
        m.assets[int(k)] = AssetInfo(int(k), v["name"], v["kind"])
    m.spot_tokens.update(c["meta"].get("spotTokens", {}))
    return m


def demo() -> int:
    if not CORPUS.exists():
        print(f"corpus not found at {CORPUS}", file=sys.stderr)
        return 1
    c = json.loads(CORPUS.read_text())
    meta = _snapshot_meta(c)
    by = {x["label"]: x for x in c["cases"]}
    labels = [lab for lab in DEMO if lab in by] or list(by)[:8]
    for lab in labels:
        x = by[lab]
        print(f"── {lab} " + "─" * max(0, 60 - len(lab)))
        print(explain_request(x["typed"], x["context"], meta=meta, account=x.get("account")).text())
        print()
    return 0


def explain(path: str, offline: bool) -> int:
    req = json.loads(pathlib.Path(path).read_text())
    typed = req.get("typed", req)
    meta = Meta()
    if not offline:
        testnet = typed.get("message", {}).get("source") == "b" or typed.get("message", {}).get("hyperliquidChain") == "Testnet"
        meta = Meta.from_api(TESTNET_API_URL if testnet else MAINNET_API_URL)
    e = explain_request(typed, req.get("context"), meta=meta, account=req.get("account"))
    print(e.text())
    return 0 if e.verified else 2


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)  # Windows consoles default to cp1252
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except ValueError:
                pass
    p = argparse.ArgumentParser(prog="hl_clearsign")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo")
    ex = sub.add_parser("explain")
    ex.add_argument("file")
    ex.add_argument("--offline", action="store_true")
    a = p.parse_args(argv)
    return demo() if a.cmd == "demo" else explain(a.file, a.offline)


if __name__ == "__main__":
    raise SystemExit(main())
