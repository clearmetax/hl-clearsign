"""Detect Hyperliquid action changes: compare spec/actions.json with the newest @nktkas/hyperliquid release.

    python tools/spec_watch.py            exit 0: in sync; exit 1: differences printed (rebuild with --update)
    python tools/spec_watch.py --update   rewrite spec/actions.json and the generated modules

The package is downloaded with `npm pack` into a fresh temporary directory and parsed as text (dts_schema.py);
none of its code is installed or executed.
"""
import json
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import build_spec  # noqa: E402
import dts_schema  # noqa: E402


def fetch(tmp: pathlib.Path) -> tuple[str, dict, dict]:
    out = subprocess.run(["npm", "pack", "@nktkas/hyperliquid", "--silent"], cwd=tmp, capture_output=True, text=True, check=True)
    tgz = tmp / out.stdout.strip().splitlines()[-1]
    with tarfile.open(tgz) as t:
        t.extractall(tmp / "pkg", filter="data")
    pkg = tmp / "pkg" / "package"
    version = json.loads((pkg / "package.json").read_text())["version"]
    methods = pkg / "esm" / "api" / "exchange" / "_methods"
    actions = {}
    for f in sorted(methods.glob("*.d.ts")):
        if f.name.startswith("_"):
            continue
        for node in dts_schema.extract(f):
            for v in dts_schema.action_variants(node):
                t = v["obj"].get("type", {})
                ty = t.get("lit") if isinstance(t, dict) else None
                if ty:
                    fields = {k: x for k, x in v["obj"].items() if k != "type"}
                    actions.setdefault(ty, [])
                    if fields not in actions[ty]:
                        actions[ty].append(fields)
    user_signed = {}
    for f in sorted(methods.glob("*.js")):
        s = f.read_text()
        for m in re.finditer(r'"(HyperliquidTransaction:[A-Za-z0-9]+)":\s*\[(.*?)\]\s*[,}]', s, re.S):
            user_signed[m.group(1)] = [{"name": a, "type": b} for a, b in re.findall(r'name:\s*"([^"]+)",\s*type:\s*"([^"]+)"', m.group(2))]
    return version, actions, user_signed


def main() -> int:
    update = "--update" in sys.argv
    current = json.loads(build_spec.SPEC.read_text())
    with tempfile.TemporaryDirectory() as d:
        version, nk_actions, nk_us = fetch(pathlib.Path(d))
    cand = build_spec.build(nk_actions, nk_us)
    cand["actions"].update(build_spec.MANUAL)
    a_old, a_new = current["actions"], cand["actions"]
    added = sorted(set(a_new) - set(a_old))
    removed = sorted(set(a_old) - set(a_new))
    changed = sorted(t for t in set(a_old) & set(a_new) if a_old[t] != a_new[t])
    us_changed = sorted(k for k in set(current["userSigned"]) | set(cand["userSigned"])
                        if current["userSigned"].get(k) != cand["userSigned"].get(k))
    print(f"@nktkas/hyperliquid {version}: {len(a_new)} action types, {len(cand['userSigned'])} user-signed types")
    for label, items in (("new action types", added), ("removed action types", removed),
                         ("changed action shapes", changed), ("changed user-signed field lists", us_changed)):
        if items:
            print(f"  {label}: {', '.join(items)}")
    if not (added or removed or changed or us_changed):
        print("  spec is in sync")
        return 0
    if update:
        build_spec.SPEC.write_text(json.dumps(cand, indent=1, sort_keys=True) + "\n")
        build_spec.emit(cand)
        print("  spec/actions.json and generated modules updated: add describers for new types, then run all tests")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
