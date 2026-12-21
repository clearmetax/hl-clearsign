"""Static (no code execution) extraction of Hyperliquid action shapes from @nktkas/hyperliquid .d.ts files.

Parses the valibot type declarations `action: v.ObjectSchema<{ readonly k: <schema>; ... }>` into a compact tree:
  {"obj": {key: node}}, {"opt": node}, {"arr": node}, {"lit": v}, {"enum": [..]}, {"union": [..]},
  "int", "num", "str", "bool", "addr", "hex", "decstr", "any"
"""
import json
import pathlib
import re
import sys

OPEN = {"<": ">", "[": "]", "{": "}", "(": ")"}


def match(s, i):
    """s[i] is an opening bracket; return index of its partner."""
    stack = [OPEN[s[i]]]
    j = i + 1
    while stack:
        c = s[j]
        if c in "\"'`":
            q = c
            j += 1
            while s[j] != q:
                j += 2 if s[j] == "\\" else 1
        elif c in OPEN:
            stack.append(OPEN[c])
        elif c == stack[-1]:
            stack.pop()
        elif c == ">" and s[j - 1] == "=":  # arrow '=>' inside generics
            pass
        j += 1
    return j - 1


def split_top(s, sep=","):
    out, depth, cur, j = [], 0, "", 0
    while j < len(s):
        c = s[j]
        if c in "\"'`":
            k = j + 1
            while s[k] != c:
                k += 2 if s[k] == "\\" else 1
            cur += s[j:k + 1]
            j = k + 1
            continue
        if c in OPEN:
            depth += 1
        elif c in ">]})" and not (c == ">" and s[j - 1] == "="):
            depth -= 1
        if c == sep and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += c
        j += 1
    if cur.strip():
        out.append(cur)
    return [x.strip() for x in out]


def generic_args(s):
    i = s.index("<")
    return split_top(s[i + 1:match(s, i)])


def parse(s):
    s = s.strip()
    m = re.match(r"v\.(\w+)", s)
    if not m:
        return "any"
    k = m.group(1)
    args = generic_args(s) if "<" in s[:len(m.group(0)) + 1] else []
    if k in ("ObjectSchema", "StrictObjectSchema", "LooseObjectSchema"):
        body = args[0]
        assert body.startswith("{"), body[:40]
        inner = body[1:match(body, 0)]
        fields = {}
        for part in split_top(inner, ";"):
            mm = re.match(r"readonly\s+(\"[^\"]+\"|\w+)\??:\s*(.*)$", part, re.S)
            if mm:
                fields[mm.group(1).strip('"')] = parse(mm.group(2))
        return {"obj": fields}
    if k in ("OptionalSchema", "ExactOptionalSchema", "NullishSchema", "NullableSchema", "UndefinedableSchema"):
        return {"opt": parse(args[0]), "nullable": k in ("NullishSchema", "NullableSchema")}
    if k == "ArraySchema":
        return {"arr": parse(args[0])}
    if k == "TupleSchema":
        return {"tuple": [parse(x) for x in split_top(args[0][1:-1])]}
    if k == "LiteralSchema":
        return {"lit": json.loads(args[0]) if args[0][0] in "\"0123456789-tf" else args[0]}
    if k == "PicklistSchema":
        return {"enum": [json.loads(x) for x in split_top(args[0][1:-1])]}
    if k in ("UnionSchema", "VariantSchema"):
        opts = args[1] if k == "VariantSchema" else args[0]
        return {"union": [parse(x) for x in split_top(opts[1:-1])]}
    if k == "SchemaWithPipe":
        steps = split_top(args[0][1:-1])
        base = parse(steps[0])
        txt = " ".join(steps)
        if "SafeIntegerAction" in txt or "IntegerAction" in txt:
            return "int"
        if "LengthAction<`0x${string}`, 42" in txt:
            return "addr"
        if "`0x${string}`" in txt:
            return "hex"
        if base == {"union": ["str", "num"]} or base == {"union": ["num", "str"]}:
            return "decstr" if "ToStringAction" in txt else "num"
        return base
    if k == "StringSchema":
        return "str"
    if k == "NumberSchema":
        return "num"
    if k == "BooleanSchema":
        return "bool"
    if k in ("NullSchema",):
        return {"lit": None}
    return "any"


def strip_comments(s):
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    return re.sub(r"(?m)^\s*//.*$", "", s)


def extract(path):
    s = strip_comments(path.read_text())
    out = []
    for m in re.finditer(r"\baction:\s*v\.", s):
        start = m.end() - 2
        end = start
        mm = re.match(r"v\.\w+", s[start:])
        end = match(s, start + mm.end()) + 1
        out.append(parse(s[start:end]))
    return out


def action_variants(node):
    if isinstance(node, dict) and "union" in node:
        for x in node["union"]:
            yield from action_variants(x)
    elif isinstance(node, dict) and "obj" in node:
        yield node


if __name__ == "__main__":
    d = pathlib.Path(sys.argv[1])
    result = {}
    for f in sorted(d.glob("*.d.ts")):
        if f.name.startswith("_"):
            continue
        for node in extract(f):
            for v in action_variants(node):
                t = v["obj"].get("type", {})
                ty = t.get("lit") if isinstance(t, dict) else None
                if ty:
                    fields = {k: x for k, x in v["obj"].items() if k != "type"}
                    result.setdefault(ty, [])
                    if fields not in result[ty]:
                        result[ty].append(fields)
    json.dump(result, open(sys.argv[2], "w"), indent=1, sort_keys=True)
    print(len(result), "action types:", " ".join(sorted(result)))
