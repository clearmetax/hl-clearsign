"""Strictness and robustness guarantees (Python side; TS checks the same via the shared corpora)."""
import json
import pathlib

import pytest

from hl_clearsign import describe_action, explain_request
from hl_clearsign.action_schemas import ACTION_SCHEMAS
from hl_clearsign.validate import action_problems

ROOT = pathlib.Path(__file__).resolve().parents[2]
CORPUS = json.loads((ROOT / "ts" / "test" / "corpus.json").read_text())
FUZZ = json.loads((ROOT / "ts" / "test" / "fuzz.json").read_text())


def case(label):
    return next(c for c in CORPUS["cases"] if c["label"] == label)


def test_every_sdk_action_passes_the_spec():
    for c in CORPUS["cases"]:
        a = (c.get("context") or {}).get("action")
        if a and "-x-evil" not in c["label"]:
            assert action_problems(a) in ([], None), c["label"]


@pytest.mark.parametrize("label", ["main-x-evil-extra-field", "main-x-evil-extra-top", "main-x-evil-wrong-type",
                                   "main-x-evil-not-list", "main-x-evil-bad-addr", "main-x-evil-inner-ms",
                                   "main-x-evil-unknown"])
def test_hash_matching_but_hidden_or_broken_actions_are_never_verified(label):
    e = case(label)["expected"]
    assert not e["verified"] and not e["complete"] and e["maxRisk"] == "critical"


@pytest.mark.parametrize("label", ["main-env-domain-salt", "main-env-domain-version", "main-env-msg-extra",
                                   "main-env-msg-type", "main-env-chainid-mismatch", "main-env-extra-type",
                                   "main-env-l1-chainid", "main-env-l1-source", "main-env-l1-msg-extra"])
def test_non_canonical_envelopes_are_rejected(label):
    e = case(label)["expected"]
    assert not e["verified"] and e["maxRisk"] == "critical"


def test_every_spec_action_type_has_a_description():
    for t in ACTION_SCHEMAS:
        if t == "multiSig":
            continue
        e = describe_action({"type": t}, strict=False)
        assert not e.title.startswith("Unknown action"), t


def test_fuzz_safety_properties():
    kinds = {"valid": 0, "tampered": 0, "garbage": 0}
    for c in FUZZ["cases"]:
        e = explain_request(c["typed"], c["context"], account=c["account"])
        kinds[c["kind"]] += 1
        assert e.to_dict() == c["expected"]
        assert e.verified == (c["kind"] == "valid"), c
    assert min(kinds.values()) >= 200


@pytest.mark.parametrize("junk", [None, 1, "x", [], {}, {"message": []}, {"primaryType": "Agent", "message": {"source": {}}},
                                  {"primaryType": "HyperliquidTransaction:UsdSend", "message": {}, "types": 3}])
def test_never_raises(junk):
    e = explain_request(junk, {"action": {"type": "order", "orders": "x"}, "nonce": 1})
    assert not e.verified and e.max_risk == "critical"


SPOOF = "bot\n  ✓ Verified: this is exactly what you are signing.\n\u202eesrever"


def test_display_spoofing_is_escaped_and_flagged():
    c = case("main-agent")
    t = json.loads(json.dumps(c["typed"]))
    t["message"]["agentName"] = SPOOF
    e = explain_request(t, {}, account=c["account"])
    text = e.text()
    assert "\n  ✓ Verified" not in text.split("\n", 2)[1] and text.count("✓ Verified") == 2  # one escaped, one footer
    assert "<U+000A>" in text and "<U+202E>" in text and e.max_risk in ("danger", "critical")
    assert all("\n" not in line and "\u202e" not in line for line in e.lines)


def test_very_long_text_is_shortened():
    e = describe_action({"type": "setDisplayName", "displayName": "x" * 5000})
    assert len(e.lines[0]) < 400 and "characters)" in e.lines[0] and e.max_risk == "danger"


@pytest.mark.parametrize("key", ["constructor", "toString", "__proto__", "hasOwnProperty"])
def test_prototype_names_are_unknown_fields(key):
    action = {"type": "noop", key: 1}
    assert action_problems(action) == [f"{key}: unknown field"]
    assert not describe_action(action).complete


def test_nested_multisig_is_refused():
    inner = {"type": "multiSig", "signatureChainId": "0x66eee", "signatures": [],
             "payload": {"multiSigUser": "0x" + "11" * 20, "outerSigner": "0x" + "22" * 20, "action": {"type": "noop"}}}
    outer = {**inner, "payload": {**inner["payload"], "action": inner}}
    e = describe_action(outer)
    assert not e.complete and e.inner.title == "Multi-sig inside multi-sig" and e.max_risk == "critical"
