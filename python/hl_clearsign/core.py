"""Hyperliquid's `/core` signing path (testnet, Dec 2026): ECDSA + optional SLH-DSA-SHA2-128s, and clear signing.

Mirrors hyperliquid-dex/slh-auth-example (src/signing.rs) and reproduces its test vectors byte for byte:

* payload  = MessagePack map {c: chain, k: user kind, u: user, a: action, n: nonce, [e: expiresAfter]}, in that order
* ECDSA    signs keccak256(0x19 || "Hyperliquid" || payload)
* SLH-DSA  signs the payload itself: FIPS 205 pure interface, context "Hyperliquid"
* setAuthState carries the new public key and its signature of 0x01, 0x02 (testnet) and the signer's address

Unlike EIP-712 L1 actions, the payload *is* the action, so a wallet can read and check it with no help from the app:
``explain_core_payload(payload)`` decodes it, rejects any non-canonical encoding, checks the action against the spec
and describes it. ``explain_core_request(request)`` also checks both signatures of a finished request.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any

import msgpack
from eth_account import Account
from eth_keys import keys
from eth_utils import keccak

from .explain import CRITICAL, DANGER, INFO, Explanation, Risk, _ms, describe_action, sanitize
from .meta import Meta

SLH_CONTEXT = b"Hyperliquid"
ECDSA_PREFIX = b"\x19Hyperliquid"
SLH_SIGNATURE_LEN = 7856
KEY_MESSAGE_PREFIX = {"Testnet": b"\x01\x02"}  # mainnet value not published
USER_KINDS = {"m": "your own account"}  # the only kind the official example uses
_ADDR = re.compile(r"^0x[0-9a-f]{40}$")


class CoreError(ValueError):
    pass


# ------------------------------------------------------------------------------------------- encoding

def _to_wire(action: dict[str, Any]) -> dict[str, Any]:
    """JSON form -> MessagePack form: the only binary field is setAuthState.slh.s (base64 in JSON)."""
    if action.get("type") == "setAuthState" and isinstance(action.get("slh"), dict):
        slh = dict(action["slh"])
        if isinstance(slh.get("s"), str):
            slh["s"] = base64.b64decode(slh["s"], validate=True)
        return {**action, "slh": slh}
    return action


def _to_json(action: Any) -> Any:
    """MessagePack form -> JSON form (bytes become base64, as in the JSON request)."""
    if isinstance(action, bytes):
        return base64.b64encode(action).decode()
    if isinstance(action, dict):
        return {k: _to_json(v) for k, v in action.items()}
    if isinstance(action, list):
        return [_to_json(v) for v in action]
    return action


def encode_payload(action: dict[str, Any], user: str, nonce: int, expires_after: int | None = None,
                   chain: str = "Testnet", user_kind: str = "m") -> bytes:
    """What both keys sign. ``action`` is in JSON form, with its fields in the order they are sent."""
    payload: dict[str, Any] = {"c": chain, "k": user_kind, "u": user.lower(), "a": _to_wire(action), "n": nonce}
    if expires_after is not None:
        payload["e"] = expires_after
    return msgpack.packb(payload, use_bin_type=True)


def ecdsa_digest(payload: bytes) -> bytes:
    return keccak(ECDSA_PREFIX + payload)


# ------------------------------------------------------------------------------------------- keys and signing

def _slh_pure(msg: bytes) -> bytes:
    return b"\x00" + bytes([len(SLH_CONTEXT)]) + SLH_CONTEXT + msg


def slh_sign(message: bytes, secret_key: bytes, deterministic: bool = False) -> bytes:
    """SLH-DSA-SHA2-128s, FIPS 205 pure interface, context "Hyperliquid". Randomized unless ``deterministic``."""
    from slhdsa.lowlevel.parameters import sha2_128s as par
    from slhdsa.lowlevel.slhdsa import sign as _sign

    if len(secret_key) != 64:
        raise CoreError("SLH-DSA-SHA2-128s secret keys are 64 bytes")
    sk = (secret_key[:16], secret_key[16:32], secret_key[32:48], secret_key[48:64])
    return _sign(_slh_pure(message), sk, par, randomize=not deterministic)


def slh_verify(message: bytes, signature: bytes, public_key: bytes) -> bool:
    from slhdsa.lowlevel.parameters import sha2_128s as par
    from slhdsa.lowlevel.slhdsa import verify as _verify

    if len(signature) != SLH_SIGNATURE_LEN or len(public_key) != 32:
        return False
    try:
        return bool(_verify(_slh_pure(message), signature, (public_key[:16], public_key[16:]), par))
    except Exception:  # malformed input is simply "not valid"
        return False


def key_message(address: str, chain: str = "Testnet") -> bytes:
    if chain not in KEY_MESSAGE_PREFIX:
        raise CoreError(f"SLH-DSA keys are not available on {chain}")
    return KEY_MESSAGE_PREFIX[chain] + bytes.fromhex(address.lower().removeprefix("0x"))


def set_auth_state(public_key: bytes | None, secret_key: bytes | None = None, signer: str | None = None,
                   chain: str = "Testnet", deterministic: bool = False) -> dict[str, Any]:
    """``setAuthState`` action: set a key (prove possession by signing the key message) or clear it (None)."""
    if public_key is None:
        return {"type": "setAuthState", "slh": None}
    if secret_key is None or signer is None:
        raise CoreError("setting a key needs its secret key and the signer address")
    sig = slh_sign(key_message(signer, chain), secret_key, deterministic)
    return {"type": "setAuthState", "slh": {"p": "0x" + public_key.hex(), "s": base64.b64encode(sig).decode()}}


def _rsv(digest: bytes, private_key: str | bytes) -> dict[str, Any]:
    s = Account.unsafe_sign_hash(digest, private_key)
    return {"r": hex(s.r), "s": hex(s.s), "v": s.v}


def sign_request(private_key: str | bytes, action: dict[str, Any], nonce: int, expires_after: int | None = None,
                 slh_secret_key: bytes | None = None, chain: str = "Testnet", deterministic: bool = False
                 ) -> dict[str, Any]:
    """The JSON body of a /core request for an action the key's address sends for itself."""
    signer = Account.from_key(private_key).address.lower()
    payload = encode_payload(action, signer, nonce, expires_after, chain)
    slh = None
    if slh_secret_key is not None:
        pk = slh_secret_key[32:64]
        slh = {"p": "0x" + pk.hex(), "s": base64.b64encode(slh_sign(payload, slh_secret_key, deterministic)).decode()}
    req: dict[str, Any] = {"a": action, "k": "m", "u": signer, "n": nonce}
    if expires_after is not None:
        req["e"] = expires_after
    req["A"] = {"1": {"S": signer, "e": _rsv(ecdsa_digest(payload), private_key), "s": slh}}
    return req


def _recover(digest: bytes, rsv: Any) -> str | None:
    try:
        v, r, s = int(rsv["v"]), int(rsv["r"], 16), int(rsv["s"], 16)
        sig = keys.Signature(vrs=(v - 27 if v >= 27 else v, r, s))
        return str(sig.recover_public_key_from_msg_hash(digest).to_checksum_address()).lower()
    except Exception:  # any malformed signature simply does not recover
        return None


# ------------------------------------------------------------------------------------------- clear signing

_CHAINS = {"Testnet": "Testnet", "Mainnet": "Mainnet"}


def decode_payload(payload: bytes) -> dict[str, Any]:
    """Strict decode: a MessagePack map with exactly c, k, u, a, n and optional e, in that order, canonically
    encoded (re-encoding gives the same bytes), with string keys only."""
    try:
        obj = msgpack.unpackb(payload, raw=False, strict_map_key=True, use_list=True)
    except Exception as exc:
        raise CoreError("not valid MessagePack") from exc
    if not isinstance(obj, dict) or list(obj) not in (["c", "k", "u", "a", "n"], ["c", "k", "u", "a", "n", "e"]):
        raise CoreError("payload fields must be c, k, u, a, n and optionally e, in that order")
    if msgpack.packb(obj, use_bin_type=True) != payload:
        raise CoreError("payload is not canonically encoded")
    return obj


def explain_core_payload(payload: bytes, meta: Meta | None = None, account: str | None = None,
                         own_slh_keys: list[str] | None = None) -> Explanation:
    """Describe exactly what a /core payload does. Never raises. ``verified`` means: canonical encoding, a known
    chain and user kind, and an action that matches the spec and was fully described.

    ``own_slh_keys``: SLH-DSA public keys the wallet itself holds (e.g. derived per ERC-8499). Adding any other key is
    flagged as dangerous: whoever holds it must co-sign every future action of the account."""
    try:
        p = decode_payload(payload)
    except CoreError as exc:
        e = Explanation("unknown", "Unreadable Hyperliquid payload", opaque=True, signing_kind="core")
        e.risks.append(Risk(CRITICAL, f"This payload cannot be read safely ({exc}). Do not sign it."))
        return e
    action = _to_json(p["a"])
    user = p["u"]
    e = describe_action(action, meta, account=user if isinstance(user, str) else account)
    e.signing_kind = "core"
    problems: list[str] = []
    chain = p["c"]
    e.network = _CHAINS.get(chain, f"unknown chain {chain!r}") if isinstance(chain, str) else f"unknown chain {chain!r}"
    if not isinstance(chain, str) or chain not in _CHAINS:
        problems.append(f"unknown chain {chain!r}")
    kind = p["k"]
    if not isinstance(kind, str) or kind not in USER_KINDS:
        problems.append(f"unknown user kind {kind!r}")
    if not isinstance(user, str) or not _ADDR.match(user):
        problems.append("user is not a lowercase address")
    nonce = p["n"]
    if isinstance(nonce, bool) or not isinstance(nonce, int) or nonce < 0:
        problems.append("nonce is not a non-negative integer")
    if "e" in p and (isinstance(p["e"], bool) or not isinstance(p["e"], int)):
        problems.append("expiresAfter is not an integer")
    if isinstance(action, dict) and isinstance(action.get("nonce"), int) and action["nonce"] != nonce:
        problems.append("the action's own nonce differs from the request nonce")
    if not problems and isinstance(action, dict) and action.get("type") == "setAuthState" and isinstance(action.get("slh"), dict):
        problems += _check_new_key(action["slh"], user, chain, own_slh_keys, e)
    if problems:
        e.risks.append(Risk(CRITICAL, f"Not a standard Hyperliquid payload: {'; '.join(problems)}."))
    else:
        e.lines.insert(0, f"Signed by {user} for {USER_KINDS[kind]}")
        if "e" in p:
            e.lines.append(f"Expires {_ms(p['e'])}")
    if not e.complete:
        e.risks.append(Risk(CRITICAL, "The action in this payload could not be fully described. Reject."))
    e.verified = not problems and e.complete
    e.digest = "0x" + ecdsa_digest(payload).hex()
    return sanitize(e)


def _check_new_key(slh: dict[str, Any], user: str, chain: str, own: list[str] | None, e: Explanation) -> list[str]:
    try:
        pk = binascii.unhexlify(str(slh.get("p", "")).removeprefix("0x"))
        sig = base64.b64decode(str(slh.get("s", "")), validate=True)
        ok = slh_verify(key_message(user, chain), sig, pk)
    except (ValueError, binascii.Error, CoreError):
        ok = False
    if not ok:
        return ["the new key's proof of possession is not valid for this account"]
    mine = {k.lower() for k in own or []}
    if str(slh.get("p")).lower() in mine:
        e.risks.append(Risk(INFO, "This is one of your own quantum-safe keys."))
    else:
        e.risks.append(Risk(DANGER, "Only add a key you created yourself: whoever holds this key must co-sign every "
                                    "future action of this account, so a key from someone else can lock you out."))
    return []


def explain_core_request(request: Any, meta: Meta | None = None, own_slh_keys: list[str] | None = None) -> Explanation:
    """Check a finished /core request: payload as above, plus the ECDSA signer and the SLH-DSA signature."""
    try:
        return sanitize(_explain_core_request(request, meta, own_slh_keys))
    except Exception:  # never raise
        e = Explanation("unknown", "Malformed Hyperliquid request", opaque=True, signing_kind="core")
        e.risks.append(Risk(CRITICAL, "This request is malformed and cannot be checked. Do not send it."))
        return e


def _explain_core_request(request: Any, meta: Meta | None, own_slh_keys: list[str] | None) -> Explanation:
    if not isinstance(request, dict) or set(request) - {"a", "k", "u", "n", "e", "A"} or not {"a", "k", "u", "n", "A"} <= set(request):
        raise CoreError("bad request")
    auth = request["A"]
    if not isinstance(auth, dict) or list(auth) != ["1"] or not isinstance(auth["1"], dict):
        raise CoreError("unknown auth type")
    a1 = auth["1"]
    payload = encode_payload(request["a"], request["u"], request["n"], request.get("e"), "Testnet", request["k"])
    e = explain_core_payload(payload, meta, own_slh_keys=own_slh_keys)
    signer = a1.get("S")
    if signer != request["u"]:
        e.verified = False
        e.risks.append(Risk(CRITICAL, "The signer is not the account the request acts for."))
    rec = _recover(ecdsa_digest(payload), a1.get("e"))
    if rec is None or rec != str(signer).lower():
        e.verified = False
        e.risks.append(Risk(CRITICAL, "The ECDSA signature does not belong to the signer."))
    slh = a1.get("s")
    if slh is None:
        e.lines.append("Signed with the ECDSA key only (no quantum-safe key set)")
    else:
        try:
            pk = binascii.unhexlify(str(slh["p"]).removeprefix("0x"))
            sig = base64.b64decode(slh["s"], validate=True)
        except (KeyError, TypeError, ValueError, binascii.Error):
            pk, sig = b"", b""
        if slh_verify(payload, sig, pk):
            e.lines.append(f"Also signed with quantum-safe key {slh['p']}")
        else:
            e.verified = False
            e.risks.append(Risk(CRITICAL, "The SLH-DSA signature is not valid for this payload and key."))
    return e


__all__ = [
    "CoreError", "decode_payload", "ecdsa_digest", "encode_payload", "explain_core_payload", "explain_core_request",
    "key_message", "set_auth_state", "sign_request", "slh_sign", "slh_verify",
]
