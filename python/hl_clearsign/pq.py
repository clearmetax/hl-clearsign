"""Post-quantum (SLH-DSA) keys from the seed phrase a Hyperliquid user already has, per ERC-8499.

Hyperliquid's PQ testnet (Dec 2026) binds a second SLH-DSA-SHA2-128s key to an address, and Hyperliquid has
said it will stay compatible with the post-quantum standards Ethereum adopts. ERC-8499 is the Ethereum draft
for deriving hash-based post-quantum keys from a BIP-39 phrase without any elliptic-curve step, so a quantum
break of the secp256k1 key reveals nothing about the PQ key, and the user keeps one backup.

This module implements both published revisions of ERC-8499 and checks each against the authors' vectors:

* HBKD/v1 (merged as Draft 2026-11-27): R = HKDF-Extract-SHA512(salt="HBKD/v1", BIP39 seed);
  seed = HKDF-Expand-SHA512(R, 0x01 || be32(account) || be16(L) || len8(name) || name, L), L = 3n.
  SLH-DSA: SK.seed, SK.prf, PK.seed = seed[0:n], seed[n:2n], seed[2n:3n] -> FIPS 205 slh_keygen_internal.
  Verified: account-0 SLH-DSA-SHA2-128s fingerprint of the ERC's test root is 35d10f26.
* SLIP-0028 key paths (revision on eips.ethereum.org, Dec 2026): SLIP-0021 HMAC-SHA512 derivation along a
  label path m / "SLIP-0028" / "60" / account / account_type / scheme / key_index / input_labels.
  Verified: the ERC's ML-DSA-65 vector. Its SLH-DSA labels are not yet published in a form we could read,
  so this module does not guess them; `slip0028_key` gives the primitive.

`derive()` uses HBKD/v1 SLH-DSA-SHA2-128s, the only SLH-DSA path with a published vector today.

Using the key on Hyperliquid (testnet /core, Dec 2026) is in ``hl_clearsign.core``; ``bind_from_seed`` here builds the
``setAuthState`` action for a seed-derived key, and ``public_key_hex`` gives the key a wallet should recognise as its
own. ``sign``/``verify`` below use FIPS 205 pure mode with an *empty* context (ERC-8499 vectors); Hyperliquid's own
signatures use the context "Hyperliquid" (``core.slh_sign``).
"""

from __future__ import annotations

import hashlib
import hmac
import struct

HBKD_SALT = b"HBKD/v1"
PURPOSE_STATELESS = 0x01
SLH_DSA_N = {  # FIPS 205 parameter sets: name -> n (bytes)
    "SLH-DSA-SHA2-128s": 16, "SLH-DSA-SHAKE-128s": 16, "SLH-DSA-SHA2-128f": 16, "SLH-DSA-SHAKE-128f": 16,
    "SLH-DSA-SHA2-192s": 24, "SLH-DSA-SHAKE-192s": 24, "SLH-DSA-SHA2-192f": 24, "SLH-DSA-SHAKE-192f": 24,
    "SLH-DSA-SHA2-256s": 32, "SLH-DSA-SHAKE-256s": 32, "SLH-DSA-SHA2-256f": 32, "SLH-DSA-SHAKE-256f": 32,
}
HYPERLIQUID_KEY_TYPE = "SLH-DSA-SHA2-128s"
N = 16
PUBLIC_KEY_BYTES = 32
SECRET_KEY_BYTES = 64
SIGNATURE_BYTES = 7856


# --------------------------------------------------------------------------- primitives

def hkdf_extract(salt: bytes, ikm: bytes, h=hashlib.sha512) -> bytes:
    return hmac.new(salt, ikm, h).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int, h=hashlib.sha512) -> bytes:
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]), h).digest()
        out += block
        i += 1
    return out[:length]


def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    from mnemonic import Mnemonic

    words = " ".join(mnemonic.split())
    if not Mnemonic("english").check(words):
        raise ValueError("invalid BIP-39 mnemonic (bad word or checksum)")
    return Mnemonic.to_seed(words, passphrase)


# --------------------------------------------------------------------------- ERC-8499 HBKD/v1

def hbkd_root(bip39_seed: bytes) -> bytes:
    if len(bip39_seed) != 64:
        raise ValueError("expected the 64-byte BIP-39 seed")
    return hkdf_extract(HBKD_SALT, bip39_seed)


def hbkd_info(account: int, length: int, name: str, purpose: int = PURPOSE_STATELESS, tail: bytes = b"") -> bytes:
    if not 0 <= account < 2**32:
        raise ValueError("account must be 0 <= account < 2^32")
    nb = name.encode()
    if not 0 < len(nb) < 256 or not 0 < length < 2**16:
        raise ValueError("bad name or length")
    return bytes([purpose]) + struct.pack(">IH", account, length) + bytes([len(nb)]) + nb + tail


def keygen_seed(bip39_seed: bytes, account: int = 0, key_type: str = HYPERLIQUID_KEY_TYPE) -> bytes:
    """ERC-8499 HBKD/v1 stateless seed for an SLH-DSA key type: 3n bytes."""
    if key_type not in SLH_DSA_N:
        raise ValueError(f"unknown SLH-DSA key type {key_type!r}")
    length = 3 * SLH_DSA_N[key_type]
    return hkdf_expand(hbkd_root(bip39_seed), hbkd_info(account, length, key_type), length)


# --------------------------------------------------------------------------- ERC-8499 SLIP-0028 paths

def slip0028_key(bip39_seed: bytes, labels: list[str]) -> bytes:
    """SLIP-0021 symmetric derivation along a label path; returns the 32-byte key of the final node."""
    node = hmac.new(b"Symmetric key seed", bip39_seed, hashlib.sha512).digest()
    for label in labels:
        node = hmac.new(node[:32], b"\x00" + label.encode(), hashlib.sha512).digest()
    return node[32:]


# --------------------------------------------------------------------------- SLH-DSA-SHA2-128s

def keypair_from_seed48(seed48: bytes) -> tuple[bytes, bytes]:
    """FIPS 205 slh_keygen_internal(SK.seed, SK.prf, PK.seed). Returns (public_key 32B, secret_key 64B)."""
    from slhdsa.lowlevel.addresses import Address
    from slhdsa.lowlevel.parameters import sha2_128s as par
    from slhdsa.lowlevel.xmss import XMSS

    if len(seed48) != 3 * N:
        raise ValueError("expected 48 bytes")
    sk_seed, sk_prf, pk_seed = seed48[:N], seed48[N:2 * N], seed48[2 * N:]
    pk_root = XMSS(par).node(sk_seed, 0, par.h_m, pk_seed, Address(par.d - 1, 0))
    return pk_seed + pk_root, sk_seed + sk_prf + pk_seed + pk_root


def derive(mnemonic: str, passphrase: str = "", account: int = 0) -> tuple[bytes, bytes]:
    """SLH-DSA-SHA2-128s key pair for `account`, per ERC-8499 HBKD/v1."""
    return keypair_from_seed48(keygen_seed(mnemonic_to_seed(mnemonic, passphrase), account))


def fingerprint(bip39_seed: bytes) -> str:
    """ERC-8499: first 4 bytes of SHA-256 of account 0's SLH-DSA-SHA2-128s public key, as 8 hex digits."""
    pk, _ = keypair_from_seed48(keygen_seed(bip39_seed, 0))
    return hashlib.sha256(pk).hexdigest()[:8]


def _pure(msg: bytes, ctx: bytes = b"") -> bytes:
    if len(ctx) > 255:
        raise ValueError("context too long")
    return b"\x00" + bytes([len(ctx)]) + ctx + msg


def sign(msg: bytes, secret_key: bytes, deterministic: bool = True) -> bytes:
    from slhdsa.lowlevel.parameters import sha2_128s as par
    from slhdsa.lowlevel.slhdsa import sign as _sign

    sk = (secret_key[:16], secret_key[16:32], secret_key[32:48], secret_key[48:64])
    return _sign(_pure(msg), sk, par, randomize=not deterministic)


def verify(msg: bytes, signature: bytes, public_key: bytes) -> bool:
    from slhdsa.lowlevel.parameters import sha2_128s as par
    from slhdsa.lowlevel.slhdsa import verify as _verify

    try:
        return bool(_verify(_pure(msg), signature, (public_key[:16], public_key[16:]), par))
    except Exception:  # malformed input is simply "not valid"
        return False


def public_key_hex(mnemonic: str, passphrase: str = "", account: int = 0) -> str:
    """The SLH-DSA public key of ``account``, as Hyperliquid writes it (0x-hex): pass it as a wallet's own key."""
    return "0x" + derive(mnemonic, passphrase, account)[0].hex()


def bind_from_seed(mnemonic: str, signer: str, passphrase: str = "", account: int = 0, chain: str = "Testnet") -> dict:
    """``setAuthState`` action that binds this seed's SLH-DSA key to ``signer`` (testnet /core)."""
    from . import core

    pk, sk = derive(mnemonic, passphrase, account)
    return core.set_auth_state(pk, sk, signer, chain)


def secret_key(mnemonic: str, passphrase: str = "", account: int = 0) -> bytes:
    """64-byte SLH-DSA secret key, for ``core.sign_request(..., slh_secret_key=...)``. Keep it in memory only."""
    return derive(mnemonic, passphrase, account)[1]


def sign_digest(digest32: bytes, secret_key: bytes) -> bytes:
    """Empty-context signature of a 32-byte digest, kept for the cross-language vectors (not Hyperliquid's format)."""
    if len(digest32) != 32:
        raise ValueError("expected a 32-byte digest")
    return sign(digest32, secret_key)
