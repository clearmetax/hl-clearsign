import json, hashlib, pathlib
import pytest
from hl_clearsign import pq

V = json.loads((pathlib.Path(__file__).resolve().parents[2] / "vectors" / "pq_seed_derivation.json").read_text())


def test_hkdf_rfc5869_case1_sha256():
    prk = pq.hkdf_extract(bytes.fromhex("000102030405060708090a0b0c"), bytes([0x0b] * 22), hashlib.sha256)
    okm = pq.hkdf_expand(prk, bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42, hashlib.sha256)
    assert okm.hex() == ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                         "34007208d5b887185865")


def test_erc8499_hbkd_v1_fingerprint():
    ka = V["erc8499KnownAnswers"]["hbkdV1Fingerprint"]
    assert pq.fingerprint(pq.mnemonic_to_seed(ka["mnemonic"], ka["passphrase"])) == ka["fingerprint"] == "35d10f26"


def test_erc8499_slip0028_mldsa65_vector():
    ka = V["erc8499KnownAnswers"]["slip0028MlDsa65"]
    seed = pq.slip0028_key(pq.mnemonic_to_seed(ka["mnemonic"], ka["passphrase"]), ka["labels"])
    assert seed.hex() == ka["seed"]


def test_bip39_reference_seed():
    # Trezor BIP-39 reference vector
    assert pq.mnemonic_to_seed("abandon " * 11 + "about", "TREZOR").hex().startswith("c55257c360c07c72029aebc1b53c05ed")


@pytest.mark.parametrize("c", V["cases"], ids=lambda c: f"acct{c['account']}-{c['mnemonic'][:12]}")
def test_vectors(c):
    seed = pq.mnemonic_to_seed(c["mnemonic"], c["passphrase"])
    assert seed.hex() == c["bip39Seed"]
    assert pq.keygen_seed(seed, c["account"]).hex() == c["keygenSeed"]
    pk, sk = pq.derive(c["mnemonic"], c["passphrase"], c["account"])
    assert (pk.hex(), sk.hex()) == (c["publicKey"], c["secretKey"])


def test_signature_roundtrip_and_tamper():
    c = V["cases"][0]
    assert c["signature"]
    sk, pk, msg = (bytes.fromhex(c[k]) for k in ("secretKey", "publicKey", "message"))
    sig = pq.sign_digest(msg, sk)
    assert sig.hex() == c["signature"] and len(sig) == pq.SIGNATURE_BYTES
    assert hashlib.sha256(sig).hexdigest() == c["signatureSha256"]
    assert pq.verify(msg, sig, pk)
    assert not pq.verify(bytes(32), sig, pk)
    bad = bytearray(sig); bad[100] ^= 1
    assert not pq.verify(msg, bytes(bad), pk)


def test_accounts_and_passphrase_are_independent():
    keys = {c["publicKey"] for c in V["cases"]}
    assert len(keys) == len(V["cases"])


def test_rejects_bad_input():
    with pytest.raises(ValueError):
        pq.mnemonic_to_seed("abandon " * 12)
    with pytest.raises(ValueError):
        pq.keygen_seed(bytes(32))
    with pytest.raises(ValueError):
        pq.hbkd_info(-1, 48, "SLH-DSA-SHA2-128s")
    with pytest.raises(ValueError):
        pq.keygen_seed(bytes(64), 0, "RSA")
