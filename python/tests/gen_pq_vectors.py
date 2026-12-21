"""Writes ../vectors/pq_seed_derivation.json (shared by the Python and TypeScript tests)."""
import hashlib, json, pathlib
import sys; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from hl_clearsign import pq

CASES = [
    ("abandon " * 23 + "art", "", 0),  # ERC-8499 test root (fingerprint 35d10f26)
    ("abandon " * 11 + "about", "", 0),
    ("abandon " * 11 + "about", "", 1),
    ("abandon " * 11 + "about", "TREZOR", 0),
    ("legal winner thank year wave sausage worth useful legal winner thank yellow", "", 0),
    ("zoo " * 23 + "vote", "", 7),
]
MSG = bytes.fromhex("81fe58bfea273966df92df3e960e0fa69abc2320b8450917c76b79cab6a1f70b")  # an EIP-712 digest from the corpus
out = []
for mn, pw, acct in CASES:
    seed = pq.mnemonic_to_seed(mn.strip(), pw)
    s48 = pq.keygen_seed(seed, acct)
    pk, sk = pq.keypair_from_seed48(s48)
    sig = pq.sign_digest(MSG, sk)
    assert pq.verify(MSG, sig, pk)
    out.append({"mnemonic": mn.strip(), "passphrase": pw, "account": acct, "bip39Seed": seed.hex(),
                "keygenSeed": s48.hex(), "publicKey": pk.hex(), "secretKey": sk.hex(),
                "message": MSG.hex(), "signatureSha256": hashlib.sha256(sig).hexdigest()})
out[0]["signature"] = pq.sign_digest(MSG, bytes.fromhex(out[0]["secretKey"])).hex()
p = pathlib.Path(__file__).resolve().parents[2] / "vectors" / "pq_seed_derivation.json"
root = ("abandon " * 23 + "art").strip()
p.write_text(json.dumps({
    "scheme": "SLH-DSA-SHA2-128s (FIPS 205, pure, empty context, deterministic)",
    "kdf": "ERC-8499 HBKD/v1: HKDF-SHA512(salt='HBKD/v1'), info = 0x01||be32(account)||be16(48)||len8||'SLH-DSA-SHA2-128s'",
    "erc8499KnownAnswers": {
        "hbkdV1Fingerprint": {"mnemonic": root, "passphrase": "", "fingerprint": "35d10f26"},
        "slip0028MlDsa65": {"mnemonic": root, "passphrase": "",
                            "labels": ["SLIP-0028", "60", "0", "mldsa65-v1", "ML-DSA-65", "0", "seed"],
                            "seed": "3607a3f883476a9e941a7a2f63af5d04db4f750722d02423d45336973724b885",
                            "publicKeySha256": "a42e7b65ed5a5823dafcebe88e8727856d3faa92eac410a1a6e763e0444abb2e"}},
    "status": "Key derivation per ERC-8499 (Draft). Signed message is a placeholder until Hyperliquid publishes its binding format.",
    "cases": out}, indent=1))
print("wrote", len(out), "vectors to", p)
