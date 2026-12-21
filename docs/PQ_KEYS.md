# Proposal: derive Hyperliquid post-quantum keys from the user's seed phrase, per ERC-8499

## Context

- Hyperliquid's post-quantum testnet (Dec 2026) lets an address bind a second SLH-DSA-SHA2-128s key on HyperCore. After that, both keys sign every action. Signatures are 7,856 bytes.
- Hyperliquid plans a technical proposal for Q1 2027 and has said it wants to stay compatible with the post-quantum standards Ethereum and the wider EVM ecosystem adopt.
- If the SLH-DSA key is random, every user needs a **second backup**. Most people won't make one, so lost devices become lost accounts.

## Proposal

Derive the SLH-DSA key from the BIP-39 seed the user already has, using **ERC-8499** (Hash-Based Key Derivation from BIP-39, Draft, Nov 2026). Then:

- one backup still recovers everything;
- any ERC-8499 wallet derives the same Hyperliquid PQ key from the same phrase, so users can move between wallets;
- the key never passes through secp256k1. A quantum computer that recovers a user's ECDSA key from its public key learns nothing about the PQ key, because both sit below the seed behind one-way hashes.

## Construction (ERC-8499 HBKD/v1, the revision with a published SLH-DSA vector)

```
S    = BIP39-Seed(mnemonic, passphrase)                       64 bytes
R    = HKDF-Extract-SHA512(salt = "HBKD/v1", IKM = S)
info = 0x01 || be32(account) || be16(48) || len8(name) || name, name = "SLH-DSA-SHA2-128s"
seed = HKDF-Expand-SHA512(R, info, 48)
SK.seed, SK.prf, PK.seed = seed[0:16], seed[16:32], seed[32:48]
(pk, sk) = FIPS 205 slh_keygen_internal(SK.seed, SK.prf, PK.seed)       pk = PK.seed || PK.root
```

Suggested mapping: **ERC-8499 account `i` = the user's Hyperliquid account `i`**, i.e. account 0 for the address at BIP-44 `m/44'/60'/0'/0/0`.

## Verification

| Check | Result |
| --- | --- |
| ERC-8499 HBKD/v1 test root ("abandon ×23 art", no passphrase): account-0 SLH-DSA-SHA2-128s fingerprint | `35d10f26`, matches the ERC |
| ERC-8499 SLIP-0028 revision ML-DSA-65 vector (seed and SHA-256 of public key) | matches |
| Python (`slhdsa`) vs TypeScript (`@noble/post-quantum`): keys and deterministic signatures for 6 phrases | byte-identical |
| Signature verifies; flipped bit or wrong message fails | yes |
| BIP-39 Trezor reference seed; HKDF RFC 5869 case 1 | yes |

Vectors: [`vectors/pq_seed_derivation.json`](../vectors/pq_seed_derivation.json).

## Binding the key on Hyperliquid (published Dec 20, 2026)

Hyperliquid's `hyperliquid-dex/slh-auth-example` defines the testnet `/core` path, implemented here in `hl_clearsign.core` / `hl-clearsign/core`:

- **Payload:** MessagePack `{c: chain, k: user kind, u: user, a: action, n: nonce, [e: expiresAfter]}`.
- **ECDSA:** signs `keccak256(0x19 || "Hyperliquid" || payload)`.
- **SLH-DSA:** signs the payload itself, using FIPS 205 pure mode with the context `"Hyperliquid"`.
- **Binding:** a `setAuthState` action holds the public key and its proof of possession, a signature over `0x01 0x02 || address` on testnet.

Both of our implementations reproduce that repository's test vectors byte for byte.

The full flow from a seed phrase:

```python
from hl_clearsign import core, pq
bind = pq.bind_from_seed(phrase, my_address)               # setAuthState for the ERC-8499 key
req  = core.sign_request(ecdsa_key, bind, nonce)            # send to POST /core
...
req  = core.sign_request(ecdsa_key, action, nonce, slh_secret_key=pq.secret_key(phrase))  # every later action
core.explain_core_request(req, own_slh_keys=[pq.public_key_hex(phrase)])                   # wallet-side check
```

## Open points for Hyperliquid

1. **Which ERC-8499 revision.** The draft moved from HBKD/v1 labels to SLIP-0028 key paths in December 2026. Once the authors publish SLH-DSA vectors for the newer revision, the key type label can be pinned. `slip0028_key()` / `slip0028Key()` already implement that revision's derivation.
2. **Mainnet key message.** `0x01 0x02` is the testnet prefix; the mainnet value isn't published, so `key_message` refuses mainnet.
3. **Account mapping.** As above, or a Hyperliquid-specific application label. Fixing it now avoids wallets choosing different ones.

## API

Python: `hl_clearsign.pq.derive(mnemonic, passphrase="", account=0) -> (public_key, secret_key)`, plus `keygen_seed`, `fingerprint`, `slip0028_key`, `sign`, `verify`, `sign_digest`.

TypeScript: `hl-clearsign/pq`, with `derive`, `keygenSeed`, `fingerprint`, `slip0028Key`, `sign`, `verify`, `signDigest`, `publicKeyHex`, `bindFromSeed`.

Python also has `public_key_hex`, `bind_from_seed` and `secret_key`.
