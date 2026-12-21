**Where:** Hyperliquid Discord (builders / developer channel), and/or as an issue on hyperliquid-dex/hyperliquid-python-sdk
**Title:** Proposal: derive the post-quantum key from the user's seed phrase (ERC-8499), with test vectors

---

The PQ testnet binds a second SLH-DSA-SHA2-128s key to an address. If that key is random, every user needs a second backup, and most won't make one.

You've said you want to stay compatible with the post-quantum standards the EVM ecosystem adopts. **ERC-8499** (Draft) is the Ethereum proposal for deriving hash-based PQ keys from a BIP-39 phrase without any elliptic-curve step. Adopting it for the PQ key would mean:

- one backup still recovers everything;
- any ERC-8499 wallet derives the same Hyperliquid PQ key from the same phrase;
- a quantum break of the secp256k1 key reveals nothing about the PQ key.

I've implemented it in Python and TypeScript and verified it:

- matches the ERC's published test-root fingerprint (`35d10f26`) and its ML-DSA-65 vector;
- two independent SLH-DSA libraries (`slhdsa`, `@noble/post-quantum`) give byte-identical keys and signatures;
- vectors: https://github.com/clearmetax/hl-clearsign/tree/main/vectors/pq_seed_derivation.json; write-up: https://github.com/clearmetax/hl-clearsign/tree/main/docs/PQ_KEYS.md.

It's wired into the `/core` flow from `slh-auth-example`: `bind_from_seed(phrase, address)` builds the `setAuthState`, and every later request is dual-signed with the seed-derived key. Our `/core` implementation reproduces your `tests.rs` vectors byte for byte, and a wallet can pass its derived keys as "own" so that binding anyone else's key gets flagged.

Three things would let wallets ship this consistently:

1. Confirm ERC-8499 (and which revision) for the HyperCore PQ key.
2. Account mapping: ERC-8499 account `i` ↔ the address at `m/44'/60'/0'/0/i`?
3. The mainnet key-message prefix (testnet is `0x01 0x02`).
