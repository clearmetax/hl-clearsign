**Repo:** hyperliquid-dex/slh-auth-example (or the Hyperliquid Discord thread asking wallet developers for feedback)
**Title:** Wallet-side clear signing for /core payloads: decoder, checks, and a lock-out risk worth flagging

---

Thanks for the example. Here's feedback from the wallet side, with working code.

**1. /core payloads can be clear-signed without any help from the app.** Unlike EIP-712 L1 actions, the payload *is* the action. A wallet can decode it and show exactly what it does before producing the ECDSA signature over `keccak256(0x19 || "Hyperliquid" || payload)`. We implemented this in Python and TypeScript (`explain_core_payload` / `explainCorePayload`). It:

- requires exactly `c, k, u, a, n, [e]` in that order, and rejects any payload whose bytes differ from a canonical re-encoding, so two different byte strings can't show the same description;
- checks the action against a strict per-action spec, so no field is hidden from the user, and describes all 61 action types in plain words;
- checks chain, user kind, user address and nonce (including an action's own `nonce` against the request's).

**2. setAuthState can lock a user out, and wallets should say so.** The possession proof shows that *someone* holds the key, not that the user does. An app can bind a key it controls, after which every action of the account needs that app's co-signature. The decoder verifies the possession proof against `0x01 0x02 || address`. It flags any key the wallet doesn't recognise as its own as dangerous, and accepts a list of the wallet's own keys (for example, ones derived from the seed phrase per ERC-8499).

**3. Conformance.** Both implementations reproduce every vector in `src/signing/tests.rs` byte for byte: payloads, ECDSA digests, r/s/v, the documented request JSON, and the keccak hashes of the deterministic SLH-DSA signatures. A live testnet check with a fresh unfunded key confirms the server recovers our ECDSA signer from the payload digest.

**Questions:**

- What is the key-message prefix on mainnet (`0x01 0x02` is testnet)?
- Which user kinds will `k` take besides `m`?
- Will `/core` accept field orders other than the documented one?

Code and vectors: https://github.com/clearmetax/hl-clearsign/tree/main. Happy to contribute any of it upstream.
