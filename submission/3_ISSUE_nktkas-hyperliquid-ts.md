**Repo:** nktkas/hyperliquid (the TypeScript SDK most JS apps and wallets use)
**Title:** Feature offer: clear signing (explain + verify a signing request before it is signed)

---

Would you take a `signing/explain` module, or prefer a separate package?

It takes the EIP-712 request plus the action and nonce, and returns a plain-words description with risk flags. It's marked verified only when four things hold: the envelope is exactly Hyperliquid's, the action hashes to `connectionId`, every field is in the action spec, and any nested multi-sig action passes the same checks. It never throws on bad input.

- The action spec is built from your type declarations (thank you, MIT), plus Hyperliquid's docs. Hyperliquid testnet confirms the shapes: 21/21 signatures recover on the server.
- It uses only viem and @msgpack/msgpack, and includes an EIP-1193 guard that blocks unverified Hyperliquid signatures before the wallet prompt.
- It's held byte-identical to a Python version (also proposed to the official Python SDK) over 210 SDK-captured and adversarial requests and ~20,000 fuzz cases.

Code: https://github.com/clearmetax/hl-clearsign/tree/main/ts. Happy to adapt it to your types and `canonicalize()` and open a PR.
