# Threat model: what "verified" proves, and what it doesn't

## The setting

A web app asks a wallet to sign a Hyperliquid request. For L1 actions (orders, cancels, leverage, vaults, TWAPs and more), the signed EIP-712 message holds only a hash, `connectionId`. The user can't read it. **The app is the adversary:** it may be phishing, compromised, or buggy.

## What `verified = true` means

All of these hold:

1. **The envelope is Hyperliquid's, exactly.**
   - L1: domain `{name: "Exchange", version: "1", chainId: 1337, verifyingContract: 0x0}` with no extra keys, the standard `EIP712Domain` and `Agent` field lists, and `source` set to `a` or `b`.
   - User-signed: the `HyperliquidSignTransaction` domain and the canonical field list for that primary type, with no extra, missing or reordered fields. Only the `type` and `signatureChainId` keys the official SDK adds are allowed, and both are checked: `type` must match the request, and `signatureChainId` must equal the domain chain ID.
2. **The described action is the signed action.** The action the app supplied hashes (msgpack, nonce, vault, expiry, and the multi-sig envelope when present) to the signed `connectionId`, or to the `multiSigActionHash` for multi-sig envelopes.
3. **The description is complete.** Every field of the action, at every depth, is in the action spec and has the right kind of value. An action carrying anything the preview can't show is never verified, even when its hash matches.
4. **Every nested action is checked the same way.** Each multi-sig inner action passes the same checks.

5. **What is shown can't fake other text.** Control, invisible and direction-override characters in app-controlled strings (names, codes, destinations) are shown as visible `<U+XXXX>` codes. Text over 300 characters is shortened. Either case adds a `danger` flag. A string can't add a fake "✓ Verified" line or reverse an address on screen.

When any check fails, the result is `verified = false` with a `critical` risk saying why. `explain_request` / `explainRequest` never throws; garbage in gives a critical, unverified result.

## Post-quantum `/core` requests

A `/core` payload carries the action itself, so `explain_core_payload` needs no app context. It's `verified` only when all of these hold:

- the payload is exactly `c, k, u, a, n, [e]`, in that order, and canonically encoded, meaning its bytes equal a re-encoding, so two byte strings can't share one description;
- the chain and user kind are known, the user is a lowercase address, and the nonce agrees with any nonce inside the action;
- the action passes the strict spec and is fully described.

`explain_core_request` also checks that the ECDSA signature recovers to the signer, that the signer is the user, and that any SLH-DSA signature verifies (pure mode, context `"Hyperliquid"`).

**Key-lock attack:** a `setAuthState` from an app can bind a key *the app* holds, with a perfectly valid proof of possession. After that, every action needs the app's co-signature. The proof is verified, but any key not in the wallet's `own_slh_keys` is flagged `danger`.

## What it does not prove

| Not covered | Why | What a wallet should do |
| --- | --- | --- |
| Whether the action is *wise* | It's a description, not advice | Show the risk flags: money leaving to another address, agents, leverage of 25x or more, multi-sig changes, off-chain sends |
| Asset names | Names come from `Meta`; a wrong `Meta` gives wrong names | Load `Meta` from Hyperliquid's `/info` API yourself, never from the app |
| That the account in `account` is the signer | It's only used to tell "to yourself" from "to someone else" | Pass the wallet's own address |
| Replay or nonce reuse | Hyperliquid's nonce rules handle this server-side | — |
| Mainnet post-quantum binding | Hyperliquid has published only the testnet key-message prefix | `key_message` refuses mainnet |
| Integers above 2^53 in TypeScript | `JSON.parse` loses precision | The hash then fails to match, so the result is **unverified** (fails safe) |
| Action types added after the spec | Unknown types are treated as opaque | They're reported critical and unverified until the spec is updated (fails safe) |

## Evidence

| Check | Result |
| --- | --- |
| Requests captured from the official Python SDK's real signing path (`tests/test_against_sdk.py`) | Descriptions and digests match; the signer recovers |
| Hyperliquid **testnet** with a fresh unfunded key (`tools/live_check.py`): 15 L1 and 6 user-signed actions | 21/21 hashes match what the server recovers, including spec-only actions the SDK can't produce |
| Adversarial corpus: hidden fields, wrong types, malformed actions, unknown types, extra domain keys, wrong version or chain ID, extra message or type keys, mismatched `type` or `signatureChainId` | All critical and unverified |
| Schema-driven fuzzing: 700 valid, 889 tampered and 250 garbage requests (committed), plus 18,391 more over 10 seeds | Every valid one verifies, no tampered or garbage one does, nothing throws |
| Python vs TypeScript | Identical JSON and text on all 210 corpus cases and all ~20,000 fuzz cases |
| Live meta | Python and TypeScript build identical asset and token maps from mainnet (949 assets) |
| `/core` conformance | Both languages reproduce every vector in `hyperliquid-dex/slh-auth-example`: payloads, ECDSA digests and r/s/v, request JSON, SLH-DSA signature hashes |
| `/core` live | Testnet names our throwaway address as the ECDSA signer it recovered from our payload digest |
| Hostile fuzzing | Spoofing strings, prototype names (`constructor`, `__proto__`…) and hostile field insertions: ~24,000 more cases, 0 mismatches, every hostile insertion rejected |
| `/core` corpus | 145 requests and payloads (valid, tampered, garbage, non-canonical, key-for-another-address): identical in both languages |

## Spec provenance

`spec/actions.json` is built by `tools/build_spec.py` from three sources:

- the official SDK's EIP-712 field lists;
- the `@nktkas/hyperliquid` type declarations (MIT), parsed as text with no code executed;
- documented additions from Hyperliquid's exchange-endpoint docs, such as builder sub-fees.

Every action the official SDK produces passes it, and the testnet check confirms the spec-only shapes against the live server.
