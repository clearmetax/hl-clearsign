**Repo:** hyperliquid-dex/hyperliquid-python-sdk
**Branch:** `clear-signing`
**Title:** Add clear signing: plain-words, hash-verified descriptions of every signing request

---

## Why

L1 actions are signed as an EIP-712 `Agent` message that holds only `connectionId`. A wallet asked to sign one can't show the user what it does, so a malicious front end can show one thing and request a signature for another. Wallets have been asked to show human-readable payloads. This gives them, and any SDK user, a tested way to do it.

## What

New module `hyperliquid/utils/clear_sign/`. No new dependencies; it reuses `signing.action_hash`.

```python
from hyperliquid.utils.clear_sign import Meta, explain_request

meta = Meta.from_info(info)
e = explain_request(typed_data, {"action": action, "nonce": nonce}, meta=meta, account=address)
print(e.text())
# Place 1 order  [Mainnet]
#   • Buy 0.01 BTC perp — limit $97,000, good until cancelled ≈ $970
#   ✓ Verified: this is exactly what you are signing.
```

`e.verified` is true only when all of these hold:

- **The envelope is exactly Hyperliquid's.** For L1: the domain, the `Agent` fields and `source`, with no extra keys. For user-signed: the canonical field list for the primary type, with `type` and `signatureChainId` cross-checked.
- **The action matches the signature.** It hashes to `connectionId`, or to `multiSigActionHash` for multi-sig envelopes, with vault and expiry included.
- **The description is complete.** Every field of the action is in the action spec and has the right kind of value, so a hash-matching action can't carry something the user wasn't shown.

Beyond that:

- **Coverage:** 60 action types, from orders (TP/SL, builder and sub-builder fees) to TWAPs, transfers, cross-chain sends, vaults, borrow/lend, staking, prediction-market outcomes, multi-sig and deployer actions. Unknown types are critical, not guessed.
- **Never throws:** malformed input gives a critical, unverified result.
- **Accept / warn / block:** `e.verified`, `e.complete` and `e.max_risk` give a wallet one simple rule.

## Tests

`tests/clear_sign_test.py` has 18 tests that drive the SDK's real signing path:

- the description and digest match what the SDK signed, and the signer recovers;
- tampered, blind, extra-field and hidden-field requests are rejected;
- multi-sig envelopes verify;
- every known action type is described, malformed input never raises, and control or direction-override characters in app-supplied text are escaped (no forged "✓ Verified" lines);
- `USER_SIGNED_SCHEMAS` still equals the SDK's `*_SIGN_TYPES`, so field lists can't drift.

The full suite passes. black, isort, pyupgrade (py39+), flake8, bandit and mypy are clean; pylint scores 10.00. The new tests also pass on Python 3.9.

Beyond this PR, the standalone project checks the same code against Hyperliquid **testnet**: 21/21 actions, signed by a fresh unfunded key, recover to our signer on the server. It also runs ~20,000 schema-driven fuzz cases. Every valid one verifies, and no tampered or garbage one does.

`examples/clear_sign_preview.py` shows a verified order, a blind request, and an app lying about size, against live mainnet meta.

## Notes

- This PR is generated from the standalone project (https://github.com/clearmetax/hl-clearsign) by `tools/build_sdk_pr.py`, so the two can't drift. The project also has a TypeScript port held byte-identical to this module, an EIP-1193 wallet guard, and a threat model (`docs/THREAT_MODEL.md`).
- Action shapes beyond what this SDK produces come from `@nktkas/hyperliquid`'s type declarations (MIT, parsed as text) and Hyperliquid's docs. The testnet check confirms them against the live server.
- Prior art: tyrasz/signing-preview previews HyperCore actions in TypeScript. This PR puts the capability in the official SDK, adds the completeness check, and tests against this SDK's own signing code.
- Happy to rename, trim scope, or restructure.
