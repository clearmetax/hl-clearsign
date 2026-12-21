# hl-clearsign

**See exactly what a Hyperliquid signature does before you sign it, and get a quantum-safe key from the seed phrase you already have.**

An open-source contribution for Hyperliquid, built to go upstream into the official SDK.

## The problem

Most Hyperliquid actions (orders, cancels, leverage, TWAPs, vault and sub-account moves) are signed as an EIP-712 `Agent` message that holds just one hash, `connectionId`. A wallet asked to sign it can't tell a $50 limit order from anything else. A phishing site can show one thing and ask for a signature that does another.

## What this does

**1. Clear signing for every HyperCore action.** Give it the signing request plus the action the app says it's signing:

```
Place 2 orders  [Mainnet]
  • Buy 2 SOL perp — limit $150, good until cancelled ≈ $300
  • Sell 2 SOL perp (reduce-only / close) — Take-profit: when price reaches $168, limit $170 ≈ $340
  • Take-profit/stop-loss attached to these orders
  ✓ Verified: this is exactly what you are signing.
```

`verified` means four things: the envelope is exactly Hyperliquid's, the action hashes to what's signed, every field of the action is one the preview can show, and the same holds for any nested multi-sig action. An app that lies, tampers, or hides a field gets caught:

```
Unreadable 'order' action  [Mainnet]
  • orders[0].x: unknown field
  ! CRITICAL: This request contains things this preview cannot show or check (orders[0].x: unknown field). Do not sign unless you fully trust the app.
  ! CRITICAL: The signature matches, but the action could not be fully described. Reject.
  ✗ NOT VERIFIED: this description does not prove what you would be signing.
```

It covers all **60 action types** in the spec (`spec/actions.json`) and **18 user-signed request types**. Highlights:

- orders: limit, TP/SL, front-end market, builder and sub-builder fees;
- TWAP orders and cancels, modify, leverage, margin top-ups;
- sends, cross-chain sends with contract data, withdrawals;
- vault create, modify and distribute, sub-accounts, borrow/lend;
- staking and links, prediction-market outcomes, request weight, referrals;
- multi-sig conversion and both co-sign envelopes, HIP-3 markets, deployer/validator actions.

Risk flags are attached to everything that matters. Unknown types are never guessed.

**2. A drop-in wallet guard** (`hl-clearsign/guard`). Wrap any EIP-1193 provider: unverified Hyperliquid signatures are blocked before the wallet sees them, dangerous ones go to a confirm hook, and everything else passes through untouched.

```ts
import { wrapProvider } from "hl-clearsign/guard";
const provider = wrapProvider(window.ethereum, { meta: () => Meta.fromApi(), confirm: (e) => window.confirm(e.text()) });
```

**3. Post-quantum `/core` signing and clear signing.** Hyperliquid's testnet `/core` path (Dec 20, 2026) signs a MessagePack payload that *is* the action, with ECDSA plus an optional SLH-DSA-SHA2-128s key. `hl_clearsign.core` / `hl-clearsign/core` reproduces Hyperliquid's official vectors byte for byte, signs requests, binds keys, and lets a wallet read any payload with no app help:

```
Add quantum-safe key  [Testnet]
  • Signed by 0x1a642f0e3c3af545e7acbd38b07251b3990914f1 for your own account
  • SLH-DSA-SHA2-128s public key 0xabab…57bde6
  • From now on every action needs a signature from both keys
  ! WARN: Back up the quantum-safe secret key first: without it this account cannot act, including to remove the key.
  ! DANGER: Only add a key you created yourself: whoever holds this key must co-sign every future action of this account, so a key from someone else can lock you out.
```

**4. Post-quantum keys from the existing seed phrase, per ERC-8499.** Hyperliquid's PQ testnet binds a second SLH-DSA-SHA2-128s key. ERC-8499 derives one from the BIP-39 phrase with no elliptic-curve step. This package implements it, checks it against the ERC authors' own vectors, and wires it into the `/core` flow (`pq.bind_from_seed`, `pq.secret_key`). See [docs/PQ_KEYS.md](docs/PQ_KEYS.md).

## Evidence

| Check | Result |
| --- | --- |
| Live Hyperliquid **testnet** (`tools/live_check.py`, fresh unfunded key) | 21/21 actions: the server recovers our signer, so the hashes we verify are the ones Hyperliquid computes |
| Official SDK signing path | Descriptions and digests match; signers recover (106 real signatures checked with viem) |
| Adversarial corpus (hidden fields, wrong types, malformed actions, bad domains and chain IDs) | All critical and unverified |
| Schema-driven fuzzing | ~42,000 requests over 21 seeds, including hostile strings and hostile field names: every valid one verifies; no tampered or garbage one verifies; nothing throws |
| Python vs TypeScript | Byte-identical JSON and text on every corpus and fuzz case; identical live mainnet meta (949 assets) |
| SDK pull request | Built from this source by `tools/build_sdk_pr.py`; black, isort, pyupgrade, flake8, mypy, bandit clean, pylint 10/10; SDK suite passes; our tests pass on Python 3.9 |
| ERC-8499 | Matches the published test-root fingerprint `35d10f26` and the ML-DSA-65 vector |
| `/core` (post-quantum path) | Python and TypeScript reproduce every vector in `hyperliquid-dex/slh-auth-example`; testnet recovers our ECDSA signer from our payload digest |
| Display safety | Newlines, direction overrides, invisible characters and very long text are escaped or shortened and flagged; a request can't forge a "✓ Verified" line |
| Packaging | Wheel and sdist pass `twine check` and install cleanly (Python 3.10+); the npm tarball imports in a fresh project, typechecks under `node16` and `bundler`, and bundles for browsers (26 KB gzipped; 75 KB with `/core`) |

What "verified" does and doesn't prove: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Layout

| Path | What |
| --- | --- |
| `python/hl_clearsign/` | Python package: `explain_request`, `describe_action`, `action_problems`, `Meta`, hashing, `core` (/core), `pq` |
| `ts/src/` | TypeScript package: the same API, plus `guard.ts` (EIP-1193), `core.ts` (/core) and `pq.ts` |
| `spec/actions.json` | Action spec; `tools/build_spec.py` builds it and the generated Python/TS modules |
| `ts/test/corpus.json`, `ts/test/fuzz.json` | Shared corpora: expected output, produced by Python and checked in TypeScript |
| `vectors/` | PQ vectors (ERC-8499 known answers) and Hyperliquid's official `/core` vectors |
| `sdk-pr/` | Generated pull request for `hyperliquid-dex/hyperliquid-python-sdk` (+ `clear-signing.patch`) |
| `sdk-pr-src/` | The PR's tests and example |
| `tools/` | Spec builder, spec watcher (weekly CI), PR builder, live testnet check |
| `submission/` | Pull-request and issue texts |
| `.github/workflows/ci.yml` | Python 3.10–3.13, Node 20/22, PR build, optional live check |

## Use

Python:

```python
from hl_clearsign import Meta, explain_request

meta = Meta.from_api()                               # live asset names (perps, spot, HIP-3)
e = explain_request(typed_data, {"action": action, "nonce": nonce}, meta=meta, account=user)
print(e.text())
e.verified, e.complete, e.max_risk                   # accept / warn / block
```

TypeScript:

```ts
import { explainRequest, Meta } from "hl-clearsign";
const e = explainRequest(typedData, { action, nonce }, await Meta.fromApi(), account);
if (!e.verified) block(e.text());
```

How a wallet gets the action: [docs/WALLET_INTEGRATION.md](docs/WALLET_INTEGRATION.md).

## Run it

Windows: double-click `start.bat`. It uses Docker if Docker Desktop is running, otherwise local Python and Node. It runs every test suite and prints the demo.

```
docker build -t hl-clearsign .
docker run --rm hl-clearsign
```

Live testnet check (sends rejected requests from a fresh, unfunded key; nothing can execute):

```
python tools/live_check.py
```

## Prior art, and what's different

- **tyrasz/signing-preview** (TypeScript, MIT) also previews HyperCore L1 actions when the original action is supplied. This project goes further in four ways: it puts the capability inside the official SDK; it refuses hash-matching actions that carry fields the preview can't show; it holds two languages to byte-identical output; and it's checked against Hyperliquid's live testnet.
- **Ledger** clear-signs Hyperliquid trades on its device inside Ledger Wallet. That covers hardware users in Ledger's flow, not software wallets or the SDK.
- **@nktkas/hyperliquid** (TypeScript SDK, MIT) declares the action shapes the spec is built from. It's parsed as text; no code from it is executed.
- **ERC-8499** (Draft) defines the seed-phrase derivation in part 3. This project implements the standard; it doesn't invent a scheme.

## Limits

- `/core` is testnet-only. The mainnet key-message prefix isn't published, so binding on mainnet is refused. Live checks of SLH-DSA verification need a funded testnet account, because the server checks the deposit first; the official vectors cover SLH-DSA byte for byte.
- ERC-8499 is a Draft with two revisions. SLH-DSA derivation follows HBKD/v1, the revision with a published SLH-DSA vector.
- Real wallets haven't been tested accepting the extra `"hyperliquid"` field. The guard strips it before forwarding, so wrapped providers are unaffected.
- New Hyperliquid action types are reported as unknown (critical, unverified) until the spec is rebuilt.

MIT licensed.
