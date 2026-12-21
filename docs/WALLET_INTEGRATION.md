# Wallet integration: how a wallet learns what an L1 signature does

An L1 request reaches the wallet as `eth_signTypedData_v4` with this payload:

```json
{ "domain": {"name": "Exchange", "version": "1", "chainId": 1337, "verifyingContract": "0x0000000000000000000000000000000000000000"},
  "types": {"Agent": [{"name": "source", "type": "string"}, {"name": "connectionId", "type": "bytes32"}], "EIP712Domain": [...]},
  "primaryType": "Agent",
  "message": {"source": "a", "connectionId": "0x…"} }
```

`connectionId` is `keccak256(msgpack(action) || be64(nonce) || vault flag [|| vault] [|| 0x00 || be64(expiresAfter)])`. Nothing else is in the payload, so the wallet can't show anything useful.

## Proposal: a `hyperliquid` field next to the typed data

The app adds one top-level key. EIP-712 hashing only reads `domain`, `types`, `primaryType` and `message`, so the signature is unchanged:

```json
{ "domain": {…}, "types": {…}, "primaryType": "Agent", "message": {…},
  "hyperliquid": {
    "action": {"type": "order", "orders": [...], "grouping": "na"},
    "nonce": 1797823548838,
    "vaultAddress": null,
    "expiresAfter": null,
    "multiSigUser": null,
    "outerSigner": null
  } }
```

The wallet then calls:

```ts
const e = explainRequest(typedData, undefined, meta, account);   // reads typedData.hyperliquid
```

and:

- shows `e.text()` (or renders `e.toJSON()`);
- blocks when `e.verified` is false. A missing field gives "Blind Hyperliquid signature"; a mismatching one gives "does NOT match";
- adds friction (an extra confirm) when `e.maxRisk` is `danger` or `critical`.

The app can't lie: if the action it sends doesn't hash to `connectionId`, verification fails. Withholding the field only gets a blind-signing warning.

## Fields

| Field | When |
| --- | --- |
| `action`, `nonce` | always, for L1 actions |
| `vaultAddress` | acting for a vault or sub-account |
| `expiresAfter` | when the action has an expiry |
| `multiSigUser`, `outerSigner` | co-signing an action for a multi-sig account |
| `action` (the full `multiSig` action) | signing a `HyperliquidTransaction:SendMultiSig` envelope |

User-signed requests (`HyperliquidTransaction:*`) need no extra field: their messages are already readable. The library still checks that the field list and domain are exactly Hyperliquid's, so that extra or reordered fields can't change the meaning.

## Asset names

Asset ids are numbers: perps are an index, spot is 10000 + index, HIP-3 markets are 110000 + i·10000 + index. The wallet should resolve them from Hyperliquid's `/info` API (`Meta.fromApi()`), not from the app.

## Drop-in: the EIP-1193 guard

Apps and wallet-adjacent code can get all of the above by wrapping the provider:

```ts
import { Meta } from "hl-clearsign";
import { wrapProvider, withContext } from "hl-clearsign/guard";

const provider = wrapProvider(window.ethereum, {
  meta: () => Meta.fromApi(),             // names from Hyperliquid, not from the app
  confirm: (e) => window.confirm(e.text()), // asked for danger/critical actions that verify
});
// app side: attach the context when requesting the signature
await provider.request({ method: "eth_signTypedData_v4", params: [address, JSON.stringify(withContext(typed, { action, nonce }))] });
```

- Unverified Hyperliquid requests are rejected with EIP-1193 code 4001 (`ClearSignRejected`) before the wallet sees them.
- Verified requests at or above `confirmAt` (default `danger`) go to `confirm` first.
- The `hyperliquid` field is stripped before forwarding, so the wallet only ever sees standard EIP-712.
- Everything that isn't Hyperliquid typed data passes through untouched.

The tests sign through a real viem account behind the guard and recover the signer.

## Not yet tested

Whether MetaMask, Rabby and others pass the extra top-level field through to snaps or ignore it. If a wallet rejects unknown keys, the same object can be sent through a wallet-specific RPC instead.
