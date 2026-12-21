# hl-clearsign

Show exactly what a Hyperliquid signature does, in plain words, and prove it matches what is signed.

```ts
import { explainRequest, Meta } from "hl-clearsign";          // EIP-712 requests (/exchange)
import { wrapProvider } from "hl-clearsign/guard";            // EIP-1193 guard for wallets/apps
import { explainCorePayload, signRequest } from "hl-clearsign/core"; // post-quantum /core path
import { derive } from "hl-clearsign/pq";                     // ERC-8499 seed-phrase SLH-DSA keys
```

ESM only, Node 20+ or any modern bundler. Docs, threat model and the Python twin: see the project repository.
