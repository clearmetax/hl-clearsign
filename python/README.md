# hl-clearsign (Python)

Show exactly what a Hyperliquid signature does, in plain words, and prove it matches what is signed.

```python
from hl_clearsign import Meta, explain_request
e = explain_request(typed_data, {"action": action, "nonce": nonce}, meta=Meta.from_api(), account=user)
print(e.text()); e.verified, e.complete, e.max_risk
```

Also included:

- `hl_clearsign.core`: the post-quantum `/core` path, which reproduces Hyperliquid's official test vectors;
- `hl_clearsign.pq`: ERC-8499 seed-phrase derivation.

Full documentation, the threat model and the TypeScript port: see the project repository.
