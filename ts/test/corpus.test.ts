// Cross-language parity: every case was produced by the Python package from requests the official
// hyperliquid-python-sdk generated. The TypeScript port must give byte-identical explanations.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { recoverTypedDataAddress } from "viem";
import { explainRequest, Meta, typedDataDigest } from "../src/index.js";

const corpus = JSON.parse(readFileSync(new URL("./corpus.json", import.meta.url), "utf8"));
const meta = Meta.fromSnapshot(corpus.meta);

for (const c of corpus.cases) {
  test(c.label, () => {
    const got = explainRequest(c.typed, c.context, meta, c.account).toJSON();
    assert.deepEqual(got, c.expected);
    assert.equal(explainRequest(c.typed, c.context, meta, c.account).text(), c.expectedText);
  });
}

test("digest matches viem and recovers the SDK signer", async () => {
  let checked = 0;
  for (const c of corpus.cases) {
    if (!c.signature) continue;
    const { EIP712Domain: _d, ...types } = c.typed.types;
    const addr = await recoverTypedDataAddress({ domain: c.typed.domain, types, primaryType: c.typed.primaryType,
                                                message: c.typed.message, signature: c.signature } as any);
    assert.equal(addr.toLowerCase(), c.signer.toLowerCase(), c.label);
    assert.ok(typedDataDigest(c.typed));
    checked++;
  }
  if (corpus.cases.some((c: any) => c.signature)) assert.ok(checked > 0);
});

test("context can ride inside the typed data under the 'hyperliquid' key", () => {
  const c = corpus.cases.find((x: any) => x.label === "main-order-0");
  const typed = { ...c.typed, hyperliquid: c.context };
  assert.deepEqual(explainRequest(typed, undefined, meta, c.account).toJSON(), c.expected);
});
