import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { recoverTypedDataAddress } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { Meta } from "../src/meta.js";
import { ClearSignRejected, isHyperliquidRequest, withContext, wrapProvider } from "../src/guard.js";

const C = JSON.parse(readFileSync(new URL("./corpus.json", import.meta.url), "utf8"));
const meta = Meta.fromSnapshot(C.meta);
const byLabel = (l: string) => C.cases.find((c: any) => c.label === l);
const signer = privateKeyToAccount(("0x" + "11".repeat(32)) as `0x${string}`);

/** A fake wallet that really signs with viem and records what it was sent. */
function fakeWallet() {
  const seen: any[] = [];
  return {
    seen,
    async request({ method, params }: any) {
      seen.push({ method, params });
      if (method === "eth_signTypedData_v4") {
        const td = typeof params[1] === "string" ? JSON.parse(params[1]) : params[1];
        const { EIP712Domain: _d, ...types } = td.types;
        return signer.signTypedData({ domain: td.domain, types, primaryType: td.primaryType, message: td.message } as any);
      }
      return "passthrough:" + method;
    },
    extra() { return "kept"; },
  };
}

test("verified request goes through, context field is stripped, signature is valid", async () => {
  const c = byLabel("main-order-0");
  const w = fakeWallet();
  const p = wrapProvider(w, { meta });
  const sig = await p.request({ method: "eth_signTypedData_v4", params: [c.account, JSON.stringify(withContext(c.typed, c.context))] });
  const sent = JSON.parse(w.seen[0].params[1]);
  assert.ok(!("hyperliquid" in sent));
  const { EIP712Domain: _d, ...types } = c.typed.types;
  const who = await recoverTypedDataAddress({ domain: c.typed.domain, types, primaryType: c.typed.primaryType,
                                              message: c.typed.message, signature: sig as `0x${string}` } as any);
  assert.equal(who.toLowerCase(), signer.address.toLowerCase());
});

test("blind, tampered and hidden-field requests are blocked before the wallet sees them", async () => {
  for (const [label, ctx] of [["main-blind", null], ["main-tampered", "ctx"], ["main-x-evil-extra-field", "ctx"]] as const) {
    const c = byLabel(label);
    const w = fakeWallet();
    const p = wrapProvider(w, { meta });
    const typed = ctx ? withContext(c.typed, c.context) : c.typed;
    await assert.rejects(p.request({ method: "eth_signTypedData_v4", params: [c.account, typed] }),
                         (err: any) => err instanceof ClearSignRejected && err.code === 4001 && err.explanation.verified === false);
    assert.equal(w.seen.length, 0, label);
  }
});

test("confirm hook runs for dangerous actions and can decline", async () => {
  const c = byLabel("main-usdsend");
  for (const answer of [true, false]) {
    const w = fakeWallet();
    let asked = 0;
    const p = wrapProvider(w, { meta, confirm: (e) => { asked++; assert.match(e.text(), /USDC/); return answer; } });
    const call = p.request({ method: "eth_signTypedData_v4", params: [c.account, c.typed] });
    if (answer) { await call; assert.equal(w.seen.length, 1); } else { await assert.rejects(call); assert.equal(w.seen.length, 0); }
    assert.equal(asked, 1);
  }
});

test("block: never only observes", async () => {
  const c = byLabel("main-blind");
  const w = fakeWallet();
  const seen: string[] = [];
  const p = wrapProvider(w, { meta, block: "never", onExplain: (e) => seen.push(e.title) });
  await p.request({ method: "eth_signTypedData_v4", params: [c.account, c.typed] });
  assert.deepEqual(seen, ["Blind Hyperliquid signature"]);
  assert.equal(w.seen.length, 1);
});

test("non-Hyperliquid requests and other methods pass through untouched", async () => {
  const w = fakeWallet();
  const p = wrapProvider(w, { meta });
  const permit = { domain: { name: "USD Coin", version: "2", chainId: 1, verifyingContract: "0x" + "a0".repeat(20) },
                   types: { Permit: [{ name: "value", type: "uint256" }] }, primaryType: "Permit", message: { value: 1 } };
  await p.request({ method: "eth_signTypedData_v4", params: [signer.address, JSON.stringify(permit)] });
  assert.equal(w.seen[0].params[1], JSON.stringify(permit));
  assert.equal(await p.request({ method: "eth_chainId" }), "passthrough:eth_chainId");
  assert.equal((p as any).extra(), "kept");
  assert.equal(isHyperliquidRequest(permit), false);
  assert.equal(isHyperliquidRequest(byLabel("main-usdsend").typed), true);
});
