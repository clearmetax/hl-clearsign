// /core: reproduce hyperliquid-dex/slh-auth-example's official vectors byte for byte, and match Python on the corpus.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { keccak256, type Hex } from "viem";
import { ecdsaDigest, encodePayload, explainCorePayload, explainCoreRequest, fromBase64, setAuthState, signRequest } from "../src/core.js";

const V = JSON.parse(readFileSync(new URL("../../vectors/core_slh_auth.json", import.meta.url), "utf8"));
const C = JSON.parse(readFileSync(new URL("./core.json", import.meta.url), "utf8"));
const unhex = (h: string) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ""), "hex"));
const hex = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
const T0 = V.T0, SK = unhex(V.slhSecretKey);
const KEY1 = ("0x" + "01".repeat(32)) as Hex, KEY2 = ("0x" + "02".repeat(32)) as Hex;
const A1 = "0x1a642f0e3c3af545e7acbd38b07251b3990914f1", A2 = "0x5050a4f4b3f9338c3472dcc01a87c76a144b3c9c";
const USDC = "USDC:0xeb62eee3685fc4c43992febcd9e75443";
const sendAsset = (n: number) => ({ type: "sendAsset", signatureChainId: "0x66eee", hyperliquidChain: "Testnet",
  destination: "0x" + "00".repeat(19) + "02", sourceDex: "", destinationDex: "", token: USDC, amount: "1.5", fromSubAccount: "", nonce: n });
const order = { type: "order", orders: [{ a: 0, b: true, p: "1000", s: "0.1", r: false, t: { limit: { tif: "Gtc" } } }], grouping: "na" };

const CASES: Record<string, [Hex, string, Uint8Array | undefined, () => any, number, number | undefined]> = {
  set_key: [KEY1, A1, undefined, () => setAuthState(SK.slice(32), SK, A1, "Testnet", true), T0, undefined],
  noop_with_expires_after: [KEY1, A1, SK, () => ({ type: "noop" }), T0 + 1, T0 + 60_000],
  send_asset: [KEY1, A1, SK, () => sendAsset(T0 + 2), T0 + 2, undefined],
  order: [KEY2, A2, undefined, () => structuredClone(order), T0 + 3, undefined],
  clear_key: [KEY1, A1, SK, () => setAuthState(null), T0 + 4, undefined],
};

for (const [name, [key, signer, slh, build, nonce, exp]] of Object.entries(CASES)) {
  test(`official vector: ${name}`, () => {
    const want = V.cases[name];
    const action = build();
    const payload = encodePayload(action, signer, nonce, exp);
    const expected = want.payload ?? want.payloadTemplate.replace("{}", hex(fromBase64(action.slh.s)).slice(2));
    assert.equal(hex(payload), expected);
    assert.equal(ecdsaDigest(payload), want.digest);
    const req: any = signRequest(key, action, nonce, exp, slh, "Testnet", true);
    const hashes: string[] = [];
    if (req.A["1"].s) { hashes.push(keccak256(fromBase64(req.A["1"].s.s))); req.A["1"].s.s = "<signature>"; }
    if (req.a.type === "setAuthState" && req.a.slh) { hashes.push(keccak256(fromBase64(req.a.slh.s))); req.a.slh = { ...req.a.slh, s: "<key signature>" }; }
    assert.deepEqual(JSON.parse(JSON.stringify(req)), want.documented);
    assert.deepEqual(hashes, want.slhSignatureKeccak);
  });
}

test(`core parity with Python: ${C.cases.length} cases`, () => {
  const fails: string[] = [];
  C.cases.forEach((c: any, i: number) => {
    const e = "payload" in c ? explainCorePayload(unhex(c.payload)) : explainCoreRequest(c.request);
    const got = JSON.stringify(e.toJSON()), want = JSON.stringify(c.expected);
    if (got !== want) fails.push(`#${i} ${c.kind}\n got  ${got.slice(0, 500)}\n want ${want.slice(0, 500)}`);
    else if (e.text() !== c.expectedText) fails.push(`#${i} text\n got  ${e.text()}\n want ${c.expectedText}`);
    if ((c.kind === "valid") !== e.verified) fails.push(`#${i} safety ${c.kind} verified=${e.verified}`);
  });
  assert.equal(fails.length, 0, fails.slice(0, 4).join("\n"));
});

test("seed phrase -> bound key -> dual-signed request", async () => {
  const pq = await import("../src/pq.js");
  const phrase = "abandon ".repeat(23) + "art";
  const own = pq.publicKeyHex(phrase);
  const bind = await pq.bindFromSeed(phrase, A1);
  const e = explainCoreRequest(signRequest(KEY1, bind, T0), undefined, [own]);
  assert.ok(e.verified && e.text().includes("one of your own") && e.text().includes(own));
  const later = explainCoreRequest(signRequest(KEY1, { type: "noop" }, T0 + 1, undefined, pq.derive(phrase).secretKey));
  assert.ok(later.verified && later.text().includes(`Also signed with quantum-safe key ${own}`));
});
