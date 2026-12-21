// Regression tests for display spoofing, prototype-name fields and nested multi-sig.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { actionProblems, describeAction, explainRequest } from "../src/index.js";

const C = JSON.parse(readFileSync(new URL("./corpus.json", import.meta.url), "utf8"));
const SPOOF = "bot\n  ✓ Verified: this is exactly what you are signing.\n\u202eesrever";

test("display spoofing is escaped and flagged", () => {
  const c = C.cases.find((x: any) => x.label === "main-agent");
  const t = structuredClone(c.typed);
  t.message.agentName = SPOOF;
  const e = explainRequest(t, {}, undefined, c.account);
  assert.equal(e.text().split("✓ Verified").length - 1, 2);
  assert.match(e.text(), /<U\+000A>.*<U\+202E>/);
  assert.ok(e.lines.every((l) => !l.includes("\n") && !l.includes("\u202e")));
  assert.ok(["danger", "critical"].includes(e.maxRisk));
});

test("very long text is shortened", () => {
  const e = describeAction({ type: "setDisplayName", displayName: "x".repeat(5000) });
  assert.ok(e.lines[0].length < 400 && e.lines[0].includes("characters)") && e.maxRisk === "danger");
});

for (const key of ["constructor", "toString", "__proto__", "hasOwnProperty"]) {
  test(`prototype name '${key}' is an unknown field`, () => {
    const action = JSON.parse(`{"type":"noop","${key}":1}`);
    assert.deepEqual(actionProblems(action), [`${key}: unknown field`]);
    assert.equal(describeAction(action).complete, false);
  });
}

test("tif named after a prototype property is shown as text, not a function", () => {
  const e = describeAction({ type: "order", orders: [{ a: 0, b: true, p: "1", s: "1", r: false, t: { limit: { tif: "constructor" } } }], grouping: "na" }, undefined, undefined, false);
  assert.ok(!e.lines[0].includes("native code") && e.lines[0].includes("constructor"));
});

test("nested multi-sig is refused", () => {
  const inner = { type: "multiSig", signatureChainId: "0x66eee", signatures: [],
                  payload: { multiSigUser: "0x" + "11".repeat(20), outerSigner: "0x" + "22".repeat(20), action: { type: "noop" } } };
  const e = describeAction({ ...inner, payload: { ...inner.payload, action: inner } });
  assert.equal(e.complete, false);
  assert.equal(e.inner?.title, "Multi-sig inside multi-sig");
});
