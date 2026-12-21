// The TypeScript derivation (noble) must reproduce the Python vectors (slhdsa) byte for byte.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { sha256 } from "@noble/hashes/sha256";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { derive, fingerprint, keygenSeed, mnemonicToSeed, sign, signDigest, slip0028Key, verify, SIGNATURE_BYTES } from "../src/pq.js";

const V = JSON.parse(readFileSync(new URL("../../vectors/pq_seed_derivation.json", import.meta.url), "utf8"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));

for (const c of V.cases) {
  test(`vector account ${c.account} ${c.mnemonic.slice(0, 12)}${c.passphrase ? " +passphrase" : ""}`, () => {
    const seed = mnemonicToSeed(c.mnemonic, c.passphrase);
    assert.equal(hex(seed), c.bip39Seed);
    assert.equal(hex(keygenSeed(seed, c.account)), c.keygenSeed);
    const { publicKey, secretKey } = derive(c.mnemonic, c.passphrase, c.account);
    assert.equal(hex(publicKey), c.publicKey);
    assert.equal(hex(secretKey), c.secretKey);
    assert.equal(hex(sha256(signDigest(unhex(c.message), secretKey))), c.signatureSha256);
  });
}

test("full signature matches Python and verifies; tampering fails", () => {
  const c = V.cases[0];
  const sig = signDigest(unhex(c.message), unhex(c.secretKey));
  assert.equal(sig.length, SIGNATURE_BYTES);
  assert.equal(hex(sig), c.signature);
  assert.ok(verify(sig, unhex(c.message), unhex(c.publicKey)));
  assert.ok(!verify(sig, new Uint8Array(32), unhex(c.publicKey)));
  const bad = sig.slice(); bad[100] ^= 1;
  assert.ok(!verify(bad, unhex(c.message), unhex(c.publicKey)));
  assert.ok(verify(sign(unhex(c.message), unhex(c.secretKey), false), unhex(c.message), unhex(c.publicKey)));
});

test("ERC-8499 HBKD/v1 known answer: test-root fingerprint 35d10f26", () => {
  const ka = V.erc8499KnownAnswers.hbkdV1Fingerprint;
  assert.equal(fingerprint(mnemonicToSeed(ka.mnemonic, ka.passphrase)), "35d10f26");
});

test("ERC-8499 SLIP-0028 known answer: ML-DSA-65 seed and public key", () => {
  const ka = V.erc8499KnownAnswers.slip0028MlDsa65;
  const seed = slip0028Key(mnemonicToSeed(ka.mnemonic, ka.passphrase), ka.labels);
  assert.equal(hex(seed), ka.seed);
  assert.equal(hex(sha256(ml_dsa65.keygen(seed).publicKey)), ka.publicKeySha256);
});

test("rejects bad mnemonics", () => {
  assert.throws(() => mnemonicToSeed("abandon ".repeat(12)));
});
