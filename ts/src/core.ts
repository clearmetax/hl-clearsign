// Hyperliquid's /core signing path (testnet, Dec 2026): ECDSA + optional SLH-DSA-SHA2-128s, and clear signing.
// Mirrors python/hl_clearsign/core.py and hyperliquid-dex/slh-auth-example; reproduces its test vectors byte for byte.
//   payload = MessagePack {c, k, u, a, n, [e]} (in that order)
//   ECDSA signs keccak256(0x19 || "Hyperliquid" || payload); SLH-DSA signs the payload (FIPS 205 pure, context "Hyperliquid")
import { decode, encode } from "@msgpack/msgpack";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak256, type Hex } from "viem";
import { privateKeyToAccount, publicKeyToAddress } from "viem/accounts";
import { describeAction, Explanation, sanitize } from "./explain.js";
import { Meta } from "./meta.js";
import { msToUtc, pyRepr } from "./num.js";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";

const enc = new TextEncoder();
export const SLH_CONTEXT = enc.encode("Hyperliquid");
export const ECDSA_PREFIX = Uint8Array.from([0x19, ...enc.encode("Hyperliquid")]);
export const SLH_SIGNATURE_LEN = 7856;
const KEY_MESSAGE_PREFIX: Record<string, Uint8Array> = { Testnet: Uint8Array.from([1, 2]) };
const USER_KINDS: Record<string, string> = { m: "your own account" };
const CHAINS: Record<string, string> = { Testnet: "Testnet", Mainnet: "Mainnet" };
const ADDR = /^0x[0-9a-f]{40}$/;
const own = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

export class CoreError extends Error {}

// ------------------------------------------------------------------------------------------- bytes helpers

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
export function toBase64(b: Uint8Array): string {
  let out = "";
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i] << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0);
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + (i + 1 < b.length ? B64[(n >> 6) & 63] : "=") + (i + 2 < b.length ? B64[n & 63] : "=");
  }
  return out;
}
export function fromBase64(s: string): Uint8Array {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s)) throw new CoreError("invalid base64");
  const clean = s.replace(/=+$/, "");
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 4) {
    const n = [0, 1, 2, 3].reduce((acc, j) => (acc << 6) | (i + j < clean.length ? B64.indexOf(clean[i + j]) : 0), 0);
    out.push((n >> 16) & 255);
    if (i + 2 < clean.length) out.push((n >> 8) & 255);
    if (i + 3 < clean.length) out.push(n & 255);
  }
  return Uint8Array.from(out);
}
const hex = (b: Uint8Array) => "0x" + Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h: string) => {
  const s = h.startsWith("0x") ? h.slice(2) : h;
  if (!/^([0-9a-fA-F]{2})*$/.test(s)) throw new CoreError("invalid hex");
  return Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));
};
const concat = (...xs: Uint8Array[]) => { const o = new Uint8Array(xs.reduce((a, x) => a + x.length, 0)); let i = 0; for (const x of xs) { o.set(x, i); i += x.length; } return o; };
const equal = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

// ------------------------------------------------------------------------------------------- encoding

function toWire(action: any): any {
  if (action?.type === "setAuthState" && action.slh && typeof action.slh === "object" && typeof action.slh.s === "string") {
    return { ...action, slh: { ...action.slh, s: fromBase64(action.slh.s) } };
  }
  return action;
}

function toJson(v: any): any {
  if (v instanceof Uint8Array) return toBase64(v);
  if (Array.isArray(v)) return v.map(toJson);
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toJson(x)]));
  return v;
}

/** What both keys sign. `action` is in JSON form, with its fields in the order they are sent. */
export function encodePayload(action: any, user: string, nonce: number, expiresAfter?: number | null,
                              chain = "Testnet", userKind = "m"): Uint8Array {
  const p: Record<string, unknown> = { c: chain, k: userKind, u: user.toLowerCase(), a: toWire(action), n: nonce };
  if (expiresAfter != null) p.e = expiresAfter;
  return encode(p);
}

export const ecdsaDigest = (payload: Uint8Array): Hex => keccak256(concat(ECDSA_PREFIX, payload));

// ------------------------------------------------------------------------------------------- keys and signing

export function slhSign(message: Uint8Array, secretKey: Uint8Array, deterministic = false): Uint8Array {
  if (secretKey.length !== 64) throw new CoreError("SLH-DSA-SHA2-128s secret keys are 64 bytes");
  return slh_dsa_sha2_128s.sign(message, secretKey, { context: SLH_CONTEXT, ...(deterministic ? { extraEntropy: false } : {}) });
}

export function slhVerify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean {
  if (signature.length !== SLH_SIGNATURE_LEN || publicKey.length !== 32) return false;
  try { return slh_dsa_sha2_128s.verify(signature, message, publicKey, { context: SLH_CONTEXT }); } catch { return false; }
}

export function keyMessage(address: string, chain = "Testnet"): Uint8Array {
  if (!own(KEY_MESSAGE_PREFIX, chain)) throw new CoreError(`SLH-DSA keys are not available on ${chain}`);
  return concat(KEY_MESSAGE_PREFIX[chain], unhex(address.toLowerCase()));
}

/** setAuthState action: set a key (proving possession) or clear it (null). */
export function setAuthState(publicKey: Uint8Array | null, secretKey?: Uint8Array, signer?: string,
                                   chain = "Testnet", deterministic = false) {
  if (publicKey === null) return { type: "setAuthState", slh: null };
  if (!secretKey || !signer) throw new CoreError("setting a key needs its secret key and the signer address");
  const sig = slhSign(keyMessage(signer, chain), secretKey, deterministic);
  return { type: "setAuthState", slh: { p: hex(publicKey), s: toBase64(sig) } };
}

/** The JSON body of a /core request for an action the key's address sends for itself. */
export function signRequest(privateKey: Hex, action: any, nonce: number, expiresAfter?: number | null,
                                  slhSecretKey?: Uint8Array, chain = "Testnet", deterministic = false) {
  const signer = privateKeyToAccount(privateKey).address.toLowerCase();
  const payload = encodePayload(action, signer, nonce, expiresAfter, chain);
  const sig = secp256k1.sign(unhex(ecdsaDigest(payload)), unhex(privateKey), { prehash: false, format: "recovered" });
  const big = (b: Uint8Array) => BigInt(hex(b));
  const rsv = { r: "0x" + big(sig.slice(1, 33)).toString(16), s: "0x" + big(sig.slice(33, 65)).toString(16), v: 27 + sig[0] };
  const slhAuth = slhSecretKey ? { p: hex(slhSecretKey.slice(32, 64)), s: toBase64(slhSign(payload, slhSecretKey, deterministic)) } : null;
  const req: Record<string, unknown> = { a: action, k: "m", u: signer, n: nonce };
  if (expiresAfter != null) req.e = expiresAfter;
  req.A = { "1": { S: signer, e: rsv, s: slhAuth } };
  return req;
}

function recover(digest: Hex, rsv: any): string | null {
  try {
    const r = BigInt(rsv.r), s = BigInt(rsv.s), v = Number(rsv.v);
    const yParity = v >= 27 ? v - 27 : v;
    if ((yParity !== 0 && yParity !== 1) || r <= 0n || s <= 0n || r >= 2n ** 256n || s >= 2n ** 256n) return null;
    const pad = (x: bigint) => x.toString(16).padStart(64, "0");
    const sig = unhex(`${yParity ? "01" : "00"}${pad(r)}${pad(s)}`);
    const pub = secp256k1.recoverPublicKey(sig, unhex(digest), { prehash: false });
    return publicKeyToAddress(hex(secp256k1.Point.fromBytes(pub).toBytes(false)) as Hex).toLowerCase();
  } catch { return null; }
}

// ------------------------------------------------------------------------------------------- clear signing

const TOP = [["c", "k", "u", "a", "n"], ["c", "k", "u", "a", "n", "e"]];

/** Strict decode: exactly c, k, u, a, n, [e] in that order, canonically encoded, string keys only. */
export function decodePayload(payload: Uint8Array): Record<string, any> {
  let obj: any;
  try { obj = decode(payload); } catch { throw new CoreError("not valid MessagePack"); }
  if (!obj || typeof obj !== "object" || Array.isArray(obj) || obj instanceof Uint8Array ||
      !TOP.some((t) => JSON.stringify(Object.keys(obj)) === JSON.stringify(t)))
    throw new CoreError("payload fields must be c, k, u, a, n and optionally e, in that order");
  if (!equal(encode(obj), payload)) throw new CoreError("payload is not canonically encoded");
  return obj;
}

/** Describe exactly what a /core payload does. Never throws. */
function checkNewKey(slhAuth: any, user: string, chain: string, ownKeys: string[] | undefined, e: Explanation): string[] {
  let ok = false;
  try { ok = slhVerify(keyMessage(user, chain), fromBase64(String(slhAuth?.s ?? "")), unhex(String(slhAuth?.p ?? ""))); } catch { ok = false; }
  if (!ok) return ["the new key's proof of possession is not valid for this account"];
  const mine = new Set((ownKeys ?? []).map((k) => k.toLowerCase()));
  if (mine.has(String(slhAuth.p).toLowerCase())) e.risks.push({ level: "info", message: "This is one of your own quantum-safe keys." });
  else e.risks.push({ level: "danger", message: "Only add a key you created yourself: whoever holds this key must co-sign every " +
                                                "future action of this account, so a key from someone else can lock you out." });
  return [];
}

/**
 * Describe exactly what a /core payload does. Never throws. `ownSlhKeys`: SLH-DSA public keys the wallet itself holds
 * (e.g. derived per ERC-8499); adding any other key is flagged as dangerous.
 */
export function explainCorePayload(payload: Uint8Array, meta?: Meta, account?: string, ownSlhKeys?: string[]): Explanation {
  let p: Record<string, any>;
  try { p = decodePayload(payload); } catch (err) {
    const e = new Explanation("unknown", "Unreadable Hyperliquid payload");
    e.opaque = true; e.signingKind = "core";
    e.risks.push({ level: "critical", message: `This payload cannot be read safely (${(err as Error).message}). Do not sign it.` });
    return e;
  }
  const action = toJson(p.a);
  const user = p.u;
  const e = describeAction(action, meta, typeof user === "string" ? user : account);
  e.signingKind = "core";
  const problems: string[] = [];
  const chain = p.c;
  e.network = typeof chain === "string" && own(CHAINS, chain) ? CHAINS[chain] : `unknown chain ${pyRepr(chain)}`;
  if (!(typeof chain === "string" && own(CHAINS, chain))) problems.push(`unknown chain ${pyRepr(chain)}`);
  const kind = p.k;
  if (!(typeof kind === "string" && own(USER_KINDS, kind))) problems.push(`unknown user kind ${pyRepr(kind)}`);
  if (typeof user !== "string" || !ADDR.test(user)) problems.push("user is not a lowercase address");
  const nonce = p.n;
  if (typeof nonce !== "number" || !Number.isInteger(nonce) || nonce < 0) problems.push("nonce is not a non-negative integer");
  if (own(p, "e") && !(typeof p.e === "number" && Number.isInteger(p.e))) problems.push("expiresAfter is not an integer");
  if (action && typeof action === "object" && typeof action.nonce === "number" && Number.isInteger(action.nonce) && action.nonce !== nonce)
    problems.push("the action's own nonce differs from the request nonce");
  if (!problems.length && action && typeof action === "object" && action.type === "setAuthState" && action.slh && typeof action.slh === "object" && !Array.isArray(action.slh))
    problems.push(...checkNewKey(action.slh, user, chain, ownSlhKeys, e));
  if (problems.length) e.risks.push({ level: "critical", message: `Not a standard Hyperliquid payload: ${problems.join("; ")}.` });
  else {
    e.lines.unshift(`Signed by ${user} for ${USER_KINDS[kind]}`);
    if (own(p, "e")) e.lines.push(`Expires ${msToUtc(p.e)}`);
  }
  if (!e.complete) e.risks.push({ level: "critical", message: "The action in this payload could not be fully described. Reject." });
  e.verified = problems.length === 0 && e.complete;
  e.digest = ecdsaDigest(payload);
  return sanitize(e);
}

/** Check a finished /core request: payload as above, plus the ECDSA signer and the SLH-DSA signature. */
export function explainCoreRequest(request: any, meta?: Meta, ownSlhKeys?: string[]): Explanation {
  try { return sanitize(explainCoreRequestInner(request, meta, ownSlhKeys)); } catch {
    const e = new Explanation("unknown", "Malformed Hyperliquid request");
    e.opaque = true; e.signingKind = "core";
    e.risks.push({ level: "critical", message: "This request is malformed and cannot be checked. Do not send it." });
    return e;
  }
}

function explainCoreRequestInner(request: any, meta?: Meta, ownSlhKeys?: string[]): Explanation {
  const allowed = ["a", "k", "u", "n", "e", "A"];
  if (!request || typeof request !== "object" || Array.isArray(request) || !Object.keys(request).every((k) => allowed.includes(k)) ||
      !["a", "k", "u", "n", "A"].every((k) => own(request, k))) throw new CoreError("bad request");
  const auth = request.A;
  if (!auth || typeof auth !== "object" || JSON.stringify(Object.keys(auth)) !== '["1"]' || !auth["1"] || typeof auth["1"] !== "object")
    throw new CoreError("unknown auth type");
  const a1 = auth["1"];
  if (typeof request.u !== "string") throw new CoreError("user");
  const payload = encodePayload(request.a, request.u, request.n, request.e, "Testnet", request.k);
  const e = explainCorePayload(payload, meta, undefined, ownSlhKeys);
  const signer = a1.S;
  if (signer !== request.u) { e.verified = false; e.risks.push({ level: "critical", message: "The signer is not the account the request acts for." }); }
  const rec = recover(ecdsaDigest(payload), a1.e);
  if (rec === null || rec !== String(signer).toLowerCase()) {
    e.verified = false;
    e.risks.push({ level: "critical", message: "The ECDSA signature does not belong to the signer." });
  }
  const s = a1.s;
  if (s == null) e.lines.push("Signed with the ECDSA key only (no quantum-safe key set)");
  else {
    let pk: Uint8Array = new Uint8Array(), sig: Uint8Array = new Uint8Array();
    try { pk = unhex(String(s.p)); sig = fromBase64(s.s); } catch { /* invalid */ }
    if (slhVerify(payload, sig, pk)) e.lines.push(`Also signed with quantum-safe key ${s.p}`);
    else { e.verified = false; e.risks.push({ level: "critical", message: "The SLH-DSA signature is not valid for this payload and key." }); }
  }
  return e;
}
