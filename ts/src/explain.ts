// Turn a Hyperliquid signing request into plain words, and prove the words match the signature.
// Behaviour mirrors python/hl_clearsign/explain.py exactly (checked by the shared corpus tests).

import { actionHash, AGENT_TYPES, EIP712_DOMAIN_TYPES, multiSigL1Envelope, stripType, typedDataDigest } from "./hashing.js";
import { Meta } from "./meta.js";
import {
  cmpDec, decToString, divPow10, leverageMove, msToUtc, mulDec, mulQuantizeCents, num, parseDec, pyCmp, pyRepr, pyStr, raw, usd,
} from "./num.js";
import { PRIMARY_TO_ACTION, USER_SIGNED_SCHEMAS, withMultiSigFields } from "./schemas.js";
import { actionProblems } from "./validate.js";

export type Level = "info" | "warn" | "danger" | "critical";
export const INFO: Level = "info", WARN: Level = "warn", DANGER: Level = "danger", CRITICAL: Level = "critical";
const ORDER: Record<Level, number> = { info: 0, warn: 1, danger: 2, critical: 3 };

export interface Risk { level: Level; message: string }

export class Explanation {
  lines: string[] = [];
  risks: Risk[] = [];
  network: unknown = "unknown";
  verified = false;
  digest: string | null = null;
  signingKind: "l1" | "user_signed" | "core" = "l1";
  inner: Explanation | null = null;
  /** The action could not be fully described. */
  opaque = false;
  constructor(public actionType: string, public title: string) {}

  /** True when this action and any inner action were fully described. */
  get complete(): boolean {
    return !this.opaque && (this.inner === null || this.inner.complete);
  }

  get maxRisk(): Level {
    const levels: Level[] = this.risks.map((r) => r.level);
    if (this.inner) levels.push(this.inner.maxRisk);
    return levels.length ? levels.reduce((a, b) => (ORDER[b] > ORDER[a] ? b : a)) : INFO;
  }

  /** Plain-text rendering. A nested (multi-sig inner) action is covered by the outer signature check. */
  text(nested = false): string {
    const out = [nested ? this.title : `${this.title}  [${pyStr(this.network)}]`, ...this.lines.map((l) => `  • ${l}`)];
    if (this.inner) out.push(...this.inner.text(true).split("\n").map((l) => "  " + l));
    for (const r of this.risks) out.push(`  ! ${r.level.toUpperCase()}: ${r.message}`);
    if (!nested) out.push(this.verified ? "  ✓ Verified: this is exactly what you are signing."
                                        : "  ✗ NOT VERIFIED: this description does not prove what you would be signing.");
    return out.join("\n");
  }

  toJSON(): any {
    return {
      actionType: this.actionType, title: this.title, lines: this.lines,
      risks: this.risks.map((r) => ({ level: r.level, message: r.message })), maxRisk: this.maxRisk,
      network: this.network, verified: this.verified, complete: this.complete, digest: this.digest,
      signingKind: this.signingKind, inner: this.inner ? this.inner.toJSON() : null,
    };
  }
}

// ------------------------------------------------------------------------------------------- display safety

// Characters that can hide, reorder or fake text on screen: the same fixed list as Python's _HIDDEN_RANGES.
const HIDDEN: [number, number][] = [
  [0x0000, 0x001f], [0x007f, 0x009f], [0x00ad, 0x00ad], [0x034f, 0x034f], [0x061c, 0x061c], [0x115f, 0x1160],
  [0x180e, 0x180e], [0x200b, 0x200f], [0x2028, 0x202e], [0x2060, 0x2064], [0x2066, 0x206f], [0x3164, 0x3164],
  [0xd800, 0xdfff], [0xfe00, 0xfe0f], [0xfeff, 0xfeff], [0xffa0, 0xffa0], [0xfff9, 0xfffb], [0x1d173, 0x1d17a], [0xe0000, 0xe0fff],
];
export const MAX_TEXT = 300;
export const SPOOF_RISK = "Some text in this request contains hidden or control characters, or is extremely long. It is shown " +
  "escaped as <U+XXXX> codes or shortened. Apps have no reason to do this: do not sign unless you trust it.";
const hidden = (cp: number) => HIDDEN.some(([lo, hi]) => lo <= cp && cp <= hi);

function clean(text: string): string {
  // Lone surrogates count as one character each, as in Python.
  const chars = Array.from(text).map((c) => { const cp = c.codePointAt(0)!; return hidden(cp) ? `<U+${cp.toString(16).toUpperCase().padStart(4, "0")}>` : c; });
  const all = Array.from(chars.join(""));
  return all.length > MAX_TEXT ? all.slice(0, MAX_TEXT).join("") + `… (+${all.length - MAX_TEXT} characters)` : all.join("");
}

/** Escape hidden characters and shorten very long text in everything shown to the user (idempotent). */
export function sanitize(e: Explanation): Explanation {
  let changed = false;
  const fix = (t: string) => { const c = clean(t); if (c !== t) changed = true; return c; };
  const walk = (x: Explanation) => {
    x.title = fix(x.title);
    x.actionType = fix(x.actionType);
    x.lines = x.lines.map(fix);
    for (const r of x.risks) r.message = fix(r.message);
    if (typeof x.network === "string") x.network = fix(x.network);
    if (x.inner) walk(x.inner);
  };
  walk(e);
  if (changed) e.risks.push({ level: DANGER, message: SPOOF_RISK });
  return e;
}

// ------------------------------------------------------------------------------------------- formatting helpers

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === "object" && !Array.isArray(v);
const has = (o: Record<string, any>, k: string) => Object.prototype.hasOwnProperty.call(o, k);
/** Own-property lookup: an app-controlled key like "constructor" must never reach Object.prototype. */
const lk = <V>(map: Record<string, V>, key: unknown): V | undefined =>
  typeof key === "string" && Object.prototype.hasOwnProperty.call(map, key) ? map[key] : undefined;
const get = (o: any, k: string, d: any = undefined) => (isObj(o) && has(o, k) ? o[k] : d);
/** Python truthiness: empty strings, lists and objects, 0, null and false are falsy. */
export const T = (v: unknown): boolean => {
  if (Array.isArray(v)) return v.length > 0;
  if (isObj(v)) return Object.keys(v).length > 0;
  if (typeof v === "number") return v !== 0;  // NaN is truthy in Python
  return !!v;
};
const or = <A, B>(a: A, b: B): A | B => (T(a) ? a : b);
const isInt = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v);
/** Python int(): accepts ints, integral numbers, and integer strings; throws otherwise. */
function pyInt(v: unknown): bigint {
  if (typeof v === "bigint") return v;
  if (typeof v === "boolean") return v ? 1n : 0n;
  if (typeof v === "number") { if (!Number.isFinite(v)) throw new RangeError("int"); return BigInt(Math.trunc(v)); }
  if (typeof v === "string" && /^\s*[+-]?\d+\s*$/.test(v)) return BigInt(v.trim());
  throw new TypeError("int");
}
const usdMicro = (x: unknown) => usd(decToString(divPow10(pyInt(x ?? 0), 6)));
const short = (a: unknown) => { const s = pyStr(a); const c = Array.from(s); return c.length < 14 ? s : `${c.slice(0, 6).join("")}…${c.slice(-4).join("")}`; };
const same = (a?: unknown, b?: unknown) => T(a) && T(b) && pyStr(a).toLowerCase() === pyStr(b).toLowerCase();
const plural = (n: number, w: string) => `${n} ${w}${n !== 1 ? "s" : ""}`;
const capitalize = (s: string) => (s ? s.charAt(0).toUpperCase() + s.slice(1).toLowerCase() : s);

export const MALFORMED = "This action could not be read: it is malformed. Do not sign it.";
const TIF: Record<string, string> = {
  Gtc: "good until cancelled", Ioc: "fill now or cancel (market-style)", Alo: "post-only (maker)",
  FrontendMarket: "market order (front end)",
};
const DEC = /^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/;
const MARKET: Record<string, string> = { perp: "perp", spot: "spot", hip3: "builder-market perp" };
const market = (meta: Meta, asset: number) => lk(MARKET, meta.kind(asset)) ?? meta.kind(asset);
const asNum = (v: unknown) => Number(pyInt(v));

function orderLine(o: any, meta: Meta): [string, Risk[]] {
  const risks: Risk[] = [];
  const asset = asNum(get(o, "a", -1));
  const name = meta.name(asset);
  const side = T(get(o, "b")) ? "Buy" : "Sell";
  const sz = get(o, "s"), px = get(o, "p");
  const t = or(get(o, "t", {}), {});
  const reduce = T(get(o, "r")) ? " (reduce-only / close)" : "";
  const ssz = pyStr(sz).trim(), spx = pyStr(px).trim();
  let notional = "";
  if (DEC.test(ssz) && DEC.test(spx) && typeof sz !== "boolean" && typeof px !== "boolean") {
    notional = ` ≈ ${usd(mulQuantizeCents(ssz, spx))}`;
  }
  let how: string;
  if (isObj(t) && has(t, "limit")) {
    const tif = get(t.limit, "tif");
    how = `limit ${usd(px)}, ${lk(TIF, tif) ?? pyStr(tif)}`;
  } else if (isObj(t) && has(t, "trigger")) {
    const tr = t.trigger;
    const label = lk({ tp: "Take-profit", sl: "Stop-loss" }, get(tr, "tpsl")) ?? "Trigger";
    const then = T(get(tr, "isMarket")) ? "market" : `limit ${usd(px)}`;
    how = `${label}: when price reaches ${usd(get(tr, "triggerPx"))}, ${then}`;
  } else {
    how = `price ${usd(px)}`;
    risks.push({ level: WARN, message: "Unrecognised order type." });
  }
  return [`${side} ${num(sz)} ${name} ${market(meta, asset)}${reduce} — ${how}${notional}`, risks];
}

function signersText(signersRaw: unknown): [string[], Risk[], string] {
  let signers: any;
  if (typeof signersRaw === "string") {
    try { signers = JSON.parse(signersRaw); } catch {
      return [[`Signers: ${signersRaw}`], [{ level: CRITICAL, message: "Signer list is not valid JSON." }], "Change account control"];
    }
  } else signers = signersRaw;
  const users = get(signers, "authorizedUsers");
  if (!isObj(signers) || !T(users)) {
    return [["After this, the account goes back to a single normal key."],
            [{ level: DANGER, message: "Removes multi-sig protection from this account." }], "Turn multi-sig OFF"];
  }
  const list: any[] = Array.isArray(users) ? users : [];
  const th = get(signers, "threshold");
  const lines = [`Every future action will need ${pyStr(th)} of these ${list.length} keys:`, ...list.map((u) => `   ${pyStr(u)}`)];
  const risks: Risk[] = [{ level: CRITICAL, message: "Changes who controls this account. The key signing now will no longer be able to act " +
                                                     "alone. Check every address above is yours." }];
  if (isInt(th) && th > list.length) risks.push({ level: CRITICAL, message: "Threshold is higher than the number of keys: the account would be locked forever." });
  if (isInt(th) && th === 1 && list.length > 1) risks.push({ level: WARN, message: "Threshold 1: any single listed key can act alone." });
  return [lines, risks, "Convert account to multi-sig"];
}

function fieldsRisk(problems: string[]): Risk {
  const shown = problems.slice(0, 5).join("; ") + (problems.length > 5 ? `; and ${problems.length - 5} more` : "");
  return { level: CRITICAL, message: `This request contains things this preview cannot show or check (${shown}). Do not sign ` +
                                     "unless you fully trust the app." };
}

const ADVANCED = ["spotDeploy", "perpDeploy", "CValidatorAction", "CSignerAction", "gossipPriorityBid", "validatorL1Stream",
                  "authorizeAqav2Role", "activateOutcomeDeployer", "finalizeEvmContract", "hip3LiquidatorTransfer"];
const MARGIN_MODE = ["userSetAbstraction", "agentSetAbstraction", "userDexAbstraction", "agentEnableDexAbstraction",
                     "userPortfolioMargin"];

// ------------------------------------------------------------------------------------------- action descriptions

/**
 * Plain-words description of one action (no signature checking). With `strict` (the default) the action must
 * match the spec exactly; anything else is reported as critical and not described.
 */
export function describeAction(action: any, meta: Meta = new Meta(), account?: string | null, strict = true): Explanation {
  if (!isObj(action)) {
    const e = new Explanation("?", "Malformed action");
    e.opaque = true;
    e.risks.push({ level: CRITICAL, message: MALFORMED });
    return e;
  }
  const t: string = typeof action.type === "string" ? action.type : "?";
  if (strict) {
    const problems = actionProblems(action);
    if (problems && problems.length) {
      const e = new Explanation(t, `Unreadable '${t}' action`);
      e.opaque = true;
      e.lines.push(...problems.slice(0, 10));
      e.risks.push(fieldsRisk(problems));
      return e;
    }
  }
  try {
    return sanitize(describe(action, t, meta, account, strict));
  } catch {
    const e = new Explanation(t, "Malformed action");
    e.opaque = true;
    e.risks.push({ level: CRITICAL, message: MALFORMED });
    return sanitize(e);
  }
}

function describe(action: Record<string, any>, t: string, meta: Meta, account: string | null | undefined, strict: boolean): Explanation {
  const e = new Explanation(t, t);
  const L = e.lines, R = e.risks;
  const g = (k: string, d: any = undefined) => get(action, k, d);
  const outflow = (dest: unknown, what: string) => {
    if (T(account) && same(dest, account)) R.push({ level: INFO, message: `${what} goes to this same account.` });
    else R.push({ level: DANGER, message: `${what} leaves this account for ${pyStr(dest)}. Only continue if you know this address.` });
  };
  const hype = (wei: unknown) => num(decToString(divPow10(pyInt(wei), 8)));
  const S = pyStr;

  switch (t) {
    case "order": {
      const orders: any[] = g("orders", []);
      e.title = `Place ${plural(orders.length, "order")}`;
      for (const o of orders) { const [l, rs] = orderLine(o, meta); L.push(l); R.push(...rs); }
      const grouping = g("grouping", "na");
      if (grouping !== "na") {
        if (typeof grouping === "string") {
          L.push(lk({ normalTpsl: "Take-profit/stop-loss attached to these orders",
                      positionTpsl: "Take-profit/stop-loss for the whole position" }, grouping) ?? `Grouping: ${grouping}`);
        } else L.push(`Grouping: ${raw(grouping)}`);
      }
      const b = g("builder");
      if (T(b)) {
        const pct = divPow10(pyInt(get(b, "f", 0)), 3);
        let total = pct;
        L.push(`App fee to ${short(get(b, "b", "?"))}: ${num(decToString(pct))}% of each fill`);
        for (const sb of or(get(b, "s"), []) as any[]) {
          const spct = divPow10(pyInt(get(sb, "s", 0)), 3);
          total = addDec(total, spct);
          L.push(`Plus fee to ${short(get(sb, "b", "?"))}: ${num(decToString(spct))}% of each fill`);
        }
        if (cmpDec(total, parseDec("0.05")!) > 0) R.push({ level: WARN, message: `App fees of ${num(decToString(total))}% in total are high.` });
      }
      break;
    }
    case "cancel": case "cancelByCloid": {
      const cs: any[] = g("cancels", []);
      e.title = `Cancel ${plural(cs.length, "order")}`;
      for (const c of cs) {
        const asset = get(c, "a", get(c, "asset"));
        const ref = get(c, "o", get(c, "cloid"));
        L.push(`${meta.name(asNum(asset))} order ${S(ref)}`);
      }
      break;
    }
    case "modify": case "batchModify": {
      const mods: any[] = T(g("modifies")) ? g("modifies") : [{ oid: g("oid"), order: g("order") }];
      e.title = `Change ${plural(mods.length, "order")}`;
      for (const m of mods) { const [l, rs] = orderLine(or(get(m, "order"), {}), meta); L.push(`Order ${S(get(m, "oid"))} → ${l}`); R.push(...rs); }
      if (g("a") === true) L.push("Places the new order even if the original is no longer open");
      break;
    }
    case "twapOrder": {
      const tw = g("twap", {});
      const asset = asNum(get(tw, "a", -1));
      e.title = "Place TWAP order";
      const reduce = T(get(tw, "r")) ? " (reduce-only / close)" : "";
      const rnd = T(get(tw, "t")) ? ", randomized timing" : "";
      L.push(`${T(get(tw, "b")) ? "Buy" : "Sell"} ${num(get(tw, "s"))} ${meta.name(asset)} ${market(meta, asset)}${reduce} — spread over ${S(get(tw, "m"))} minutes${rnd}`);
      if (T(g("details"))) L.push(`Extra settings: ${raw(g("details"))}`);
      break;
    }
    case "twapCancel":
      e.title = "Cancel TWAP order";
      L.push(`${meta.name(asNum(g("a", -1)))} TWAP ${S(g("t"))}`);
      break;
    case "scheduleCancel":
      if (g("time") == null) e.title = "Clear scheduled cancel-all";
      else { e.title = "Schedule cancel-all"; L.push(`All open orders will be cancelled at ${msToUtc(g("time"))}`); }
      break;
    case "updateLeverage": {
      const lev = g("leverage");
      e.title = "Change leverage";
      L.push(`${meta.name(asNum(g("asset", -1)))}: ${S(lev)}x, ${T(g("isCross")) ? "cross" : "isolated"} margin`);
      if (isInt(lev) && lev >= 25) R.push({ level: WARN, message: `${lev}x leverage: a ${leverageMove(lev)}% move against you can liquidate the position.` });
      break;
    }
    case "updateIsolatedMargin": {
      const ntli = pyInt(g("ntli", 0));
      e.title = "Adjust isolated margin";
      L.push(`${meta.name(asNum(g("asset", -1)))}: ${ntli >= 0n ? "add" : "remove"} ${usdMicro(ntli < 0n ? -ntli : ntli)}`);
      break;
    }
    case "topUpIsolatedOnlyMargin":
      e.title = "Top up isolated margin";
      L.push(`${meta.name(asNum(g("asset", -1)))}: add margin to bring leverage to ${num(g("leverage"))}x`);
      break;
    case "usdSend":
      e.title = "Send USDC";
      L.push(`${usd(g("amount"))} USDC to ${S(g("destination"))}`);
      outflow(g("destination", ""), "This money");
      break;
    case "spotSend": {
      const tok = meta.tokenName(g("token", ""));
      e.title = `Send ${tok}`;
      L.push(`${num(g("amount"))} ${tok} to ${S(g("destination"))}`);
      outflow(g("destination", ""), "This token");
      break;
    }
    case "sendAsset": case "agentSendAsset": {
      const tok = meta.tokenName(g("token", ""));
      e.title = `Send ${tok}`;
      L.push(`${num(g("amount"))} ${tok} from ${S(or(g("sourceDex"), "main"))} balance to ${S(g("destination"))} (${S(or(g("destinationDex"), "main"))} balance)`);
      if (T(g("fromSubAccount"))) L.push(`Paid from sub-account ${S(g("fromSubAccount"))}`);
      outflow(g("destination", ""), "This asset");
      break;
    }
    case "sendToEvmWithData": {
      const tok = meta.tokenName(g("token", ""));
      const dest = S(g("destinationRecipient")), chain = S(g("destinationChainId"));
      e.title = `Send ${tok} to another chain`;
      L.push(`${num(g("amount"))} ${tok} from ${S(or(g("sourceDex"), "main"))} balance to ${dest} on chain ${chain}`);
      const data = S(or(g("data"), "0x"));
      const hasData = data !== "" && data !== "0x";
      if (hasData) L.push(`With contract call data (${Math.floor((Array.from(data).length - 2) / 2)} bytes), gas limit ${S(g("gasLimit"))}`);
      R.push({ level: DANGER, message: `This sends funds off Hyperliquid to ${dest} on chain ${chain}${hasData ? " and runs contract code there" : ""}. ` +
                                       "Only continue if you know this destination." });
      break;
    }
    case "withdraw3":
      e.title = "Withdraw USDC to Arbitrum";
      L.push(`${usd(g("amount"))} USDC to Arbitrum address ${S(g("destination"))}`);
      L.push("A $1 withdrawal fee is deducted by Hyperliquid");
      outflow(g("destination", ""), "This withdrawal");
      break;
    case "usdClassTransfer": {
      const amt = S(g("amount", ""));
      const i = amt.indexOf(" subaccount:");
      const amount = i < 0 ? amt : amt.slice(0, i), sub = i < 0 ? "" : amt.slice(i + " subaccount:".length);
      e.title = "Move USDC between spot and perps";
      L.push(`${usd(amount)} from ${T(g("toPerp")) ? "spot to perps" : "perps to spot"}`);
      if (sub) L.push(`For sub-account ${sub}`);
      break;
    }
    case "vaultTransfer": {
      const dep = T(g("isDeposit"));
      e.title = dep ? "Deposit into vault" : "Withdraw from vault";
      L.push(`${usdMicro(g("usd", 0))} ${dep ? "into" : "out of"} vault ${S(g("vaultAddress"))}`);
      if (dep) R.push({ level: WARN, message: "Vault deposits are traded by the vault leader and can lose value." });
      break;
    }
    case "createVault":
      e.title = "Create vault";
      L.push(`Name: ${S(g("name"))}`, `Description: ${S(g("description"))}`, `Initial deposit ${usdMicro(g("initialUsd", 0))}`);
      break;
    case "vaultModify":
      e.title = "Change vault settings";
      L.push(`Vault ${S(g("vaultAddress"))}`);
      for (const [k, label] of [["allowDeposits", "Allow deposits"], ["alwaysCloseOnWithdraw", "Always close on withdraw"]]) {
        if (g(k) != null) L.push(`${label}: ${T(g(k)) ? "yes" : "no"}`);
      }
      break;
    case "vaultDistribute":
      e.title = "Distribute vault funds";
      L.push(`${usdMicro(g("usd", 0))} from vault ${S(g("vaultAddress"))} to its depositors`);
      break;
    case "subAccountTransfer":
      e.title = "Move USDC to/from sub-account";
      L.push(`${usdMicro(g("usd", 0))} ${T(g("isDeposit")) ? "to" : "from"} sub-account ${S(g("subAccountUser"))}`);
      break;
    case "subAccountSpotTransfer":
      e.title = "Move spot token to/from sub-account";
      L.push(`${num(g("amount"))} ${meta.tokenName(g("token", ""))} ${T(g("isDeposit")) ? "to" : "from"} sub-account ${S(g("subAccountUser"))}`);
      break;
    case "createSubAccount":
      e.title = "Create sub-account";
      L.push(`Name: ${S(g("name"))}`);
      break;
    case "subAccountModify":
      e.title = "Rename sub-account";
      L.push(`${S(g("subAccountUser"))} → ${S(g("name"))}`);
      break;
    case "approveAgent":
      e.title = "Approve trading agent";
      L.push(`Agent ${S(g("agentAddress"))} named ${S(or(g("agentName"), "(unnamed)"))}`);
      R.push({ level: DANGER, message: "This address will be able to place and cancel orders for this account until you revoke " +
                                       "it. Agents cannot withdraw, but bad trades can still lose your money." });
      break;
    case "approveBuilderFee":
      e.title = "Approve app fee";
      L.push(`Allow ${S(g("builder"))} to charge up to ${S(g("maxFeeRate"))} on your orders`);
      R.push({ level: WARN, message: "Only approve fees for apps you use." });
      break;
    case "convertToMultiSigUser": {
      const [lines, risks, title] = signersText(g("signers"));
      e.title = title; L.push(...lines); R.push(...risks);
      break;
    }
    case "multiSig": {
      const p = or(g("payload", {}), {});
      e.title = "Multi-sig action";
      L.push(`For multi-sig account ${S(get(p, "multiSigUser"))}, submitted by ${S(get(p, "outerSigner"))}`);
      L.push(`Carries ${(g("signatures", []) as any[]).length} co-signature(s)`);
      const innerAction = get(p, "action");
      if (isObj(innerAction) && innerAction.type === "multiSig") {
        e.inner = new Explanation("multiSig", "Multi-sig inside multi-sig");
        e.inner.opaque = true;
        e.inner.risks.push({ level: CRITICAL, message: "A multi-sig action nested inside another cannot be checked. Do not sign it." });
      } else e.inner = describeAction(innerAction, meta, get(p, "multiSigUser"), strict);
      break;
    }
    case "tokenDelegate": {
      const un = T(g("isUndelegate"));
      e.title = un ? "Unstake HYPE" : "Stake HYPE";
      L.push(`${hype(g("wei", 0))} HYPE ${un ? "from" : "to"} validator ${S(g("validator"))}`);
      break;
    }
    case "cDeposit":
      e.title = "Move HYPE into staking";
      L.push(`${hype(g("wei", 0))} HYPE from spot to your staking balance`);
      break;
    case "cWithdraw":
      e.title = "Move HYPE out of staking";
      L.push(`${hype(g("wei", 0))} HYPE from staking back to spot`, "Arrives after a 7-day unstaking queue");
      break;
    case "linkStakingUser":
      e.title = "Link staking account";
      L.push(`${T(g("isFinalize")) ? "Finalize" : "Request"} link with ${S(g("user"))}`);
      R.push({ level: WARN, message: "Links staking between two accounts. Only sign if you started this." });
      break;
    case "stakingLinkDisableTradingUser":
      e.title = "Disable trading on a linked account";
      L.push(`Trading account: ${S(g("tradingUser"))}`);
      R.push({ level: WARN, message: "Changes what a linked account may do. Only sign if you started this." });
      break;
    case "borrowLend": {
      const op = S(g("operation"));
      const tok = meta.tokenByIndex(g("token"));
      const amt = g("amount");
      e.title = (lk({ supply: "Lend", withdraw: "Withdraw lent", repay: "Repay", borrow: "Borrow" }, op) ?? op) + ` ${tok}`;
      L.push(`${capitalize(op)} ${amt == null ? "the maximum" : num(amt)} ${tok}`);
      if (op === "borrow") R.push({ level: WARN, message: "Borrowed funds can be liquidated if your collateral falls in value." });
      break;
    }
    case "userOutcome": {
      const all = (x: any) => (get(x, "amount") == null ? "all" : num(get(x, "amount")));
      if (has(action, "splitOutcome")) {
        const x = action.splitOutcome;
        e.title = "Prediction market: buy Yes + No shares";
        L.push(`Split ${num(get(x, "amount"))} into Yes and No shares of outcome #${S(get(x, "outcome"))}`);
      } else if (has(action, "mergeOutcome")) {
        const x = action.mergeOutcome;
        e.title = "Prediction market: merge shares";
        L.push(`Merge ${all(x)} Yes + No shares of outcome #${S(get(x, "outcome"))} back into the quote token`);
      } else if (has(action, "mergeQuestion")) {
        const x = action.mergeQuestion;
        e.title = "Prediction market: merge question";
        L.push(`Merge ${all(x)} Yes shares across every outcome of question #${S(get(x, "question"))}`);
      } else {
        const x = g("negateOutcome", {});
        e.title = "Prediction market: convert No shares";
        L.push(`Convert ${num(get(x, "amount"))} No shares of outcome #${S(get(x, "outcome"))} into Yes shares of the ` +
               `other outcomes of question #${S(get(x, "question"))}`);
      }
      break;
    }
    case "setReferrer": e.title = "Set referral code"; L.push(`Code: ${S(g("code"))}`); break;
    case "registerReferrer": e.title = "Create referral code"; L.push(`Code: ${S(g("code"))}`); break;
    case "setDisplayName": e.title = "Set display name"; L.push(`Name: ${S(g("displayName"))}`); break;
    case "spotUser":
      e.title = "Change spot dust setting";
      L.push(`Convert small spot balances to HYPE: ${T(get(or(g("toggleSpotDusting"), {}), "optOut")) ? "off" : "on"}`);
      break;
    case "reserveRequestWeight": {
      const w = pyInt(g("weight", 0));
      const dest = g("destination");
      e.title = "Buy extra request capacity";
      L.push(`${w} extra requests${T(dest) ? ` for ${S(dest)}` : ""}, paid from your perps balance: ${usd(mulDec(w.toString(), "0.0005"))}`);
      break;
    }
    case "setAuthState": {
      const slhAuth = g("slh");
      if (slhAuth == null) {
        e.title = "Remove quantum-safe key";
        L.push("After this, only the ECDSA key is needed to sign");
        R.push({ level: DANGER, message: "Removes post-quantum protection from this account." });
      } else {
        e.title = "Add quantum-safe key";
        L.push(`SLH-DSA-SHA2-128s public key ${S(get(slhAuth, "p"))}`, "From now on every action needs a signature from both keys");
        R.push({ level: WARN, message: "Back up the quantum-safe secret key first: without it this account cannot act, " +
                                       "including to remove the key." });
      }
      break;
    }
    case "claimRewards": e.title = "Claim rewards"; break;
    case "evmUserModify": e.title = "Change HyperEVM block mode"; L.push(`Use big blocks: ${raw(g("usingBigBlocks"))}`); break;
    case "noop": e.title = "No-op"; L.push("Does nothing; used to invalidate a pending nonce"); break;
    default:
      if (MARGIN_MODE.includes(t)) {
        e.title = "Change account margin mode";
        for (const k of ["abstraction", "enabled", "user"]) if (has(action, k)) L.push(`${k}: ${raw(action[k])}`);
        R.push({ level: WARN, message: "Changes how margin is shared across markets. Only sign if you asked for this." });
      } else if (ADVANCED.includes(t)) {
        e.title = `Advanced deployer/validator action (${t})`;
        for (const k of Object.keys(action).sort(pyCmp)) if (k !== "type") L.push(`${k}: ${raw(action[k])}`);
        R.push({ level: WARN, message: "Deployer or validator operation. Ordinary traders never need to sign this." });
      } else {
        e.title = `Unknown action '${t}'`;
        e.opaque = true;
        R.push({ level: CRITICAL, message: "This action type is not recognised, so its effect cannot be described. Do not sign " +
                                           "unless you fully trust the app." });
      }
  }
  return e;
}

function addDec(a: ReturnType<typeof divPow10>, b: ReturnType<typeof divPow10>) {
  const s = Math.max(a.scale, b.scale);
  const av = (a.neg ? -1n : 1n) * a.digits * 10n ** BigInt(s - a.scale);
  const bv = (b.neg ? -1n : 1n) * b.digits * 10n ** BigInt(s - b.scale);
  const v = av + bv;
  return { neg: v < 0n, digits: v < 0n ? -v : v, scale: s };
}

// ------------------------------------------------------------------------------------------- verification

const normHex = (x: unknown) => { const s = pyStr(x ?? "").toLowerCase(); return s.startsWith("0x") ? s : "0x" + s; };
const ZERO = "0x0000000000000000000000000000000000000000";

function typesEqual(a: unknown, b: unknown): boolean {
  if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
  return a.every((x, i) => {
    const y = b[i];
    if (!isObj(x) || !isObj(y)) return false;
    const keys = Object.keys(x);
    if (keys.length !== 2 || !has(x, "name") || !has(x, "type")) return false;
    return x.name === y.name && x.type === y.type;
  });
}

function checkRequestShape(td: any, primary: string, chainId: number | null, actionType: string | null = null): string | null {
  if (!isObj(td)) return "request is not an object";
  const types = td.types;
  if (!isObj(types) || !Object.keys(types).every((k) => k === primary || k === "EIP712Domain") || !has(types, primary))
    return "types must declare only the request type and EIP712Domain";
  if (has(types, "EIP712Domain") && !typesEqual(types.EIP712Domain, EIP712_DOMAIN_TYPES)) return "EIP712Domain fields are not the standard ones";
  const d = td.domain;
  const dk = isObj(d) ? Object.keys(d) : [];
  if (!isObj(d) || dk.length !== 4 || !["name", "version", "chainId", "verifyingContract"].every((k) => has(d, k)))
    return "domain must have exactly name, version, chainId and verifyingContract";
  if (d.version !== "1" || pyStr(d.verifyingContract).toLowerCase() !== ZERO) return "domain version or verifyingContract is not Hyperliquid's";
  const cid = d.chainId;
  if (!isInt(cid) || cid <= 0 || (chainId !== null && cid !== chainId))
    return `domain.chainId is ${pyRepr(cid)}` + (chainId !== null ? `, expected ${chainId}` : "");
  if (!Array.isArray(types[primary]) || !types[primary].every(isObj)) return "request type fields are not a list";
  const msg = td.message;
  const names: unknown[] = types[primary].map((f: any) => get(f, "name"));
  if (!isObj(msg) || new Set(names).size !== names.length) return "message fields do not match the declared fields";
  const nameSet = new Set(names);
  const extra = Object.keys(msg).filter((k) => !nameSet.has(k));
  const allowed = actionType ? ["type", "signatureChainId"] : [];
  if (!names.every((n) => typeof n === "string" && has(msg, n)) || !extra.every((k) => allowed.includes(k)))
    return "message fields do not match the declared fields";
  if (extra.includes("type") && msg.type !== actionType) return `message.type is ${pyRepr(msg.type)}, expected ${pyRepr(actionType)}`;
  if (extra.includes("signatureChainId")) {
    const sc = msg.signatureChainId;
    if (typeof sc !== "string" || !/^0x[0-9a-fA-F]+$/.test(sc) || BigInt(sc) !== BigInt(cid))
      return "message.signatureChainId does not match domain.chainId";
  }
  return null;
}

function checkL1Shape(td: any): string | null {
  if (!isObj(td) || td.primaryType !== "Agent") return "primaryType is not Agent";
  const problem = checkRequestShape(td, "Agent", 1337);
  if (problem) return problem;
  if (td.domain.name !== "Exchange") return "domain.name is not Exchange";
  if (!typesEqual(td.types.Agent, AGENT_TYPES)) return "Agent type fields are not the standard ones";
  if (td.message.source !== "a" && td.message.source !== "b") return "message.source is not a (mainnet) or b (testnet)";
  return null;
}

const INCOMPLETE = "The signature matches, but the action could not be fully described. Reject.";

export interface L1Context {
  action: any; nonce: number; vaultAddress?: string | null; expiresAfter?: number | null;
  multiSigUser?: string | null; outerSigner?: string | null;
}

/** Explain an L1 request and verify the app's action produces its connectionId. */
export function explainL1(typedData: any, ctx: L1Context, meta?: Meta, account?: string | null): Explanation {
  const e = describeAction(ctx.action, meta, or(ctx.multiSigUser, account) as any);
  e.signingKind = "l1";
  const problem = checkL1Shape(typedData);
  const src = get(get(typedData, "message", {}), "source");
  e.network = lk({ a: "Mainnet", b: "Testnet" }, src) ?? `unknown source ${pyRepr(src)}`;
  if (problem) { e.risks.push({ level: CRITICAL, message: `Not a standard Hyperliquid request: ${problem}.` }); return e; }
  const hashed = T(ctx.multiSigUser) ? multiSigL1Envelope(ctx.action, ctx.multiSigUser as string, ctx.outerSigner ?? "") : ctx.action;
  let expected = "unhashable";
  try { expected = normHex(actionHash(hashed, ctx.vaultAddress ?? null, ctx.nonce, ctx.expiresAfter ?? null)); } catch { /* cannot match */ }
  const got = normHex(typedData.message.connectionId ?? "");
  if (T(ctx.multiSigUser)) e.lines.unshift(`Co-signing for multi-sig account ${ctx.multiSigUser} (submitted by ${pyStr(ctx.outerSigner)})`);
  if (T(ctx.vaultAddress)) e.lines.push(`Acting for vault/sub-account ${ctx.vaultAddress}`);
  if (ctx.expiresAfter != null) e.lines.push(`Expires ${msToUtc(ctx.expiresAfter)}`);
  if (expected === got && !e.complete) e.risks.push({ level: CRITICAL, message: INCOMPLETE });
  else if (expected === got) { e.verified = true; e.digest = normHex(typedDataDigest(typedData)); }
  else e.risks.push({ level: CRITICAL, message: "The app's description does NOT match what you are being asked to sign. Reject." });
  return e;
}

/** Explain a user-signed request; for SendMultiSig pass the full multiSig action. */
export function explainUserSigned(typedData: any, meta?: Meta, account?: string | null, multiSigAction?: any,
                                  vaultAddress?: string | null, expiresAfter?: number | null): Explanation {
  const primary: string = get(typedData, "primaryType", "");
  const msg: Record<string, any> = { ...(get(typedData, "message", {}) ?? {}) };
  if (has(typedData, "types") && !isObj(typedData.types)) throw new TypeError("types must be an object");
  const types = get(get(typedData, "types", {}), primary, []);
  const actionType = Object.prototype.hasOwnProperty.call(PRIMARY_TO_ACTION, primary) ? PRIMARY_TO_ACTION[primary] : undefined;
  const network: unknown = get(msg, "hyperliquidChain", "unknown");

  if (!actionType) {
    const e = new Explanation(primary, `Unknown Hyperliquid request '${pyStr(primary)}'`);
    e.signingKind = "user_signed"; e.network = network;
    e.risks.push({ level: CRITICAL, message: "This request type is not recognised. Do not sign unless you fully trust the app." });
    return e;
  }
  const canonical = USER_SIGNED_SCHEMAS[primary];
  const isMsPayload = typesEqual(types, withMultiSigFields(canonical));
  let shapeProblem = checkRequestShape(typedData, primary, null, actionType);
  if (shapeProblem === null && typedData.domain.name !== "HyperliquidSignTransaction") shapeProblem = "domain.name is not HyperliquidSignTransaction";
  const domainOk = shapeProblem === null;
  let e: Explanation;
  let ok: boolean;

  if (actionType === "multiSig") {
    if (!T(multiSigAction)) {
      e = new Explanation("multiSig", "Submit multi-sig action");
      e.signingKind = "user_signed"; e.network = network;
      e.risks.push({ level: CRITICAL, message: "Multi-sig envelope without the action it covers; cannot be described." });
      return e;
    }
    e = describeAction(multiSigAction, meta, account);
    e.signingKind = "user_signed"; e.network = network;
    let expected = "unhashable";
    const n = get(msg, "nonce");
    try {
      if (!isInt(n)) throw new TypeError("nonce");
      expected = normHex(actionHash(stripType(multiSigAction), vaultAddress ?? null, n, expiresAfter ?? null));
    } catch { /* cannot match */ }
    ok = expected === normHex(get(msg, "multiSigActionHash", "")) && typesEqual(types, canonical) && domainOk;
    if (shapeProblem) e.risks.push({ level: CRITICAL, message: `Not a standard Hyperliquid request: ${shapeProblem}.` });
  } else {
    const skip = ["payloadMultiSigUser", "outerSigner", "type", "signatureChainId"];
    const action: Record<string, any> = { type: actionType };
    for (const [k, v] of Object.entries(msg)) if (!skip.includes(k)) Object.defineProperty(action, k, { value: v, enumerable: true, writable: true, configurable: true });
    e = describeAction(action, meta, or(get(msg, "payloadMultiSigUser"), account) as any, false);
    e.signingKind = "user_signed"; e.network = network;
    if (isMsPayload) e.lines.unshift(`Co-signing for multi-sig account ${pyStr(get(msg, "payloadMultiSigUser"))} (submitted by ${pyStr(get(msg, "outerSigner"))})`);
    const fieldsOk = typesEqual(types, canonical) || isMsPayload;
    ok = domainOk && fieldsOk;
    if (!fieldsOk) e.risks.push({ level: CRITICAL, message: "Field list differs from the standard Hyperliquid format for this request. Reject." });
    else if (shapeProblem) e.risks.push({ level: CRITICAL, message: `Not a standard Hyperliquid request: ${shapeProblem}.` });
    for (const k of ["time", "nonce"]) if (has(msg, k)) { e.lines.push(`Signed at ${msToUtc(msg[k])}`); break; }
  }
  if (network !== "Mainnet" && network !== "Testnet") {
    e.risks.push({ level: CRITICAL, message: `Unknown network '${pyStr(network)}'.` });
    ok = false;
  }
  if (ok && !e.complete) { ok = false; e.risks.push({ level: CRITICAL, message: INCOMPLETE }); }
  if (ok) { e.verified = true; e.digest = normHex(typedDataDigest(typedData)); }
  else if (!e.risks.some((r) => r.level === CRITICAL)) e.risks.push({ level: CRITICAL, message: "Could not verify this request. Reject." });
  return e;
}

export const MALFORMED_REQUEST = "This signing request is malformed and cannot be checked. Do not sign it.";

/**
 * One entry point for wallets. Never throws: anything it cannot read is reported as critical.
 * `context` is what the app sends alongside eth_signTypedData_v4 under the proposed top-level "hyperliquid" key
 * (ignored by EIP-712 hashing).
 */
export function explainRequest(typedData: any, context?: any, meta?: Meta, account?: string | null): Explanation {
  try {
    return sanitize(explainRequestInner(typedData, context, meta, account));
  } catch {
    const e = new Explanation("unknown", "Malformed signing request");
    e.opaque = true;
    e.risks.push({ level: CRITICAL, message: MALFORMED_REQUEST });
    return e;
  }
}

function explainRequestInner(typedData: any, context: any, meta?: Meta, account?: string | null): Explanation {
  if (!isObj(typedData) || !isObj(typedData.message)) throw new TypeError("not a typed-data object");
  let ctx: any = isObj(context) && Object.keys(context).length ? context : typedData.hyperliquid;
  ctx = isObj(ctx) ? ctx : {};
  if (typedData.primaryType === "Agent") {
    if (ctx.action == null || ctx.nonce == null) {
      const e = new Explanation("unknown", "Blind Hyperliquid signature");
      e.network = lk({ a: "Mainnet", b: "Testnet" }, typedData.message.source) ?? "unknown";
      e.risks.push({ level: CRITICAL, message: "The app did not say what this signature does. It could be any trade, " +
                                               "cancel or transfer. Only sign if you fully trust the app." });
      return e;
    }
    if (!isInt(ctx.nonce)) throw new TypeError("nonce must be an integer");
    return explainL1(typedData, { action: ctx.action, nonce: ctx.nonce, vaultAddress: ctx.vaultAddress, expiresAfter: ctx.expiresAfter,
                                  multiSigUser: ctx.multiSigUser, outerSigner: ctx.outerSigner }, meta, account);
  }
  const action = ctx.action;
  const msAction = isObj(action) && action.type === "multiSig" ? action : undefined;
  return explainUserSigned(typedData, meta, account, msAction, ctx.vaultAddress, ctx.expiresAfter);
}
