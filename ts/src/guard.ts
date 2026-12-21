// EIP-1193 guard: explain every Hyperliquid signing request before it reaches the wallet.
//
//   import { wrapProvider } from "hl-clearsign/guard";
//   const provider = wrapProvider(window.ethereum, { confirm: (e) => window.confirm(e.text()) });
//
// Requests that are not Hyperliquid typed data pass through untouched.
import { explainRequest, type Explanation, type Level } from "./explain.js";
import { Meta } from "./meta.js";

export interface Eip1193Provider {
  request(args: { method: string; params?: unknown[] | Record<string, unknown> }): Promise<unknown>;
}

export interface GuardOptions {
  /** Asset names for readable descriptions. Fetch from Hyperliquid's API, never from the app. */
  meta?: Meta | (() => Meta | Promise<Meta>);
  /**
   * Called for verified requests whose risk is at or above `confirmAt`. Return true to let the wallet prompt.
   * Without it, such requests go through to the wallet's own prompt.
   */
  confirm?: (e: Explanation, request: { method: string; params: unknown[] }) => boolean | Promise<boolean>;
  /** Risk level that triggers `confirm` (default "danger"). */
  confirmAt?: Level;
  /** What to block without asking: "unverified" (default) or "never" (explain only, via onExplain). */
  block?: "unverified" | "never";
  /** Observe every explanation (logging, UI). */
  onExplain?: (e: Explanation) => void;
  /** Remove the top-level "hyperliquid" context field before forwarding (default true). */
  stripContext?: boolean;
}

const RANK: Record<Level, number> = { info: 0, warn: 1, danger: 2, critical: 3 };
const SIGN_METHODS = new Set(["eth_signTypedData_v4", "eth_signTypedData_v3", "eth_signTypedData"]);

export class ClearSignRejected extends Error {
  code = 4001; // EIP-1193 "User Rejected Request"
  constructor(public explanation: Explanation, reason: string) {
    super(`${reason}\n\n${explanation.text()}`);
    this.name = "ClearSignRejected";
  }
}

/** True when the typed data is a Hyperliquid signing request. */
export function isHyperliquidRequest(td: any): boolean {
  const d = td?.domain;
  if (!d || typeof d !== "object") return false;
  if (d.name === "Exchange" && Number(d.chainId) === 1337 && td.primaryType === "Agent") return true;
  return d.name === "HyperliquidSignTransaction" || String(td.primaryType ?? "").startsWith("HyperliquidTransaction:");
}

function parseTyped(raw: unknown): any | null {
  if (typeof raw === "string") { try { return JSON.parse(raw); } catch { return null; } }
  return raw && typeof raw === "object" ? raw : null;
}

/** Wrap an EIP-1193 provider so Hyperliquid signatures are explained, checked and gated. */
export function wrapProvider<P extends Eip1193Provider>(provider: P, options: GuardOptions = {}): P {
  const confirmAt = options.confirmAt ?? "danger";
  const block = options.block ?? "unverified";
  const strip = options.stripContext ?? true;
  let metaCache: Meta | undefined;
  const getMeta = async () => {
    if (metaCache) return metaCache;
    const m = options.meta;
    metaCache = typeof m === "function" ? await m() : (m ?? new Meta());
    return metaCache;
  };

  const request = async (args: { method: string; params?: unknown[] | Record<string, unknown> }) => {
    if (!SIGN_METHODS.has(args.method) || !Array.isArray(args.params) || args.params.length < 2) return provider.request(args);
    const [account, rawTyped] = args.params;
    const typed = parseTyped(rawTyped);
    if (!typed || !isHyperliquidRequest(typed)) return provider.request(args);

    const e = explainRequest(typed, undefined, await getMeta(), typeof account === "string" ? account : undefined);
    options.onExplain?.(e);
    if (block === "unverified" && !e.verified) throw new ClearSignRejected(e, "Blocked: this Hyperliquid signature could not be verified.");
    if (options.confirm && RANK[e.maxRisk] >= RANK[confirmAt]) {
      const okay = await options.confirm(e, { method: args.method, params: args.params });
      if (!okay) throw new ClearSignRejected(e, "Rejected after review.");
    }
    let forwarded: unknown = rawTyped;
    if (strip && "hyperliquid" in typed) {
      const { hyperliquid: _ctx, ...rest } = typed;
      forwarded = typeof rawTyped === "string" ? JSON.stringify(rest) : rest;
    }
    return provider.request({ ...args, params: [account, forwarded, ...args.params.slice(2)] });
  };

  return new Proxy(provider, {
    get(target, prop, receiver) {
      if (prop === "request") return request;
      const v = Reflect.get(target, prop, receiver);
      return typeof v === "function" ? v.bind(target) : v;
    },
  });
}

/** For apps: attach the context field a guarded wallet needs (EIP-712 hashing ignores it). */
export function withContext<T extends object>(typedData: T, context: {
  action: unknown; nonce: number; vaultAddress?: string | null; expiresAfter?: number | null;
  multiSigUser?: string | null; outerSigner?: string | null;
}): T & { hyperliquid: typeof context } {
  return { ...typedData, hyperliquid: context };
}
