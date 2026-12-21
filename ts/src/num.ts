// Exact decimal formatting, matching the Python package output byte for byte.

interface Dec { neg: boolean; digits: bigint; scale: number } // value = (neg?-1:1) * digits / 10^scale

export function parseDec(x: unknown): Dec | null {
  let s = typeof x === "number" ? numToPlain(x) : String(x).trim();
  const m = /^([+-]?)(\d*)(?:\.(\d*))?(?:[eE]([+-]?\d+))?$/.exec(s);
  if (!m || (m[2] === "" && (m[3] ?? "") === "")) return null;
  const neg = m[1] === "-";
  const intPart = m[2] || "0";
  const frac = m[3] ?? "";
  let scale = frac.length - (m[4] ? parseInt(m[4], 10) : 0);
  let digits = BigInt(intPart + frac);
  if (scale < 0) { digits *= 10n ** BigInt(-scale); scale = 0; }
  return { neg, digits, scale };
}

function numToPlain(n: number): string {
  if (Number.isInteger(n)) return BigInt(n).toString();
  // Python str(float) gives the shortest repr; JS String() does too.
  return String(n);
}

function toFixedString(d: Dec): string {
  let s = d.digits.toString();
  if (d.scale > 0) {
    s = s.padStart(d.scale + 1, "0");
    s = s.slice(0, s.length - d.scale) + "." + s.slice(s.length - d.scale);
  }
  return (d.neg && d.digits !== 0n ? "-" : "") + s;
}

function withCommas(s: string): string {
  const neg = s.startsWith("-");
  const body = neg ? s.slice(1) : s;
  const [i, f] = body.split(".");
  const ii = i.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return (neg ? "-" : "") + ii + (f !== undefined ? "." + f : "");
}

/** Deterministic display of any JSON value (identical to Python's _raw). */
export function raw(v: unknown): string {
  if (Array.isArray(v)) return "[" + v.map(raw).join(", ") + "]";
  if (v !== null && typeof v === "object") {
    const o = v as Record<string, unknown>;
    return "{" + Object.keys(o).sort(pyCmp).map((k) => `${k}: ${raw(o[k])}`).join(", ") + "}";
  }
  if (typeof v === "boolean") return v ? "true" : "false";
  if (v === null || v === undefined) return "null";
  if (typeof v === "number" || typeof v === "bigint") return num(v);
  return String(v);
}

/** Python's default string ordering (by code point), for sorted() parity. */
export function pyCmp(a: string, b: string): number {
  const x = Array.from(a), y = Array.from(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const d = x[i].codePointAt(0)! - y[i].codePointAt(0)!;
    if (d) return d;
  }
  return x.length - y.length;
}

const DEC = /^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/;

/** Python _num: plain decimal notation only, thousands separators, trailing zeros stripped. */
export function num(x: unknown): string {
  if (typeof x === "boolean" || x === null || x === undefined || typeof x === "object") return raw(x);
  if (typeof x === "string" && !DEC.test(x.trim())) return x;
  if (typeof x === "number" && !Number.isFinite(x)) return pyStr(x);
  const d = parseDec(typeof x === "string" ? x.trim() : x);
  if (!d) return String(x);
  let s = withCommas(toFixedString(d));
  if (s.includes(".")) s = s.replace(/0+$/, "").replace(/\.$/, "");
  return s;
}

export function usd(x: unknown): string {
  return "$" + num(x);
}

export function divPow10(n: bigint, p: number): Dec {
  const neg = n < 0n;
  return { neg, digits: neg ? -n : n, scale: p };
}

export function decToString(d: Dec): string {
  return toFixedString(d);
}

/** sz*px rounded to cents, half-even (Python Decimal.quantize default). */
export function mulQuantizeCents(a: unknown, b: unknown): string | null {
  const x = parseDec(a), y = parseDec(b);
  if (!x || !y) return null;
  const digits = x.digits * y.digits;
  const scale = x.scale + y.scale;
  const neg = x.neg !== y.neg;
  let q: bigint;
  if (scale <= 2) {
    q = digits * 10n ** BigInt(2 - scale);
  } else {
    const div = 10n ** BigInt(scale - 2);
    q = digits / div;
    const rem = digits % div;
    const twice = rem * 2n;
    if (twice > div || (twice === div && q % 2n === 1n)) q += 1n;
  }
  return toFixedString({ neg, digits: q, scale: 2 });
}

export function cmpDec(a: Dec, b: Dec): number {
  const s = Math.max(a.scale, b.scale);
  const av = (a.neg ? -1n : 1n) * a.digits * 10n ** BigInt(s - a.scale);
  const bv = (b.neg ? -1n : 1n) * b.digits * 10n ** BigInt(s - b.scale);
  return av < bv ? -1 : av > bv ? 1 : 0;
}

export function msToUtc(ts: unknown): string {
  if (typeof ts !== "number" || !Number.isInteger(ts)) return pyStr(ts);
  const d = new Date(ts);
  const y = d.getUTCFullYear();
  if (isNaN(d.getTime()) || y < 1 || y > 9999) return BigInt(ts).toString();
  const p = (v: number, n = 2) => String(v).padStart(n, "0");
  return `${y}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} UTC`;
}

/** 100 / lev rounded half-even to one decimal, as Python's Decimal.quantize gives it. */
export function leverageMove(lev: number): string {
  const L = BigInt(lev);
  let q = 1000n / L;
  const twice = (1000n % L) * 2n;
  if (twice > L || (twice === L && q % 2n === 1n)) q += 1n;
  return `${q / 10n}.${q % 10n}`;
}

/** Python str() of a JSON value, for parity in messages. */
export function pyStr(v: unknown): string {
  if (v === true) return "True";
  if (v === false) return "False";
  if (v === null || v === undefined) return "None";
  if (typeof v === "number") {
    if (Number.isNaN(v)) return "nan";
    if (!Number.isFinite(v)) return v > 0 ? "inf" : "-inf";
    if (Number.isInteger(v)) return BigInt(v).toString();
  }
  if (Array.isArray(v) || typeof v === "object") return pyRepr(v);
  return String(v);
}

/** Python repr() of a JSON scalar. */
export function pyRepr(v: unknown): string {
  if (typeof v === "string") return `'${v}'`;
  if (Array.isArray(v)) return "[" + v.map(pyRepr).join(", ") + "]";
  if (v !== null && typeof v === "object")
    return "{" + Object.entries(v).map(([k, x]) => `'${k}': ${pyRepr(x)}`).join(", ") + "}";
  return pyStr(v);
}

/** Exact product of two decimals as a plain string (no rounding). */
export function mulDec(a: unknown, b: unknown): string | null {
  const x = parseDec(a), y = parseDec(b);
  if (!x || !y) return null;
  return toFixedString({ neg: x.neg !== y.neg, digits: x.digits * y.digits, scale: x.scale + y.scale });
}
