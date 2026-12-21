// Strict shape check for Hyperliquid actions. Mirrors python/hl_clearsign/validate.py exactly.
// A matching hash proves the app described the action it asks you to sign; this proves the preview could show
// all of it: any field the spec does not know, or any value of the wrong kind, is reported.
import { ACTION_SCHEMAS } from "./actionSchemas.js";
import { pyCmp } from "./num.js";

const ADDR = /^0x[0-9a-fA-F]{40}$/;
const HEX = /^0x[0-9a-fA-F]*$/;
const isNum = (v: unknown) => typeof v === "number" && Number.isFinite(v);
const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

function leafOk(kind: string, v: unknown): boolean {
  switch (kind) {
    case "int": return isNum(v) && Number.isInteger(v);
    case "num": return isNum(v);
    case "bool": return typeof v === "boolean";
    case "str": return typeof v === "string";
    case "scalar": return typeof v === "string" || isNum(v);
    case "addr": return typeof v === "string" && ADDR.test(v);
    case "hex": return typeof v === "string" && HEX.test(v);
    case "object": return isObj(v);
    default: return false;
  }
}

const own = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);
const join = (path: string, key: string) => (path ? `${path}.${key}` : key);
const where = (path: string) => path || "value";

export function check(node: any, v: unknown, path = ""): string[] {
  if (typeof node === "string") return leafOk(node, v) ? [] : [`${where(path)}: expected ${node}`];
  if ("lit" in node) return v === node.lit ? [] : [`${where(path)}: unexpected value`];
  if ("enum" in node) return typeof v === "string" && node.enum.includes(v) ? [] : [`${where(path)}: not an allowed value`];
  if ("opt" in node) {
    if (v === null) return node.null ? [] : [`${where(path)}: must not be null`];
    return check(node.opt, v, path);
  }
  if ("arr" in node) {
    if (!Array.isArray(v)) return [`${where(path)}: expected a list`];
    return v.flatMap((item, i) => check(node.arr, item, `${path}[${i}]`));
  }
  if ("tuple" in node) {
    if (!Array.isArray(v) || v.length !== node.tuple.length) return [`${where(path)}: expected a list of ${node.tuple.length}`];
    return node.tuple.flatMap((sub: any, i: number) => check(sub, v[i], `${path}[${i}]`));
  }
  if ("union" in node) {
    for (const option of node.union) if (check(option, v, path).length === 0) return [];
    return [`${where(path)}: does not match any allowed form`];
  }
  if ("obj" in node) return checkFields(node.obj, v, path);
  return [`${where(path)}: unsupported schema`];
}

export function checkFields(fields: Record<string, any>, v: unknown, path = ""): string[] {
  if (!isObj(v)) return [`${where(path)}: expected an object`];
  const out: string[] = [];
  for (const key of Object.keys(v).sort(pyCmp)) if (!own(fields, key)) out.push(`${join(path, key)}: unknown field`);
  for (const key of Object.keys(fields).sort(pyCmp)) {
    const sub = fields[key];
    if (!own(v, key)) {
      if (!(typeof sub === "object" && "opt" in sub)) out.push(`${join(path, key)}: missing`);
      continue;
    }
    out.push(...check(sub, v[key], join(path, key)));
  }
  return out;
}

/** null if the action type has no schema; otherwise the problems of the closest matching variant. */
export function actionProblems(action: unknown): string[] | null {
  if (!isObj(action)) return ["action: expected an object"];
  const variants = typeof action.type === "string" && Object.prototype.hasOwnProperty.call(ACTION_SCHEMAS, action.type)
    ? ACTION_SCHEMAS[action.type] : undefined;
  if (!variants) return null;
  const { type: _t, ...body } = action;
  let best: string[] | null = null;
  for (const fields of variants) {
    const p = checkFields(fields, body);
    if (p.length === 0) return [];
    if (best === null || p.length < best.length) best = p;
  }
  return best ?? [];
}
