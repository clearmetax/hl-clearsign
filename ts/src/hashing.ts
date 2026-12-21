import { encode } from "@msgpack/msgpack";
import { hashTypedData, keccak256, type Hex } from "viem";

export const L1_DOMAIN = {
  chainId: 1337,
  name: "Exchange",
  verifyingContract: "0x0000000000000000000000000000000000000000",
  version: "1",
} as const;

export const EIP712_DOMAIN_TYPES = [
  { name: "name", type: "string" },
  { name: "version", type: "string" },
  { name: "chainId", type: "uint256" },
  { name: "verifyingContract", type: "address" },
];

export const AGENT_TYPES = [
  { name: "source", type: "string" },
  { name: "connectionId", type: "bytes32" },
];

function hexToBytes(h: string): Uint8Array {
  const s = h.startsWith("0x") ? h.slice(2) : h;
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function u64be(n: number | bigint): Uint8Array {
  const out = new Uint8Array(8);
  let v = BigInt(n);
  for (let i = 7; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
}

/** keccak(msgpack(action) || nonce || vault flag [|| vault] [|| 0x00 || expiresAfter]) — same as the SDK. */
export function actionHash(action: unknown, vaultAddress: string | null | undefined, nonce: number | bigint,
                           expiresAfter?: number | bigint | null): Hex {
  const parts: Uint8Array[] = [encode(action), u64be(nonce)];
  if (vaultAddress == null) parts.push(new Uint8Array([0]));
  else parts.push(new Uint8Array([1]), hexToBytes(vaultAddress));
  if (expiresAfter != null) parts.push(new Uint8Array([0]), u64be(expiresAfter));
  const len = parts.reduce((a, p) => a + p.length, 0);
  const buf = new Uint8Array(len);
  let o = 0;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return keccak256(buf);
}

export function multiSigL1Envelope(action: unknown, multiSigUser: string, outerSigner: string): unknown[] {
  return [multiSigUser.toLowerCase(), outerSigner.toLowerCase(), action];
}

export function stripType<T extends Record<string, unknown>>(a: T): Omit<T, "type"> {
  const { type: _t, ...rest } = a;
  return rest;
}

/** The 32-byte EIP-712 digest a wallet actually signs. Accepts SDK-style typed data (with EIP712Domain). */
export function typedDataDigest(td: any): Hex {
  const { EIP712Domain: _d, ...types } = td.types ?? {};
  return hashTypedData({ domain: td.domain, types, primaryType: td.primaryType, message: td.message } as any);
}

export function l1TypedData(connectionId: Hex, isMainnet: boolean) {
  return {
    domain: { ...L1_DOMAIN },
    types: {
      Agent: AGENT_TYPES,
      EIP712Domain: [
        { name: "name", type: "string" }, { name: "version", type: "string" },
        { name: "chainId", type: "uint256" }, { name: "verifyingContract", type: "address" },
      ],
    },
    primaryType: "Agent",
    message: { source: isMainnet ? "a" : "b", connectionId },
  };
}
