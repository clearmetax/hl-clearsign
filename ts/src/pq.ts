// Post-quantum (SLH-DSA) keys from the user's existing seed phrase, per ERC-8499.
// Same construction and vectors as python/hl_clearsign/pq.py; see docs/PQ_KEYS.md.
//   HBKD/v1:  R = HKDF-Extract-SHA512("HBKD/v1", BIP39 seed)
//             seed = HKDF-Expand-SHA512(R, 0x01 || be32(account) || be16(L) || len8(name) || name, L = 3n)
//             SLH-DSA keygen_internal(seed[0:n], seed[n:2n], seed[2n:3n])
//   SLIP-0028 paths (newer revision): SLIP-0021 HMAC-SHA512 along a label path.
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import { extract, expand } from "@noble/hashes/hkdf";
import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha256";
import { sha512 } from "@noble/hashes/sha512";
import { mnemonicToSeedSync, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";

const enc = new TextEncoder();
export const HBKD_SALT = enc.encode("HBKD/v1");
export const HYPERLIQUID_KEY_TYPE = "SLH-DSA-SHA2-128s";
export const SIGNATURE_BYTES = 7856;
const N_BY_TYPE: Record<string, number> = Object.fromEntries(
  ["SHA2", "SHAKE"].flatMap((h) => [["128", 16], ["192", 24], ["256", 32]].flatMap(([s, n]) =>
    ["s", "f"].map((v) => [`SLH-DSA-${h}-${s}${v}`, n as number]))));

export function mnemonicToSeed(mnemonic: string, passphrase = ""): Uint8Array {
  const words = mnemonic.trim().split(/\s+/).join(" ");
  if (!validateMnemonic(words, wordlist)) throw new Error("invalid BIP-39 mnemonic (bad word or checksum)");
  return mnemonicToSeedSync(words, passphrase);
}

export function hbkdInfo(account: number, length: number, name: string, purpose = 0x01, tail = new Uint8Array()): Uint8Array {
  if (!Number.isInteger(account) || account < 0 || account >= 2 ** 32) throw new Error("account must be 0 <= account < 2^32");
  const nb = enc.encode(name);
  if (nb.length === 0 || nb.length > 255 || length <= 0 || length >= 2 ** 16) throw new Error("bad name or length");
  const out = new Uint8Array(1 + 4 + 2 + 1 + nb.length + tail.length);
  const dv = new DataView(out.buffer);
  out[0] = purpose; dv.setUint32(1, account); dv.setUint16(5, length); out[7] = nb.length;
  out.set(nb, 8); out.set(tail, 8 + nb.length);
  return out;
}

export function keygenSeed(bip39Seed: Uint8Array, account = 0, keyType = HYPERLIQUID_KEY_TYPE): Uint8Array {
  if (bip39Seed.length !== 64) throw new Error("expected the 64-byte BIP-39 seed");
  const n = N_BY_TYPE[keyType];
  if (!n) throw new Error(`unknown SLH-DSA key type ${keyType}`);
  return expand(sha512, extract(sha512, bip39Seed, HBKD_SALT), hbkdInfo(account, 3 * n, keyType), 3 * n);
}

/** SLIP-0021 symmetric derivation along a label path (ERC-8499 SLIP-0028 revision). */
export function slip0028Key(bip39Seed: Uint8Array, labels: string[]): Uint8Array {
  let node = hmac(sha512, enc.encode("Symmetric key seed"), bip39Seed);
  for (const l of labels) node = hmac(sha512, node.slice(0, 32), new Uint8Array([0, ...enc.encode(l)]));
  return node.slice(32);
}

export function keypairFromSeed48(seed48: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array } {
  return slh_dsa_sha2_128s.keygen(seed48);
}

export function derive(mnemonic: string, passphrase = "", account = 0) {
  return keypairFromSeed48(keygenSeed(mnemonicToSeed(mnemonic, passphrase), account));
}

/** ERC-8499 fingerprint: first 4 bytes of SHA-256 of account 0's SLH-DSA-SHA2-128s public key. */
export function fingerprint(bip39Seed: Uint8Array): string {
  return Array.from(sha256(keypairFromSeed48(keygenSeed(bip39Seed, 0)).publicKey).slice(0, 4), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** FIPS 205 pure mode, empty context. Deterministic by default (opt_rand = PK.seed). */
export function sign(msg: Uint8Array, secretKey: Uint8Array, deterministic = true): Uint8Array {
  return slh_dsa_sha2_128s.sign(msg, secretKey, deterministic ? { extraEntropy: false } : {});
}

export function verify(sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array): boolean {
  try { return slh_dsa_sha2_128s.verify(sig, msg, publicKey); } catch { return false; }
}

/** The SLH-DSA public key of `account`, as Hyperliquid writes it (0x-hex): pass it as a wallet's own key. */
export function publicKeyHex(mnemonic: string, passphrase = "", account = 0): string {
  return "0x" + Array.from(derive(mnemonic, passphrase, account).publicKey, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** setAuthState action binding this seed's SLH-DSA key to `signer` (testnet /core). */
export async function bindFromSeed(mnemonic: string, signer: string, passphrase = "", account = 0, chain = "Testnet") {
  const { setAuthState } = await import("./core.js");
  const { publicKey, secretKey } = derive(mnemonic, passphrase, account);
  return setAuthState(publicKey, secretKey, signer, chain);
}

/** Empty-context signature of a 32-byte digest, kept for the cross-language vectors (not Hyperliquid's format). */
export function signDigest(digest32: Uint8Array, secretKey: Uint8Array): Uint8Array {
  if (digest32.length !== 32) throw new Error("expected a 32-byte digest");
  return sign(digest32, secretKey);
}
