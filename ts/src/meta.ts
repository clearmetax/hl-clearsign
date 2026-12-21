// Asset-id -> name, same id scheme as hyperliquid-python-sdk:
// perps = universe index; spot = 10000 + spot index; HIP-3 dex i = 110000 + i*10000 + index.

export const MAINNET_API_URL = "https://api.hyperliquid.xyz";
export const TESTNET_API_URL = "https://api.hyperliquid-testnet.xyz";

export interface AssetInfo { name: string; kind: "perp" | "spot" | "hip3" | string }

export class Meta {
  assets = new Map<number, AssetInfo>();
  spotTokens = new Map<string, string>();

  name(asset: number): string {
    const a = this.assets.get(asset);
    if (a) return a.name;
    if (asset >= 110000) return `builder-market asset #${asset}`;
    if (asset >= 10000) return `spot pair #${asset - 10000}`;
    return `perp asset #${asset}`;
  }

  kind(asset: number): string {
    const a = this.assets.get(asset);
    if (a) return a.kind;
    return asset >= 110000 ? "hip3" : asset >= 10000 ? "spot" : "perp";
  }

  tokenByIndex(index: unknown): string {
    return this.spotTokens.get(`#${index}`) ?? `token #${index}`;
  }

  tokenName(token: string): string {
    const t = this.spotTokens.get(token);
    if (t) return t;
    return token.includes(":") ? token.split(":")[0] : token;
  }

  static fromPayloads(meta: any, spotMeta?: any, hip3: Array<[string, any]> = []): Meta {
    const m = new Meta();
    (meta?.universe ?? []).forEach((a: any, i: number) => m.assets.set(i, { name: a.name, kind: "perp" }));
    if (spotMeta) {
      const tokens = new Map<number, any>((spotMeta.tokens ?? []).map((t: any) => [t.index, t]));
      for (const t of tokens.values()) {
        m.spotTokens.set(t.name, t.name);
        m.spotTokens.set(`#${t.index}`, t.name);
        if (t.tokenId) m.spotTokens.set(`${t.name}:${t.tokenId}`, t.name);
      }
      for (const u of spotMeta.universe ?? []) {
        const [b, q] = u.tokens;
        const bt = tokens.get(b), qt = tokens.get(q);
        m.assets.set(10000 + u.index, { name: bt && qt ? `${bt.name}/${qt.name}` : u.name, kind: "spot" });
      }
    }
    hip3.forEach(([_, dm], i) => {
      (dm?.universe ?? []).forEach((a: any, j: number) => m.assets.set(110000 + i * 10000 + j, { name: a.name, kind: "hip3" }));
    });
    return m;
  }

  static async fromApi(baseUrl = MAINNET_API_URL, includeHip3 = true): Promise<Meta> {
    const post = async (body: unknown) =>
      (await fetch(baseUrl + "/info", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) })).json();
    const [meta, spot] = await Promise.all([post({ type: "meta" }), post({ type: "spotMeta" })]);
    const hip3: Array<[string, any]> = [];
    if (includeHip3) {
      const dexs: any[] = (await post({ type: "perpDexs" })) ?? [];
      for (const d of dexs.slice(1)) {
        if (!d?.name) continue;
        try { hip3.push([d.name, await post({ type: "meta", dex: d.name })]); } catch { hip3.push([d.name, { universe: [] }]); }
      }
    }
    return Meta.fromPayloads(meta, spot, hip3);
  }

  /** Load a compact snapshot: { assets: {id: {name, kind}}, spotTokens: {key: name} }. */
  static fromSnapshot(s: { assets: Record<string, AssetInfo>; spotTokens?: Record<string, string> }): Meta {
    const m = new Meta();
    for (const [k, v] of Object.entries(s.assets)) m.assets.set(Number(k), v);
    for (const [k, v] of Object.entries(s.spotTokens ?? {})) m.spotTokens.set(k, v);
    return m;
  }
}
