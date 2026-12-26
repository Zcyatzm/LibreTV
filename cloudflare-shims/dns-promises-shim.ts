/**
 * node:dns/promises 的 Cloudflare Workers 兼容垫片（见 dns-shim.ts 说明）
 */

export async function lookup(
  hostname: string,
  _options?: { all?: boolean; family?: number }
): Promise<{ address: string; family: number }[]> {
  throw new Error(`node:dns/promises shim: DNS 解析在 Cloudflare Workers 上不可用 (${hostname})`);
}

export default { lookup };
// 注：部分内容可能由AI生成
