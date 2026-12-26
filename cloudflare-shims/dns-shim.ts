/**
 * node:dns 的 Cloudflare Workers 兼容垫片
 *
 * Workers 运行时不提供 DNS 解析 API。ssrf.ts 中：
 * - callback 版 lookup 仅在连接级 Agent（Node 专用路径）中使用，Workers 上不会执行；
 * - isBlockedByDNS 调用失败时按原语义「解析失败不阻断」，返回 false。
 * Workers 出网无法访问私有/保留网段（平台边界），安全性不受影响。
 */

type Callback = (err: Error | null, address?: string | { address: string; family: number }[], family?: number) => void;

export function lookup(
  hostname: string,
  options?: unknown,
  cb?: Callback
): Promise<{ address: string; family: number }[]> | undefined {
  const err = new Error(`node:dns shim: DNS 解析在 Cloudflare Workers 上不可用 (${hostname})`);
  if (typeof cb === 'function') {
    cb(err);
    return undefined;
  }
  return Promise.reject(err);
}

export default { lookup };
// 注：部分内容可能由AI生成
