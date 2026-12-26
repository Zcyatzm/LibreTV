/**
 * node:net 的 Cloudflare Workers 兼容垫片
 *
 * ssrf.ts 仅使用 BlockList 做 CIDR 网段匹配（纯内存运算，不涉及 socket），
 * 这里用纯 JS 复刻相同网段表与语义，网段覆盖与 node:net BlockList 一致。
 *
 * 2026-12-26 修复：补充 isIP / isIPv4 / isIPv6 导出。
 * 打包进 Worker 的 undici 在建立连接时会调用 net.isIP() 校验主机名，
 * 此前垫片未导出该函数，导致所有出站 fetch 报 "k.isIP is not a function"
 * （典型表现为 /api/source-list 拉取订阅列表失败）。
 */

function ipv4ToInt(ip: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return null;
  // 与 Node 保持一致：拒绝前导零写法（如 010.1.1.1）
  for (let i = 1; i <= 4; i++) {
    const part = m[i];
    const n = Number(part);
    if (n > 255 || (part.length > 1 && part[0] === '0')) return null;
  }
  return (
    (((Number(m[1]) << 24) >>> 0) + (Number(m[2]) << 16) + (Number(m[3]) << 8) + Number(m[4])) >>> 0
  );
}

function ipv6ToBigInt(ip: string): bigint | null {
  let s = ip.trim().toLowerCase();
  if (!s || !s.includes(':')) return null;

  // 嵌入的 IPv4 点分十进制（如 ::ffff:192.168.1.100）转换为两组十六进制
  const v4match = /(\d{1,3}(?:\.\d{1,3}){3})$/.exec(s);
  if (v4match) {
    const v = ipv4ToInt(v4match[1]);
    if (v === null) return null;
    const high = (v >>> 16).toString(16);
    const low = (v & 0xffff).toString(16);
    s = s.slice(0, v4match.index) + high + ':' + low;
  }

  const doubleColon = s.split('::');
  if (doubleColon.length > 2) return null;

  let groups: string[];
  if (doubleColon.length === 2) {
    const head = doubleColon[0] ? doubleColon[0].split(':') : [];
    const tail = doubleColon[1] ? doubleColon[1].split(':') : [];
    const missing = 8 - head.length - tail.length;
    if (missing < 1) return null;
    groups = [...head, ...Array<string>(missing).fill('0'), ...tail];
  } else {
    groups = s.split(':');
  }
  if (groups.length !== 8) return null;

  let value = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    value = (value << 16n) | BigInt(parseInt(g, 16));
  }
  return value;
}

type Family = 'ipv4' | 'ipv6';

interface V4Range {
  base: number;
  mask: number;
}
interface V6Range {
  base: bigint;
  mask: bigint;
}

export class BlockList {
  private v4: V4Range[] = [];
  private v6: V6Range[] = [];

  addSubnet(network: string, prefix: number, type: Family): this {
    if (type === 'ipv4') {
      const base = ipv4ToInt(network);
      if (base === null || prefix < 0 || prefix > 32) {
        throw new Error(`无效的 IPv4 网段: ${network}/${prefix}`);
      }
      const mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
      this.v4.push({ base, mask });
    } else {
      const base = ipv6ToBigInt(network);
      if (base === null || prefix < 0 || prefix > 128) {
        throw new Error(`无效的 IPv6 网段: ${network}/${prefix}`);
      }
      const mask = prefix === 0 ? 0n : ((1n << BigInt(prefix)) - 1n) << BigInt(128 - prefix);
      this.v6.push({ base, mask });
    }
    return this;
  }

  check(ip: string, type?: Family): boolean {
    if (ip.includes(':') || type === 'ipv6') {
      const v = ipv6ToBigInt(ip);
      if (v !== null) return this.v6.some(({ base, mask }) => (v & mask) === (base & mask));
    }
    const v4 = ipv4ToInt(ip);
    if (v4 === null) return false;
    return this.v4.some(({ base, mask }) => (v4 & mask) === (base & mask));
  }
}

// —— 以下为本次新增：undici 建立连接时依赖的 IP 校验函数 ——

export function isIPv4(input: string): boolean {
  return typeof input === 'string' && ipv4ToInt(input) !== null;
}

export function isIPv6(input: string): boolean {
  if (typeof input !== 'string') return false;
  // 与 Node 一致：接受链路本地地址的 zone 后缀（如 fe80::1%eth0），校验前剥离
  return ipv6ToBigInt(input.replace(/%[0-9a-zA-Z]+$/, '')) !== null;
}

export function isIP(input: string): number {
  if (typeof input !== 'string') return 0;
  if (isIPv4(input)) return 4;
  if (isIPv6(input)) return 6;
  return 0;
}

export default { BlockList, isIP, isIPv4, isIPv6 };
// 注：部分内容可能由AI生成
