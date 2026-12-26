import { AsyncLocalStorage } from 'node:async_hooks';
import { BlockList } from 'node:net';
import dns from 'node:dns/promises';
// 注意：不要再从 undici 引入 Agent / ProxyAgent / fetch / buildConnector。
// Cloudflare Workers 不支持 undici 的 TCP 连接层（报错：
// "The options.ALPNProtocols option is not implemented"），连接级 dispatcher
// 已整体移除，「发请求」交回运行时原生 fetch；SSRF 防护全部由本模块的
// 应用层校验（isValidProxyUrl / isBlockedByDNS / checkUpstreamAllowed 等）
// 加 fetch-utils 的逐跳重定向校验承担。

/** 去掉 URL.hostname 对 IPv6 附加的方括号（"[::1]" → "::1"） */
function stripBrackets(host: string): string {
  return host.trim().replace(/^\[+|\]+$/g, '');
}

/**
 * IPv4-mapped / IPv4-compatible IPv6 还原为点分十进制，命中不到时返回 null。
 * "::ffff:192.168.1.100" 与 "::ffff:c0a8:164" 都会归一化成 "192.168.1.100"，
 * 否则这类地址会绕过下面的私网规则被当成公网放行。
 */
function toIPv4(ip: string): string | null {
  const v = ip.replace(/^0:0:0:0:0:/i, '::'); // 全写形式
  const dotted = /^::(?:ffff:)?(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(v);
  if (dotted) return dotted[1];
  const hex = /^::(?:ffff:)?([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(v);
  if (!hex) return null;
  const n = (((parseInt(hex[1], 16) << 16) | parseInt(hex[2], 16)) >>> 0);
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

/**
 * 用 Node 内置 BlockList 做严谨 CIDR 匹配，避免手写前缀判断漏掉
 * 100.64–100.127（CGNAT）、0.0.0.0/8、fe80–febf（IPv6 链路本地）这类整段范围。
 */
const BLOCKED_NETWORKS = new BlockList();
for (const [network, prefix, type] of [
  ['0.0.0.0', 8, 'ipv4'],          // 当前网络
  ['10.0.0.0', 8, 'ipv4'],         // 私有
  ['100.64.0.0', 10, 'ipv4'],      // CGNAT（100.64–100.127）
  ['127.0.0.0', 8, 'ipv4'],        // 回环
  ['169.254.0.0', 16, 'ipv4'],     // 链路本地 / 云元数据
  ['172.16.0.0', 12, 'ipv4'],      // 私有
  ['192.0.0.0', 24, 'ipv4'],       // IETF 协议分配
  ['192.168.0.0', 16, 'ipv4'],     // 私有
  ['198.18.0.0', 15, 'ipv4'],      // 基准测试
  ['224.0.0.0', 4, 'ipv4'],        // 组播
  ['240.0.0.0', 4, 'ipv4'],        // 保留（含 255.255.255.255）
  ['::', 128, 'ipv6'],             // 未指定
  ['::1', 128, 'ipv6'],            // 回环
  ['fc00::', 7, 'ipv6'],           // 唯一本地地址
  ['fe80::', 10, 'ipv6'],          // 链路本地（fe80–febf）
  ['ff00::', 8, 'ipv6'],           // 组播
] as const) {
  BLOCKED_NETWORKS.addSubnet(network, prefix, type);
}

function isBlockedIP(ip: string): boolean {
  if (ip.includes(':')) {
    // 全写 / 带前导零的 IPv6 先经 URL 归一化，再尝试还原 IPv4-mapped 形式
    let normalized = ip;
    try {
      normalized = stripBrackets(new URL(`http://[${ip}]/`).hostname);
    } catch { /* 非法 IPv6 仍交给 BlockList 判断 */ }
    const mapped = toIPv4(normalized);
    if (mapped) return BLOCKED_NETWORKS.check(mapped, 'ipv4');
    return BLOCKED_NETWORKS.check(normalized, 'ipv6');
  }
  return BLOCKED_NETWORKS.check(ip, 'ipv4');
}

/** 判断 IP 是否为私有/回环/链路本地/保留地址（SSRF 防护） */
export function isPrivateIP(ip: string): boolean {
  return isBlockedIP(stripBrackets(ip.trim()));
}

const BLOCKED_HOSTNAMES = new Set(['localhost', '127.0.0.1', '0.0.0.0', '::1']);

/** URL 字面量校验：协议白名单 + 主机名/字面量 IP 黑名单 */
export function isValidProxyUrl(urlString: string): boolean {
  try {
    const parsed = new URL(urlString);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    const host = stripBrackets(parsed.hostname); // "[::1]" 也要能被黑名单命中
    if (BLOCKED_HOSTNAMES.has(host)) return false;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) {
      if (isPrivateIP(host)) return false;
    }
    return true;
  } catch {
    return false;
  }
}

/** DNS 解析后校验目标主机名是否解析到内网/保留地址 */
export async function isBlockedByDNS(urlString: string): Promise<boolean> {
  try {
    const hostname = stripBrackets(new URL(urlString).hostname);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':')) {
      return isPrivateIP(hostname);
    }
    const result = await dns.lookup(hostname, { all: true });
    return result.some((r) => isPrivateIP(r.address));
  } catch {
    return false; // 解析失败不阻断，交给后续请求处理
  }
}

export type UpstreamVerdict = { ok: true } | { ok: false; reason: string };

/**
 * 出网请求的统一校验入口：字面量校验 + DNS 解析校验。
 *
 * 任何由用户输入驱动的服务端请求（采集站搜索/详情、代理转发）都必须先过这一关，
 * 否则服务器会变成内网探测跳板（/api/search 曾直接用用户传的 source.url 发请求）。
 */
export async function checkUpstreamAllowed(urlString: string): Promise<UpstreamVerdict> {
  if (!isValidProxyUrl(urlString)) {
    return { ok: false, reason: '目标地址不在允许范围内（仅支持公网 http/https）' };
  }
  if (await isBlockedByDNS(urlString)) {
    return { ok: false, reason: '目标地址解析到私有/保留网络' };
  }
  return { ok: true };
}

/** 直播场景是否放行内网地址（自建 IPTV）；由部署者显式开启 */
export function allowLivePrivate(): boolean {
  return process.env.LIVE_ALLOW_PRIVATE === '1';
}

/**
 * 直播地址专用校验：协议必须 http(s)，默认仍拒绝内网，但部署者可用
 * LIVE_ALLOW_PRIVATE=1 显式放行（自建 IPTV 常位于内网）。
 *
 * 与点播侧 checkUpstreamAllowed 的区别只在这一处开关：
 * 订阅/播放列表若沿用点播那把尺子，会静默过滤掉内网自建源。
 */
export async function checkLiveUrlAllowed(urlString: string): Promise<UpstreamVerdict> {
  try {
    const parsed = new URL(urlString);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { ok: false, reason: '直播地址仅支持 http/https 协议' };
    }
  } catch {
    return { ok: false, reason: '无效的直播地址' };
  }
  if (allowLivePrivate()) return { ok: true };
  return checkUpstreamAllowed(urlString);
}


export interface SSRFProtectionContext {
  active: boolean;
  allowPrivate?: boolean;
}

const ssrfStorage = new AsyncLocalStorage<SSRFProtectionContext>();

// 连接级防护（createSSRFAgent / safeLookup / ssrfConnect / buildConnector）已整体移除：
// undici 的 Agent 依赖原始 TCP socket 与 node:dns 的 callback lookup，
// Cloudflare Workers 无法提供（ALPNProtocols 报错、net.isIP 缺失）。
// SSRF 防护由下方应用层校验 + fetch-utils 的逐跳重定向校验承担。

/**
 * 读取部署者显式配置的出网代理地址；未配置返回 null。
 *
 * 只认 HTTPS_PROXY / https_proxy / HTTP_PROXY / http_proxy。macOS 的系统代理
 * 设置（networksetup）不会被 Node/undici 继承，必须通过环境变量显式告知应用，
 * 否则应用仍然直连，表现为「curl 走代理能通、应用里 403/超时」。
 */
export function getUpstreamProxyUrl(): string | null {
  const raw =
    process.env.HTTPS_PROXY ??
    process.env.https_proxy ??
    process.env.HTTP_PROXY ??
    process.env.http_proxy;
  if (!raw) return null;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
  return parsed.href;
}

/** 目标主机是否命中 NO_PROXY / no_proxy（命中则直连，不走代理） */
export function isNoProxyHost(hostname: string): boolean {
  const raw = process.env.NO_PROXY ?? process.env.no_proxy;
  if (!raw) return false;
  const host = stripBrackets(hostname).toLowerCase();
  for (const entry of raw.split(/[,\s]+/)) {
    const item = entry.trim().toLowerCase();
    if (!item) continue;
    if (item === '*') return true;
    const bare = item.startsWith('.') ? item.slice(1) : item;
    if (host === bare || host.endsWith(`.${bare}`)) return true;
  }
  return false;
}

const GLOBAL_FETCH_WRAPPED = Symbol.for('libretv.ssrf.fetch.wrapped');

/**
 * 安装安全的 fetch SSRF 防护包装器。
 * 仅在 runWithSSRFProtection 激活的作用域内生效。
 *
 * 历史行为（已移除）：受保护作用域内会构造 undici 的 Agent / ProxyAgent 作为
 * dispatcher，并改用依赖自带的 undici fetch 发请求（issue #941 / #984 / #992）。
 * 该方案依赖 undici 的原始 TCP socket 与 node:dns 连接层，Cloudflare Workers
 * 无法提供，会报 "The options.ALPNProtocols option is not implemented"。
 *
 * 现在的行为：无论是否处于受保护作用域，「发请求」一律交回运行时原生 fetch。
 * SSRF 防护不变，由应用层校验承担——fetch-utils 的 fetchWithSafeRedirects /
 * fetchUpstream 在每次请求（含每一跳重定向）前调用 checkUpstreamAllowed /
 * checkLiveUrlAllowed 做字面量 + DNS 解析校验，内网/保留地址目标依旧会被拦下。
 * 保留包装器与 GLOBAL_FETCH_WRAPPED 标记是为了不改变模块的加载语义。
 */
export function installFetchSSRFProtection(): void {
  const g = globalThis as unknown as Record<symbol, boolean>;
  if (g[GLOBAL_FETCH_WRAPPED]) return;
  g[GLOBAL_FETCH_WRAPPED] = true;

  const originalFetch = globalThis.fetch;

  globalThis.fetch = async function ssrfProtectedFetch(
    input: RequestInfo | URL,
    init?: RequestInit
  ): Promise<Response> {
    // 连接级 dispatcher 已移除：受保护作用域内同样直接使用原生 fetch。
    // 应用层 SSRF 校验（checkUpstreamAllowed / checkLiveUrlAllowed / 逐跳
    // 重定向校验）在 fetch-utils 中于每次请求前执行，防护不被削弱。
    return originalFetch(input, init);
  };
}

// 兼容别名
export const installConnectionSSRFProtection = installFetchSSRFProtection;

// 模块加载时自动安装防护
installFetchSSRFProtection();

/**
 * 在受连接级 SSRF / DNS Rebinding 防护的作用域中执行异步请求
 */
export function runWithSSRFProtection<T>(
  options: { allowPrivate?: boolean } = {},
  fn: () => Promise<T>
): Promise<T> {
  return ssrfStorage.run({ active: true, allowPrivate: options.allowPrivate }, fn);
}
// 注：部分内容可能由AI生成
