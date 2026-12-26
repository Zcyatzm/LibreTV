/**
 * undici 的 Cloudflare Workers 兼容垫片
 *
 * 背景：LibreTV 的 src/lib/ssrf.ts 在 Node 运行时使用 undici 的 Agent/ProxyAgent
 * 做连接级 SSRF/DNS Rebinding 防护，这依赖 Node 的原始 TCP socket（net/tls），
 * Cloudflare Workers 运行时不提供。
 *
 * 在 Workers 上：
 * - fetch 直通运行时原生 fetch（dispatcher 参数被忽略）；
 * - Agent / ProxyAgent 为无操作占位（close/destroy 可调用，dispatch 永不执行）；
 * - 平台层面 Workers 出网本身无法访问私有/保留网段，且应用层逐跳校验
 *   （checkUpstreamAllowed / checkLiveUrlAllowed）保持不变，安全性由平台边界承担。
 *
 * 通过 wrangler.jsonc 的 alias 配置仅在打包 Workers 时生效，
 * Node / Docker 运行时仍然使用真正的 undici，行为完全不变。
 */

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type AnyCtor = new (...args: any[]) => any;

function makeNoopAgent(name: string): AnyCtor {
  return class {
    constructor(_opts?: unknown) {
      void name;
    }
    close(): Promise<void> {
      return Promise.resolve();
    }
    destroy(): Promise<void> {
      return Promise.resolve();
    }
    dispatch(): never {
      throw new Error(`undici shim: ${name} 在 Cloudflare Workers 上不可用`);
    }
  } as AnyCtor;
}

export const Agent = makeNoopAgent('Agent');
export const ProxyAgent = makeNoopAgent('ProxyAgent');

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function buildConnector(_opts?: any) {
  return (_connectOpts: unknown, cb: (err: Error | null, socket: unknown) => void) => {
    cb(new Error('undici shim: buildConnector 在 Cloudflare Workers 上不可用'), null);
  };
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export const fetch = ((input: any, init?: any) => globalThis.fetch(input, init)) as typeof globalThis.fetch;
// 注：部分内容可能由AI生成
