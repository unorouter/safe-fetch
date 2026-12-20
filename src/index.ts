import ipaddr from "ipaddr.js";
import { lookup as dnsLookup } from "node:dns/promises";

// Fetch for URLs a user or a third party chooses. The request goes only to a public address over
// http(s), to exactly the address that was checked (a second lookup lets a rebinding name reach
// a private one), and every redirect hop is checked again. Bun's fetch has no dispatcher or
// lookup hook, so the pin is done by hand: the IP goes into the URL, the name into the Host
// header and tls.serverName, which Bun verifies the certificate against.

export type RefusalCode =
  | "INVALID_URL"
  | "BLOCKED_URL"
  | "UPSTREAM_FETCH_FAILED"
  | "RESPONSE_TOO_LARGE";

// Why a URL was blocked. "local" covers a non http scheme, loopback, private and reserved
// addresses: no real third party target needs one, so callers alert on it.
export type BlockReason = "local" | "port" | "credentials" | "own-domain" | "not-allowed";

// The target refused or failed: the caller's outcome, not a bug of the caller's code.
export class FetchRefusedError extends Error {
  constructor(
    message: string,
    readonly code?: RefusalCode,
    readonly reason?: BlockReason,
  ) {
    super(message);
  }
}

export type SafeFetchOptions = {
  // Domains (and their subdomains) that are never fetched, e.g. our own zones, whose requests
  // would arrive as trusted internal traffic.
  blockedDomains?: readonly string[];
  // When set, only these hosts are fetched (lowercase, no port). "*.example.com" also matches every
  // subdomain of example.com, but not example.com itself.
  allowHosts?: readonly string[];
  httpsOnly?: boolean;
  ports?: readonly number[];
  timeoutMs?: number;
  // How long a streamed response may take to send its headers.
  streamHeadersTimeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  message?: (code: RefusalCode) => string;
  onBlocked?: (url: string, reason: BlockReason) => void;
  // Injection points for tests.
  lookup?: (host: string) => Promise<{ address: string }[]>;
  fetch?: (url: string, init: RequestInit & { tls?: { serverName: string } }) => Promise<Response>;
};

type FetchInit = Omit<RequestInit, "headers"> & { headers?: Record<string, string> };

const GLOBAL_UNICAST_V6 = ipaddr.parseCIDR("2000::/3");
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
// a hop to another origin must not carry the caller's credentials, whatever their casing
const CROSS_ORIGIN_DROP = ["authorization", "cookie", "proxy-authorization"];

const lowerKeys = (h: Record<string, string> = {}) =>
  Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]));

// Public means unicast IPv4 after unmapping ::ffff:, or IPv6 inside 2000::/3. Anything else
// (IPv4 compatible ::/96, NAT64 to a private v4, ULA, link local, documentation) is refused:
// ipaddr.js calls ::7f00:1 plain unicast.
export function isPublicIp(raw: string): boolean {
  const literal = raw.replace(/^\[(.*)\]$/, "$1");
  if (literal.includes("%") || !ipaddr.isValid(literal)) return false;
  const addr = ipaddr.process(literal);
  if (addr.range() !== "unicast") return false;
  return addr.kind() === "ipv4" || addr.match(GLOBAL_UNICAST_V6);
}

function hostMatches(host: string, pattern: string): boolean {
  if (pattern.startsWith("*.")) return host.endsWith(pattern.slice(1)) && host.length > pattern.length - 1;
  return host === pattern;
}

export function createSafeFetch(options: SafeFetchOptions = {}) {
  const ports = new Set(options.ports ?? [80, 443]);
  const timeoutMs = options.timeoutMs ?? 10_000;
  const streamHeadersTimeoutMs = options.streamHeadersTimeoutMs ?? 90_000;
  const defaultMaxBytes = options.maxBytes ?? 50 * 1024 * 1024;
  const maxRedirects = options.maxRedirects ?? 3;
  const blockedDomains = (options.blockedDomains ?? []).map((d) => d.toLowerCase());
  const allowHosts = options.allowHosts?.map((h) => h.toLowerCase());
  const message = options.message ?? ((code: RefusalCode) => code);
  const resolve =
    options.lookup ?? ((host: string) => dnsLookup(host, { all: true, verbatim: true }));
  const doFetch = options.fetch ?? ((url, init) => fetch(url, init));

  const refuse = (code: RefusalCode, reason?: BlockReason) =>
    new FetchRefusedError(message(code), code, reason);

  const block = (url: string, reason: BlockReason): never => {
    options.onBlocked?.(url, reason);
    throw refuse("BLOCKED_URL", reason);
  };

  function checkUrl(url: string, hosts = allowHosts): URL {
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      throw refuse("INVALID_URL");
    }
    const https = parsed.protocol === "https:";
    if (!https && parsed.protocol !== "http:") return block(url, "local");
    // an empty label ("a.com..") passes a suffix check but resolves like "a.com"
    if (parsed.hostname.includes("..")) throw refuse("INVALID_URL");
    // DNS reads "example.com." as "example.com".
    const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
    const literal = host.replace(/^\[(.*)\]$/, "$1");
    // Local targets first, so a probe is reported as one whatever else is wrong with the URL.
    if (host === "localhost" || host.endsWith(".localhost")) return block(url, "local");
    if (ipaddr.isValid(literal) && !isPublicIp(literal)) return block(url, "local");
    if (!https && options.httpsOnly) return block(url, "not-allowed");
    if (parsed.username || parsed.password) return block(url, "credentials");
    const port = parsed.port ? Number(parsed.port) : https ? 443 : 80;
    if (!ports.has(port)) return block(url, "port");
    if (blockedDomains.some((d) => host === d || host.endsWith("." + d))) {
      return block(url, "own-domain");
    }
    if (hosts && !hosts.some((h) => hostMatches(host, h))) return block(url, "not-allowed");
    return parsed;
  }

  async function pinnedFetch(
    url: string,
    init: FetchInit,
    hosts?: readonly string[],
  ): Promise<Response> {
    const parsed = checkUrl(url, hosts?.map((h) => h.toLowerCase()) ?? allowHosts);
    const host = parsed.hostname.replace(/^\[(.*)\]$/, "$1").replace(/\.$/, "");
    const headers = lowerKeys(init.headers);
    delete headers.host;
    if (ipaddr.isValid(host)) return doFetch(parsed.toString(), { ...init, headers });
    let timer: ReturnType<typeof setTimeout> | undefined;
    const addrs = await Promise.race([
      resolve(host),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("dns timeout")), timeoutMs);
      }),
    ])
      .catch(() => [])
      .finally(() => clearTimeout(timer));
    if (addrs.length === 0) throw refuse("UPSTREAM_FETCH_FAILED");
    if (addrs.some((a) => !isPublicIp(a.address))) return block(url, "local");
    const ip = ipaddr.process(addrs[0]!.address);
    const pinned = ip.kind() === "ipv6" ? `[${ip.toString()}]` : ip.toString();
    const target = new URL(parsed);
    target.hostname = pinned;
    // the hostname setter ignores input it cannot parse and would leave the name for fetch to resolve
    if (target.hostname !== pinned) throw refuse("UPSTREAM_FETCH_FAILED");
    return doFetch(target.toString(), {
      ...init,
      headers: { ...headers, host: parsed.host },
      ...(parsed.protocol === "https:" && { tls: { serverName: host } }),
    });
  }

  const isRedirect = (res: Response) => REDIRECT_STATUSES.has(res.status);

  // A redirect would take the request to a target that was never checked.
  function refuseRedirect(res: Response): Response {
    if (isRedirect(res)) {
      void res.body?.cancel();
      throw refuse("BLOCKED_URL");
    }
    return res;
  }

  // On Bun a read never settles once the abort fires after the headers arrived, so each read
  // races the deadline the request started with.
  async function readBefore(reader: ReadableStreamDefaultReader<Uint8Array>, deadline: number) {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const expired = new Promise<never>((_, reject) => {
      timer = setTimeout(
        () => reject(refuse("UPSTREAM_FETCH_FAILED")),
        Math.max(0, deadline - Date.now()),
      );
    });
    try {
      return await Promise.race([reader.read(), expired]);
    } catch (err) {
      reader.cancel().catch(() => {});
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  async function readBodyWithLimit(res: Response, maxBytes: number, deadline: number) {
    const declared = Number(res.headers.get("content-length") ?? "0");
    if (declared && declared > maxBytes) {
      void res.body?.cancel();
      throw refuse("RESPONSE_TOO_LARGE");
    }
    const reader = res.body?.getReader();
    if (!reader) return Buffer.alloc(0);
    const chunks: Uint8Array[] = [];
    let total = 0;
    while (true) {
      const next = await readBefore(reader, deadline);
      if (next.done) break;
      total += next.value.byteLength;
      if (total > maxBytes) {
        reader.cancel().catch(() => {});
        throw refuse("RESPONSE_TOO_LARGE");
      }
      chunks.push(next.value);
    }
    return Buffer.concat(chunks);
  }

  // Follows redirects by hand: each hop goes back through pinnedFetch.
  async function follow(
    url: string,
    init: FetchInit,
    hosts: readonly string[] | undefined,
    signalFor: () => AbortSignal,
    afterHeaders?: () => void,
  ): Promise<{ res: Response; finalUrl: string }> {
    const origin = new URL(url).origin;
    let current = url;
    for (let hop = 0; ; hop++) {
      const headers = lowerKeys(init.headers);
      if (new URL(current).origin !== origin) for (const k of CROSS_ORIGIN_DROP) delete headers[k];
      let res: Response;
      try {
        res = await pinnedFetch(
          current,
          { ...init, headers, signal: signalFor(), redirect: "manual" },
          hosts,
        );
      } finally {
        afterHeaders?.();
      }
      if (!isRedirect(res)) return { res, finalUrl: current };
      void res.body?.cancel();
      const location = res.headers.get("location");
      if (!location || hop >= maxRedirects) throw refuse("BLOCKED_URL");
      current = new URL(location, current).toString();
    }
  }

  // Returns the live response for piping; only the wait for headers is bounded. No redirects.
  async function safeFetchStream(
    url: string,
    opts: {
      method?: string;
      headers?: Record<string, string>;
      body?: string | ArrayBuffer;
      signal?: AbortSignal;
      allowHosts?: readonly string[];
    } = {},
  ): Promise<Response> {
    const waitHeaders = new AbortController();
    const timer = setTimeout(() => waitHeaders.abort(), streamHeadersTimeoutMs);
    try {
      const res = await pinnedFetch(
        url,
        {
          method: opts.method ?? "GET",
          headers: opts.headers,
          body: opts.body,
          signal: opts.signal ? AbortSignal.any([opts.signal, waitHeaders.signal]) : waitHeaders.signal,
          redirect: "manual",
        },
        opts.allowHosts,
      );
      return refuseRedirect(res);
    } finally {
      clearTimeout(timer);
    }
  }

  // Buffered request without redirects, any status.
  async function safeFetchRaw(
    url: string,
    opts: {
      method?: "GET" | "POST";
      headers?: Record<string, string>;
      body?: string;
      maxBytes?: number;
      allowHosts?: readonly string[];
    } = {},
  ): Promise<{ buffer: Buffer; contentType: string | null; status: number }> {
    const deadline = Date.now() + timeoutMs;
    const res = refuseRedirect(
      await pinnedFetch(
        url,
        {
          method: opts.method ?? "GET",
          headers: opts.headers,
          body: opts.body,
          signal: AbortSignal.timeout(timeoutMs),
          redirect: "manual",
        },
        opts.allowHosts,
      ),
    );
    return {
      buffer: await readBodyWithLimit(res, opts.maxBytes ?? defaultMaxBytes, deadline),
      contentType: res.headers.get("content-type"),
      status: res.status,
    };
  }

  // Buffered GET without redirects that must answer 2xx.
  async function safeFetchBytes(
    url: string,
    maxBytes = defaultMaxBytes,
    opts: { allowHosts?: readonly string[] } = {},
  ): Promise<{ buffer: Buffer; contentType: string | null }> {
    const { buffer, contentType, status } = await safeFetchRaw(url, {
      maxBytes,
      allowHosts: opts.allowHosts,
    });
    if (status < 200 || status >= 300) throw refuse("UPSTREAM_FETCH_FAILED");
    return { buffer, contentType };
  }

  // Buffered GET that follows redirects, each hop checked again.
  async function safeFetchFollow(
    url: string,
    opts: { headers?: Record<string, string>; maxBytes?: number; allowHosts?: readonly string[] } = {},
  ): Promise<{ buffer: Buffer; contentType: string | null; status: number; finalUrl: string }> {
    const deadline = Date.now() + timeoutMs;
    const { res, finalUrl } = await follow(
      url,
      { method: "GET", headers: opts.headers },
      opts.allowHosts,
      () => AbortSignal.timeout(Math.max(1, deadline - Date.now())),
    );
    return {
      buffer: await readBodyWithLimit(res, opts.maxBytes ?? defaultMaxBytes, deadline),
      contentType: res.headers.get("content-type"),
      status: res.status,
      finalUrl,
    };
  }

  // Streams a large download: every redirect hop is checked again, a hop to another origin
  // drops the Authorization header, and the body errors past maxBytes instead of buffering it.
  async function safeFetchStreamFollow(
    url: string,
    opts: {
      headers?: Record<string, string>;
      signal?: AbortSignal;
      maxBytes: number;
      allowHosts?: readonly string[];
    },
  ): Promise<Response> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const { res } = await follow(
      url,
      { method: "GET", headers: opts.headers },
      opts.allowHosts,
      () => {
        const waitHeaders = new AbortController();
        timer = setTimeout(() => waitHeaders.abort(), streamHeadersTimeoutMs);
        return opts.signal ? AbortSignal.any([opts.signal, waitHeaders.signal]) : waitHeaders.signal;
      },
      () => clearTimeout(timer),
    );
    const declared = Number(res.headers.get("content-length") ?? 0);
    if (declared > opts.maxBytes) {
      void res.body?.cancel();
      throw refuse("RESPONSE_TOO_LARGE");
    }
    if (!res.body) return res;
    let total = 0;
    const capped = res.body.pipeThrough(
      new TransformStream<Uint8Array, Uint8Array>({
        transform(chunk, controller) {
          total += chunk.byteLength;
          if (total > opts.maxBytes) controller.error(refuse("RESPONSE_TOO_LARGE"));
          else controller.enqueue(chunk);
        },
      }),
    );
    return new Response(capped, { status: res.status, headers: res.headers });
  }

  return {
    checkUrl: (url: string, hosts?: readonly string[]) =>
      checkUrl(url, hosts?.map((h) => h.toLowerCase()) ?? allowHosts),
    safeFetchStream,
    safeFetchRaw,
    safeFetchBytes,
    safeFetchFollow,
    safeFetchStreamFollow,
  };
}
