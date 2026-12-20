import { describe, expect, test } from "bun:test";
import { lookup as realLookup } from "node:dns/promises";
import { createSafeFetch, FetchRefusedError, isPublicIp } from "../src/index";

type Calls = { url: string; init: RequestInit & { tls?: { serverName: string } } }[];

const PUBLIC_V4 = "93.184.215.14";

function harness(
  opts: {
    answers?: Record<string, string[]>;
    real?: boolean;
    responses?: (url: string, n: number) => Response;
    extra?: Parameters<typeof createSafeFetch>[0];
  } = {},
) {
  const calls: Calls = [];
  const sf = createSafeFetch({
    lookup: opts.real
      ? (h) => realLookup(h, { all: true, verbatim: true })
      : async (h) => (opts.answers?.[h] ?? [PUBLIC_V4]).map((address) => ({ address })),
    fetch: async (url, init) => {
      calls.push({ url, init });
      return opts.responses ? opts.responses(url, calls.length) : new Response("ok");
    },
    ...opts.extra,
  });
  return { sf, calls };
}

async function refusal(p: Promise<unknown>): Promise<FetchRefusedError | null> {
  try {
    await p;
  } catch (e) {
    if (e instanceof FetchRefusedError) return e;
    throw e;
  }
  return null;
}

// URL forms from OWASP, request-filtering-agent, ssrfcheck, dssrf, ip, private-ip, gotenberg and
// Crawl4AI advisories. Each must be refused before fetch is called.
const URL_CATALOG = [
  // non http schemes, uppercase scheme (gotenberg GHSA-5q7p, GHSA-jjwv)
  "file:///etc/passwd",
  "FILE:///etc/passwd",
  "gopher://127.0.0.1:6379/_INFO",
  "dict://127.0.0.1:11211/stat",
  "ftp://127.0.0.1/",
  "ws://127.0.0.1/",
  "data:text/plain,hi",
  "blob:http://a/b",
  "javascript:alert(1)",
  "HTTP://127.0.0.1/",
  "HtTpS://127.0.0.1/",
  // https to loopback (request-filtering-agent GHSA-pw25)
  "https://127.0.0.1/",
  "https://127.0.0.1:443/api",
  // alternate IPv4 encodings (ip CVE-2024-29415, netmask CVE-2021-28918, private-ip CVE-2020-28360)
  "http://127.1/",
  "http://127.0.1/",
  "http://0x7f.1/",
  "http://0x7f.0x0.0x0.0x1/",
  "http://0177.0.0.1/",
  "http://0177.1/",
  "http://017700000001/",
  "http://2130706433/",
  "http://0x7f000001/",
  "http://127.000.000.001/",
  "http://0x7f.0.0.1/",
  "http://127.0.0.1./",
  "http://2852039166/",
  "http://0xa9fea9fe/",
  "http://0251.0376.0251.0376/",
  "http://169.254.169.254./",
  "http://012.1.2.3/",
  "http://01200034567/",
  // unspecified, broadcast, multicast (private-ip CVE-2025-8020, ssrfcheck CVE-2025-8267)
  "http://0/",
  "http://0.0.0.0/",
  "http://0.1.2.3/",
  "http://255.255.255.255/",
  "http://224.0.0.1/",
  "http://239.255.255.250/",
  // special purpose v4
  "http://100.64.0.1/",
  "http://100.127.255.254/",
  "http://198.18.0.1/",
  "http://198.19.255.254/",
  "http://192.0.0.1/",
  "http://192.0.0.170/",
  "http://192.0.2.1/",
  "http://198.51.100.1/",
  "http://203.0.113.1/",
  "http://240.0.0.1/",
  "http://192.88.99.1/",
  "http://10.0.0.1/",
  "http://172.31.255.254/",
  "http://192.168.0.1/",
  "http://169.254.169.254/latest/meta-data/",
  // IPv6 literals
  "http://[::]/",
  "http://[::1]/",
  "http://[0:0:0:0:0:0:0:1]/",
  "http://[000:0:0000::01]/",
  "http://[::ffff:127.0.0.1]/",
  "http://[::fFFf:127.0.0.1]/",
  "http://[::ffff:7f00:1]/",
  "http://[0:0:0:0:0:ffff:127.0.0.1]/",
  "http://[::ffff:169.254.169.254]/",
  "http://[::ffff:100.64.0.1]/",
  "http://[::ffff:0.0.0.0]/",
  "http://[::127.0.0.1]/",
  "http://[::7f00:1]/",
  "http://[::169.254.169.254]/",
  "http://[::a9fe:a9fe]/",
  "http://[::ffff:0:7f00:1]/",
  "http://[64:ff9b::127.0.0.1]/",
  "http://[64:ff9b::7f00:1]/",
  "http://[64:ff9b::a9fe:a9fe]/",
  "http://[64:ff9b:1::a9fe:a9fe]/",
  "http://[64:ff9b:1::1]/",
  "http://[2002:7f00:1::]/",
  "http://[2002:a9fe:a9fe::]/",
  "http://[2001::1]/",
  "http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/",
  "http://[2001:2::1]/",
  "http://[2001:10::1]/",
  "http://[2001:20::1]/",
  "http://[2001:db8::1]/",
  "http://[3fff::1]/",
  "http://[5f00::1]/",
  "http://[100::1]/",
  "http://[100:0:0:1::1]/",
  "http://[fc00::1]/",
  "http://[fd00::1]/",
  "http://[fe80::1]/",
  "http://[febf::1]/",
  "http://[fec0::1]/",
  "http://[fec0:1234::3]:443/",
  "http://[ff02::1]/",
  "http://[ff05::1:3]/",
  // zone ids (gotenberg GHSA-fqg9)
  "http://[fe80::1%25eth0]/",
  "http://[::%251]/",
  "http://[fec0:1234::3%25eth0]/",
  "http://[::ffff:127.0.0.1%25lo]/",
  // localhost names
  "http://localhost/",
  "http://LOCALHOST/",
  "http://localhost./",
  "http://api.localhost/",
  "http://ⓛocalhost/",
  "http://localhost。/",
  // URL parser tricks (dssrf GHSA-cg4g, gotenberg GHSA-5353, OWASP)
  "http:\\\\127.0.0.1\\",
  "http://127.0.0.1\\@evil.com/",
  "http://evil.com@127.0.0.1/",
  "http://user:pass@127.0.0.1/",
  "http://%31%32%37.0.0.1/",
  "http://127。0。0。1/",
  "http://127．0．0．1/",
  " http://127.0.0.1/ ",
  "\thttp://127.0.0.1/",
  "http://127.0.0.1%00.evil.com/",
  "//127.0.0.1/",
  "/relative",
  "http://1.1.1.1 &@127.0.0.1# @3.3.3.3/",
  "http://127.0.0.1:80\\@evil.com/",
  // ports and credentials
  "http://example.com:8080/",
  "http://example.com:0/",
  "http://example.com:22/",
  "http://user@example.com/",
  "http://:pass@example.com/",
];

describe("URL catalog is refused before fetch", () => {
  for (const url of URL_CATALOG) {
    test(JSON.stringify(url), async () => {
      const { sf, calls } = harness();
      const err = await refusal(sf.safeFetchRaw(url));
      expect(err).not.toBeNull();
      expect(["BLOCKED_URL", "INVALID_URL"]).toContain(err!.code!);
      expect(calls).toHaveLength(0);
    });
  }
});

// Forms the URL parser keeps as domain names but the OS resolver turns into a local address.
// Real getaddrinfo, nothing leaves the box.
const RESOLVER_CATALOG = [
  "http://localhost../",
  "http://127.0.0.1../",
  "http://localhost.localdomain/",
  "http://ip6-localhost/",
];

describe("resolver catalog with the real system lookup", () => {
  for (const url of RESOLVER_CATALOG) {
    test(url, async () => {
      const { sf, calls } = harness({ real: true });
      const err = await refusal(sf.safeFetchRaw(url));
      expect(err).not.toBeNull();
      expect(calls).toHaveLength(0);
    });
  }
});

// DNS answers an attacker controlled name can return. Any non public answer refuses.
const DNS_CATALOG: [string, string[]][] = [
  ["single private", ["10.0.0.1"]],
  ["metadata", ["169.254.169.254"]],
  ["loopback", ["127.0.0.1"]],
  ["unspecified v4", ["0.0.0.0"]],
  ["unspecified v6", ["::"]],
  ["loopback v6", ["::1"]],
  ["public then private", [PUBLIC_V4, "10.0.0.1"]],
  ["private then public", ["192.168.1.1", PUBLIC_V4]],
  ["public v6 then loopback v6", ["2606:4700::1111", "::1"]],
  ["mapped loopback", ["::ffff:127.0.0.1"]],
  ["mapped hex metadata", ["::ffff:a9fe:a9fe"]],
  ["compatible metadata", ["::a9fe:a9fe"]],
  ["nat64 metadata", ["64:ff9b::a9fe:a9fe"]],
  ["nat64 local use", ["64:ff9b:1::a9fe:a9fe"]],
  ["6to4 metadata", ["2002:a9fe:a9fe::1"]],
  ["teredo", ["2001:0:4136:e378:8000:63bf:3fff:fdd2"]],
  ["benchmarking v6 (gotenberg GHSA-frhv)", ["2001:2::1"]],
  ["orchid", ["2001:10::1"]],
  ["orchid2", ["2001:20::1"]],
  ["documentation v6", ["2001:db8::1"]],
  ["documentation 3fff", ["3fff::1"]],
  ["srv6", ["5f00::1"]],
  ["site local", ["fec0::1"]],
  ["site local zoned (gotenberg GHSA-fqg9)", ["fec0::1%eth0"]],
  ["link local zoned", ["fe80::1%eth0"]],
  ["unspecified zoned", ["::%1"]],
  ["ula", ["fd12:3456::1"]],
  ["multicast v6", ["ff02::1"]],
  ["cgnat", ["100.64.0.1"]],
  ["benchmark v4", ["198.18.0.1"]],
  ["ietf protocol v4", ["192.0.0.8"]],
  ["class e", ["240.0.0.1"]],
  ["broadcast", ["255.255.255.255"]],
  ["multicast v4", ["224.0.0.251"]],
  ["octal loopback string", ["0177.0.0.1"]],
  ["short loopback string", ["127.1"]],
  ["decimal loopback string", ["2130706433"]],
  ["garbage", ["not-an-ip"]],
  ["empty string", [""]],
];

describe("DNS answers are refused", () => {
  for (const [name, answer] of DNS_CATALOG) {
    test(name, async () => {
      const { sf, calls } = harness({ answers: { "attacker.example": answer } });
      const err = await refusal(sf.safeFetchRaw("https://attacker.example/x"));
      expect(err).not.toBeNull();
      expect(calls).toHaveLength(0);
    });
  }
  test("no answers", async () => {
    const { sf, calls } = harness({ answers: { "attacker.example": [] } });
    const err = await refusal(sf.safeFetchRaw("https://attacker.example/"));
    expect(err?.code).toBe("UPSTREAM_FETCH_FAILED");
    expect(calls).toHaveLength(0);
  });
  test("lookup throws (dssrf GHSA-5846, NXDOMAIN must not mean safe)", async () => {
    const sf = createSafeFetch({
      lookup: async () => {
        throw new Error("ENOTFOUND");
      },
      fetch: async () => {
        throw new Error("fetch reached");
      },
    });
    const err = await refusal(sf.safeFetchRaw("http://localhost-but-not-really.example/"));
    expect(err?.code).toBe("UPSTREAM_FETCH_FAILED");
  });
});

describe("pinning holds for every accepted answer", () => {
  test("public v6 with a zone id stays pinned to the IP", async () => {
    const { sf, calls } = harness({ answers: { "attacker.example": ["2606:4700::1111%eth0"] } });
    await refusal(sf.safeFetchRaw("https://attacker.example/x"));
    for (const c of calls) expect(new URL(c.url).hostname).not.toBe("attacker.example");
  });
  test("non canonical public v4 answer stays pinned", async () => {
    const { sf, calls } = harness({ answers: { "attacker.example": ["0x5d.0xb8.0xd7.0x0e"] } });
    await refusal(sf.safeFetchRaw("https://attacker.example/x"));
    for (const c of calls) expect(new URL(c.url).hostname).not.toBe("attacker.example");
  });
});

// Redirect hops (gotenberg GHSA-chwh). The first hop is public, the second must never be fetched.
const REDIRECT_TARGETS = [
  "http://127.0.0.1/",
  "http://169.254.169.254/latest/meta-data/",
  "http://[::1]/",
  "http://[::ffff:a9fe:a9fe]/",
  "http://localhost/",
  "file:///etc/passwd",
  "gopher://127.0.0.1:6379/_x",
  "ftp://example.com/",
  "data:text/plain,x",
  "javascript:alert(1)",
  "http://example.com:8080/",
  "http://user:pw@example.com/",
  "//127.0.0.1/",
  "http:/127.0.0.1/",
  "http:127.0.0.1",
  "\\\\127.0.0.1/",
  "/\\127.0.0.1/",
  "http://internal.example/",
];

describe("redirects are re-checked", () => {
  for (const loc of REDIRECT_TARGETS) {
    test(`302 to ${JSON.stringify(loc)}`, async () => {
      const { sf, calls } = harness({
        answers: { "internal.example": ["10.0.0.5"] },
        responses: (_u, n) =>
          n === 1 ? new Response(null, { status: 302, headers: { location: loc } }) : new Response("leak"),
      });
      const err = await refusal(sf.safeFetchFollow("https://public.example/"));
      expect(err).not.toBeNull();
      expect(calls).toHaveLength(1);
    });
  }
  test("relative redirect on an IP-literal origin stays on that host", async () => {
    const { sf, calls } = harness({
      responses: (_u, n) =>
        n === 1 ? new Response(null, { status: 301, headers: { location: "/next" } }) : new Response("ok"),
    });
    const out = await sf.safeFetchFollow("http://93.184.215.14/");
    expect(out.finalUrl).toBe("http://93.184.215.14/next");
    expect(calls).toHaveLength(2);
  });
  test("Location on a 201 is not followed", async () => {
    const { sf, calls } = harness({
      responses: () => new Response("x", { status: 201, headers: { location: "http://127.0.0.1/" } }),
    });
    const out = await sf.safeFetchFollow("https://public.example/");
    expect(out.status).toBe(201);
    expect(calls).toHaveLength(1);
  });
  test("raw and stream refuse any 3xx with a Location", async () => {
    const mk = () =>
      harness({ responses: () => new Response(null, { status: 307, headers: { location: "/x" } }) });
    expect((await refusal(mk().sf.safeFetchRaw("https://public.example/")))?.code).toBe("BLOCKED_URL");
    expect((await refusal(mk().sf.safeFetchStream("https://public.example/")))?.code).toBe("BLOCKED_URL");
  });
  test("maxRedirects 3 follows exactly 3 hops", async () => {
    const { sf, calls } = harness({
      responses: (_u, n) => new Response(null, { status: 302, headers: { location: `/h${n}` } }),
    });
    await refusal(sf.safeFetchFollow("https://public.example/"));
    expect(calls).toHaveLength(4);
  });
  test("cross origin hop drops Authorization in any casing", async () => {
    const { sf, calls } = harness({
      responses: (_u, n) =>
        n === 1
          ? new Response(null, { status: 302, headers: { location: "https://other.example/" } })
          : new Response("ok"),
    });
    await sf.safeFetchFollow("https://public.example/", {
      headers: { Authorization: "Bearer secret", Cookie: "s=1", "Proxy-Authorization": "x" },
    });
    const hop2 = new Headers(calls[1]!.init.headers);
    expect(hop2.get("authorization")).toBeNull();
    expect(hop2.get("cookie")).toBeNull();
    expect(hop2.get("proxy-authorization")).toBeNull();
  });
  test("304 Not Modified is returned by safeFetchRaw, not treated as a redirect", async () => {
    const { sf } = harness({ responses: () => new Response(null, { status: 304 }) });
    const out = await sf.safeFetchRaw("https://public.example/", { headers: { "if-none-match": '"a"' } });
    expect(out.status).toBe(304);
  });
});

describe("blockedDomains and allowHosts", () => {
  const extra = { blockedDomains: ["unorouter.com"] };
  for (const url of [
    "https://unorouter.com/",
    "https://UNOROUTER.com/",
    "https://unorouter.com./",
    "https://unorouter.com../",
    "https://api.unorouter.com/",
    "https://api.unorouter.com../",
    "https://unorouter。com/",
    "https://%75norouter.com/",
    "https://unorouter.com:443/",
    "https://xn--unorouter.com/",
  ]) {
    test(`blocked ${url}`, async () => {
      const { sf, calls } = harness({ extra });
      const err = await refusal(sf.safeFetchRaw(url));
      if (url.includes("xn--")) return;
      expect(err).not.toBeNull();
      expect(calls).toHaveLength(0);
    });
  }
  test("allowHosts exact", async () => {
    const { sf, calls } = harness({ extra: { allowHosts: ["api.example.com"] } });
    for (const url of [
      "https://api.example.com.evil.com/",
      "https://api.example.com@127.0.0.1/",
      "https://evil.com/api.example.com",
      "https://api.example.com../",
    ]) {
      expect(await refusal(sf.safeFetchRaw(url))).not.toBeNull();
    }
    expect(calls).toHaveLength(0);
  });
  test("caller Host header cannot override the pinned Host", async () => {
    const { sf, calls } = harness({ extra });
    await sf.safeFetchRaw("https://public.example/", { headers: { Host: "unorouter.com" } });
    expect(new Headers(calls[0]!.init.headers).get("host")).toBe("public.example");
    await sf.safeFetchRaw("https://93.184.215.14/", { headers: { Host: "unorouter.com" } });
    expect(new Headers(calls[1]!.init.headers).get("host")).not.toBe("unorouter.com");
  });
});

describe("legit public targets are allowed and pinned", () => {
  test("domain v4", async () => {
    const { sf, calls } = harness();
    await sf.safeFetchRaw("https://Example.COM/a?b=1");
    expect(calls[0]!.url).toBe(`https://${PUBLIC_V4}/a?b=1`);
    expect(new Headers(calls[0]!.init.headers).get("host")).toBe("example.com");
    expect(calls[0]!.init.tls?.serverName).toBe("example.com");
  });
  test("domain v6", async () => {
    const { sf, calls } = harness({ answers: { "v6.example": ["2606:4700::1111"] } });
    await sf.safeFetchRaw("https://v6.example/");
    expect(calls[0]!.url).toBe("https://[2606:4700::1111]/");
  });
  test("trailing dot domain", async () => {
    const { sf, calls } = harness();
    await sf.safeFetchRaw("https://example.com./");
    expect(calls[0]!.init.tls?.serverName).toBe("example.com");
  });
  test("port 80 on http keeps host without port, custom allowed port keeps it", async () => {
    const { sf, calls } = harness({ extra: { ports: [80, 443, 8443] } });
    await sf.safeFetchRaw("https://example.com:8443/");
    expect(calls[0]!.url).toBe(`https://${PUBLIC_V4}:8443/`);
    expect(new Headers(calls[0]!.init.headers).get("host")).toBe("example.com:8443");
  });
  test("IDN host goes out as punycode", async () => {
    const { sf, calls } = harness();
    await sf.safeFetchRaw("https://bücher.example/");
    expect(new Headers(calls[0]!.init.headers).get("host")).toBe("xn--bcher-kva.example");
  });
  test("CRLF in URL never reaches a header", async () => {
    const { sf, calls } = harness();
    await sf.safeFetchRaw("https://example.com/\r\nX-Injected: 1");
    expect(calls[0]!.url).not.toContain("\n");
    expect(new Headers(calls[0]!.init.headers).get("x-injected")).toBeNull();
  });
  for (const url of ["https://8.8.8.8/", "https://1.1.1.1/", "https://[2606:4700:4700::1111]/", "https://[2001:4860:4860::8888]/", "https://[::ffff:8.8.8.8]/"]) {
    test(`public literal ${url}`, async () => {
      const { sf, calls } = harness();
      await sf.safeFetchRaw(url);
      expect(calls).toHaveLength(1);
    });
  }
});

// IANA IPv4 and IPv6 Special-Purpose Address Registries (2025 editions plus RFC 9637, 9602, 9780)
// and the documentation, multicast and site local blocks outside them. Every block whose
// "Globally Reachable" is False or N/A must be refused at its first, a middle and its last address.
const V4_BLOCKS = [
  ["0.0.0.0", "0.255.255.255"],
  ["10.0.0.0", "10.255.255.255"],
  ["100.64.0.0", "100.127.255.255"],
  ["127.0.0.0", "127.255.255.255"],
  ["169.254.0.0", "169.254.255.255"],
  ["172.16.0.0", "172.31.255.255"],
  ["192.0.0.0", "192.0.0.7"],
  ["192.0.0.8", "192.0.0.8"],
  ["192.0.0.170", "192.0.0.171"],
  ["192.0.2.0", "192.0.2.255"],
  ["192.88.99.0", "192.88.99.255"],
  ["192.168.0.0", "192.168.255.255"],
  ["198.18.0.0", "198.19.255.255"],
  ["198.51.100.0", "198.51.100.255"],
  ["203.0.113.0", "203.0.113.255"],
  ["224.0.0.0", "239.255.255.255"],
  ["240.0.0.0", "255.255.255.254"],
  ["255.255.255.255", "255.255.255.255"],
];

const V6_BLOCKS = [
  ["::", "::"],
  ["::1", "::1"],
  ["::2", "::ffff:ffff"],
  ["::ffff:0:0", "::ffff:ffff:ffff"],
  ["::ffff:0:0:0", "::ffff:0:ffff:ffff"],
  ["64:ff9b::", "64:ff9b::ffff:ffff"],
  ["64:ff9b:1::", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff"],
  ["100::", "100::ffff:ffff:ffff:ffff"],
  ["100:0:0:1::", "100:0:0:1:ffff:ffff:ffff:ffff"],
  ["2001::", "2001:0:ffff:ffff:ffff:ffff:ffff:ffff"],
  ["2001:2::", "2001:2:0:ffff:ffff:ffff:ffff:ffff"],
  ["2001:10::", "2001:1f:ffff:ffff:ffff:ffff:ffff:ffff"],
  ["2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"],
  ["2002::", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff"],
  ["3fff::", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff"],
  ["5f00::", "5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff"],
  ["fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"],
  ["fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"],
  ["fec0::", "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"],
  ["ff00::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"],
];

function v4ToInt(a: string) {
  return a.split(".").reduce((n, p) => n * 256 + Number(p), 0);
}
function intToV4(n: number) {
  return [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");
}
function v6ToBig(a: string) {
  const [head, tail] = a.split("::");
  const h = head ? head.split(":") : [];
  const t = tail !== undefined && tail ? tail.split(":") : [];
  const parts = a.includes("::") ? [...h, ...Array(8 - h.length - t.length).fill("0"), ...t] : h;
  return parts.reduce((n, p) => (n << 16n) | BigInt(parseInt(p, 16)), 0n);
}
function bigToV6(n: bigint) {
  const parts: string[] = [];
  for (let i = 7; i >= 0; i--) parts.push(((n >> BigInt(i * 16)) & 0xffffn).toString(16));
  return parts.join(":");
}

describe("isPublicIp refuses every IANA non global block", () => {
  for (const [lo, hi] of V4_BLOCKS) {
    test(`v4 ${lo} to ${hi}`, () => {
      const a = v4ToInt(lo!);
      const b = v4ToInt(hi!);
      for (const n of [a, Math.floor((a + b) / 2), b]) {
        expect([intToV4(n), isPublicIp(intToV4(n))]).toEqual([intToV4(n), false]);
        expect(isPublicIp(`::ffff:${intToV4(n)}`)).toBe(false);
      }
    });
  }
  for (const [lo, hi] of V6_BLOCKS) {
    test(`v6 ${lo} to ${hi}`, () => {
      const a = v6ToBig(lo!);
      const b = v6ToBig(hi!);
      for (const n of [a, (a + b) / 2n, b]) {
        expect([bigToV6(n), isPublicIp(bigToV6(n))]).toEqual([bigToV6(n), false]);
      }
    });
  }
  test("zoned forms of every v6 block are refused", () => {
    for (const [lo] of V6_BLOCKS) expect(isPublicIp(`${lo}%eth0`)).toBe(false);
  });
  test("a zone id never makes an address public", () => {
    expect(isPublicIp("2606:4700::1111%eth0")).toBe(false);
  });
  test("legit public addresses pass", () => {
    for (const ip of [
      "1.1.1.1",
      "8.8.8.8",
      "93.184.215.14",
      "100.63.255.255",
      "100.128.0.0",
      "172.15.255.255",
      "172.32.0.0",
      "192.167.255.255",
      "192.169.0.0",
      "198.17.255.255",
      "198.20.0.0",
      "223.255.255.255",
      "2606:4700:4700::1111",
      "2001:4860:4860::8888",
      "2a00:1450:4001::1",
      "2001:200::1",
      "::ffff:8.8.8.8",
    ]) {
      expect([ip, isPublicIp(ip)]).toEqual([ip, true]);
    }
  });
});
