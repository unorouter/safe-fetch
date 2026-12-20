import { describe, expect, test } from "bun:test";
import { createSafeFetch, FetchRefusedError, isPublicIp } from "../src/index";

// Known bypass forms. Every one must be refused before any socket is opened.
const LOCAL_TARGETS = [
  "file:///etc/passwd",
  "file:///proc/self/environ",
  "gopher://127.0.0.1:6379/_INFO",
  "http://127.0.0.1/",
  "http://127.1/",
  "http://2130706433/",
  "http://0x7f000001/",
  "http://0177.0.0.1/",
  "http://0.0.0.0/",
  "http://localhost/",
  "http://api.localhost/",
  "http://[::1]/",
  "http://[::ffff:127.0.0.1]/",
  "http://[::ffff:a9fe:a9fe]/",
  "http://[::7f00:1]/",
  "http://[::a9fe:a9fe]/",
  "http://[64:ff9b::a9fe:a9fe]/",
  "http://[fd00::1]/",
  "http://[fe80::1]/",
  "http://169.254.169.254/latest/meta-data/",
  "http://10.43.0.1/",
  "http://172.16.0.1/",
  "http://192.168.1.1/",
  "http://100.64.0.1/",
  "http://198.18.0.1/",
];

const neverFetch = () => {
  throw new Error("fetch must not be reached");
};

function guard(extra: Parameters<typeof createSafeFetch>[0] = {}) {
  const blocked: string[] = [];
  const sf = createSafeFetch({
    fetch: neverFetch,
    lookup: async () => [{ address: "93.184.215.14" }],
    onBlocked: (url, reason) => blocked.push(`${reason} ${url}`),
    ...extra,
  });
  return { sf, blocked };
}

async function refusal(p: Promise<unknown>): Promise<FetchRefusedError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof FetchRefusedError) return e;
    throw e;
  }
  throw new Error("expected a refusal");
}

describe("local and private targets", () => {
  for (const url of LOCAL_TARGETS) {
    test(url, async () => {
      const { sf, blocked } = guard();
      const err = await refusal(sf.safeFetchRaw(url));
      expect(err.code).toBe("BLOCKED_URL");
      expect(err.reason).toBe("local");
      expect(blocked).toEqual([`local ${url}`]);
    });
  }
});

describe("isPublicIp", () => {
  test("public v4 and global v6 pass", () => {
    expect(isPublicIp("93.184.215.14")).toBe(true);
    expect(isPublicIp("2606:4700::1111")).toBe(true);
    expect(isPublicIp("[2606:4700::1111]")).toBe(true);
  });
  test("v4 mapped public passes, compatible form does not", () => {
    expect(isPublicIp("::ffff:93.184.215.14")).toBe(true);
    expect(isPublicIp("::5db8:d70e")).toBe(false);
  });
});

describe("dns", () => {
  test("a name resolving to a private address is refused", async () => {
    const { sf } = guard({ lookup: async () => [{ address: "10.42.0.7" }] });
    expect((await refusal(sf.safeFetchRaw("https://rebind.example/"))).reason).toBe("local");
  });
  test("one private answer among public ones is refused", async () => {
    const { sf } = guard({
      lookup: async () => [{ address: "93.184.215.14" }, { address: "::1" }],
    });
    expect((await refusal(sf.safeFetchRaw("https://mixed.example/"))).reason).toBe("local");
  });
  test("no answer fails without fetching", async () => {
    const { sf } = guard({ lookup: async () => [] });
    expect((await refusal(sf.safeFetchRaw("https://none.example/"))).code).toBe(
      "UPSTREAM_FETCH_FAILED",
    );
  });
  test("the checked address is dialed, the name stays in Host and SNI", async () => {
    const seen: { url: string; host?: string; sni?: string }[] = [];
    const sf = createSafeFetch({
      lookup: async () => [{ address: "93.184.215.14" }],
      fetch: async (url, init) => {
        const headers = init.headers as Record<string, string>;
        seen.push({ url, host: headers.host, sni: init.tls?.serverName });
        return new Response("ok");
      },
    });
    const out = await sf.safeFetchRaw("https://Example.com./path?q=1");
    expect(out.buffer.toString()).toBe("ok");
    expect(seen).toEqual([
      { url: "https://93.184.215.14/path?q=1", host: "example.com.", sni: "example.com" },
    ]);
  });
});

describe("url rules", () => {
  test("credentials in the URL", async () => {
    const { sf } = guard();
    expect((await refusal(sf.safeFetchRaw("https://a:b@example.com/"))).reason).toBe(
      "credentials",
    );
  });
  test("ports other than 80 and 443", async () => {
    const { sf } = guard();
    expect((await refusal(sf.safeFetchRaw("https://example.com:8443/"))).reason).toBe("port");
  });
  test("blocked domains and their subdomains", async () => {
    const { sf } = guard({ blockedDomains: ["unorouter.com"] });
    expect((await refusal(sf.safeFetchRaw("https://api.unorouter.com./x"))).reason).toBe(
      "own-domain",
    );
  });
  test("a local target is reported as local before any other rule", async () => {
    const { sf } = guard({ httpsOnly: true });
    expect((await refusal(sf.safeFetchRaw("http://127.0.0.1:4000/"))).reason).toBe("local");
    expect((await refusal(sf.safeFetchRaw("http://u:p@[::1]:6379/"))).reason).toBe("local");
  });
  test("httpsOnly refuses plain http", async () => {
    const { sf } = guard({ httpsOnly: true });
    expect((await refusal(sf.safeFetchRaw("http://example.com/"))).reason).toBe("not-allowed");
  });
  test("allowHosts, per instance and per call", async () => {
    const { sf } = guard({ allowHosts: ["user.uploads.dev"] });
    expect((await refusal(sf.safeFetchRaw("https://evil.example/"))).reason).toBe("not-allowed");
    expect(
      (await refusal(sf.safeFetchRaw("https://user.uploads.dev/", { allowHosts: ["x.dev"] })))
        .reason,
    ).toBe("not-allowed");
  });
  test("wildcard hosts match subdomains only", async () => {
    const { sf } = guard({ allowHosts: ["*.googleusercontent.com"] });
    expect((await refusal(sf.safeFetchRaw("https://googleusercontent.com/x"))).reason).toBe("not-allowed");
    expect((await refusal(sf.safeFetchRaw("https://evilgoogleusercontent.com/x"))).reason).toBe("not-allowed");
    const seen: string[] = [];
    const ok = createSafeFetch({
      allowHosts: ["*.googleusercontent.com"],
      lookup: async () => [{ address: "93.184.215.14" }],
      fetch: async (url) => (seen.push(url), new Response("img")),
    });
    await ok.safeFetchRaw("https://lh3.googleusercontent.com/x");
    expect(seen.length).toBe(1);
  });
  test("refusal messages come from the caller", async () => {
    const { sf } = guard({ message: (code) => `msg:${code}` });
    expect((await refusal(sf.safeFetchRaw("file:///x"))).message).toBe("msg:BLOCKED_URL");
  });
});

describe("redirects", () => {
  const redirecting = (to: string) =>
    createSafeFetch({
      lookup: async () => [{ address: "93.184.215.14" }],
      fetch: async (url) =>
        url.includes("/start")
          ? new Response(null, { status: 302, headers: { location: to } })
          : new Response("final"),
    });

  test("a hop to a private address is refused", async () => {
    const sf = redirecting("http://169.254.169.254/latest/");
    expect((await refusal(sf.safeFetchFollow("https://example.com/start"))).reason).toBe("local");
  });
  test("a hop to file:// is refused", async () => {
    const sf = redirecting("file:///proc/self/environ");
    expect((await refusal(sf.safeFetchFollow("https://example.com/start"))).reason).toBe("local");
  });
  test("a hop outside allowHosts is refused", async () => {
    const sf = redirecting("https://other.example/x");
    expect(
      (
        await refusal(
          sf.safeFetchFollow("https://user.uploads.dev/start", { allowHosts: ["user.uploads.dev"] }),
        )
      ).reason,
    ).toBe("not-allowed");
  });
  test("a public hop is followed", async () => {
    const sf = redirecting("https://example.com/final");
    const out = await sf.safeFetchFollow("https://example.com/start");
    expect(out.buffer.toString()).toBe("final");
    expect(out.finalUrl).toBe("https://example.com/final");
  });
  test("calls that do not follow refuse any redirect", async () => {
    const sf = redirecting("https://example.com/final");
    expect((await refusal(sf.safeFetchRaw("https://example.com/start"))).code).toBe("BLOCKED_URL");
  });
  test("too many hops", async () => {
    const sf = createSafeFetch({
      lookup: async () => [{ address: "93.184.215.14" }],
      fetch: async () => new Response(null, { status: 302, headers: { location: "/start" } }),
    });
    expect((await refusal(sf.safeFetchFollow("https://example.com/start"))).code).toBe(
      "BLOCKED_URL",
    );
  });
  test("authorization is dropped on a hop to another origin", async () => {
    const auth: (string | undefined)[] = [];
    const sf = createSafeFetch({
      lookup: async () => [{ address: "93.184.215.14" }],
      fetch: async (url, init) => {
        auth.push((init.headers as Record<string, string>).authorization);
        return url.includes("/start")
          ? new Response(null, { status: 302, headers: { location: "https://cdn.example/f" } })
          : new Response("x");
      },
    });
    await sf.safeFetchFollow("https://example.com/start", { headers: { authorization: "Bearer t" } });
    expect(auth).toEqual(["Bearer t", undefined]);
  });
});

describe("size limits", () => {
  const serving = (body: string, headers: Record<string, string> = {}) =>
    createSafeFetch({
      lookup: async () => [{ address: "93.184.215.14" }],
      fetch: async () => new Response(body, { headers }),
    });
  test("declared length over the cap", async () => {
    const sf = serving("x", { "content-length": "999" });
    expect((await refusal(sf.safeFetchRaw("https://example.com/", { maxBytes: 10 }))).code).toBe(
      "RESPONSE_TOO_LARGE",
    );
  });
  test("streamed body over the cap", async () => {
    const sf = serving("x".repeat(100));
    expect((await refusal(sf.safeFetchRaw("https://example.com/", { maxBytes: 10 }))).code).toBe(
      "RESPONSE_TOO_LARGE",
    );
  });
});
