# @unorouter/safe-fetch

Fetch for URLs that a user or a third party chooses, for Bun.

- Only `http` and `https` (or `https` alone), only ports 80 and 443, no credentials in the URL.
- Only public addresses. IPv4 must be unicast after unmapping `::ffff:`, IPv6 must sit in `2000::/3`, so loopback, private, link local, NAT64 and IPv4 compatible forms are refused.
- DNS is resolved once and the request dials exactly the checked address. The name stays in the Host header and in `tls.serverName`, which Bun verifies the certificate against. Bun's fetch has no lookup or dispatcher hook, so this is done by hand.
- Redirects are refused, or followed by hand with every hop checked again. A hop to another origin drops the Authorization header.
- Time and size caps on every read.

```ts
import { createSafeFetch, FetchRefusedError } from "@unorouter/safe-fetch";

const sf = createSafeFetch({
  blockedDomains: ["example.com"],        // never fetch these or their subdomains
  allowHosts: ["cdn.example.net"],        // optional, exact hosts only
  httpsOnly: true,
  onBlocked: (url, reason) => console.warn("refused", reason, url),
});

const { buffer, contentType } = await sf.safeFetchBytes(url, 5 * 1024 * 1024);
```

Install as a git dependency pinned to a commit:

```sh
bun add github:unorouter/safe-fetch#<commit>
```

`bun test` covers the known bypass forms (decimal, hex and octal addresses, mapped and compatible IPv6, NAT64, rebinding answers, redirects to private targets and `file://`).
