# postquantum-checker

![The checker answering YES for wordpress.com: a big yes or no first, then what to change, then collapsed details](docs/screenshot.png)

A free post-quantum checkup for a domain. It tells you whether the site negotiates a post-quantum key exchange, what its certificates and published signing keys look like, and **what to change next for the stack it runs on**.

```
npx github:codegobrrrr9/postquantum-checker check example.com   # the command is pq-checkup
```

Needs Node 24 or newer (older Node cannot offer the post-quantum groups, and the tool then says "not checked" instead of guessing). No dependencies.

## What it checks

| Check | What you get |
|---|---|
| Key exchange | Each group (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519) offered **on its own**, so a completed handshake proves that group negotiated. TLS 1.3 vs 1.2. |
| Fragile when offered post-quantum | Whether the large post-quantum ClientHello gets the connection reset while a classical one works (a middlebox problem). |
| Certificates | Key type, size or curve, expiry. Reported as "plan ahead", not failed: a public post-quantum certificate cannot be obtained yet (not independently re-verified here). |
| Published signing keys | Algorithms at `/.well-known/openid-configuration` (and its `jwks_uri`) or `/.well-known/jwks.json`. Only algorithm fields are kept. |
| Stack | CDN or server from response headers, to choose a fix recipe. Every recipe lists its sources and the date they were read; recipes without a source are marked unverified. |

The **grade covers key exchange only**: A (post-quantum negotiated), B (classical only), C (no TLS 1.3), D (no TLS), or "not checked / inconclusive" when the checker cannot tell. A reset or timeout is never reported as "not supported".

Why it matters: traffic recorded today can be decrypted later if the key exchange is classical. For signatures, NIST IR 8547 (final, October 2026) deprecates RSA-2048 and P-256 after 2030 and disallows them after 2035. This tool does not claim that anything is broken today.

## Benchmark (first run, 2026-12-05)

On 50 public domains x 4 groups, pq-checkup and `openssl s_client` 3.5.7 agreed on **190 of 190** comparable handshakes; 10 pairs were excluded because a client reset or timed out. Median full check 199 ms. Local ground-truth servers, a middlebox emulator and the refusal matrix are in `npm test` (22 tests). Details, deviations and a flaw the run exposed: [`benchmarks/results.first.md`](benchmarks/results.first.md). The method was committed before the run: [`benchmarks/PREREGISTRATION.md`](benchmarks/PREREGISTRATION.md).

**Not measured:** agreement with Cloudflare Radar (the 20 spot-checks were not done, and `openssl` shares OpenSSL with Node, so a library bug would hide); accuracy behind every CDN or middlebox; Vercel runtime behaviour; whether the fix recipes work on every setup; whether anyone uses it.

## Safety of the web version

A server that connects to names people type is an SSRF risk, so: plain public domain names only; DNS is resolved by the tool and the **whole name is refused if any address is non-public**; the connection goes to the vetted IP with the name as SNI; port 443 only; no redirects; bodies capped at 100 KB; the API accepts one parameter, `host`. Only `src/net.js` touches the network, and a test enforces that. Domains checked are not logged. The in-memory rate limit is a soft guard per warm instance; a shared store is undecided.

## Use

```
node bin/pq-checkup.js check example.com [--json]
node bin/pq-checkup.js check localhost --allow-private --port 8443   # your own server, from your own machine only
npm test
npm start               # page + API on http://localhost:3000 (the page does not work opened as a plain file)
```

`GET /api/check?host=example.com` returns the same JSON as `--json`. `public/index.html` is the page; `vercel.json` carries the headers.

## Limits

One vantage point (where it runs from). A CDN's edge can differ from the origin behind it. Other ports (SSH, mail) are not probed on purpose. Stack detection from headers can be wrong: `github.com` itself answers like GitHub Pages and gets that recipe.

MIT licensed. Rules for contributors and coding agents: [`AGENTS.md`](AGENTS.md).
