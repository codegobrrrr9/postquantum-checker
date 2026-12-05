# Pre-registration: is pq-checkup right, safe, and quick?

Written and committed **before any benchmark run**. The first-run numbers are the headline; anything tuned afterwards is reported separately; deviations are listed in `results.first.md`.

## 1. Correctness against ground truth (deterministic, no network)

**Question:** do the probes report what a server we control is actually configured to do?

**Method** (`tests/` and `benchmarks/truth.js`): a local TLS server built with Node's `tls` for each of these configurations, probed with the real probe code:

- groups served: `X25519MLKEM768:X25519`, `X25519` only, `X25519MLKEM768` only, `prime256v1` only, and a TLS 1.2-only server;
- a "middlebox" TCP server that resets the connection when the first ClientHello is over 1,200 bytes (the large post-quantum ClientHello trips it) and proxies smaller ones;
- certificates: EC P-256, EC P-384, RSA 2048, RSA 3072, built at run time;
- a server answering `/.well-known/openid-configuration` and a JWKS with RS256, ES256 and PS256 keys; and one answering neither.

**Expected:** every field of every result equals the configuration, **100%**. A miss is a bug and is reported as one.

## 2. Agreement with an independent client (network)

**Question:** on real public hosts, does pq-checkup say what a different TLS client says?

**Method:** a fixed list of 50 public domains (`benchmarks/domains.txt`, chosen and committed before the run: CDN-fronted, cloud-fronted, self-hosted, a few known not to support post-quantum key exchange). For each domain and each of the four groups, compare pq-checkup with `openssl s_client -groups <group> -tls1_3` (OpenSSL 3.5.x) on "handshake completed or not". Then **spot-check 20 of the 50 by hand against Cloudflare Radar's website-support tool**, which is the only fully independent implementation here.

**Caveat stated in advance:** `openssl s_client` and Node share the OpenSSL library, so a bug in OpenSSL would affect both and show as agreement. Cloudflare Radar is the independent check, with n = 20.

**Report:** agreement count and rate per group; **every disagreement investigated and listed**, whether it is our bug, a flaky host or a host that changed between runs. Hosts that time out in either client are excluded and counted.

## 3. Refusal matrix (deterministic)

Each of these must be refused **without opening a connection** (asserted by a connection counter in the test): IP literals (v4, v6, mapped, hex, octal, decimal forms), `localhost`, `.local`, `.internal`, names that resolve to loopback, private, link-local, CGNAT, metadata (169.254.169.254), multicast, IPv6 ULA, mapped and NAT64 forms, a name with one public and one private address, a port, a scheme, userinfo, a path, a name over 253 characters, an empty name. Plus: the HTTP API ignores `port`, `resolve` and `allowPrivate` in the query. Reported as pass/fail per case.

## 4. Latency

Full check of 20 of the domains above, from this Windows machine on a home connection: median and worst. **Target:** under 3 s median. The Vercel number is measured separately on a preview deploy and reported as its own line.

## 5. What this does not measure

- Whether anyone uses the tool, or whether the fix recipes work on every setup (each recipe carries its source and date instead).
- Accuracy behind every CDN, load balancer or middlebox; the fragility probe is one pattern (large ClientHello reset), not all patterns.
- Certificate and JWKS findings beyond the local fixtures (no public ground truth is claimed).
- Results from any other machine, network or Node version.

## Limits stated in advance

- The 50 domains are my selection; a different list could agree less.
- Hosts change configuration; a result is true at the moment of the run.
- One run on one machine; no confidence intervals.
