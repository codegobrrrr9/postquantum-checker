# First-run results (2026-12-05)

Pre-registered in `PREREGISTRATION.md`; the 50-domain list was committed (`152c719`) before the run. Machine: Windows 11, Node v24.18.1, `openssl s_client` 3.5.7, home connection. One run, one machine.

## 2. Agreement with `openssl s_client` (50 domains x 4 groups)

Both clients connected to the same vetted IP, offering one group at a time over TLS 1.3, scored on "handshake completed or not".

| Group | Compared | Agreed |
|---|---|---|
| X25519MLKEM768 | 48 | 48 |
| SecP256r1MLKEM768 | 47 | 47 |
| SecP384r1MLKEM1024 | 47 | 47 |
| X25519 | 48 | 48 |

**190 of 190 comparable pairs agree; zero disagreements.** 10 pairs were excluded under the pre-registered rule (a client timed out or errored): cisco.com and bing.com (hybrid groups reset in both clients), ubuntu.com (two hybrid pairs where ours reset and openssl was refused, one X25519 where openssl timed out).

Of the 50 domains, by X25519MLKEM768 alone: 39 accepted, 9 rejected (github.com, amazon.com, netflix.com, wikipedia.org, nginx.org, stripe.com, slack.com, ubuntu.com, kernel.org), 2 reset (cisco.com, bing.com). nginx.org refused every TLS 1.3 group offered alone and graded C (TLS 1.2 only, as far as this checker could tell).

### Findings worth knowing

- **cisco.com** accepts X25519 but the connection is reset whenever a post-quantum ClientHello is sent. `openssl` fails the same way, so this is a real property of the path, not our bug. This is the case the fragility probe exists for.
- **bing.com** reset every restricted-group connection from this machine, including plain X25519, in both clients. Cause unknown (possibly bot protection); not investigated further.
- **A flaw the benchmark exposed in the first build:** for cisco.com and bing.com the checker graded "B, classical only" although the honest answer is "could not tell". I changed the grade to "inconclusive" (not-checked) whenever a hybrid offer is reset or times out. The agreement numbers above were produced **before** that change and are about handshake outcomes, which the change does not touch; the grade shown for those two hosts in the run log is the old, wrong one.
- `microsoft.com` accepted SecP256r1MLKEM768 and rejected X25519 alone; `oracle.com` accepted all four. Both matched openssl.

## 4. Latency

Full check (all probes), 50 domains, pre-registered as 20 (a deviation, reported: all 50 were timed). Median **199 ms**, 90th percentile 528 ms, worst 4,458 ms (ubuntu.com, a slow host where openssl also timed out once). Target was under 3 s median: met. Vercel latency is not measured yet.

## 1 and 3. Ground truth and refusal matrix

`npm test`: 22 tests pass (local servers for each group configuration, a middlebox reset, four certificate types, a JWKS, a body-cap case, and the full refusal matrix with a connection counter). Section 1 target was 100%: met. These are tests, not a rate.

## Not done

- **The 20 spot-checks against Cloudflare Radar were not done.** The only independent check here is therefore `openssl`, which shares the OpenSSL library with Node, so a library bug would show as agreement.
- Vercel runtime behaviour (Node/OpenSSL version, timeouts, raw outbound TLS) is unverified until a preview deploy.
- The 50 domains are mostly large sites; small self-hosted servers are underrepresented.
