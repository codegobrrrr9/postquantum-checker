# pq-checkup: engineering rules (for any coding agent working on this repo)

This file is the one source of truth. `CLAUDE.md` is one line: `@AGENTS.md`.

## What this is

A free post-quantum checkup for a domain: does its TLS negotiate a post-quantum key exchange, what do its certificates and published signing keys look like, and **what exactly should the owner change next**. A CLI and a Vercel page share one core.

## Rules

1. **Never say "no post-quantum support" unless this Node could have offered the group.** `pqCapable()` checks it. If it cannot, the result is `could not check`, never a negative. A wrong "not supported" is worse than no answer (other scanners have this bug).
2. **One door for the network.** Every outbound connection goes through `src/net.js`, which takes an already-resolved, already-vetted IP. No other file imports `node:net`, `node:tls`, `node:http(s)` or `node:dns` (`tests/repo.test.js` fails the build). This is the SSRF rule.
3. **Vet before connecting:** plain domain only (no IP literal, port, scheme, userinfo, `localhost`, `.local`, `.internal`); resolve DNS ourselves; refuse the whole name if ANY address is private, loopback, link-local, CGNAT, multicast, metadata or a mapped/embedded form of one; connect to the IP with the name as SNI; never re-resolve; port 443 only; no redirects; HTTP bodies capped at 100 KB.
4. **The HTTP API takes one parameter, `host`.** It ignores everything else. Only tests and the CLI can pass `port`, `resolve` or `allowPrivate`, and a test proves the API cannot.
5. **Never log the domains people check.** Aggregate counts only. No cookies, no third-party scripts, no external requests from the page.
6. **Success with one group offered means that group negotiated.** Node cannot name a hybrid group (`getEphemeralKeyInfo()` is empty for it), so each group is offered alone and a completed handshake is the evidence. Do not "improve" this by offering several groups at once.
7. **Every fix recipe carries a source URL and the date it was checked.** No recipe line without a source. If it could not be verified, mark it `unverified` and the page says so.
8. **Do not state the rumor that RSA is broken as fact, and do not market on fear.** The deadlines (NIST IR 8547: deprecate after 2030, disallow after 2035) go on the page only once checked against NIST itself.
9. **The grade is about key exchange only.** Signatures and certificates are reported as "plan", never graded as failing, because a site cannot yet obtain a public post-quantum certificate (verify before saying it).
10. Zero dependencies, Node >= 24, plain ES modules, no PHP, no framework in the page.
11. Tests build throwaway keys and certificates at run time with `tests/x509.js`; no tracked file may contain a private key (`tests/repo.test.js`).
12. Public repo hygiene: assume every tracked file is public. Placeholders only, review the staged diff before committing.
13. A claim in the README is either backed by a number in `benchmarks/` or labelled "not measured".
