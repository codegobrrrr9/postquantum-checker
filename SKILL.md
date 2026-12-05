---
name: pq-checkup
description: Check a public domain for post-quantum readiness and say what to change. Runs `pq-checkup check <domain>` (TLS key exchange offered one group at a time, certificates, published signing keys, stack) and reports the key-exchange grade, findings by urgency and the fix recipe with sources. Use when the user asks whether a site or domain supports post-quantum or ML-KEM, wants to migrate TLS to post-quantum, or says /pq-checkup.
---

# pq-checkup

1. Needs Node 24+. Run `node bin/pq-checkup.js check <domain> --json` in this repo (or `npx github:codegobrrrr9/postquantum-checker check <domain> --json`).
2. Report: the grade and `grade.why`; findings in the order given (urgent, warn, plan ahead, info); the recipe `summary` and `steps`, with its sources and dates; the `notChecked` list.
3. Say what you cannot know. If the grade is `not-checked` or "inconclusive", say it could not be read; never turn it into "not supported". Certificates and signing keys are "plan ahead", not failures.
4. Recipes marked `verified: false` have no confirmed source for the steps: say so.
5. Only check domains the user names. Do not loop over lists of third-party domains.
6. Do not state the rumor that RSA is broken as fact; the durable driver is the NIST IR 8547 timeline (2030 deprecate, 2035 disallow).
