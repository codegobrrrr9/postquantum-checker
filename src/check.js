// The one function every entry point calls: validate -> resolve and vet -> probes -> findings -> grade -> recipe.
// opts.unsafe = { port, lookup, allowPrivate } exists for tests and the CLI only. The HTTP API never passes it (AGENTS.md rule 4).

import { validateHost, resolveVetted } from './net.js';
import { probeTls } from './probes/tls.js';
import { analyseChain } from './probes/cert.js';
import { probeJwks } from './probes/jwks.js';
import { probeFingerprint } from './probes/fingerprint.js';
import { grade, verdict, findings } from './findings.js';
import { recipeFor } from '../recipes/recipes.js';

const DEADLINE_MS = 11000;

function withDeadline(p, ms, fallback) {
  let t;
  return Promise.race([p, new Promise(r => { t = setTimeout(() => r(fallback), ms); })]).finally(() => clearTimeout(t));
}

export async function check(input, opts = {}) {
  const u = opts.unsafe || {};
  const v = validateHost(input);
  if (!v.ok) return { ok: false, error: v.reason };
  const r = await resolveVetted(v.host, { lookup: u.lookup, allowPrivate: u.allowPrivate });
  if (!r.ok) return { ok: false, error: r.reason };

  const base = { ip: r.ip, host: v.host, port: u.port || 443, timeoutMs: opts.timeoutMs || 4000 };
  const started = Date.now();
  const timedOut = { _timedOut: true };
  const [tls, fp, jwks] = await Promise.all([
    withDeadline(probeTls(base), DEADLINE_MS, timedOut),
    withDeadline(probeFingerprint(base), DEADLINE_MS, timedOut),
    withDeadline(probeJwks(base, { lookup: u.lookup, allowPrivate: u.allowPrivate }), DEADLINE_MS, timedOut),
  ]);
  const notes = [];
  const tlsR = tls._timedOut ? { reached: false, tls13: false, tls12: false, groups: {}, hybrid: [], fragile: false, pqChecked: false, cert: { chain: [] } } : tls;
  if (tls._timedOut) notes.push('The TLS probe ran out of time.');
  const fpR = fp._timedOut ? { stack: 'unknown', evidence: null, reached: false } : fp;
  const jwksR = jwks._timedOut ? { found: false, keys: [], algs: [], notes: ['The signing-keys probe ran out of time.'] } : jwks;
  const cert = analyseChain(tlsR.cert && tlsR.cert.chain);

  const g = grade(tlsR);
  const recipe = recipeFor(fpR.stack);
  return {
    ok: true,
    host: v.host,
    grade: g,
    verdict: verdict(g),
    findings: findings({ tls: tlsR, cert, jwks: jwksR }),
    tls: { tls13: tlsR.tls13, tls12: tlsR.tls12, groups: tlsR.groups, hybrid: tlsR.hybrid, fragile: tlsR.fragile, alpn: tlsR.alpn || null },
    certificates: cert.certs,
    signingKeys: { found: jwksR.found, source: jwksR.source || null, algs: jwksR.algs, notes: jwksR.notes || [] },
    stack: { name: fpR.stack, evidence: fpR.evidence },
    recipe,
    notes,
    notChecked: ['SSH, mail and other ports', 'what a CDN does behind its edge', 'whether a certificate authority offers post-quantum certificates'],
    ms: Date.now() - started,
  };
}
