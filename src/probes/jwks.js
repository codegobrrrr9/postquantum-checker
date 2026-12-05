// Signing-keys probe: the two well-known documents a site publishes if it issues signed tokens. Only the algorithm fields are kept;
// no key material is stored or echoed. A jwks_uri on another host goes through the same vetting as any other host.

import { httpGet, validateHost, resolveVetted } from '../net.js';

export function describe() {
  return { name: 'jwks', sees: 'signing algorithms published at /.well-known/openid-configuration (and its jwks_uri) or /.well-known/jwks.json', cannotSee: 'tokens signed with keys that are not published, other paths, or anything behind a login' };
}

const keep = (k) => ({ kty: String(k && k.kty || '').slice(0, 8), alg: String(k && k.alg || '').slice(0, 16) || null, crv: String(k && k.crv || '').slice(0, 16) || null, use: String(k && k.use || '').slice(0, 8) || null });

function parseKeys(body) {
  try { const j = JSON.parse(body); if (j && Array.isArray(j.keys)) return j.keys.slice(0, 50).map(keep); } catch {}
  return null;
}

// base: {ip, host, port, timeoutMs}; opts: {lookup, allowPrivate}
export async function probeJwks(base, opts = {}) {
  const out = { found: false, source: null, keys: [], algs: [], notes: [] };
  const oidc = await httpGet({ ...base, path: '/.well-known/openid-configuration' });
  let jwksPath = null, jwksTarget = base;
  if (oidc.ok && oidc.status === 200) {
    let conf = null; try { conf = JSON.parse(oidc.body); } catch {}
    if (conf && typeof conf.jwks_uri === 'string') {
      try {
        const u = new URL(conf.jwks_uri);
        if (u.protocol !== 'https:' || u.port) out.notes.push('jwks_uri is not plain https on 443, so it was not fetched');
        else if (u.hostname.toLowerCase() === base.host) jwksPath = u.pathname + u.search;
        else {
          const v = validateHost(u.hostname);
          const r = v.ok ? await resolveVetted(v.host, opts) : { ok: false };
          if (r.ok) { jwksTarget = { ...base, ip: r.ip, host: v.host }; jwksPath = u.pathname + u.search; }
          else out.notes.push('jwks_uri points at another host that was not checked');
        }
      } catch { out.notes.push('jwks_uri was not a valid URL'); }
    }
  }
  const tries = [];
  if (jwksPath) tries.push([jwksTarget, jwksPath, 'openid-configuration']);
  tries.push([base, '/.well-known/jwks.json', 'jwks.json']);
  for (const [t, path, source] of tries) {
    const r = await httpGet({ ...t, path });
    if (r.ok && r.status === 200) {
      const keys = parseKeys(r.body);
      if (keys) { out.found = true; out.source = source; out.keys = keys; break; }
    }
  }
  const algs = new Set();
  for (const k of out.keys) algs.add(k.alg || (k.kty === 'EC' ? `EC ${k.crv || ''}`.trim() : k.kty === 'RSA' ? 'RSA' : k.kty === 'OKP' ? `OKP ${k.crv || ''}`.trim() : k.kty));
  out.algs = [...algs].filter(Boolean).slice(0, 10);
  return out;
}
