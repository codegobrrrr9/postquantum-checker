// Stack fingerprint: which CDN or server answers, from response header NAMES and the server header, to pick the right fix recipe.
// Headers only, the body is never read. A wrong guess just selects the generic recipe.

import { httpGet } from '../net.js';

export function describe() {
  return { name: 'fingerprint', sees: 'the CDN or web server that answered, from response headers', cannotSee: 'what runs behind a CDN, or a stack that hides its headers' };
}

export function stackFrom(h = {}) {
  const server = String(h.server || '').toLowerCase(), via = String(h.via || '').toLowerCase();
  const has = (k) => Object.prototype.hasOwnProperty.call(h, k);
  const ev = (what) => ({ evidence: what });
  if (has('cf-ray') || server === 'cloudflare') return { stack: 'cloudflare', ...ev(has('cf-ray') ? 'cf-ray header' : 'server header') };
  if (has('x-vercel-id') || server === 'vercel') return { stack: 'vercel', ...ev(has('x-vercel-id') ? 'x-vercel-id header' : 'server header') };
  if (has('x-amz-cf-id') || via.includes('cloudfront') || server === 'cloudfront') return { stack: 'aws-cloudfront', ...ev('cloudfront header') };
  if (server.startsWith('awselb')) return { stack: 'aws-alb', ...ev('server header') };
  if (has('x-fastly-request-id') || (has('x-served-by') && /cache-/.test(String(h['x-served-by']))) || via.includes('fastly')) return { stack: 'fastly', ...ev('fastly header') };
  if (server.includes('akamai') || Object.keys(h).some(k => k.startsWith('x-akamai-'))) return { stack: 'akamai', ...ev('akamai header') };
  if (server === 'netlify' || has('x-nf-request-id')) return { stack: 'netlify', ...ev('netlify header') };
  if (server === 'github.com') return { stack: 'github-pages', ...ev('server header') };
  if (server.startsWith('nginx')) return { stack: 'nginx', ...ev('server header') };
  if (server.startsWith('apache')) return { stack: 'apache', ...ev('server header') };
  if (server.startsWith('caddy')) return { stack: 'caddy', ...ev('server header') };
  if (server.startsWith('microsoft-iis')) return { stack: 'iis', ...ev('server header') };
  if (server.startsWith('envoy')) return { stack: 'envoy', ...ev('server header') };
  return { stack: 'unknown', evidence: null };
}

export async function probeFingerprint(base) {
  const r = await httpGet({ ...base, path: '/', headersOnly: true });
  if (!r.ok) return { stack: 'unknown', evidence: null, reached: false };
  return { ...stackFrom(r.headers), reached: true, status: r.status };
}
