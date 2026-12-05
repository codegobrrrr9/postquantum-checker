// Vercel Node function: GET /api/check?host=example.com. Takes ONE parameter (AGENTS.md rule 4) and never logs the domain (rule 5).
// Rate limit and cache are in memory, per warm instance: a soft guard, not a guarantee. A shared store is an open decision (see README).
import { check } from '../src/check.js';

const WINDOW_MS = 60_000, PER_IP = 6, GLOBAL = 120, CACHE_MS = 5 * 60_000, MAX_CACHE = 500;
const hits = new Map(); let gHits = [];
const cache = new Map();

function limited(ip, now) {
  gHits = gHits.filter(t => now - t < WINDOW_MS);
  if (gHits.length >= GLOBAL) return true;
  const arr = (hits.get(ip) || []).filter(t => now - t < WINDOW_MS);
  if (arr.length >= PER_IP) { hits.set(ip, arr); return true; }
  arr.push(now); hits.set(ip, arr); gHits.push(now);
  if (hits.size > 5000) for (const [k, v] of hits) if (!v.some(t => now - t < WINDOW_MS)) hits.delete(k);
  return false;
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  const send = (code, body) => { res.statusCode = code; res.end(JSON.stringify(body)); };
  if (req.method !== 'GET') return send(405, { ok: false, error: 'use GET' });
  let host;
  try { host = new URL(req.url, 'http://x').searchParams.get('host'); } catch { host = null; }
  if (!host) return send(400, { ok: false, error: 'give a domain name: /api/check?host=example.com' });

  const now = Date.now();
  const key = host.trim().toLowerCase();
  const hit = cache.get(key);
  if (hit && now - hit.t < CACHE_MS) return send(200, { ...hit.r, cached: true });

  const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'unknown';
  if (limited(ip, now)) { res.setHeader('Retry-After', '60'); return send(429, { ok: false, error: 'too many checks, wait a minute' }); }

  const r = await check(host);                  // no options: the API never passes unsafe settings
  if (r.ok) { if (cache.size >= MAX_CACHE) cache.delete(cache.keys().next().value); cache.set(key, { t: now, r }); }
  return send(r.ok ? 200 : 422, r);
}
