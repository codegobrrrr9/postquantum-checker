// The one door to the network (AGENTS.md rule 2). Everything that validates a name, resolves it, vets the address or opens a socket lives here,
// so the SSRF rules can be read and tested in one file. Nothing else in the repo imports node:net, node:tls, node:http(s) or node:dns.
//
//   validateHost(input)            a plain public-looking domain name, or a reason it was refused
//   isPublicAddress(ip)            false for private, loopback, link-local, CGNAT, metadata, multicast, mapped, NAT64, 6to4, documentation ranges
//   resolveVetted(host, opts)      resolve ourselves; refuse the whole name if ANY address is not public; return one IP to pin
//   tlsConnect(opts)               connect to the pinned IP with the name as SNI, offering exactly one key-exchange group if asked
//   httpGet(opts)                  GET over a pinned TLS connection, no redirects, body capped
//   groupCapable(group)            can THIS Node offer the group at all (rule 1: never report a negative we could not have tested)

import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import { domainToASCII } from 'node:url';

export const MAX_BODY = 100 * 1024;
export const GROUPS = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'X25519'];

// ---- addresses ----
// Two lists: Node matches an IPv4 address against IPv4-mapped IPv6 rules, so one shared list would block every IPv4 address.
const BLOCK = new net.BlockList(), BLOCK6 = new net.BlockList();
for (const [a, p] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24],
  ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]]) BLOCK.addSubnet(a, p, 'ipv4');
for (const [a, p] of [['::', 96], ['::ffff:0:0', 96], ['64:ff9b::', 96], ['64:ff9b:1::', 48], ['100::', 64], ['2001::', 32], ['2001:2::', 48], ['2001:db8::', 32],
  ['2002::', 16], ['fc00::', 7], ['fe80::', 10], ['fec0::', 10], ['ff00::', 8]]) BLOCK6.addSubnet(a, p, 'ipv6');
const GLOBAL6 = new net.BlockList(); GLOBAL6.addSubnet('2000::', 3, 'ipv6');

export function isPublicAddress(ip) {
  const f = net.isIP(ip);
  if (!f) return false;
  if (f === 4) return !BLOCK.check(ip, 'ipv4');
  return GLOBAL6.check(ip, 'ipv6') && !BLOCK6.check(ip, 'ipv6');
}

// ---- names ----
const DENY_SUFFIX = ['local', 'localhost', 'internal', 'lan', 'home', 'corp', 'intranet', 'private', 'test', 'invalid', 'example', 'arpa', 'onion', 'localdomain'];
const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

export function validateHost(input) {
  if (typeof input !== 'string') return { ok: false, reason: 'enter a domain name' };
  let h = input.trim().toLowerCase();
  if (!h) return { ok: false, reason: 'enter a domain name' };
  if (h.length > 253 * 2) return { ok: false, reason: 'that name is too long' };
  if (/[\s/\\:@?#\[\]%<>"'`]/.test(h) || h.includes('..')) return { ok: false, reason: 'enter only a domain name, with no scheme, port, path or login' };
  if (h.endsWith('.')) h = h.slice(0, -1);
  const ascii = domainToASCII(h);
  if (!ascii || ascii.length > 253) return { ok: false, reason: 'that is not a valid domain name' };
  if (net.isIP(ascii)) return { ok: false, reason: 'IP addresses are not accepted, enter a domain name' };
  const labels = ascii.split('.');
  if (labels.length < 2) return { ok: false, reason: 'enter a full domain name such as example.com' };
  if (!labels.every(l => LABEL.test(l))) return { ok: false, reason: 'that is not a valid domain name' };
  const tld = labels[labels.length - 1];
  if (!/[a-z]/.test(tld)) return { ok: false, reason: 'that is not a valid domain name' };           // 127.1, 0x7f.1, 2130706433
  if (DENY_SUFFIX.includes(tld)) return { ok: false, reason: 'that name is not on the public internet' };
  return { ok: true, host: ascii };
}

// ---- resolution ----
const withTimeout = (p, ms, what) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(Object.assign(new Error(what + ' timed out'), { code: 'ETIMEDOUT' })), ms))]);

// opts.lookup(host) -> [{address, family}]  (tests inject it)   opts.allowPrivate (tests and the CLI only)
export async function resolveVetted(host, opts = {}) {
  const lookup = opts.lookup || ((h) => dns.lookup(h, { all: true, verbatim: true }));
  let list;
  try { list = await withTimeout(Promise.resolve(lookup(host)), opts.timeoutMs || 4000, 'DNS lookup'); }
  catch (e) { return { ok: false, reason: e && e.code === 'ENOTFOUND' ? 'that domain does not resolve' : 'DNS lookup failed' }; }
  if (!Array.isArray(list) || !list.length) return { ok: false, reason: 'that domain has no address' };
  if (!opts.allowPrivate && !list.every(a => isPublicAddress(a.address))) return { ok: false, reason: 'that name resolves to a non-public address, so it will not be checked' };
  const pick = list.find(a => a.family === 4) || list[0];
  return { ok: true, ip: pick.address, family: pick.family, addresses: list.map(a => a.address) };
}

// ---- capability (rule 1) ----
const capCache = new Map();
export function groupCapable(group) {
  if (capCache.has(group)) return capCache.get(group);
  let ok = true;
  try { tls.createSecureContext({ ecdhCurve: group }); } catch { ok = false; }
  capCache.set(group, ok);
  return ok;
}

// ---- sockets ----
export function classify(e) {
  const code = e && (e.code || '') , msg = e && e.message || '';
  if (/ALERT|alert number/i.test(code + msg)) return 'alert';                  // the server answered and refused (handshake_failure, protocol_version ...)
  if (code === 'ECONNRESET' || /socket hang up|ECONNRESET/.test(msg)) return 'reset';
  if (code === 'ETIMEDOUT' || code === 'TIMEOUT') return 'timeout';
  if (code === 'ECONNREFUSED') return 'refused';
  if (/UNSUPPORTED_PROTOCOL|WRONG_VERSION|NO_PROTOCOLS|PROTOCOL_VERSION|NO_SUPPORTED_VERSIONS|UNKNOWN_PROTOCOL|WRONG_SSL_VERSION|BAD_RECORD/i.test(code + msg)) return 'protocol';
  return 'other';
}

function openTls({ ip, host, port, group, minVersion, maxVersion, timeoutMs }) {
  const o = { host: ip, port, servername: host, rejectUnauthorized: false, timeout: timeoutMs || 4000, minVersion: minVersion || 'TLSv1.2', maxVersion: maxVersion || 'TLSv1.3', ALPNProtocols: ['http/1.1'] };
  if (group) o.ecdhCurve = group;
  return tls.connect(o);
}

// Resolves, never rejects. {ok:true, protocol, cipher, authorized, authError, chain:[{raw,...}]} or {ok:false, kind, code}
export function tlsConnect(opts) {
  const { ip, host, port = 443, group, wantChain = false } = opts;
  return new Promise((resolve) => {
    let s, done = false;
    const fin = (r) => { if (done) return; done = true; try { s && s.destroy(); } catch {} resolve(r); };
    try { s = openTls({ ip, host, port, group, minVersion: opts.minVersion, maxVersion: opts.maxVersion, timeoutMs: opts.timeoutMs }); }
    catch (e) { return resolve({ ok: false, kind: 'unsupported', code: e && e.code }); }
    s.on('secureConnect', () => {
      const r = { ok: true, protocol: s.getProtocol(), cipher: (s.getCipher() || {}).name || null, authorized: !!s.authorized, authError: s.authorized ? null : String(s.authorizationError || ''), alpn: s.alpnProtocol || null };
      if (wantChain) { try { r.chain = chainOf(s.getPeerCertificate(true)); } catch { r.chain = []; } }
      fin(r);
    });
    s.on('error', (e) => fin({ ok: false, kind: classify(e), code: e && e.code }));
    s.on('timeout', () => fin({ ok: false, kind: 'timeout', code: 'TIMEOUT' }));
    s.on('close', () => fin({ ok: false, kind: 'reset', code: 'CLOSED' }));
  });
}

function chainOf(leaf) {
  const out = [], seen = new Set();
  for (let c = leaf; c && c.raw && !seen.has(c.fingerprint256) && out.length < 8; c = c.issuerCertificate) { seen.add(c.fingerprint256); out.push(c.raw); }
  return out;                                                                    // DER buffers, leaf first
}

// GET over a pinned TLS connection. HTTP/1.0 so the body is never chunked. No redirects: a 3xx is returned as it is.
export function httpGet({ ip, host, port = 443, path = '/', maxBytes = MAX_BODY, timeoutMs = 4000, headersOnly = false }) {
  return new Promise((resolve) => {
    let s, done = false, buf = Buffer.alloc(0), head = null;
    const fin = (r) => { if (done) return; done = true; try { s && s.destroy(); } catch {} resolve(r); };
    try { s = openTls({ ip, host, port, timeoutMs }); } catch (e) { return resolve({ ok: false, kind: 'unsupported' }); }
    const parse = () => {
      const i = buf.indexOf('\r\n\r\n');
      if (i < 0) return false;
      const lines = buf.subarray(0, i).toString('latin1').split('\r\n');
      const m = /^HTTP\/1\.[01] (\d{3})/.exec(lines[0] || '');
      if (!m) return fin({ ok: false, kind: 'protocol' }) || true;
      const headers = {};
      for (const l of lines.slice(1)) { const k = l.indexOf(':'); if (k > 0) headers[l.slice(0, k).trim().toLowerCase()] = l.slice(k + 1).trim().slice(0, 300); }
      head = { status: Number(m[1]), headers, bodyStart: i + 4 };
      return true;
    };
    const finish = () => fin({ ok: true, status: head.status, headers: head.headers, body: headersOnly ? '' : buf.subarray(head.bodyStart, head.bodyStart + maxBytes).toString('utf8'), truncated: buf.length - head.bodyStart > maxBytes });
    s.on('secureConnect', () => s.write(`GET ${path} HTTP/1.0\r\nHost: ${host}\r\nUser-Agent: pq-checkup\r\nAccept: application/json\r\nConnection: close\r\n\r\n`));
    s.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      if (!head && !parse()) { if (buf.length > 32768) fin({ ok: false, kind: 'protocol' }); return; }
      if (head && (headersOnly || buf.length - head.bodyStart > maxBytes)) finish();
    });
    s.on('end', () => { if (head) finish(); else fin({ ok: false, kind: 'protocol' }); });
    s.on('error', (e) => fin({ ok: false, kind: classify(e), code: e && e.code }));
    s.on('timeout', () => fin({ ok: false, kind: 'timeout', code: 'TIMEOUT' }));
    s.on('close', () => { if (head) finish(); else fin({ ok: false, kind: 'reset', code: 'CLOSED' }); });
  });
}
