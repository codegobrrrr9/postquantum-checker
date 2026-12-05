// Throwaway self-signed certificates for tests, built at run time with a tiny DER writer. Nothing here is ever written to disk (AGENTS.md rule 11).
import { generateKeyPairSync, sign, createHash } from 'node:crypto';

const len = (n) => n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 255]);
const tlv = (t, ...c) => { const b = Buffer.concat(c); return Buffer.concat([Buffer.from([t]), len(b.length), b]); };
const seq = (...c) => tlv(0x30, ...c), set = (...c) => tlv(0x31, ...c);
const oid = (s) => { const p = s.split('.').map(Number); const b = [p[0] * 40 + p[1]]; for (const x of p.slice(2)) { const t = [x & 127]; let v = x >> 7; while (v) { t.unshift((v & 127) | 128); v >>= 7; } b.push(...t); } return tlv(6, Buffer.from(b)); };
const utf8 = (s) => tlv(0x0c, Buffer.from(s));
const utc = (d) => tlv(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'));
const int = (n) => tlv(2, Buffer.from([n]));
const nul = tlv(5);

const SIG = { ec: { oid: '1.2.840.10045.4.3.2', params: null, hash: 'sha256' }, rsa: { oid: '1.2.840.113549.1.1.11', params: nul, hash: 'sha256' } };

// opts: { cn, kind: 'ec'|'rsa', curve:'prime256v1'|'secp384r1', bits:2048|3072, days: 90, startDaysAgo: 1 }
export function makeCert(o = {}) {
  const kind = o.kind || 'ec';
  const { publicKey, privateKey } = kind === 'rsa' ? generateKeyPairSync('rsa', { modulusLength: o.bits || 2048 }) : generateKeyPairSync('ec', { namedCurve: o.curve || 'prime256v1' });
  const sigAlg = seq(oid(SIG[kind].oid), ...(SIG[kind].params ? [SIG[kind].params] : []));
  const name = seq(set(seq(oid('2.5.4.3'), utf8(o.cn || 'test.invalid'))));
  const now = Date.now();
  const nb = new Date(now - (o.startDaysAgo ?? 1) * 86400000), na = new Date(nb.getTime() + (o.days ?? 90) * 86400000);
  const tbs = seq(tlv(0xa0, int(2)), int(1), sigAlg, name, seq(utc(nb), utc(na)), name, publicKey.export({ type: 'spki', format: 'der' }));
  const sig = sign(SIG[kind].hash, tbs, privateKey);
  const der = seq(tbs, sigAlg, tlv(3, Buffer.concat([Buffer.from([0]), sig])));
  return { der, pem: `-----BEGIN CERTIFICATE-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`, key: privateKey.export({ type: 'pkcs8', format: 'pem' }), fingerprint: createHash('sha256').update(der).digest('hex') };
}
