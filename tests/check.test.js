import { test } from 'node:test';
import assert from 'node:assert/strict';
import { check } from '../src/check.js';
import { groupCapable } from '../src/net.js';
import { tlsServer, middlebox, local } from './emulator.js';

const pq = groupCapable('X25519MLKEM768');
const unsafe = (port) => ({ unsafe: { ...local, port } });
const run = (port) => check('pq.example.com', unsafe(port));

test('hybrid-capable server: grade A, hybrid group accepted', { skip: !pq && 'this Node cannot offer X25519MLKEM768' }, async () => {
  const s = await tlsServer({ groups: 'X25519MLKEM768:X25519' });
  try {
    const r = await run(s.port);
    assert.equal(r.ok, true);
    assert.equal(r.grade.grade, 'A');
    assert.equal(r.verdict.answer, 'yes');
    assert.ok(r.tls.hybrid.includes('X25519MLKEM768'));
    assert.equal(r.tls.groups.X25519.status, 'accepted');
    assert.equal(r.tls.groups.SecP384r1MLKEM1024.status, 'rejected');
  } finally { await s.close(); }
});

test('classical-only server: grade B, urgent finding, nothing hybrid', { skip: !pq && 'this Node cannot offer X25519MLKEM768' }, async () => {
  const s = await tlsServer({ groups: 'X25519:prime256v1' });
  try {
    const r = await run(s.port);
    assert.equal(r.grade.grade, 'B');
    assert.equal(r.verdict.answer, 'no');
    assert.deepEqual(r.tls.hybrid, []);
    assert.equal(r.findings[0].id, 'no-pq-kex');
    assert.equal(r.findings[0].urgency, 'urgent');
    assert.equal(r.recipe.stack, 'generic');
  } finally { await s.close(); }
});

test('TLS 1.2-only server: grade C, no-tls13 finding', async () => {
  const s = await tlsServer({ maxVersion: 'TLSv1.2' });
  try {
    const r = await run(s.port);
    assert.equal(r.tls.tls13, false);
    assert.equal(r.tls.tls12, true);
    if (pq) { assert.equal(r.grade.grade, 'C'); assert.equal(r.verdict.answer, 'no'); assert.equal(r.findings[0].id, 'no-tls13'); }
    else assert.equal(r.grade.grade, 'not-checked');
  } finally { await s.close(); }
});

test('a group this Node cannot offer is not-checked, never a negative (rule 1)', async () => {
  const s = await tlsServer({ groups: 'X25519' });
  try {
    const r = await run(s.port);
    for (const [g, v] of Object.entries(r.tls.groups)) if (!groupCapable(g)) assert.equal(v.status, 'not-checked');
    if (!pq) assert.equal(r.grade.grade, 'not-checked');
  } finally { await s.close(); }
});

test('middlebox that resets large ClientHellos: marked fragile', { skip: !pq && 'this Node cannot offer X25519MLKEM768' }, async () => {
  const s = await tlsServer({ groups: 'X25519MLKEM768:X25519' });
  const m = await middlebox(s.port, 1200);
  try {
    const r = await run(m.port);
    assert.equal(r.tls.fragile, true);
    assert.equal(r.grade.grade, 'not-checked');
    assert.equal(r.grade.label, 'inconclusive');
    assert.equal(r.verdict.answer, 'unknown', 'a reset is never a NO');
    assert.ok(!r.findings.some(f => f.id === 'no-pq-kex'), 'a reset is not a negative');
    assert.equal(r.tls.groups.X25519MLKEM768.status, 'broken');
    assert.equal(r.tls.groups.X25519.status, 'accepted');
    assert.ok(r.findings.some(f => f.id === 'fragile'));
    assert.ok(m.resets() > 0);
  } finally { await m.close(); await s.close(); }
});

test('certificates: key type, size and lifetime are reported', async () => {
  const s = await tlsServer({ certOpts: { kind: 'rsa', bits: 2048, days: 10, cn: 'rsa.test.example.com' } });
  try {
    const r = await run(s.port);
    const leaf = r.certificates[0];
    assert.equal(leaf.keyType, 'rsa');
    assert.equal(leaf.keyDetail, '2048 bit');
    assert.equal(leaf.pq, false);
    assert.equal(leaf.subject, 'rsa.test.example.com');
    assert.ok(r.findings.some(f => f.id === 'cert-classical'));
    assert.ok(r.findings.some(f => f.id === 'cert-expiring'));
    assert.ok(r.findings.some(f => f.id === 'cert-untrusted'));
  } finally { await s.close(); }
});

test('EC certificate curve is reported', async () => {
  const s = await tlsServer({ certOpts: { kind: 'ec', curve: 'secp384r1' } });
  try { const r = await run(s.port); assert.equal(r.certificates[0].keyType, 'ec'); assert.equal(r.certificates[0].keyDetail, 'secp384r1'); }
  finally { await s.close(); }
});

test('published signing keys: only alg fields are kept, no key material', async () => {
  const jwks = { keys: [{ kty: 'RSA', alg: 'RS256', use: 'sig', n: 'SECRETMODULUS', e: 'AQAB' }, { kty: 'EC', crv: 'P-256', alg: 'ES256', x: 'XX', y: 'YY' }] };
  const s = await tlsServer({ routes: { '/.well-known/jwks.json': { body: jwks } } });
  try {
    const r = await run(s.port);
    assert.deepEqual(r.signingKeys.algs.sort(), ['ES256', 'RS256']);
    assert.ok(!JSON.stringify(r).includes('SECRETMODULUS'));
    assert.ok(r.findings.some(f => f.id === 'jwks-classical'));
  } finally { await s.close(); }
});

test('openid-configuration jwks_uri on another host is not followed unless vetted', async () => {
  const conf = { jwks_uri: 'https://127.0.0.1/keys' };
  const s = await tlsServer({ routes: { '/.well-known/openid-configuration': { body: conf } } });
  try {
    const r = await run(s.port);
    assert.equal(r.signingKeys.found, false);
    assert.ok(r.signingKeys.notes.length >= 1);
  } finally { await s.close(); }
});

test('response body is capped at 100 KB', async () => {
  const big = '{"keys":[],"pad":"' + 'x'.repeat(300 * 1024) + '"}';
  const s = await tlsServer({ routes: { '/.well-known/jwks.json': { body: big } } });
  try { const r = await run(s.port); assert.equal(r.signingKeys.found, false); }
  finally { await s.close(); }
});

test('stack fingerprint picks the matching recipe', async () => {
  const s = await tlsServer({ headers: { server: 'nginx/1.27.0' }, routes: { '/': { body: 'hi' } } });
  try { const r = await run(s.port); assert.equal(r.stack.name, 'nginx'); assert.equal(r.recipe.stack, 'nginx'); assert.ok(r.recipe.sources.length > 0); }
  finally { await s.close(); }
});

test('server that is not TLS at all: grade D, no crash', async () => {
  const { counter } = await import('./emulator.js');
  const c = await counter();
  try { const r = await run(c.port); assert.equal(r.ok, true); assert.equal(r.grade.grade, 'D'); assert.equal(r.verdict.answer, 'unknown'); }
  finally { await c.close(); }
});
