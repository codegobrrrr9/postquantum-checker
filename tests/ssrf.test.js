import { test } from 'node:test';
import assert from 'node:assert/strict';
import { validateHost, isPublicAddress, resolveVetted } from '../src/net.js';
import { check } from '../src/check.js';
import { counter } from './emulator.js';

test('names that are not plain public domains are refused', () => {
  const bad = ['', ' ', '127.0.0.1', '10.1.2.3', '2130706433', '0x7f.1', '127.1', '[::1]', '::1', 'localhost', 'a.localhost', 'printer.local', 'db.internal', 'x.lan',
    'example.com:8443', 'https://example.com', 'example.com/path', 'user@example.com', 'exa mple.com', 'example..com', '-a.example.com', 'a-.example.com', 'singlelabel',
    'a.b.invalid', 'foo.test', 'example.com?x=1', 'example.com#x', '169.254.169.254', 'metadata.google.internal', 'x'.repeat(64) + '.com', null, undefined, 42, {}];
  for (const b of bad) assert.equal(validateHost(b).ok, false, `should refuse ${JSON.stringify(b)}`);
});

test('ordinary and internationalised public names are accepted and normalised', () => {
  assert.deepEqual(validateHost('Example.COM'), { ok: true, host: 'example.com' });
  assert.deepEqual(validateHost('example.com.'), { ok: true, host: 'example.com' });
  assert.equal(validateHost('münchen.de').host, 'xn--mnchen-3ya.de');
});

test('non-public addresses are refused', () => {
  for (const ip of ['0.0.0.0', '10.0.0.1', '100.64.0.1', '127.0.0.1', '169.254.169.254', '172.16.0.1', '172.31.255.255', '192.168.1.1', '198.18.0.1', '224.0.0.1', '255.255.255.255',
    '::', '::1', '::ffff:127.0.0.1', '::ffff:8.8.8.8', '64:ff9b::7f00:1', '2002:7f00:1::', '2001:0:4136:e378:8000:63bf:3fff:fdd2', 'fc00::1', 'fd12::1', 'fe80::1', 'ff02::1', '2001:db8::1', 'not an ip'])
    assert.equal(isPublicAddress(ip), false, `should refuse ${ip}`);
  for (const ip of ['8.8.8.8', '1.1.1.1', '104.16.132.229', '172.15.0.1', '172.32.0.1', '2606:4700::1111', '2a00:1450:4001::1']) assert.equal(isPublicAddress(ip), true, `should allow ${ip}`);
});

test('a name with ANY non-public address is refused whole', async () => {
  const lookup = () => [{ address: '8.8.8.8', family: 4 }, { address: '10.0.0.5', family: 4 }];
  assert.equal((await resolveVetted('x.example.com', { lookup })).ok, false);
  assert.equal((await resolveVetted('x.example.com', { lookup: () => [{ address: '8.8.8.8', family: 4 }, { address: '::ffff:7f00:1', family: 6 }] })).ok, false);
  assert.equal((await resolveVetted('x.example.com', { lookup: () => [] })).ok, false);
  const ok = await resolveVetted('x.example.com', { lookup: () => [{ address: '2606:4700::1111', family: 6 }, { address: '8.8.8.8', family: 4 }] });
  assert.equal(ok.ok, true); assert.equal(ok.ip, '8.8.8.8');
});

test('refusals make no connection (counted)', async () => {
  const c = await counter();
  try {
    // refused by name
    for (const n of ['127.0.0.1', 'localhost', `127.0.0.1:${c.port}`, 'x.internal']) assert.equal((await check(n, { unsafe: { port: c.port } })).ok, false);
    // refused by resolution: resolves to loopback, allowPrivate NOT set
    const r = await check('rebind.example.com', { unsafe: { port: c.port, lookup: () => [{ address: '127.0.0.1', family: 4 }] } });
    assert.equal(r.ok, false);
    assert.equal(c.count(), 0, 'no connection may reach the counter');
  } finally { await c.close(); }
});

test('the public API options cannot reach port, lookup or allowPrivate', async () => {
  const src = await import('node:fs').then(f => f.readFileSync(new URL('../api/check.js', import.meta.url), 'utf8')).catch(() => null);
  assert.ok(src !== null, 'api/check.js must exist');
  const code = src.replace(/\/\/.*$/gm, '');
  assert.ok(!/unsafe|allowPrivate|lookup/.test(code), 'api/check.js must never pass unsafe options');
  assert.ok(/await check\(host\)/.test(code), 'the API must call check(host) with no options');
});
