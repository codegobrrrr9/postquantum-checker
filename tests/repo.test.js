import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const root = new URL('..', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
function walk(d, out = []) {
  for (const n of readdirSync(d)) {
    if (['node_modules', '.git', '.vercel', 'work'].includes(n)) continue;
    const p = join(d, n);
    statSync(p).isDirectory() ? walk(p, out) : out.push(p);
  }
  return out;
}
const files = walk(root);
const rel = (p) => relative(root, p).replace(/\\/g, '/');

test('only src/net.js touches the network (rule 2)', () => {
  const re = /from\s+['"]node:(net|tls|http|https|dns|dns\/promises|dgram|http2)['"]|require\(['"](net|tls|http|https|dns)['"]\)|\bfetch\s*\(/;
  const bad = files.filter(f => /\.(js|mjs)$/.test(f) && /^(src|api|bin|public)\//.test(rel(f)) && rel(f) !== 'src/net.js' && re.test(readFileSync(f, 'utf8')));
  assert.deepEqual(bad.map(rel), []);
});

test('no tracked file contains a private key (rule 11)', () => {
  const bad = files.filter(f => !/node_modules/.test(f) && !rel(f).startsWith('tests/') && /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(readFileSync(f, 'utf8')));
  assert.deepEqual(bad.map(rel), []);
});

test('every recipe has sources with dates, or is marked unverified (rule 7)', async () => {
  const { RECIPES } = await import('../recipes/recipes.js');
  for (const [k, r] of Object.entries(RECIPES)) {
    if (r.verified) assert.ok(r.sources.length > 0, `${k} is verified but has no source`);
    for (const s of r.sources) assert.match(s.checked, /^\d{4}-\d{2}-\d{2}$/, `${k} source has no date`);
    for (const s of r.sources) assert.match(s.url, /^https:\/\//);
  }
});

test('no PHP, no dependencies (rule 10)', () => {
  assert.deepEqual(files.filter(f => /\.php$/.test(f)).map(rel), []);
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  assert.ok(!pkg.dependencies && !pkg.devDependencies);
});
