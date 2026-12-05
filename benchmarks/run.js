// Section 2 (agreement with openssl s_client) and section 4 (latency) of PREREGISTRATION.md.
// usage: node benchmarks/run.js [path-to-openssl]   -> writes benchmarks/work/run.json (gitignored); results.first.md is written from it.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { check } from '../src/check.js';
import { GROUPS } from '../src/net.js';
import { validateHost, resolveVetted } from '../src/net.js';

const openssl = process.argv[2] || 'openssl';
const domains = readFileSync(new URL('./domains.txt', import.meta.url), 'utf8').split(/\r?\n/).filter(Boolean);

function sclient(ip, host, group) {
  return new Promise((resolve) => {
    const p = spawn(openssl, ['s_client', '-connect', `${ip}:443`, '-servername', host, '-groups', group, '-tls1_3', '-brief'], { stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '', t = setTimeout(() => { p.kill(); resolve('timeout'); }, 8000);
    p.stdout.on('data', d => out += d); p.stderr.on('data', d => out += d);
    p.on('close', () => { clearTimeout(t); resolve(/Protocol version: TLSv1\.3/.test(out) ? 'accepted' : /alert|handshake failure|no shared|wrong version/i.test(out) ? 'rejected' : 'other'); });
    p.stdin.end();
  });
}

const rows = [];
for (const d of domains) {
  const v = validateHost(d); const rv = v.ok ? await resolveVetted(v.host) : { ok: false };
  if (!rv.ok) { rows.push({ domain: d, skipped: 'did not resolve or vet' }); continue; }
  const t0 = Date.now();
  const ours = await check(d);
  const ms = Date.now() - t0;
  const theirs = {};
  for (const g of GROUPS) theirs[g] = await sclient(rv.ip, v.host, g);
  rows.push({ domain: d, ip: rv.ip, ms, ours: ours.ok ? Object.fromEntries(GROUPS.map(g => [g, ours.tls.groups[g].status])) : null, theirs, grade: ours.ok ? ours.grade.grade : null, stack: ours.ok ? ours.stack.name : null });
  console.log(d, ms + 'ms', ours.ok ? ours.grade.grade : 'x', JSON.stringify(theirs));
}
mkdirSync(new URL('./work/', import.meta.url), { recursive: true });
writeFileSync(new URL('./work/run.json', import.meta.url), JSON.stringify({ when: new Date().toISOString(), openssl, node: process.version, rows }, null, 1));
