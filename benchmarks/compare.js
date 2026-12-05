// Reads benchmarks/work/run.json, prints agreement per group and every disagreement. Hosts where either client timed out or errored are excluded and counted.
import { readFileSync } from 'node:fs';
const run = JSON.parse(readFileSync(new URL('./work/run.json', import.meta.url), 'utf8'));
const groups = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'X25519'];
const out = { per: {}, dis: [], excl: [] };
for (const g of groups) out.per[g] = { n: 0, agree: 0 };
for (const r of run.rows) {
  if (r.skipped || !r.ours) { out.excl.push([r.domain, r.skipped || 'check failed']); continue; }
  for (const g of groups) {
    const a = r.ours[g], b = r.theirs[g];
    const ok = (x) => x === 'accepted' || x === 'rejected' || x === 'no-tls13';
    if (!ok(a) || !(b === 'accepted' || b === 'rejected')) { out.excl.push([`${r.domain}/${g}`, `ours=${a} openssl=${b}`]); continue; }
    out.per[g].n++;
    const same = (a === 'accepted') === (b === 'accepted');
    if (same) out.per[g].agree++; else out.dis.push([r.domain, g, a, b]);
  }
}
console.log(JSON.stringify(out, null, 1));
const ms = run.rows.filter(r => r.ms).map(r => r.ms).sort((a, b) => a - b);
console.log('latency n', ms.length, 'median', ms[Math.floor(ms.length / 2)], 'p90', ms[Math.floor(ms.length * .9)], 'worst', ms[ms.length - 1]);
