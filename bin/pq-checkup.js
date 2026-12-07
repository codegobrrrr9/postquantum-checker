#!/usr/bin/env node
// pq-checkup check <domain> [--json] [--port N] [--allow-private]
import { check } from '../src/check.js';

const args = process.argv.slice(2);
const flag = (n) => args.includes(n);
const val = (n) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; };
const domain = args.find((a, i) => !a.startsWith('-') && a !== 'check' && args[i - 1] !== '--port');

if (!domain || flag('--help')) {
  console.log('usage: pq-checkup check <domain> [--json] [--port N] [--allow-private]\n  Checks a public domain for post-quantum key exchange and tells you what to change.\n  --port and --allow-private are for testing your own servers from your own machine.');
  process.exit(domain ? 0 : 2);
}

const unsafe = {};
if (val('--port')) unsafe.port = Number(val('--port'));
if (flag('--allow-private')) unsafe.allowPrivate = true;
const r = await check(domain, { unsafe });

if (flag('--json')) { console.log(JSON.stringify(r, null, 2)); process.exit(r.ok ? 0 : 1); }
if (!r.ok) { console.error(`pq-checkup: ${r.error}`); process.exit(1); }

const mark = { urgent: '!!', warn: ' !', plan: ' ~', info: ' i' };
console.log(`\n${r.host}   post-quantum: ${r.verdict.answer.toUpperCase()}   (key exchange grade ${r.grade.grade}, ${r.grade.label})`);
console.log(`  ${r.verdict.sentence}\n`);
for (const f of r.findings) console.log(`${mark[f.urgency]} ${f.title}\n     ${f.detail}`);
console.log(`\nStack: ${r.stack.name}${r.stack.evidence ? ` (${r.stack.evidence})` : ''}`);
console.log(`\nWhat to change: ${r.recipe.title}${r.recipe.verified ? '' : ' (unverified)'}\n  ${r.recipe.summary}`);
r.recipe.steps.forEach((s, i) => console.log(`  ${i + 1}. ${s}`));
for (const s of r.recipe.sources) console.log(`  source: ${s.url} (read ${s.checked})`);
console.log(`\nNot checked: ${r.notChecked.join('; ')}\n(${r.ms} ms)`);
