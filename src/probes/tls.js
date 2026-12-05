// Key-exchange probe. Each group is offered ALONE (AGENTS.md rule 6): a completed handshake means that group negotiated, because it was the only
// one the server could pick. Node cannot name a hybrid group (getEphemeralKeyInfo() is empty for it), so this is the only sound way to read it.
//
// Per group: accepted | rejected (server alert) | no-tls13 | broken (reset or timeout) | not-checked (this Node cannot offer the group) | error
// Rule 1: a group this Node cannot offer is "not-checked", never "rejected".

import { tlsConnect, groupCapable, GROUPS } from '../net.js';

export function describe() {
  return { name: 'tls', sees: 'which key-exchange groups the server accepts over TLS 1.3, whether TLS 1.2 works, and whether offering a large post-quantum ClientHello breaks the connection', cannotSee: 'what a CDN does at its own edge versus the origin behind it, groups it would accept only for some clients, or middleboxes on a path other than ours' };
}

const statusOf = (r) => {
  if (r.ok) return r.protocol === 'TLSv1.3' ? 'accepted' : 'no-tls13';
  if (r.kind === 'alert') return 'rejected';
  if (r.kind === 'protocol') return 'no-tls13';
  if (r.kind === 'reset' || r.kind === 'timeout') return 'broken';
  return 'error';
};

async function pool(tasks, n) {
  const out = new Array(tasks.length); let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, tasks.length) }, async () => { while (i < tasks.length) { const k = i++; out[k] = await tasks[k](); } }));
  return out;
}

export async function probeTls({ ip, host, port = 443, timeoutMs = 4000 }) {
  const base = { ip, host, port, timeoutMs };
  const tasks = [
    ...GROUPS.map(g => async () => groupCapable(g) ? { g, r: await tlsConnect({ ...base, group: g, minVersion: 'TLSv1.3' }) } : { g, skipped: true }),
    async () => ({ g: '_tls12', r: await tlsConnect({ ...base, maxVersion: 'TLSv1.2' }) }),
    async () => ({ g: '_default', r: await tlsConnect({ ...base, wantChain: true }) }),
  ];
  const done = await pool(tasks, 3);
  const groups = {};
  let tls12 = null, def = null;
  for (const x of done) {
    if (x.g === '_tls12') tls12 = x.r;
    else if (x.g === '_default') def = x.r;
    else groups[x.g] = x.skipped ? { status: 'not-checked', why: 'this Node cannot offer this group' } : { status: statusOf(x.r), kind: x.r.ok ? undefined : x.r.kind };
  }
  const accepted = (g) => groups[g] && groups[g].status === 'accepted';
  const hybrid = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'].filter(accepted);
  const reached = !!(def && def.ok) || Object.values(groups).some(g => g.status === 'accepted') || !!(tls12 && tls12.ok);
  const tls13 = !!(def && def.ok && def.protocol === 'TLSv1.3') || GROUPS.some(accepted);
  // fragile: the large hybrid ClientHello gets the connection reset or times out while a small one works
  const fragile = (groups.X25519MLKEM768 && groups.X25519MLKEM768.status === 'broken' && accepted('X25519')) || (!!def && !def.ok && (def.kind === 'reset' || def.kind === 'timeout') && accepted('X25519'));
  return {
    reached, tls13, tls12: !!(tls12 && tls12.ok), groups, hybrid, fragile,
    pqChecked: groupCapable('X25519MLKEM768'),
    cert: { authorized: def && def.ok ? def.authorized : null, authError: def && def.ok ? def.authError : null, chain: def && def.ok ? def.chain || [] : [] },
    alpn: def && def.ok ? def.alpn : null,
  };
}
