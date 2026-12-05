// Turns probe results into a key-exchange grade and findings ranked by urgency. The grade covers key exchange ONLY (AGENTS.md rule 9).
// Grades: A hybrid post-quantum group negotiated | B TLS 1.3 only with classical groups | C TLS 1.2 or older only | D could not complete TLS
// | not-checked: this Node could not offer the hybrid group, so no verdict is given (rule 1).

export function grade(tls) {
  if (!tls || !tls.reached) return { grade: 'D', label: 'could not connect', why: 'No TLS handshake completed.' };
  if (!tls.pqChecked) return { grade: 'not-checked', label: 'not checked', why: 'The checker could not offer a post-quantum group from this runtime, so it cannot say.' };
  // a hybrid offer that was reset or timed out is not a "no": the server may support it while something on the path breaks it (rule 1)
  const brokenHybrid = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'].some(g => tls.groups && tls.groups[g] && tls.groups[g].status === 'broken');
  if (!tls.hybrid.length && brokenHybrid) return { grade: 'not-checked', label: 'inconclusive', why: 'The post-quantum handshake was reset or timed out, so the result could not be read. The server may support it while something on the path breaks it.' };
  if (tls.hybrid.length) return { grade: 'A', label: 'post-quantum key exchange', why: `Negotiated ${tls.hybrid.join(', ')}.` };
  if (tls.tls13) return { grade: 'B', label: 'classical only', why: 'TLS 1.3 works but no post-quantum group was accepted.' };
  return { grade: 'C', label: 'old TLS', why: 'TLS 1.3 was not negotiated, so no post-quantum key exchange is possible.' };
}

export function findings({ tls, cert, jwks }) {
  const out = [];
  const add = (urgency, id, title, detail) => out.push({ urgency, id, title, detail });
  if (!tls || !tls.reached) { add('info', 'unreachable', 'Could not complete a TLS handshake on port 443', 'Nothing else could be checked.'); return out; }
  if (!tls.pqChecked) add('info', 'pq-not-checked', 'Post-quantum groups were not checked', 'This runtime cannot offer X25519MLKEM768, so the result says nothing about the server.');
  else if (!tls.hybrid.length && grade(tls).grade === 'not-checked') add('warn', 'inconclusive', 'Post-quantum handshake could not be read', 'The connection was reset or timed out when a post-quantum group was offered, so this checker cannot say whether the server supports it.');
  else if (!tls.hybrid.length) {
    if (!tls.tls13) add('urgent', 'no-tls13', 'No TLS 1.3', 'Hybrid post-quantum groups need TLS 1.3. Traffic recorded today can be decrypted later if the key exchange is classical.');
    else add('urgent', 'no-pq-kex', 'No post-quantum key exchange', 'Only classical groups were accepted. Traffic recorded today can be decrypted later by a future quantum computer ("harvest now, decrypt later").');
  }
  if (tls.fragile) add('warn', 'fragile', 'Connection breaks when a post-quantum ClientHello is offered', 'The larger hybrid ClientHello was reset or timed out while a classical one worked. A middlebox or old server is likely at fault; fix this before enabling the hybrid group everywhere.');
  if (cert && cert.leaf) {
    if (cert.allClassical) add('plan', 'cert-classical', `Certificate key is ${cert.leaf.keyType}${cert.leaf.keyDetail ? ' ' + cert.leaf.keyDetail : ''}`, 'Classical signatures are the slower migration. NIST plans to deprecate RSA-2048 and P-256 after 2030 and disallow them after 2035 (NIST IR 8547, final October 2026: nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf). Public post-quantum certificates are not obtainable yet, so there is nothing to switch today; plan for it.');
    if (cert.leaf.daysLeft !== null && cert.leaf.daysLeft < 0) add('warn', 'cert-expired', 'Certificate has expired', `Expired on ${cert.leaf.notAfter}.`);
    else if (cert.leaf.daysLeft !== null && cert.leaf.daysLeft < 14) add('warn', 'cert-expiring', 'Certificate expires soon', `${cert.leaf.daysLeft} days left (${cert.leaf.notAfter}).`);
  }
  if (tls.cert && tls.cert.authorized === false) add('warn', 'cert-untrusted', 'Certificate is not trusted from here', String(tls.cert.authError || 'unknown error'));
  if (jwks && jwks.found) {
    const classical = jwks.algs.filter(a => /^(RS|PS|ES)\d|^RSA|^EC|^OKP|^EdDSA/.test(a));
    if (classical.length) add('plan', 'jwks-classical', `Published signing keys use ${classical.join(', ')}`, 'Tokens signed with these algorithms are classical signatures. Plan for crypto-agility: avoid hard-coding the algorithm, and watch for ML-DSA support in your JWT library.');
  }
  const rank = { urgent: 0, warn: 1, plan: 2, info: 3 };
  return out.sort((a, b) => rank[a.urgency] - rank[b.urgency]);
}
