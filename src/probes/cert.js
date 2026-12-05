// Certificate probe: reads the chain the server presented (DER, leaf first) and reports key types, sizes and dates.
// It does not validate the chain and does not judge the signatures: a public post-quantum certificate is not something a site can obtain yet
// (AGENTS.md rule 9), so everything classical here is "plan", not a failure.

import { X509Certificate } from 'node:crypto';

export function describe() {
  return { name: 'cert', sees: 'the key type, size or curve and the dates of each certificate the server sent', cannotSee: 'the signature algorithm a CA used, certificates the server did not send, or whether a CA offers post-quantum certificates' };
}

const cn = (s) => { const m = /(?:^|\n)CN=([^\n]*)/.exec(String(s || '')); return m ? m[1].slice(0, 120) : null; };

export function analyseChain(ders, now = Date.now()) {
  const certs = [];
  for (const der of ders || []) {
    try {
      const c = new X509Certificate(der);
      const k = c.publicKey, d = k.asymmetricKeyDetails || {};
      const type = k.asymmetricKeyType;
      const notAfter = Date.parse(c.validTo), notBefore = Date.parse(c.validFrom);
      certs.push({
        keyType: type,
        keyDetail: type === 'rsa' || type === 'rsa-pss' ? `${d.modulusLength} bit` : (d.namedCurve || null),
        pq: /^(ml-dsa|slh-dsa|ml-kem)/.test(String(type)),
        subject: cn(c.subject), issuer: cn(c.issuer), selfIssued: c.subject === c.issuer,
        notAfter: Number.isFinite(notAfter) ? new Date(notAfter).toISOString().slice(0, 10) : null,
        daysLeft: Number.isFinite(notAfter) ? Math.floor((notAfter - now) / 86400000) : null,
        lifetimeDays: Number.isFinite(notAfter) && Number.isFinite(notBefore) ? Math.round((notAfter - notBefore) / 86400000) : null,
      });
    } catch { /* an unparseable entry is skipped, never guessed */ }
  }
  return { certs, leaf: certs[0] || null, allClassical: certs.length > 0 && certs.every(c => !c.pq) };
}
