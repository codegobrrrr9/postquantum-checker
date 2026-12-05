// Local servers with known behaviour: the ground truth the probes are checked against.
// tests may import node:tls / node:net: AGENTS.md rule 2 covers src/ only.
import tls from 'node:tls';
import net from 'node:net';
import { makeCert } from './x509.js';

const listen = (srv) => new Promise((res) => srv.listen(0, '127.0.0.1', () => res(srv.address().port)));

// A TLS server that accepts only the groups in `groups` (an OpenSSL group list string). routes: { '/path': {status, headers, body} }
export async function tlsServer({ groups, minVersion = 'TLSv1.2', maxVersion = 'TLSv1.3', routes = {}, certOpts = {}, headers = {} } = {}) {
  const c = makeCert(certOpts);
  let handshakes = 0;
  const srv = tls.createServer({ key: c.key, cert: c.pem, minVersion, maxVersion, ...(groups ? { ecdhCurve: groups } : {}) }, (s) => {
    let buf = '';
    s.on('data', (d) => {
      buf += d.toString('latin1');
      if (!buf.includes('\r\n\r\n')) return;
      const path = (/^GET (\S+)/.exec(buf) || [])[1] || '/';
      const r = routes[path] || { status: 404, body: 'no' };
      const body = typeof r.body === 'string' ? r.body : JSON.stringify(r.body ?? '');
      s.end(`HTTP/1.0 ${r.status || 200} X\r\nContent-Length: ${Buffer.byteLength(body)}\r\n${Object.entries({ ...headers, ...(r.headers || {}) }).map(([k, v]) => `${k}: ${v}`).join('\r\n')}${Object.keys({ ...headers, ...(r.headers || {}) }).length ? '\r\n' : ''}\r\n${body}`);
    });
    s.on('error', () => {});
  });
  srv.on('tlsClientError', () => {});
  srv.on('secureConnection', () => { handshakes++; });
  const port = await listen(srv);
  return { port, cert: c, close: () => new Promise(r => srv.close(r)), handshakes: () => handshakes };
}

// A TCP "middlebox" in front of a real TLS server: resets any connection whose first chunk is larger than `limit` bytes
// (a large post-quantum ClientHello), forwards the rest untouched.
export async function middlebox(targetPort, limit = 1200) {
  let reset = 0;
  const srv = net.createServer((c) => {
    let first = true, up = null;
    c.on('error', () => {});
    c.on('data', (d) => {
      if (first) {
        first = false;
        if (d.length > limit) { reset++; c.resetAndDestroy ? c.resetAndDestroy() : c.destroy(); return; }
        up = net.connect(targetPort, '127.0.0.1');
        up.on('error', () => c.destroy());
        up.on('data', (x) => c.write(x));
        up.on('close', () => c.destroy());
        up.write(d);
      } else if (up) up.write(d);
    });
    c.on('close', () => up && up.destroy());
  });
  const port = await listen(srv);
  return { port, resets: () => reset, close: () => new Promise(r => srv.close(r)) };
}

// A TCP server that counts connections (used to prove refused names never connect).
export async function counter() {
  let n = 0;
  const srv = net.createServer((c) => { n++; c.destroy(); });
  const port = await listen(srv);
  return { port, count: () => n, close: () => new Promise(r => srv.close(r)) };
}

export const local = { allowPrivate: true, lookup: () => [{ address: '127.0.0.1', family: 4 }] };
