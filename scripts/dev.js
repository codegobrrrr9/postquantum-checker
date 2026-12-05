// Local stand-in for Vercel: serves public/ and routes /api/check to the real handler. Not used in production.
import http from 'node:http';
import { readFileSync } from 'node:fs';
import handler from '../api/check.js';

const file = new URL('../public/index.html', import.meta.url);
const port = Number(process.env.PORT) || 3000;
http.createServer((req, res) => {
  if (req.url.startsWith('/api/check')) return handler(req, res);
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(readFileSync(file));
}).listen(port, () => console.log(`http://localhost:${port}`));
