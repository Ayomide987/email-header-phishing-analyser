'use strict';
/**
 * Email Header & Phishing Analyser — HTTP server.
 * Node.js built-ins only. DNS enrichment is OFF unless the client
 * explicitly sends { "checkDns": true }.
 */
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const dns = require('node:dns/promises');
const { analyse, enrichWithDns } = require('./src/analyser');
const { samples } = require('./src/samples');

const MAX_BODY = 256 * 1024;
const indexHtml = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');

function send(res, status, body, type = 'application/json') {
  res.writeHead(status, {
    'Content-Type': type,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'",
    'Referrer-Policy': 'no-referrer',
  });
  res.end(body);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(Object.assign(new Error('Request body too large (256 KB max)'), { status: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); }
      catch { reject(Object.assign(new Error('Invalid JSON body'), { status: 400 })); }
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  try {
    if (req.method === 'GET' && url.pathname === '/') {
      return send(res, 200, indexHtml, 'text/html; charset=utf-8');
    }
    if (req.method === 'GET' && url.pathname === '/api/health') {
      return send(res, 200, JSON.stringify({ ok: true, service: 'email-header-phishing-analyser', dnsDefault: 'off' }));
    }
    if (req.method === 'GET' && url.pathname === '/api/samples') {
      return send(res, 200, JSON.stringify({ synthetic: true, samples }));
    }
    if (req.method === 'POST' && url.pathname === '/api/analyse') {
      const body = await readJson(req);
      if (!body.raw || typeof body.raw !== 'string' || !body.raw.trim()) {
        return send(res, 400, JSON.stringify({ error: 'Field "raw" (email headers or full .eml text) is required.' }));
      }
      let result = analyse(body.raw, {
        claimedBrand: body.claimedBrand || '',
        claimedDomain: body.claimedDomain || '',
      });
      if (body.checkDns === true) result = await enrichWithDns(result, dns);
      return send(res, 200, JSON.stringify(result));
    }
    return send(res, 404, JSON.stringify({ error: 'Not found' }));
  } catch (err) {
    return send(res, err.status || 500, JSON.stringify({ error: err.message || 'Internal error' }));
  }
});

if (require.main === module) {
  const port = Number(process.env.PORT || 4174);
  server.listen(port, () => {
    console.log(`Email Header & Phishing Analyser: http://localhost:${port}`);
  });
}

module.exports = { server };
