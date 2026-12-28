import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CERT_DIR = path.join(HERE, 'data', 'websiteLabTls');

const PAGE = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>NEXA Lab Vulnerable Site</title>
  <meta name="generator" content="NEXA Lab CMS 1.2.3">
  <link rel="stylesheet" href="/css/bootstrap-3.3.7.min.css">
  <script src="/js/jquery-3.4.1.min.js"></script>
  <script src="/js/app.js"></script>
</head>
<body>
  <!-- NEXA synthetic lab build 2026.1 — NEXA Lab CMS 1.2.3 (intentionally exposed comment) -->
  <h1>NEXA Website Security Lab — intentionally vulnerable target</h1>
  <p>This synthetic site is for authorised local security testing only. It deliberately omits security headers, sets insecure cookies, exposes diagnostic paths and advertises outdated component versions.</p>
  <nav><a href="/admin/">Admin</a> · <a href="/robots.txt">robots.txt</a> · <a href="/redirect-to-https/">HTTPS redirect demo</a></nav>
</body>
</html>`;

function send(res, req, status, headers, body) {
  const payload = body == null ? '' : Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
  res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8', 'Content-Length': Buffer.byteLength(payload), ...headers });
  if (req.method === 'HEAD') res.end();
  else res.end(payload);
}

function createHandler(getHttpsPort) {
  return (req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const p = url.pathname;
    const baseHeaders = { Server: 'NEXA-Lab-Site/1.2', 'X-Powered-By': 'NEXA-Lab/1.0' };
    const isGetOrHead = req.method === 'GET' || req.method === 'HEAD';
    if (!isGetOrHead) return send(res, req, 405, baseHeaders, 'Method not allowed');

    if (p === '/') {
      return send(res, req, 200, {
        ...baseHeaders,
        'Content-Type': 'text/html; charset=utf-8',
        'Set-Cookie': ['session=lab-demo-session-7f3a9c; Path=/; Max-Age=3600', 'prefs=compact; Path=/; SameSite=Lax'],
        'Cache-Control': 'no-store',
      }, PAGE);
    }
    if (p === '/login') {
      return send(res, req, 200, {
        ...baseHeaders,
        'Content-Type': 'text/html; charset=utf-8',
        'Set-Cookie': 'session=lab-demo-session-7f3a9c; Path=/; Max-Age=3600',
      }, '<!doctype html><html><head><title>NEXA Lab Login</title></head><body><h1>Synthetic lab login</h1><p>No real authentication exists here.</p></body></html>');
    }
    if (p === '/js/app.js') {
      return send(res, req, 200, { ...baseHeaders, 'Content-Type': 'application/javascript; charset=utf-8' }, '/* Synthetic lab app */\nwindow.NEXALab = { version: "1.2.3" };\n//# sourceMappingURL=app.js.map\n');
    }
    if (p === '/js/app.js.map') {
      return send(res, req, 200, { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8' }, JSON.stringify({ version: 3, file: 'app.js', sources: ['src/app.js', 'src/admin.js', 'src/session.js'], names: [], mappings: 'AAAA,SAASA' }));
    }
    if (p === '/js/jquery-3.4.1.min.js') {
      return send(res, req, 200, { ...baseHeaders, 'Content-Type': 'application/javascript; charset=utf-8' }, '/* Synthetic placeholder for jQuery 3.4.1 (lab use only) */\nwindow.jQuery=function(){return {version:"3.4.1"}};\n');
    }
    if (p === '/css/bootstrap-3.3.7.min.css') {
      return send(res, req, 200, { ...baseHeaders, 'Content-Type': 'text/css; charset=utf-8' }, '/* Synthetic placeholder for Bootstrap 3.3.7 (lab use only) */\nbody{margin:0;font-family:sans-serif}\n');
    }
    if (p === '/admin/' || p === '/admin') {
      return send(res, req, 200, { ...baseHeaders, 'Content-Type': 'text/html; charset=utf-8' }, '<!doctype html><html><head><title>Index of /admin</title></head><body><h1>Index of /admin</h1><ul><li><a href="backup.db">backup.db</a></li><li><a href="config.old">config.old</a></li></ul></body></html>');
    }
    if (p === '/.env') {
      return send(res, req, 200, { ...baseHeaders, 'Content-Type': 'text/plain; charset=utf-8' }, 'APP_ENV=lab\nLAB_DEMO_KEY=not-a-real-secret\nFEATURE_DEBUG=true\n');
    }
    if (p === '/.git/HEAD') {
      return send(res, req, 200, { ...baseHeaders, 'Content-Type': 'text/plain; charset=utf-8' }, 'ref: refs/heads/main\n');
    }
    if (p === '/backup.zip') {
      return send(res, req, 200, { ...baseHeaders, 'Content-Type': 'application/zip', 'Content-Disposition': 'attachment; filename="backup.zip"' }, Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]));
    }
    if (p === '/server-status') {
      return send(res, req, 200, { ...baseHeaders, 'Content-Type': 'text/plain; charset=utf-8' }, 'NEXA Lab synthetic server-status\nUptime: 1234s\nRequests: 42\nIntentionally exposed for local testing.\n');
    }
    if (p === '/robots.txt') {
      return send(res, req, 200, { ...baseHeaders, 'Content-Type': 'text/plain; charset=utf-8' }, 'User-agent: *\nDisallow: /admin/\nDisallow: /backup.zip\nDisallow: /internal/\n');
    }
    if (p === '/redirect-to-https/' || p === '/redirect-to-https') {
      return send(res, req, 301, { ...baseHeaders, Location: `https://127.0.0.1:${getHttpsPort()}/` }, '');
    }
    if (p === '/health') return send(res, req, 200, { ...baseHeaders, 'Content-Type': 'application/json' }, JSON.stringify({ ok: true, lab: true }));
    return send(res, req, 404, baseHeaders, 'Not found');
  };
}

export function startWebsiteLabTargets({ httpPort = 8899, httpsPort = 8898, host = '127.0.0.1' } = {}) {
  const certPath = path.join(CERT_DIR, 'cert.pem');
  const keyPath = path.join(CERT_DIR, 'key.pem');
  if (!fs.existsSync(certPath) || !fs.existsSync(keyPath)) throw new Error('Website lab TLS fixture files are missing.');
  const cert = fs.readFileSync(certPath);
  const key = fs.readFileSync(keyPath);
  let actualHttpsPort = httpsPort;
  const handler = createHandler(() => actualHttpsPort);
  const httpServer = http.createServer(handler);
  const httpsServer = https.createServer({ key, cert }, handler);
  return new Promise((resolve, reject) => {
    httpServer.once('error', reject);
    httpsServer.once('error', reject);
    httpServer.listen(httpPort, host, () => {
      httpsServer.listen(httpsPort, host, () => {
        actualHttpsPort = httpsServer.address().port;
        resolve({
          httpServer,
          httpsServer,
          host,
          httpPort: httpServer.address().port,
          httpsPort: actualHttpsPort,
          httpUrl: `http://${host}:${httpServer.address().port}/`,
          httpsUrl: `https://${host}:${httpsServer.address().port}/`,
          close: () => new Promise((res) => {
            let pending = 2;
            const done = () => {
              pending -= 1;
              if (pending === 0) res();
            };
            httpServer.close(done);
            httpsServer.close(done);
          }),
        });
      });
    });
  });
}
