import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import ipaddr from 'ipaddr.js';

export class SafetyError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = 'SafetyError';
    this.status = status;
    this.code = code;
  }
}

export function normaliseHostname(hostname) {
  return String(hostname || '')
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.$/, '');
}

function isLoopbackName(name) {
  return name === 'localhost' || name === '::1';
}

export function describeIp(ip) {
  try {
    const addr = ipaddr.parse(ip);
    if (addr.kind() === 'ipv6' && addr.isIPv4MappedAddress()) {
      return { version: 4, range: addr.toIPv4Address().range(), mapped: true };
    }
    return { version: addr.kind() === 'ipv4' ? 4 : 6, range: addr.range(), mapped: false };
  } catch {
    return { version: 0, range: 'invalid', mapped: false };
  }
}

export function isPublicIp(ip) {
  const info = describeIp(ip);
  return info.range === 'unicast';
}

export function isLoopbackIp(ip) {
  return describeIp(ip).range === 'loopback';
}

export function isLoopbackHostname(hostname) {
  const name = normaliseHostname(hostname);
  if (isLoopbackName(name)) return true;
  if (net.isIP(name) && isLoopbackIp(name)) return true;
  return false;
}

/**
 * Normalise and perform static validation of a target URL.
 * DNS/IP validation happens separately in resolveAndValidate().
 */
export function normaliseTarget(input, { labMode = false, allowedLabPorts = null } = {}) {
  let raw = String(input || '').trim();
  if (!raw) throw new SafetyError(400, 'INVALID_URL', 'A website URL is required.');
  if (raw.length > 2048) throw new SafetyError(400, 'INVALID_URL', 'The URL is too long.');
  if (/[\r\n\t\0]/.test(raw)) throw new SafetyError(400, 'INVALID_URL', 'The URL contains control characters.');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw = `https://${raw}`;
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new SafetyError(400, 'INVALID_URL', 'That does not look like a valid URL.');
  }
  const scheme = url.protocol.toLowerCase();
  if (scheme !== 'http:' && scheme !== 'https:') {
    throw new SafetyError(400, 'UNSUPPORTED_SCHEME', 'Only http:// and https:// targets can be assessed.');
  }
  if (url.username || url.password) {
    throw new SafetyError(400, 'EMBEDDED_CREDENTIALS', 'URLs containing embedded usernames or passwords are not accepted.');
  }
  const hostname = normaliseHostname(url.hostname);
  if (!hostname) throw new SafetyError(400, 'INVALID_URL', 'The URL has no hostname.');
  if (hostname.length > 253) throw new SafetyError(400, 'INVALID_URL', 'The hostname is too long.');
  if (!/^[a-z0-9.\-:]+$/.test(hostname)) throw new SafetyError(400, 'INVALID_URL', 'The hostname contains unsupported characters.');
  const explicitPort = url.port ? Number(url.port) : null;
  const port = explicitPort || (scheme === 'https:' ? 443 : 80);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new SafetyError(400, 'INVALID_PORT', 'The port number is invalid.');

  if (labMode) {
    if (!isLoopbackHostname(hostname)) {
      throw new SafetyError(403, 'LAB_SCOPE', 'Local laboratory mode only accepts loopback targets (localhost, 127.0.0.1 or ::1).');
    }
    if (Array.isArray(allowedLabPorts) && allowedLabPorts.length > 0) {
      if (!allowedLabPorts.includes(port)) {
        throw new SafetyError(403, 'LAB_PORT_RESTRICTED', `Local laboratory mode only permits configured lab ports (${allowedLabPorts.join(', ')}).`);
      }
    } else if (port < 1024) {
      throw new SafetyError(403, 'LAB_PORT_RESTRICTED', 'Local laboratory mode requires an explicit non-privileged port (for example http://127.0.0.1:8899/).');
    }
  } else {
    if (isLoopbackHostname(hostname) || /(?:^|\.)(?:localhost|local|internal|lan|home\.arpa)$/i.test(hostname)) {
      throw new SafetyError(403, 'PRIVATE_TARGET', 'Local, private and internal hostnames are blocked by default. Use the separately configured local laboratory mode for loopback test targets.');
    }
    if (port !== 80 && port !== 443) {
      throw new SafetyError(403, 'PORT_RESTRICTED', 'Public assessments are restricted to ports 80 (HTTP) and 443 (HTTPS).');
    }
  }

  url.hash = '';
  const path = `${url.pathname || '/'}${url.search || ''}`;
  return {
    href: url.href,
    url,
    scheme,
    hostname,
    port,
    path,
    isIp: Boolean(net.isIP(hostname)),
    explicitPort,
    isLabTarget: labMode && isLoopbackHostname(hostname),
    originKey: `${hostname}:${port}`,
  };
}

/**
 * Resolve a validated target and enforce the IP policy. All returned addresses must be
 * permitted; a mixed public/private answer is rejected to prevent SSRF via DNS rebinding.
 */
export async function resolveAndValidate(target, { labMode = false, resolver = dns } = {}) {
  const host = target.hostname;
  let addresses = [];
  if (target.isIp) {
    addresses = [host];
  } else {
    try {
      const records = await resolver.lookup(host, { all: true, verbatim: true });
      addresses = (Array.isArray(records) ? records : [records]).map((r) => (typeof r === 'string' ? r : r?.address)).filter(Boolean);
    } catch (err) {
      throw new SafetyError(502, 'DNS_FAILURE', `Could not resolve "${host}" (${err?.code || 'DNS error'}). Check the hostname and try again.`);
    }
  }
  const unique = [...new Set(addresses)];
  if (unique.length === 0) throw new SafetyError(502, 'DNS_FAILURE', `No DNS addresses were returned for "${host}".`);

  for (const ip of unique) {
    const info = describeIp(ip);
    if (labMode) {
      if (info.range !== 'loopback') {
        throw new SafetyError(403, 'LAB_SCOPE', `Local laboratory target "${host}" resolved to ${ip}, which is not a loopback address.`);
      }
    } else if (info.range !== 'unicast') {
      throw new SafetyError(
        403,
        'BLOCKED_ADDRESS',
        `Target "${host}" resolves to a non-public address (${ip}, range: ${info.range}). Private, loopback, link-local, metadata, multicast and reserved ranges are blocked by SSRF protection.`,
      );
    }
  }
  const primary = unique.find((ip) => !ip.includes(':')) || unique[0];
  return {
    hostname: host,
    ips: unique,
    primary,
    family: primary.includes(':') ? 6 : 4,
    labMode: Boolean(labMode),
    ranges: unique.map((ip) => ({ ip, ...describeIp(ip) })),
  };
}

export function createPinnedLookup(validated) {
  return (hostname, options, callback) => {
    let opts = options;
    let cb = callback;
    if (typeof opts === 'function') {
      cb = opts;
      opts = {};
    }
    const pinnedAddress = validated.primary;
    const family = validated.family;
    if (opts && opts.all) return cb(null, [{ address: pinnedAddress, family }]);
    return cb(null, pinnedAddress, family);
  };
}

const lastRequestAt = new Map();

async function rateLimit(originKey, minIntervalMs) {
  if (!minIntervalMs || minIntervalMs <= 0) return;
  const now = Date.now();
  const last = lastRequestAt.get(originKey) || 0;
  const wait = Math.max(0, last + minIntervalMs - now);
  if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait));
  lastRequestAt.set(originKey, Date.now());
}

function sanitiseResponseHeaders(headers = {}) {
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    const key = k.toLowerCase();
    if (key === 'set-cookie') continue; // cookie values are never returned or stored
    out[key] = Array.isArray(v) ? v.join(', ') : v == null ? '' : String(v);
  }
  return out;
}

function singleRequest({ target, validated, method, headers, timeoutMs, maxBytes, readBody, signal }) {
  return new Promise((resolve, reject) => {
    let tlsInfo = null;
    let settled = false;
    let timer = null;
    let req = null;
    let abortHandler = null;
    let truncated = false;

    const cleanup = () => {
      if (timer) clearTimeout(timer);
      if (signal && abortHandler) signal.removeEventListener('abort', abortHandler);
    };
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      cleanup();
      fn(value);
    };

    const transport = target.scheme === 'https:' ? https : http;
    const options = {
      protocol: target.scheme,
      hostname: validated.hostname,
      port: target.port,
      path: target.path,
      method,
      headers: {
        'User-Agent': 'NEXA-Website-Lab/1.0 (authorised security assessment)',
        Accept: '*/*',
        ...headers,
        Host: target.url.host,
      },
      lookup: createPinnedLookup(validated),
      timeout: timeoutMs,
      agent: false,
    };
    if (target.scheme === 'https:') {
      options.rejectUnauthorized = false; // inspect certificate evidence; validation state is recorded separately
      if (!net.isIP(target.hostname)) options.servername = target.hostname;
    }

    try {
      req = transport.request(options, (res) => {
        const chunks = [];
        let bytes = 0;
        const finishResponse = () => {
          const headerRecord = sanitiseResponseHeaders(res.headers);
          finish(resolve, {
            statusCode: res.statusCode,
            statusMessage: res.statusMessage,
            headers: headerRecord,
            setCookies: Array.isArray(res.headers['set-cookie']) ? res.headers['set-cookie'] : [],
            body: Buffer.concat(chunks).toString('utf8'),
            bytesReceived: bytes,
            truncated,
            tls: tlsInfo,
          });
        };
        if (!readBody) {
          res.resume();
          finishResponse();
          return;
        }
        res.on('data', (chunk) => {
          bytes += chunk.length;
          if (bytes > maxBytes) {
            const remaining = maxBytes - (bytes - chunk.length);
            if (remaining > 0) chunks.push(chunk.subarray(0, remaining));
            truncated = true;
            finishResponse();
            res.destroy();
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', finishResponse);
        res.on('error', (err) => {
          if (truncated || settled) return;
          finish(reject, err);
        });
      });
    } catch (err) {
      finish(reject, err);
      return;
    }

    if (target.scheme === 'https:') {
      req.on('socket', (socket) => {
        const capture = () => {
          try {
            const cert = socket.getPeerCertificate ? socket.getPeerCertificate(true) : null;
            const cipher = typeof socket.getCipher === 'function' ? socket.getCipher() : null;
            tlsInfo = {
              authorized: socket.authorized === true,
              authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
              protocol: typeof socket.getProtocol === 'function' ? socket.getProtocol() : null,
              cipher: cipher ? cipher.name : null,
              cert:
                cert && Object.keys(cert).length
                  ? {
                      subject: cert.subject || null,
                      issuer: cert.issuer || null,
                      validFrom: cert.valid_from || null,
                      validTo: cert.valid_to || null,
                      subjectAltName: cert.subjectaltname || null,
                      fingerprint256: cert.fingerprint256 || null,
                      serialNumber: cert.serialNumber || null,
                    }
                  : null,
            };
          } catch {
            /* TLS metadata unavailable */
          }
        };
        if (socket.connecting === false) capture();
        else socket.once('secureConnect', capture);
      });
    }

    timer = setTimeout(() => {
      req.destroy(Object.assign(new Error(`Request timed out after ${timeoutMs} ms.`), { code: 'ETIMEDOUT' }));
    }, timeoutMs);

    abortHandler = () => {
      req.destroy(Object.assign(new Error('Assessment cancelled.'), { code: 'ECANCELLED' }));
    };
    if (signal) {
      if (signal.aborted) abortHandler();
      else signal.addEventListener('abort', abortHandler, { once: true });
    }

    req.on('timeout', () => {
      req.destroy(Object.assign(new Error(`Request timed out after ${timeoutMs} ms.`), { code: 'ETIMEDOUT' }));
    });
    req.on('error', (err) => {
      if (settled || truncated) return;
      finish(reject, err);
    });
    req.end();
  });
}

function friendlyRequestError(err, target) {
  if (err?.code === 'ECANCELLED') return new SafetyError(499, 'CANCELLED', 'Assessment cancelled.');
  if (err?.code === 'ETIMEDOUT') return new SafetyError(504, 'TIMEOUT', `Request to ${target.href} timed out.`);
  const code = err?.code ? ` (${err.code})` : '';
  return new SafetyError(502, 'REQUEST_FAILED', `Could not complete an HTTP request to ${target.href}${code}. The host may be unreachable or refusing connections.`);
}

/**
 * Safe HTTP(S) request with target validation, DNS pinning, redirect re-validation,
 * response-size limits, timeouts, per-origin rate limiting and cancellation.
 */
export async function safeRequest(input, options = {}) {
  const {
    method = 'GET',
    headers = {},
    labMode = false,
    allowedLabPorts = null,
    resolver = dns,
    maxRedirects = 5,
    timeoutMs = 10000,
    maxBytes = 512 * 1024,
    readBody = true,
    followRedirects = true,
    minRequestIntervalMs = 180,
    signal,
  } = options;

  let current = input && input.href ? input : normaliseTarget(input, { labMode, allowedLabPorts });
  let currentMethod = String(method || 'GET').toUpperCase();
  let currentHeaders = { ...headers };
  const redirects = [];
  let lastResponse = null;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    if (signal?.aborted) throw new SafetyError(499, 'CANCELLED', 'Assessment cancelled.');
    let validated;
    try {
      validated = await resolveAndValidate(current, { labMode, resolver });
    } catch (err) {
      if (hop === 0) throw err;
      return {
        ...lastResponse,
        finalUrl: current.href,
        redirects,
        blockedRedirect: {
          to: current.href,
          code: err.code || 'BLOCKED_REDIRECT',
          reason: err.message,
        },
      };
    }

    await rateLimit(current.originKey, minRequestIntervalMs);

    let res;
    try {
      res = await singleRequest({
        target: current,
        validated,
        method: currentMethod,
        headers: currentHeaders,
        timeoutMs,
        maxBytes,
        readBody: readBody && currentMethod !== 'HEAD',
        signal,
      });
    } catch (err) {
      if (hop === 0) throw friendlyRequestError(err, current);
      return {
        ...lastResponse,
        finalUrl: current.href,
        redirects,
        blockedRedirect: { to: current.href, code: err.code || 'REQUEST_FAILED', reason: err.message },
      };
    }

    lastResponse = {
      ...res,
      finalUrl: current.href,
      requestTarget: current,
      validatedIps: validated.ips,
      primaryIp: validated.primary,
    };

    const location = res.headers.location;
    const isRedirect = [301, 302, 303, 307, 308].includes(res.statusCode) && location;
    if (!isRedirect || !followRedirects) {
      return { ...lastResponse, redirects };
    }
    if (hop >= maxRedirects) {
      return { ...lastResponse, redirects, redirectError: { code: 'TOO_MANY_REDIRECTS', message: `Exceeded the maximum of ${maxRedirects} redirects.` } };
    }

    let nextHref;
    try {
      const nextUrl = new URL(location, current.href);
      nextUrl.hash = '';
      nextHref = nextUrl.href;
    } catch {
      return { ...lastResponse, redirects, blockedRedirect: { to: String(location).slice(0, 200), code: 'INVALID_REDIRECT', reason: 'The redirect Location header is not a valid URL.' } };
    }
    let nextTarget;
    try {
      nextTarget = normaliseTarget(nextHref, { labMode, allowedLabPorts });
    } catch (err) {
      redirects.push({ from: current.href, to: nextHref, status: res.statusCode, blocked: true });
      return {
        ...lastResponse,
        redirects,
        blockedRedirect: { to: nextHref, code: err.code || 'BLOCKED_REDIRECT', reason: err.message },
      };
    }
    redirects.push({ from: current.href, to: nextTarget.href, status: res.statusCode, blocked: false });
    // Do not carry custom headers such as cookies across origins; use conservative method handling.
    if (res.statusCode === 303 || ((res.statusCode === 301 || res.statusCode === 302) && currentMethod !== 'GET' && currentMethod !== 'HEAD')) {
      currentMethod = 'GET';
      delete currentHeaders['Content-Type'];
    }
    current = nextTarget;
  }

  return { ...lastResponse, redirects };
}

export function describeTargetPolicy(labMode) {
  return labMode
    ? 'Loopback-only controlled laboratory mode (127.0.0.1 / localhost / ::1); non-loopback addresses are rejected.'
    : 'Public unicast targets only on ports 80/443; loopback, private, link-local, metadata, multicast and reserved IP ranges are blocked.';
}

export function createAbortError() {
  return new SafetyError(499, 'CANCELLED', 'Assessment cancelled.');
}
