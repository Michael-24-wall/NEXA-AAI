import { isLoopbackHost } from './util.mjs';
import { ADVISORIES, ADVISORY_SNAPSHOT_META } from '../data/advisories.mjs';
import { matchesRange } from './util.mjs';

export const LAB_ENGINE_INFO = {
  name: 'NEXA controlled local lab scanner',
  kind: 'Dynamic HTTP configuration review (loopback laboratory only)',
  description:
    'Performs benign HTTP GET requests against the bundled synthetic lab applications running on 127.0.0.1 under /lab/. It inspects response headers, cookie attributes and whether intentionally exposed development endpoints are reachable, and checks the lab manifests against the bundled advisory snapshot.',
  limitations: [
    'Only loopback /lab/ targets are permitted by the backend safety guard.',
    'No exploitation, payload injection, brute force, fuzzing or port scanning is performed.',
    'HSTS and Secure-cookie findings are evaluated from configured response headers; the local lab runs over HTTP so transport encryption itself is not tested.',
    'Dependency checks use a bundled advisory snapshot, not a live feed.',
  ],
  safety: {
    allowedHost: '127.0.0.1 / ::1 / localhost only',
    allowedPathPrefix: '/lab/',
    methods: ['GET'],
    payloads: 'None — fixed benign paths only',
    externalTargets: 'Blocked by backend validation',
  },
};

const LAB_DEPS = {
  vuln: [
    { package: 'lodash', version: '4.17.15', ecosystem: 'npm' },
    { package: 'express', version: '4.17.1', ecosystem: 'npm' },
    { package: 'ejs', version: '3.1.6', ecosystem: 'npm' },
  ],
  hardened: [
    { package: 'lodash', version: '4.17.21', ecosystem: 'npm' },
    { package: 'express', version: '4.19.2', ecosystem: 'npm' },
    { package: 'ejs', version: '3.1.10', ecosystem: 'npm' },
  ],
};

const PROBES = [
  { path: '/.env', label: 'Exposed .env file', severity: 'high', checkId: 'LAB-ENV-EXPOSED', rationale: 'Environment files often contain credentials and configuration secrets.' },
  { path: '/server-status', label: 'Exposed server-status endpoint', severity: 'medium', checkId: 'LAB-STATUS-EXPOSED', rationale: 'Status pages can disclose internals and request activity.' },
  { path: '/debug', label: 'Exposed debug endpoint', severity: 'medium', checkId: 'LAB-DEBUG-EXPOSED', rationale: 'Debug endpoints frequently leak configuration, stack traces or environment values.' },
  { path: '/.git/config', label: 'Exposed .git metadata', severity: 'high', checkId: 'LAB-GIT-EXPOSED', rationale: 'Git metadata can reveal source history and repository remotes.' },
];

const REQUIRED_HEADERS = [
  { id: 'SEC-CSP', header: 'content-security-policy', label: 'Content-Security-Policy header present', checkId: 'LAB-HDR-CSP', severity: 'high', remediation: 'Define a restrictive Content-Security-Policy (prefer nonce/hash-based script-src; avoid unsafe-inline).' },
  { id: 'SEC-HSTS', header: 'strict-transport-security', label: 'Strict-Transport-Security header present', checkId: 'LAB-HDR-HSTS', severity: 'medium', remediation: 'Send Strict-Transport-Security with an appropriate max-age once the service is served over HTTPS.' },
  { id: 'SEC-NOSNIFF', header: 'x-content-type-options', label: 'X-Content-Type-Options: nosniff present', checkId: 'LAB-HDR-NOSNIFF', severity: 'medium', remediation: 'Set X-Content-Type-Options: nosniff on all responses.' },
  { id: 'SEC-FRAME', header: 'x-frame-options', label: 'Clickjacking protection present (X-Frame-Options or frame-ancestors)', checkId: 'LAB-HDR-FRAME', severity: 'medium', alternate: (h) => /frame-ancestors/i.test(h.get('content-security-policy') || ''), remediation: 'Set X-Frame-Options: DENY (or SAMEORIGIN if framing is required) and/or CSP frame-ancestors.' },
  { id: 'SEC-REFERRER', header: 'referrer-policy', label: 'Referrer-Policy header present', checkId: 'LAB-HDR-REFERRER', severity: 'low', remediation: 'Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.' },
  { id: 'SEC-PERMS', header: 'permissions-policy', label: 'Permissions-Policy header present', checkId: 'LAB-HDR-PERMS', severity: 'low', remediation: 'Set Permissions-Policy to disable browser features the application does not need.' },
];

function makeFinding({ ruleId, title, category, severity, confidence, cwe, path, snippet, message, remediation, references }) {
  return {
    id: `${ruleId}@${path}`,
    ruleId,
    title,
    category,
    severity,
    confidence,
    cwe,
    owasp: severity === 'high' ? 'A05:2021 — Security Misconfiguration' : 'A05:2021 — Security Misconfiguration',
    file: path,
    line: 1,
    snippet,
    message,
    remediation,
    references: references || ['https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html', 'https://owasp.org/Top10/A05_2021-Security_Misconfiguration/'],
    evidenceType: 'dynamic-http-probe',
    type: 'lab',
  };
}

function parseCookies(setCookies) {
  const map = new Map();
  for (const raw of setCookies) {
    const parts = raw.split(';').map((p) => p.trim());
    const [nameValue, ...attrs] = parts;
    const eq = nameValue.indexOf('=');
    if (eq <= 0) continue;
    const name = nameValue.slice(0, eq);
    const records = map.get(name) || [];
    records.push({
      raw,
      attributes: attrs.map((a) => a.split('=')[0].toLowerCase()),
      httpOnly: attrs.some((a) => /^httponly$/i.test(a)),
      secure: attrs.some((a) => /^secure$/i.test(a)),
      sameSite: attrs.find((a) => /^samesite=/i.test(a))?.split('=')[1]?.toLowerCase() || null,
    });
    map.set(name, records);
  }
  return map;
}

async function safeFetch(url, timeoutMs = 4000) {
  try {
    const res = await fetch(url, {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
      headers: { 'user-agent': 'NEXA-Lab-Scanner/0.1 (authorised local lab review)' },
    });
    let body = '';
    try {
      body = (await res.text()).slice(0, 4000);
    } catch {
      /* body not needed */
    }
    return { ok: true, status: res.status, headers: res.headers, setCookies: typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [res.headers.get('set-cookie')].filter(Boolean), body, contentType: res.headers.get('content-type') || '' };
  } catch (err) {
    return { ok: false, error: err?.message || 'request failed', status: 0 };
  }
}

export async function scanLab({ baseUrl, variant = 'vuln' }) {
  const started = Date.now();
  const scope = String(variant) === 'hardened' ? 'hardened' : 'vuln';
  if (!baseUrl) throw Object.assign(new Error('No lab base URL supplied.'), { status: 400 });
  let parsed;
  try {
    parsed = new URL(baseUrl);
  } catch {
    throw Object.assign(new Error('Lab base URL is invalid.'), { status: 400 });
  }
  if (!isLoopbackHost(parsed.hostname)) {
    throw Object.assign(new Error('Safety boundary: the lab scanner only contacts loopback hosts (127.0.0.1, ::1, localhost). External targets are blocked.'), { status: 403 });
  }
  const root = `${parsed.protocol}//${parsed.host}/lab/${scope}`;
  if (!/^https?:$/.test(parsed.protocol)) {
    throw Object.assign(new Error('Safety boundary: only http/https loopback lab URLs are allowed.'), { status: 403 });
  }

  const findings = [];
  const checks = [];
  const requests = [];
  const evidence = [];

  // ---- Root response: headers, cookies ----
  const rootRes = await safeFetch(`${root}/`);
  requests.push({ path: `/lab/${scope}/`, ...pickRequest(rootRes) });
  if (!rootRes.ok) {
    throw Object.assign(new Error(`Lab target could not be reached (${rootRes.error}). Is the NEXA backend running?`), { status: 502 });
  }

  const h = rootRes.headers;
  const headerTable = {};
  for (const name of ['content-security-policy', 'strict-transport-security', 'x-content-type-options', 'x-frame-options', 'referrer-policy', 'permissions-policy', 'x-powered-by', 'server', 'cache-control']) {
    headerTable[name] = h.get(name) || null;
  }

  for (const hdr of REQUIRED_HEADERS) {
    const value = h.get(hdr.header);
    const present = Boolean(value) || (hdr.alternate ? hdr.alternate(h) : false);
    checks.push({
      id: hdr.id,
      label: hdr.label,
      status: present ? 'pass' : 'fail',
      detail: present ? `${hdr.header}: ${value || '(provided via CSP frame-ancestors)'}` : `${hdr.header} header missing on ${root}/`,
      category: 'HTTP security headers',
    });
    if (!present) {
      findings.push(
        makeFinding({
          ruleId: hdr.checkId,
          title: `Missing ${hdr.header} header`,
          category: 'Missing security headers',
          severity: hdr.severity,
          confidence: 0.97,
          cwe: 'CWE-693',
          path: `/lab/${scope}/`,
          snippet: rootRes.status ? `HTTP ${rootRes.status} — response headers: ${[...h.keys()].join(', ') || '(none)'}` : '',
          message: `The lab target responded without the ${hdr.header} header. ${hdr.label.replace(/ present$/, '')} is part of defence-in-depth against script injection, framing, MIME sniffing or referrer leakage.`,
          remediation: hdr.remediation,
        }),
      );
    }
  }

  if (h.get('x-powered-by')) {
    checks.push({ id: 'SEC-BANNER', label: 'No framework banner disclosed (X-Powered-By)', status: 'fail', detail: `X-Powered-By: ${h.get('x-powered-by')}`, category: 'HTTP security headers' });
    findings.push(
      makeFinding({
        ruleId: 'LAB-X-POWERED-BY',
        title: 'Technology stack disclosed via X-Powered-By',
        category: 'Security misconfiguration',
        severity: 'low',
        confidence: 0.95,
        cwe: 'CWE-200',
        path: `/lab/${scope}/`,
        snippet: `X-Powered-By: ${h.get('x-powered-by')}`,
        message: 'The X-Powered-By response header advertises the server framework, helping an attacker narrow which exploits to try. It also appears on error responses.',
        remediation: 'Disable the X-Powered-By header (app.disable("x-powered-by") in Express) and minimise other version banners.',
      }),
    );
  } else {
    checks.push({ id: 'SEC-BANNER', label: 'No framework banner disclosed (X-Powered-By)', status: 'pass', detail: 'X-Powered-By header absent', category: 'HTTP security headers' });
  }

  // ---- Login response cookie ----
  const loginRes = await safeFetch(`${root}/login`);
  requests.push({ path: `/lab/${scope}/login`, ...pickRequest(loginRes) });
  const cookieResponses = [
    { path: `/lab/${scope}/`, setCookies: rootRes.setCookies || [] },
    { path: `/lab/${scope}/login`, setCookies: loginRes.ok ? loginRes.setCookies || [] : [] },
  ];
  const cookies = [];
  for (const cr of cookieResponses) {
    const parsedCookies = parseCookies(cr.setCookies);
    for (const [name, instances] of parsedCookies) {
      const rec = instances[0];
      const missing = [];
      if (!rec.httpOnly) missing.push('HttpOnly');
      if (!rec.secure) missing.push('Secure');
      if (!rec.sameSite) missing.push('SameSite');
      cookies.push({ name, path: cr.path, raw: rec.raw, httpOnly: rec.httpOnly, secure: rec.secure, sameSite: rec.sameSite, missing });
      if (missing.length > 0) {
        findings.push(
          makeFinding({
            ruleId: 'LAB-COOKIE-FLAGS',
            title: `Session cookie "${name}" missing ${missing.join(', ')}`,
            category: 'Insecure cookies',
            severity: missing.includes('HttpOnly') ? 'high' : 'medium',
            confidence: 0.95,
            cwe: missing.includes('HttpOnly') ? 'CWE-1004' : 'CWE-614',
            path: cr.path,
            snippet: rec.raw.replace(/=[^;]*/, '=<redacted>'),
            message: `The Set-Cookie header for "${name}" is missing: ${missing.join(', ')}. ${missing.includes('HttpOnly') ? 'Without HttpOnly, injected scripts can read the cookie. ' : ''}${missing.includes('Secure') ? 'Without Secure, the cookie can be sent over unencrypted HTTP. ' : ''}${missing.includes('SameSite') ? 'Without SameSite, browsers may attach it to cross-site requests, weakening CSRF protection.' : ''}(Cookie value redacted.)`,
            remediation: 'Set session cookies with HttpOnly, Secure and SameSite=Lax or Strict, use the __Host- prefix where appropriate, and prefer opaque server-side session identifiers.',
            references: ['https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html'],
          }),
        );
      }
    }
  }
  const cookieChecks = cookieResponses.flatMap((cr) => {
    const parsedCookies = parseCookies(cr.setCookies);
    return [...parsedCookies.entries()].map(([name, instances]) => {
      const rec = instances[0];
      const missing = [];
      if (!rec.httpOnly) missing.push('HttpOnly');
      if (!rec.secure) missing.push('Secure');
      if (!rec.sameSite) missing.push('SameSite');
      return { id: `SEC-COOKIE-${name}`, label: `Cookie "${name}" has HttpOnly, Secure and SameSite`, status: missing.length ? 'fail' : 'pass', detail: missing.length ? `Missing: ${missing.join(', ')}` : `HttpOnly · Secure · SameSite=${rec.sameSite}`, category: 'Cookie security' };
    });
  });
  if (cookieChecks.length === 0) {
    checks.push({ id: 'SEC-COOKIE', label: 'Session cookies inspected', status: 'warn', detail: 'No Set-Cookie headers were returned by the root or login responses.', category: 'Cookie security' });
  } else {
    checks.push(...cookieChecks);
  }

  // ---- Exposed development endpoints (fixed benign paths) ----
  for (const probe of PROBES) {
    const res = await safeFetch(`${root}${probe.path}`);
    requests.push({ path: `/lab/${scope}${probe.path}`, ...pickRequest(res) });
    if (!res.ok) {
      checks.push({ id: probe.checkId, label: `${probe.label} not reachable`, status: 'warn', detail: `Request failed: ${res.error}`, category: 'Exposed development endpoints' });
      continue;
    }
    const exposed = res.status >= 200 && res.status < 300;
    checks.push({
      id: probe.checkId,
      label: `${probe.label} returns 404/403`,
      status: exposed ? 'fail' : 'pass',
      detail: `GET ${probe.path} → HTTP ${res.status}`,
      category: 'Exposed development endpoints',
    });
    if (exposed) {
      const excerpt = res.body.replace(/\s+/g, ' ').trim().slice(0, 180);
      evidence.push({ path: `/lab/${scope}${probe.path}`, status: res.status, contentType: res.contentType, excerpt });
      findings.push(
        makeFinding({
          ruleId: probe.checkId,
          title: probe.label,
          category: 'Exposed development services',
          severity: probe.severity,
          confidence: 0.97,
          cwe: 'CWE-200',
          path: `/lab/${scope}${probe.path}`,
          snippet: `HTTP ${res.status} · ${res.contentType || 'unknown content-type'} · ${excerpt}`,
          message: `GET ${probe.path} returned HTTP ${res.status} with content. ${probe.rationale} The lab endpoint is intentionally insecure to demonstrate this check; the response contains only synthetic placeholder data.`,
          remediation: 'Remove development/debug routes and files from production deployments, block dotfiles and diagnostic paths at the reverse proxy, and add a negative test to the release checklist.',
          references: ['https://owasp.org/Top10/A05_2021-Security_Misconfiguration/'],
        }),
      );
    }
  }

  // ---- Lab dependency manifest (bundled advisory snapshot) ----
  const deps = LAB_DEPS[scope];
  for (const dep of deps) {
    for (const adv of ADVISORIES) {
      if (adv.ecosystem !== dep.ecosystem || adv.package !== dep.package) continue;
      if (!matchesRange(dep.version, adv.range)) continue;
      findings.push({
        id: `${adv.id}@lab/${scope}`,
        ruleId: adv.id,
        title: `Vulnerable dependency: ${dep.package} ${dep.version}`,
        category: 'Vulnerable dependency',
        severity: adv.severity,
        confidence: 0.8,
        cwe: adv.cwe,
        owasp: 'A06:2021 — Vulnerable and Outdated Components',
        file: `lab/${scope}/package.json`,
        line: 1,
        snippet: `${dep.package}@${dep.version} — ${adv.advisory}`,
        message: `${adv.title}. The bundled lab manifest declares ${dep.package} ${dep.version}, which falls in the affected range (${adv.affected}).`,
        remediation: adv.remediation,
        references: ['https://nvd.nist.gov/', 'https://osv.dev/'],
        evidenceType: 'advisory-match',
        type: 'lab',
      });
      checks.push({
        id: `DEP-${adv.package.toUpperCase()}`,
        label: `Lab dependency ${dep.package} ${dep.version} has no bundled advisory match`,
        status: 'fail',
        detail: `${adv.advisory} — fixed in ${adv.fixed}`,
        category: 'Dependencies (bundled advisory snapshot)',
      });
    }
  }
  const matchedDepNames = new Set(findings.filter((f) => f.ruleId.startsWith('ADV-')).map((f) => f.title));
  for (const dep of deps) {
    if (![...matchedDepNames].some((t) => t.includes(`${dep.package} ${dep.version}`))) {
      checks.push({ id: `DEP-${dep.package.toUpperCase()}`, label: `Lab dependency ${dep.package} ${dep.version} has no bundled advisory match`, status: 'pass', detail: 'No advisory matched in bundled snapshot (not a live check)', category: 'Dependencies (bundled advisory snapshot)' });
    }
  }

  const tlsCheck = { id: 'SEC-TLS', label: 'TLS transport configuration', status: 'not-applicable', detail: 'Local lab target is served over loopback HTTP; TLS is not configured or tested for this synthetic environment.', category: 'Transport security' };
  checks.push(tlsCheck);

  const deduped = [];
  const seen = new Set();
  for (const f of findings) {
    if (seen.has(f.id)) continue;
    seen.add(f.id);
    deduped.push(f);
  }
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  deduped.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9) || a.file.localeCompare(b.file));

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let penalty = 0;
  const weights = { critical: 25, high: 15, medium: 8, low: 3, info: 1 };
  for (const f of deduped) {
    severityCounts[f.severity] += 1;
    penalty += (weights[f.severity] || 1) * (0.6 + 0.4 * f.confidence);
  }
  const riskScore = Math.max(0, Math.min(100, Math.round(100 - penalty)));
  let riskRating = 'Low';
  if (riskScore < 35) riskRating = 'High';
  else if (riskScore < 60) riskRating = 'Elevated';
  else if (riskScore < 80) riskRating = 'Moderate';

  const categories = {};
  for (const f of deduped) categories[f.category] = (categories[f.category] || 0) + 1;
  const passed = checks.filter((c) => c.status === 'pass').length;
  const failed = checks.filter((c) => c.status === 'fail').length;
  const warned = checks.filter((c) => c.status === 'warn').length;

  return {
    analysisId: `lab_${Date.now().toString(36)}`,
    generatedAt: new Date().toISOString(),
    target: { variant: scope, label: scope === 'vuln' ? 'Intentionally vulnerable lab app' : 'Hardened reference lab app', path: `/lab/${scope}/`, baseUrl: root, loopbackOnly: true },
    scope: LAB_ENGINE_INFO.safety,
    headerTable,
    cookies,
    evidence,
    findings: deduped,
    checks,
    requests,
    summary: {
      riskScore,
      riskRating,
      severityCounts,
      totalFindings: deduped.length,
      requestsMade: requests.length,
      checksRun: checks.length,
      checksPassed: passed,
      checksFailed: failed,
      checksWarned: warned,
      categories,
      dependenciesChecked: deps.length,
      advisorySnapshot: ADVISORY_SNAPSHOT_META.label,
      posture: deduped.length === 0 ? 'No issues were identified by the checks that ran against this lab target. This is a synthetic demonstration, not a certification.' : 'Issues were observed against the synthetic lab target. Each finding includes the observed response evidence so it can be verified.',
      note: 'Only benign GET requests were sent to loopback lab endpoints under /lab/. No exploitation or payload injection was attempted.',
      elapsedMs: Date.now() - started,
    },
    engine: LAB_ENGINE_INFO,
    reasoningMode: 'deterministic-http-checks',
  };
}

function pickRequest(res) {
  return { ok: res.ok, status: res.status, contentType: res.contentType || null, error: res.ok ? undefined : res.error };
}
