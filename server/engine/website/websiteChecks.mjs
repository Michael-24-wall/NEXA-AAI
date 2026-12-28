import { parse as parseHtml } from 'node-html-parser';

const SNIPPET = (v, max = 220) => String(v ?? '').replace(/[\u0000-\u001f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);

// ---------------------------------------------------------------------------
// DNS / email policy evaluation (pure record evaluation; DNS fetching is in websiteScan)
// ---------------------------------------------------------------------------
export function evaluateSpf(txtRecords = []) {
  const records = (Array.isArray(txtRecords) ? txtRecords : [txtRecords]).map((r) => SNIPPET(r, 2000));
  const spf = records.find((r) => /^v=spf1(?:\s|$)/i.test(r.trim()));
  if (!spf) return { status: 'missing', record: null };
  const allMatch = spf.match(/([+\-~?]?)\ball\b/i);
  const qualifier = allMatch ? allMatch[1] || '+' : null;
  let mechanism;
  if (!allMatch) mechanism = 'no-all';
  else if (qualifier === '+') mechanism = 'permissive';
  else if (qualifier === '?') mechanism = 'neutral';
  else if (qualifier === '~') mechanism = 'softfail';
  else mechanism = 'fail';
  const lookupCount = (spf.match(/\b(?:include|a|mx|ptr|exists|redirect)\b/gi) || []).length;
  return { status: mechanism, qualifier, mechanism: allMatch ? allMatch[0] : null, lookupCount, record: SNIPPET(spf, 320) };
}

export function evaluateDmarc(txtRecords = []) {
  const records = (Array.isArray(txtRecords) ? txtRecords : [txtRecords]).map((r) => SNIPPET(r, 2000));
  const dmarc = records.find((r) => /^v=DMARC1\s*;/i.test(r.trim()) || /^v=DMARC1$/i.test(r.trim()));
  if (!dmarc) return { status: 'missing', record: null };
  const p = dmarc.match(/(?:^|;)\s*p\s*=\s*(none|quarantine|reject)\b/i);
  const sp = dmarc.match(/(?:^|;)\s*sp\s*=\s*(none|quarantine|reject)\b/i);
  const rua = dmarc.match(/(?:^|;)\s*rua\s*=\s*([^;]+)/i);
  return {
    status: p ? p[1].toLowerCase() : 'invalid',
    policy: p ? p[1].toLowerCase() : null,
    subdomainPolicy: sp ? sp[1].toLowerCase() : null,
    reporting: rua ? SNIPPET(rua[1], 160) : null,
    record: SNIPPET(dmarc, 320),
  };
}

export function evaluateDkim(txtRecords = []) {
  const recs = (Array.isArray(txtRecords) ? txtRecords : []).flat().map((r) => SNIPPET(r, 600)).filter(Boolean);
  const key = recs.find((r) => /(?:^|;)\s*p\s*=\s*[A-Za-z0-9+/=]{16,}/.test(r) || /^v=DKIM1\b/i.test(r));
  return key ? { found: true, record: SNIPPET(key, 200) } : { found: false, record: null };
}

// ---------------------------------------------------------------------------
// Security headers
// ---------------------------------------------------------------------------
export const SECURITY_HEADER_DEFS = [
  { key: 'content-security-policy', label: 'Content-Security-Policy' },
  { key: 'strict-transport-security', label: 'Strict-Transport-Security' },
  { key: 'x-content-type-options', label: 'X-Content-Type-Options' },
  { key: 'x-frame-options', label: 'X-Frame-Options' },
  { key: 'referrer-policy', label: 'Referrer-Policy' },
  { key: 'permissions-policy', label: 'Permissions-Policy' },
  { key: 'cross-origin-resource-policy', label: 'Cross-Origin-Resource-Policy' },
];

export function analyseHeaders(headers = {}, { isHttps = true } = {}) {
  const h = {};
  for (const [k, v] of Object.entries(headers)) h[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v ?? '');
  const csp = h['content-security-policy'] || null;
  const table = [];
  const observations = [];

  table.push({
    name: 'Content-Security-Policy',
    present: Boolean(csp),
    value: csp ? SNIPPET(csp, 300) : null,
    note: csp ? 'Observed' : 'Missing',
    relevant: true,
  });
  table.push({
    name: 'Strict-Transport-Security',
    present: Boolean(h['strict-transport-security']),
    value: h['strict-transport-security'] ? SNIPPET(h['strict-transport-security'], 240) : null,
    note: !isHttps ? 'Not applicable to plain HTTP response' : h['strict-transport-security'] ? 'Observed' : 'Missing',
    relevant: isHttps,
  });
  for (const key of ['x-content-type-options', 'x-frame-options', 'referrer-policy', 'permissions-policy', 'cross-origin-resource-policy']) {
    const def = SECURITY_HEADER_DEFS.find((d) => d.key === key);
    const present = Boolean(h[key]);
    table.push({ name: def.label, present, value: present ? SNIPPET(h[key], 240) : null, note: present ? 'Observed' : 'Missing', relevant: true });
  }
  if (!h['x-frame-options'] && csp && /frame-ancestors/i.test(csp)) {
    observations.push('X-Frame-Options is absent but Content-Security-Policy includes frame-ancestors, which modern browsers honour for clickjacking protection.');
  }
  return { lower: h, csp, table, observations };
}

// ---------------------------------------------------------------------------
// Cookies (values are never returned or stored)
// ---------------------------------------------------------------------------
export function parseSetCookies(setCookies = []) {
  const out = [];
  const seen = new Set();
  for (const raw of Array.isArray(setCookies) ? setCookies : []) {
    if (typeof raw !== 'string') continue;
    const parts = raw.split(';').map((p) => p.trim()).filter(Boolean);
    if (parts.length === 0) continue;
    const first = parts[0];
    const eq = first.indexOf('=');
    if (eq <= 0) continue;
    const name = first.slice(0, eq).trim();
    if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) continue;
    const key = name;
    if (seen.has(key)) continue;
    seen.add(key);
    const attrs = {};
    for (const attr of parts.slice(1)) {
      const idx = attr.indexOf('=');
      const k = (idx === -1 ? attr : attr.slice(0, idx)).trim().toLowerCase();
      const v = idx === -1 ? true : attr.slice(idx + 1).trim();
      if (!(k in attrs)) attrs[k] = v;
    }
    const sameSiteRaw = typeof attrs.samesite === 'string' ? attrs.samesite.toLowerCase() : null;
    const sameSite = ['strict', 'lax', 'none'].includes(sameSiteRaw) ? sameSiteRaw : null;
    const httpOnly = attrs.httponly === true || attrs.httponly === '';
    const secure = attrs.secure === true || attrs.secure === '';
    const path = typeof attrs.path === 'string' ? SNIPPET(attrs.path, 80) : null;
    const domain = typeof attrs.domain === 'string' ? SNIPPET(attrs.domain, 120) : null;
    const prefix = name.startsWith('__Host-') ? '__Host-' : name.startsWith('__Secure-') ? '__Secure-' : null;
    const prefixViolations = [];
    if (prefix === '__Host-') {
      if (!secure) prefixViolations.push('__Host- prefix requires Secure');
      if (path !== '/') prefixViolations.push('__Host- prefix requires Path=/');
      if (domain) prefixViolations.push('__Host- prefix forbids Domain');
    }
    if (prefix === '__Secure-') {
      if (!secure) prefixViolations.push('__Secure- prefix requires Secure');
      if (domain) prefixViolations.push('__Secure- prefix requires __Host- rather than __Secure- when Domain is set');
    }
    out.push({
      name,
      valueLength: (first.slice(eq + 1) || '').length,
      valueRedacted: true,
      secure,
      httpOnly,
      sameSite,
      sameSiteRaw: typeof attrs.samesite === 'string' ? SNIPPET(attrs.samesite, 30) : null,
      path,
      domain,
      maxAge: typeof attrs['max-age'] === 'string' ? SNIPPET(attrs['max-age'], 30) : null,
      expires: typeof attrs.expires === 'string' ? SNIPPET(attrs.expires, 60) : null,
      prefix,
      prefixViolations,
    });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Technology fingerprinting (evidence-based, never speculative versions)
// ---------------------------------------------------------------------------
function extractVersion(text) {
  const m = String(text || '').match(/\b[vV]?(\d+(?:\.\d+){1,3})\b/);
  return m ? m[1] : null;
}

function techNameNormalise(name) {
  return String(name || '').trim().replace(/\s+/g, ' ').slice(0, 80);
}

export function fingerprintTechnologies({ headers = {}, html = '', htmlComments = [] } = {}) {
  const map = new Map();
  const add = (name, version, sourceType, evidence, endpoint = '/') => {
    const cleanName = techNameNormalise(name);
    if (!cleanName) return;
    const key = cleanName.toLowerCase();
    const existing = map.get(key);
    if (existing) {
      if (!existing.version && version) existing.version = version;
      if (!existing.evidence.includes(evidence)) existing.evidence.push(evidence);
      if (!existing.sourceTypes.includes(sourceType)) existing.sourceTypes.push(sourceType);
      if (endpoint && !existing.endpoints.includes(endpoint)) existing.endpoints.push(endpoint);
      return;
    }
    map.set(key, {
      name: cleanName,
      version: version || null,
      sourceTypes: [sourceType],
      evidence: [evidence],
      endpoints: [endpoint],
    });
  };

  const bannerPattern = /^([A-Za-z][A-Za-z0-9 ._+-]{1,40}?)(?:\/\s*v?([0-9][0-9A-Za-z._-]*))?$/;
  for (const headerName of ['server', 'x-powered-by', 'x-generator', 'x-aspnet-version', 'x-aspnetmvc-version']) {
    const value = headers[headerName];
    if (!value) continue;
    const first = String(value).split(',')[0].trim();
    const m = first.match(bannerPattern);
    if (m) {
      const name = techNameNormalise(m[1].replace(/\s+\(.*$/, ''));
      let version = m[2] ? String(m[2]).replace(/[^0-9A-Za-z._-]/g, '') : null;
      if (headerName === 'server' && /^cloudflare$/i.test(first)) add('Cloudflare', null, 'response header', `server: ${SNIPPET(first, 80)}`);
      else add(name, version || null, 'response header', `${headerName}: ${SNIPPET(first, 100)}`);
    } else {
      add(first.split('/')[0].slice(0, 40), extractVersion(first), 'response header', `${headerName}: ${SNIPPET(first, 100)}`);
    }
  }

  let root = null;
  try {
    root = parseHtml(String(html || '').slice(0, 600_000), { comment: true });
  } catch {
    root = null;
  }

  if (root) {
    // Generator meta tags
    for (const meta of root.querySelectorAll('meta')) {
      const name = (meta.getAttribute('name') || '').toLowerCase();
      if (name !== 'generator') continue;
      const content = String(meta.getAttribute('content') || '').trim();
      if (!content) continue;
      const m = content.match(/^(.+?)(?:\s+v?([0-9][0-9A-Za-z._-]*))?(?:\s*\(|\s*$)/);
      const genName = m ? m[1] : content;
      const genVersion = m && m[2] ? m[2] : extractVersion(content) || null;
      add(genName.replace(/^WordPress\s+.*$/i, 'WordPress'), genVersion, 'meta generator', `meta generator: ${SNIPPET(content, 120)}`);
    }

    // Angular version attribute
    for (const el of root.querySelectorAll('[ng-version]')) {
      const v = el.getAttribute('ng-version');
      if (v) {
        add('Angular', SNIPPET(v, 24), 'DOM attribute', `ng-version="${SNIPPET(v, 40)}"`);
        break;
      }
    }
    if (root.querySelector('#___gatsby')) add('Gatsby', null, 'DOM marker', 'id="___gatsby"');
    if (root.querySelector('#__next') || root.querySelector('script#__NEXT_DATA__')) add('Next.js', null, 'DOM marker', '__NEXT_DATA__');
    const htmlLower = String(html).toLowerCase();
    if (htmlLower.includes('data-reactroot') || htmlLower.includes('data-react-helmet')) add('React', null, 'DOM marker', 'data-reactroot');
    if (htmlLower.includes('data-v-')) add('Vue.js', null, 'DOM marker', 'data-v-* scoped attribute');
    if (root.querySelector('link[href*="/wp-content/"]') || root.querySelector('script[src*="/wp-includes/"]')) add('WordPress', null, 'asset path', 'wp-content / wp-includes assets');

    // Script srcs and link hrefs
    for (const el of [...root.querySelectorAll('script[src]'), ...root.querySelectorAll('link[href]')]) {
      const ref = String(el.getAttribute('src') || el.getAttribute('href') || '');
      if (!ref) continue;
      const lower = ref.toLowerCase();
      let m;
      if ((m = ref.match(/jquery[.\-_/]?(?:v)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i))) add('jQuery', m[1], 'public asset filename', `asset: ${SNIPPET(ref, 120)}`, ref);
      else if (/jquery(?:\.min)?\.js/i.test(lower)) add('jQuery', null, 'public asset', `asset: ${SNIPPET(ref, 120)}`, ref);
      if ((m = ref.match(/bootstrap[.\-_/@]?(?:v)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i))) add('Bootstrap', m[1], 'public asset filename', `asset: ${SNIPPET(ref, 120)}`, ref);
      else if (/bootstrap(?:\.min)?\.(?:js|css)/i.test(lower)) add('Bootstrap', null, 'public asset', `asset: ${SNIPPET(ref, 120)}`, ref);
      if ((m = ref.match(/react[.\-_/@]?(?:v)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i))) add('React', m[1], 'public asset filename', `asset: ${SNIPPET(ref, 120)}`, ref);
      if ((m = ref.match(/vue[.\-_/@]?(?:v)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i))) add('Vue.js', m[1], 'public asset filename', `asset: ${SNIPPET(ref, 120)}`, ref);
      if (/moment(?:\.min)?\.js/i.test(lower)) {
        const vm = ref.match(/moment[.\-_/@]?(?:v)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i);
        add('Moment.js', vm ? vm[1] : null, 'public asset', `asset: ${SNIPPET(ref, 120)}`, ref);
      }
      if (lower.includes('/wp-includes/')) {
        const vm = ref.match(/[?&]ver=([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i);
        if (vm) add('WordPress', vm[1], 'wp-includes asset version parameter', `asset: ${SNIPPET(ref, 120)}`, ref);
      }
      if (lower.includes('cdn.shopify.com')) add('Shopify', null, 'asset host', `asset host: cdn.shopify.com`, ref);
      if (lower.includes('/_next/static/')) add('Next.js', null, 'asset path', 'assets under /_next/static/', ref);
      if (lower.includes('/sites/default/files/')) add('Drupal', null, 'asset path', 'assets under /sites/default/files/', ref);
    }
  } else {
    // Fallback regex if HTML parsing fails
    const generator = String(html || '').match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["'][^>]*>/i);
    if (generator) add(generator[1].split(/\s+/)[0], extractVersion(generator[1]), 'meta generator', `meta generator: ${SNIPPET(generator[1], 120)}`);
  }

  // HTML comments with version/build information
  const commentEvidence = [];
  for (const rawComment of htmlComments || []) {
    const c = SNIPPET(rawComment, 220);
    if (c.length < 3) continue;
    if (/\b(?:version|build|cms|v\d+\.\d+)\b/i.test(c)) commentEvidence.push(c);
    if (/\b(?:wordpress|drupal|joomla)\b/i.test(c)) {
      const vm = c.match(/\b(?:wordpress|drupal|joomla)!?\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i);
      const nm = c.match(/\b(wordpress|drupal|joomla)\b/i);
      if (nm) add(nm[1], vm ? vm[1] : null, 'HTML comment', `comment: ${c}`);
    }
  }

  return { technologies: [...map.values()], commentEvidence };
}

// ---------------------------------------------------------------------------
// Transparent scoring
// ---------------------------------------------------------------------------
export const SEVERITY_WEIGHTS = { critical: 25, high: 15, medium: 8, low: 3, informational: 0 };
export const VERIFICATION_FACTORS = { CONFIRMED: 1.0, POTENTIAL: 0.55, 'NOT VERIFIED': 0.25, INFORMATIONAL: 0, 'NOT TESTED': 0 };

export function computeWebsiteScore(findings = [], coverage = null, { cancelled = false } = {}) {
  if (cancelled) return null;
  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 };
  const verificationCounts = { CONFIRMED: 0, POTENTIAL: 0, 'NOT VERIFIED': 0, INFORMATIONAL: 0, 'NOT TESTED': 0 };
  let penalty = 0;
  for (const f of findings) {
    const sev = f.severity in severityCounts ? f.severity : 'low';
    severityCounts[sev] += 1;
    if (f.verification in verificationCounts) verificationCounts[f.verification] += 1;
    const weight = SEVERITY_WEIGHTS[sev] ?? 0;
    const vf = VERIFICATION_FACTORS[f.verification] ?? 0.5;
    const cf = 0.6 + 0.4 * Math.max(0, Math.min(1, Number(f.confidence) || 0));
    penalty += weight * vf * cf;
  }
  const coverageFraction = coverage && Number.isFinite(coverage.percent) ? Math.max(0, Math.min(100, coverage.percent)) / 100 : 1;
  const coverageFactor = 0.85 + 0.15 * coverageFraction;
  const ceiling = 95;
  const raw = (100 - penalty) * coverageFactor;
  const value = Math.max(0, Math.min(ceiling, Math.round(raw)));
  let rating = 'Strong';
  if (value < 40) rating = 'Poor';
  else if (value < 60) rating = 'Weak';
  else if (value < 80) rating = 'Moderate';
  return {
    value,
    rating,
    maxScore: ceiling,
    rawPenalty: Math.round(penalty * 10) / 10,
    coverageFactor: Math.round(coverageFactor * 100) / 100,
    severityCounts,
    verificationCounts,
    methodologySummary:
      'Score = clamp((100 − penalty) × coverage factor, 0, 95). Penalty = Σ severity weight × verification factor × confidence factor; informational findings and unverified/not-tested items carry no penalty directly but reduce coverage. Maximum score is 95 because this is a limited external assessment, not proof of security.',
    isProof: false,
  };
}
